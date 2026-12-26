//! A device built from the real device engine, wired like `sl_sim::boat::Boat`, with the
//! introspection and fault entry points the hunt needs.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use sl_core::device::{Device, DeviceConfig};
use sl_core::framer::Limits;
use sl_core::log::{DurableLog, Outgoing};
use sl_core::mem_sink::MemSink;
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, TRAILER_LEN};
use sl_core::recorder::{RecorderConfig, Restart, Sealed};
use sl_core::session::Phase;
use sl_core::sink::{ApplyResult, ArtifactSink, SinkError};
use sl_core::storage::Storage;
use sl_proto::artifact::{ArtifactKind, Outcome, Reason};
use sl_proto::auth::KeySigner;
use sl_proto::block::{Block, Define, Leap, TimeAnchor};
use sl_proto::compress::Compression;
use sl_proto::frame::ChainHash;
use sl_proto::ids::Class;
use sl_proto::manifest::{MAX_MANIFEST_BYTES, Manifest};
use sl_proto::record::{AnchorSource, Kind};
use sl_proto::refusal::Refusal;
use sl_proto::signed::{Kind as ObjectKind, payload_unverified, seal_one};
use sl_proto::trust::TrustStore;
use sl_proto::value::{Value, ValueType};
use sl_proto::wire::{Body, Envelope, Fetch, Offer, Report};
use sl_server_core::test_identity::{self, HARDWARE_ID};

use crate::op::Edge;
use crate::oracle::{self, Account, Install, Span, Unsealed};

pub const HOSTNAME: &str = "ingest.sim";

/// UTC at monotonic zero on a device that anchors: 2027-01-15.
pub const UTC_BASE_MS: u64 = 1_800_000_000_000;
/// Seconds between a device's anchors after the first of each boot.
pub const ANCHOR_EVERY: u64 = 60;

/// What a device with the control lane runs before the server gives it anything, indexed
/// by `ArtifactKind::index`, that is `[Configuration, Tables, Firmware, Trust]`: the factory
/// configuration, version 0, and tables and firmware 1, as `sl_sim::boat::Boat`. Trust's
/// entry is unused: the version of the trust store the anchor holds is what runs.
pub const RUNNING: [u32; 4] = [0, 1, 1, 0];
/// What every other device says it runs, in the same order: configuration 1, as before the
/// control lane, and Trust's entry unused as in `RUNNING`. Its
/// Hello keeps its bytes, so a bit flip or a replay of one lands where it always did.
const RUNNING_WITHOUT_LANE: [u32; 4] = [1, 1, 1, 0];

/// The test trust store, signed: every hunt device's compiled-in baseline. Signed once.
pub fn baseline() -> &'static [u8] {
    static BASELINE: OnceLock<Vec<u8>> = OnceLock::new();
    BASELINE.get_or_init(test_identity::trust_store)
}

/// What a signed manifest says, believed by nobody yet; `None` if it cannot be read.
pub fn read_manifest(signed: &[u8]) -> Option<Manifest> {
    let payload = payload_unverified(signed, ObjectKind::ReleaseManifest, MAX_MANIFEST_BYTES);
    Manifest::from_payload(&payload.ok()?).ok()
}

/// The manifests of `offer` that can be read, in its order.
pub fn manifests(offer: &Offer) -> impl Iterator<Item = Manifest> + '_ {
    offer.signed.iter().filter_map(|s| read_manifest(s))
}

/// The refusals of a manifest that a newer store could make go away: its signatures are
/// refused, not what it says.
const UNVERIFIED: [Refusal; 3] = [
    Refusal::BadSignature,
    Refusal::ThresholdNotMet,
    Refusal::UnknownAlgorithm,
];

pub fn is_unverified(refusal: Refusal) -> bool {
    UNVERIFIED.contains(&refusal)
}

/// What `store` makes of a signed manifest, leaving out what the device runs and the time.
pub fn verify_manifest(signed: &[u8], store: &TrustStore) -> Result<Manifest, Refusal> {
    Manifest::open(signed, store, HARDWARE_ID, None, None)
}

/// `MemSink`, noting each apply it deferred, since `Control` does not say which those are.
#[derive(Clone, Debug, Default)]
pub struct HuntSink {
    pub mem: MemSink,
    /// Applies deferred and not yet finished, oldest first: exactly `Control`'s own list.
    pub deferred: Vec<Manifest>,
    /// Everything installed, for the oracle.
    pub installs: Vec<Install>,
    /// The device's `known_utc` at its last call.
    now_utc_ms: Option<u64>,
}

impl ArtifactSink for HuntSink {
    fn progress(&self, kind: ArtifactKind) -> Option<(u32, u64)> {
        self.mem.progress(kind)
    }

    fn begin(&mut self, m: &Manifest) -> Result<(), SinkError> {
        self.mem.begin(m)
    }

    fn write(&mut self, kind: ArtifactKind, offset: u64, bytes: &[u8]) -> Result<(), SinkError> {
        self.mem.write(kind, offset, bytes)
    }

    fn read(&self, kind: ArtifactKind, offset: u64, buf: &mut [u8]) -> Result<usize, SinkError> {
        self.mem.read(kind, offset, buf)
    }

    fn apply(&mut self, m: &Manifest) -> ApplyResult {
        self.installs.push(Install {
            kind: m.kind,
            version: m.version,
            utc_ms: self.now_utc_ms,
        });
        let result = self.mem.apply(m);
        if result == ApplyResult::Deferred {
            self.deferred.push(m.clone());
        }
        result
    }
}

/// A block's first sequence and hash, within its device and class.
pub type BlockKey = (u64, ChainHash);

/// One block the device made durable: from a `Sealed` report, or seen in its log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealRec {
    pub class: usize,
    pub first_seq: u64,
    pub count: u32,
    pub hash: ChainHash,
}

impl SealRec {
    pub fn end_seq(&self) -> u64 {
        self.first_seq + u64::from(self.count)
    }

    /// What the block is on the server too. Its hash alone would not do: a declaration made again
    /// holds the bytes of the first.
    pub fn key(&self) -> BlockKey {
        (self.first_seq, self.hash)
    }
}

/// What a block read from a device's log holds.
struct ReadBlock {
    boot_id: u32,
    end_seq: u64,
    /// When each value was recorded, and of which signal.
    samples: Vec<(u64, u32)>,
}

impl ReadBlock {
    fn of(r: &Outgoing) -> ReadBlock {
        let block = Block::decode_bounded(&r.block, r.header.count).expect("the device sealed it");
        let samples = block.columns.iter().flat_map(|c| {
            let of_column = move |(ms, _): &(u64, Value)| (*ms, c.local_id);
            c.samples.iter().map(of_column)
        });
        ReadBlock {
            boot_id: block.boot_id,
            end_seq: r.end_seq(),
            samples: samples.collect(),
        }
    }
}

pub struct HuntDevice {
    /// Position in the driver's device list.
    pub index: usize,
    pub device_id: [u8; 16],
    /// The device this one was cloned from, if any.
    pub clone_of: Option<usize>,
    pub mono_ms: u64,
    pub boot_id: u32,
    /// Every block this device made durable, in the order it learned of them. The truth the
    /// oracle checks the server against.
    pub ledger: Vec<SealRec>,
    /// Boot and time of the newest record it ever made durable.
    newest: Option<(u32, u64)>,
    /// Each restart after something was sealed, `newest` being what it was then. A clone's first
    /// start is one too.
    pub restarts: Vec<oracle::Restart>,
    /// Whether the clock has jumped since the recorder last sealed anything: it may date what it
    /// seals next with the time before.
    jumped: bool,
    /// How many Server time anchors it took from Welcomes.
    pub server_anchors: u64,
    seed: [u8; 32],
    compression: Compression,
    /// The log, the recorder, the session, the control lane, the trust anchor and the sink.
    /// `None` only inside `reboot` and `enable_control`, while the parts are taken apart.
    device: Option<Device<MemStorage, HuntSink>>,
    /// The compiled-in trust store the trust anchor opens over.
    baseline: Vec<u8>,
    defs: [Define; 4],
    step: u64,
    /// Storage offsets of the bytes `corrupt` has hit, per class. Flash does not heal, and
    /// `MemStorage::corrupt` toggles, so no byte is hit twice. Offsets are absolute: they
    /// keep naming the same byte while the log trims from the front.
    rotted: [BTreeSet<u64>; 3],
    /// Those of `rotted` that `misread` has hit: they read right again after a restart.
    misread: [BTreeSet<u64>; 3],
    /// The blocks whose records `misread` has hit since the first boot.
    misread_blocks: [BTreeSet<BlockKey>; 3],
    /// Per class, the other edge of each record `rot_edge` has hit, which `corrupt` leaves alone.
    /// A record whose header and trailer both rot is lost in silence, as spec 4.1 accepts, so
    /// no invariant could be held after it.
    spared: [Vec<Range<u64>>; 3],
    /// Whether it records time anchors and keeps `truth`, for a harness that checks what a
    /// decoder makes of the records. Of the profiles only control has it on, so that its devices
    /// learn the time and artifacts expire.
    pub anchoring: bool,
    /// Every value recorded while anchoring, by boot, local id and monotonic time.
    pub truth: BTreeMap<(u32, u32, u64), Value>,
    /// Every value it was given, per boot and class: when, and of which signal, in order.
    given: BTreeMap<(u32, usize), Vec<(u64, u32)>>,
    /// The next sequence number of each class at the start of each boot.
    boot_seqs: BTreeMap<u32, [u64; 3]>,
    /// Each block read from the log so far, once.
    read: [BTreeMap<BlockKey, ReadBlock>; 3],
    /// The boot whose first anchor has been recorded.
    anchored_boot: Option<u32>,
    /// Whether Offers and Chunks reach the control lane (`enable_control`): the control
    /// profile only. Elsewhere the session ignores them, as it always did, so a bit flip that
    /// makes one changes nothing in a scenario that never had a control lane.
    control_lane: bool,
    /// The last Fetch the control lane sent, for a forged Chunk to answer.
    pub last_fetch: Option<Fetch>,
    /// What the sink applied, each with its body's sha256, oldest first.
    applied: Vec<(Manifest, [u8; 32])>,
    /// The last Offer the control lane took this connection, and the trust stores it offered
    /// that the device reported failed or refused: what `note_refusable` judges by.
    last_offer: Option<Offer>,
    trust_failed: BTreeSet<u32>,
    /// Trust store versions withdrawn by an empty Chunk since the last Offer: no longer
    /// pending, as the control lane's `gone`.
    trust_withdrawn: BTreeSet<u32>,
    /// The signed manifests whose signatures the device may rightly refuse as things stand,
    /// though no forger offered them: signed by a key its store lacks, with no newer store in
    /// the offer that may still bring the key. An entry goes once the store verifies it.
    refusable: BTreeMap<(ArtifactKind, u32), Vec<u8>>,
    /// What of `refusable` the last connection had not yet sent a refusal for, until the
    /// first active poll of the next: refusals queued before a disconnect are sent then. A
    /// reboot discards the queue, and this with it.
    refusable_before: BTreeMap<(ArtifactKind, u32), Vec<u8>>,
    /// The `fresh_until` of each (kind, version) it was ever offered: past it, the device may
    /// refuse that one as stale.
    fresh_until: BTreeMap<(ArtifactKind, u32), u64>,
    /// Refusals sent this connection: the control lane reports each once per session.
    refusals_sent: BTreeSet<(ArtifactKind, u32)>,
    /// The (kind, version) of the Fetch sent and not yet answered this connection.
    fetch_in_flight: Option<(u32, u32)>,
    /// Refusals the device sent while `refusable` held them: the driver expects each.
    pub explained: Vec<(ArtifactKind, u32, u32)>,
}

/// The device's configuration. Its session starts on the active store of the trust anchor: the
/// test trust store, which every simulated server's test identity verifies under, until the
/// control lane brings another.
fn config(
    device_id: [u8; 16],
    seed: [u8; 32],
    boot_id: u32,
    compression: Compression,
    running: [u32; 4],
    control_lane: bool,
) -> DeviceConfig {
    DeviceConfig {
        device_id,
        seed,
        hostname: HOSTNAME.into(),
        hardware_id: HARDWARE_ID.into(),
        boot_id,
        restart: Restart::PowerCut,
        running,
        recorder: RecorderConfig {
            table_version: 1,
            ..RecorderConfig::default()
        },
        limits: Limits::default(),
        compression,
        max_frames_per_poll: 32,
        control_lane,
    }
}

/// The device, and the blocks it declared the time it was off in.
fn open(
    cfg: DeviceConfig,
    storage: MemStorage,
    sink: HuntSink,
    baseline: &[u8],
    now_ms: u64,
) -> (Device<MemStorage, HuntSink>, Vec<Sealed>) {
    // Every caller's storage has opened before, or is fresh, its boot id is new to that storage,
    // and the baseline is the test store. What could not be declared now, the next ticks declare.
    let (device, _, sealed) = Device::open(cfg, storage, sink, baseline, now_ms)
        .expect("storage opens and the baseline verifies");
    (device, sealed)
}

/// Where `receive` routed a message to the control lane.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Offer,
    Chunk,
}

fn defs() -> [Define; 4] {
    let def = |local_id: u32, path: &str, value_type, unit: &str, kind| Define {
        local_id,
        stable_key: u64::from(local_id),
        path: path.into(),
        source: 0xc078_af00_8ff6_7ca1,
        value_type,
        unit: unit.into(),
        kind,
        scale: None,
        heartbeat_ms: 60_000,
    };
    [
        def(
            1,
            "navigation.position",
            ValueType::Position,
            "deg",
            Kind::Linear,
        ),
        def(
            2,
            "environment.depth.belowTransducer",
            ValueType::F64,
            "m",
            Kind::Linear,
        ),
        def(
            3,
            "navigation.headingMagnetic",
            ValueType::F32,
            "rad",
            Kind::WrappingAngle,
        ),
        def(4, "raw.pgn.130916", ValueType::Blob, "", Kind::Linear),
    ]
}

impl HuntDevice {
    pub fn new(index: usize, capacity: u64, zstd: bool) -> Self {
        let mut device_id = [0u8; 16];
        device_id[..4].copy_from_slice(&(index as u32).to_le_bytes());
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&(index as u32).to_le_bytes());
        let compression = if zstd {
            Compression::Zstd
        } else {
            Compression::None
        };
        let cfg = config(device_id, seed, 1, compression, RUNNING_WITHOUT_LANE, false);
        // Nothing was ever recorded on fresh storage, so there is nothing to declare.
        let (device, _) = open(
            cfg,
            MemStorage::new(capacity),
            HuntSink::default(),
            baseline(),
            0,
        );
        Self {
            index,
            device_id,
            clone_of: None,
            mono_ms: 0,
            boot_id: 1,
            ledger: Vec::new(),
            newest: None,
            restarts: Vec::new(),
            jumped: false,
            server_anchors: 0,
            seed,
            compression,
            device: Some(device),
            baseline: baseline().to_vec(),
            defs: defs(),
            step: 0,
            rotted: Default::default(),
            misread: Default::default(),
            misread_blocks: Default::default(),
            spared: Default::default(),
            anchoring: false,
            truth: BTreeMap::new(),
            given: BTreeMap::new(),
            boot_seqs: BTreeMap::from([(1, [0; 3])]),
            read: Default::default(),
            anchored_boot: None,
            control_lane: false,
            last_fetch: None,
            applied: Vec::new(),
            last_offer: None,
            trust_failed: BTreeSet::new(),
            trust_withdrawn: BTreeSet::new(),
            refusable: BTreeMap::new(),
            refusable_before: BTreeMap::new(),
            fresh_until: BTreeMap::new(),
            refusals_sent: BTreeSet::new(),
            fetch_in_flight: None,
            explained: Vec::new(),
        }
    }

    /// UTC now, by the latest valid GNSS anchor of this boot, as the device must reckon it (spec
    /// 4.5): each anchor `record` gives says `UTC_BASE_MS` past the monotonic clock. `None` before
    /// the first.
    pub fn known_utc(&self) -> Option<u64> {
        (self.anchored_boot == Some(self.boot_id)).then_some(UTC_BASE_MS + self.mono_ms)
    }

    /// Whether the device knows `m` to be past its `fresh_until`.
    pub fn knows_stale(&self, m: &Manifest) -> bool {
        matches!((self.known_utc(), m.fresh_until_ms), (Some(now), Some(fresh)) if now > fresh)
    }

    /// The device is about to act: what it installs, it installs now. Returns the version of its
    /// trust store, for `note_trust`.
    fn before_call(&mut self) -> u64 {
        self.sink_mut().now_utc_ms = self.known_utc();
        self.trust_store().version
    }

    /// The device's trust store was version `before` until it acted: a newer one was installed.
    fn note_trust(&mut self, before: u64) {
        let version = self.trust_store().version;
        if version > before {
            let utc_ms = self.known_utc();
            self.sink_mut().installs.push(Install {
                kind: ArtifactKind::Trust,
                version: version as u32,
                utc_ms,
            });
        }
    }

    fn dev(&self) -> &Device<MemStorage, HuntSink> {
        self.device.as_ref().expect("device is present")
    }

    fn dev_mut(&mut self) -> &mut Device<MemStorage, HuntSink> {
        self.device.as_mut().expect("device is present")
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.dev().public_key()
    }

    pub fn log(&self) -> &DurableLog<MemStorage> {
        self.dev().log()
    }

    fn log_mut(&mut self) -> &mut DurableLog<MemStorage> {
        self.dev_mut().log_mut()
    }

    /// Record `seconds` seconds of the standard signal mix. A storage failure is a power cut.
    /// While anchoring, each boot's first second carries an anchor, and so does every
    /// `ANCHOR_EVERY`th.
    pub fn record(&mut self, seconds: u32) {
        for _ in 0..seconds {
            self.mono_ms += 1_000;
            self.step += 1;
            let (t, s) = (self.mono_ms, self.step);
            if self.anchoring && (self.anchored_boot != Some(self.boot_id) || s % ANCHOR_EVERY == 0)
            {
                self.dev_mut().anchor(TimeAnchor {
                    mono_ms: t,
                    utc_ms: UTC_BASE_MS + t,
                    source: AnchorSource::Gnss,
                    quality: 1,
                    valid: true,
                    leap: Leap::None,
                });
                self.anchored_boot = Some(self.boot_id);
            }
            let position = Value::Position {
                lat_e7: 515_000_000 + (s as i32).wrapping_mul(7),
                lon_e7: -1_000_000 - (s as i32).wrapping_mul(3),
            };
            self.sample(Class::P0, 0, t, position);
            self.sample(Class::P1, 1, t, Value::F64(4.0 + (s % 17) as f64 * 0.1));
            self.sample(Class::P1, 2, t, Value::F32((s % 360) as f32));
            if s % 10 == 0 {
                self.sample(Class::P2, 3, t, Value::Blob(s.to_le_bytes().to_vec()));
            }
            let mut sealed = Vec::new();
            let result = self.dev_mut().tick(t, &mut sealed);
            self.note(sealed);
            if result.is_err() {
                self.reboot();
            }
        }
    }

    /// Record one value of `self.defs[def]`, and keep it while anchoring. No signal of the mix
    /// ever repeats its last value, so record on change (spec 4.2) leaves none of them out.
    fn sample(&mut self, class: Class, def: usize, mono_ms: u64, value: Value) {
        if self.anchoring {
            self.truth.insert(
                (self.boot_id, self.defs[def].local_id, mono_ms),
                value.clone(),
            );
        }
        let of_boot = self.given.entry((self.boot_id, class.index())).or_default();
        of_boot.push((mono_ms, self.defs[def].local_id));
        let device = self.device.as_mut().expect("device is present");
        device.sample(class, &self.defs[def], def == 0, mono_ms, value);
    }

    /// Seal every open block, as a clean stop does.
    pub fn flush(&mut self) {
        let mut sealed = Vec::new();
        let now = self.mono_ms;
        let result = self.dev_mut().flush(now, &mut sealed);
        self.note(sealed);
        if result.is_err() {
            self.reboot();
        }
    }

    fn note(&mut self, sealed: Vec<Sealed>) {
        if !sealed.is_empty() {
            if std::mem::take(&mut self.jumped) {
                // What was open is dated before the jump: the log says when.
                let _ = self.observe();
            } else {
                self.newest = self.newest.max(Some((self.boot_id, self.mono_ms)));
            }
        }
        for s in sealed {
            self.learn(SealRec {
                class: s.class.index(),
                first_seq: s.first_seq,
                count: s.count,
                hash: s.hash,
            });
        }
    }

    fn learn(&mut self, rec: SealRec) {
        if !self.ledger.contains(&rec) {
            self.ledger.push(rec);
        }
    }

    /// Records held in the log per class, oldest first, or `None` if the log cannot be read.
    /// Every record seen is added to the ledger: a block can be durable without a `Sealed`
    /// report, when its append landed and a later write in the same seal failed.
    pub fn observe(&mut self) -> Option<[Vec<SealRec>; 3]> {
        let mut held: [Vec<SealRec>; 3] = Default::default();
        for class in Class::ALL {
            let records = self.log().read_all(class).ok()?;
            for r in records {
                let key = (r.header.first_seq, r.header.hash);
                self.read[class.index()]
                    .entry(key)
                    .or_insert_with(|| ReadBlock::of(&r));
                let sealed = (r.header.boot_id, r.header.sealed_at_ms);
                self.newest = self.newest.max(Some(sealed));
                held[class.index()].push(SealRec {
                    class: class.index(),
                    first_seq: r.header.first_seq,
                    count: r.header.count,
                    hash: r.header.hash,
                });
            }
        }
        for rec in held.iter().flatten() {
            self.learn(*rec);
        }
        Some(held)
    }

    /// Set what it has been given against what it sealed. A class's blocks are sealed in the order
    /// they were filled, so a value before one that a block holds had its turn: it is in a block, or
    /// its block was dropped or left the log before it was read here, and used up a number for each
    /// value it held. After the last block of a boot that has ended, what is missing may have been
    /// in memory still, which no restart declares by number. Call once everything is sealed.
    pub fn account(&self) -> Account {
        let mut account = Account::default();
        for (&(boot, class), given) in &self.given {
            let blocks = &self.read[class];
            let held: BTreeMap<(u64, u32), (u64, u64)> = blocks
                .iter()
                .filter(|(_, b)| b.boot_id == boot)
                .flat_map(|((first, _), b)| {
                    b.samples.iter().map(move |s| (*s, (*first, b.end_seq)))
                })
                .collect();
            let unread = |from, to| self.unread(class, from, to);
            let mut from = self.boot_seqs[&boot][class];
            let mut missing: Option<Unsealed> = None;
            for sample in given {
                let Some(&(first, end)) = held.get(sample) else {
                    let ms = sample.0;
                    let run = missing.get_or_insert(Unsealed {
                        class,
                        boot,
                        from_ms: ms,
                        to_ms: ms,
                        samples: 0,
                        numbers: 0,
                    });
                    (run.to_ms, run.samples) = (ms, run.samples + 1);
                    continue;
                };
                if let Some(run) = missing.take() {
                    let numbers = unread(from, first);
                    account.unsealed.push(Unsealed { numbers, ..run });
                }
                from = end;
            }
            if let Some(run) = missing
                && boot == self.boot_id
            {
                let numbers = unread(from, self.log().next_seq(Class::ALL[class]));
                account.unsealed.push(Unsealed { numbers, ..run });
            }
        }
        let first = self.boot_seqs.values().next().copied().unwrap_or_default();
        account.used = Class::ALL.map(|c| (first[c.index()], self.log().next_seq(c)));
        account
    }

    /// The numbers of a class from one block to the next that no block read between them holds.
    fn unread(&self, class: usize, from: u64, to: u64) -> u64 {
        let between = self.read[class].range((from, [0; 32])..(to.max(from), [0; 32]));
        let taken: u64 = between.map(|((first, _), b)| b.end_seq - first).sum();
        to.saturating_sub(from).saturating_sub(taken)
    }

    /// Per class, the oldest value given in this boot that is in memory still, as far as the log
    /// tells: it is after everything a block read from it holds, and after as many values as
    /// numbers were used up since, by blocks that were dropped or evicted before they were read.
    /// Call after `observe`.
    fn in_memory(&self) -> [Option<(u32, u64)>; 3] {
        Class::ALL.map(|class| {
            let c = class.index();
            let given = self.given.get(&(self.boot_id, c))?;
            let blocks = self.read[c].values().filter(|b| b.boot_id == self.boot_id);
            let last = blocks
                .filter_map(|b| Some((b.samples.iter().map(|(ms, _)| *ms).max()?, b.end_seq)))
                .max();
            let (sealed, from) = match last {
                Some((ms, end)) => (given.partition_point(|(at, _)| *at <= ms), end),
                None => (0, self.boot_seqs[&self.boot_id][c]),
            };
            let numbered = self.unread(c, from, self.log().next_seq(class));
            given[sealed..]
                .iter()
                .skip(usize::try_from(numbered).unwrap_or(usize::MAX))
                .map(|(ms, _)| (self.boot_id, *ms))
                .next()
        })
    }

    /// The device has just started: the numbers it goes on from.
    fn note_boot(&mut self) {
        let next = Class::ALL.map(|class| self.log().next_seq(class));
        self.boot_seqs.insert(self.boot_id, next);
    }

    /// Lose power once `bytes` more bytes have reached storage.
    pub fn cut_power_after(&mut self, bytes: u64) {
        self.log_mut().storage_mut().cut_power_after(bytes);
    }

    /// Flip a bit in the stored byte at `at`, taken modulo the bytes the class holds. A byte
    /// that has rotted already stays rotted: the hit moves to the next byte that has not,
    /// wrapping round the class, and does nothing once every byte held has. So it does from a
    /// byte `rot_edge` spares.
    pub fn corrupt(&mut self, class: Class, at: u64) {
        self.hit(class, at);
    }

    /// As `corrupt`, but the byte reads right again once the device restarts.
    pub fn misread(&mut self, class: Class, at: u64) {
        let records = self.log().read_all(class).unwrap_or_default();
        if let Some(offset) = self.hit(class, at) {
            self.misread[class.index()].insert(offset);
            let hit = records
                .iter()
                .find(|r| (r.offset..r.next_offset).contains(&offset));
            let key = hit.map(|r| (r.header.first_seq, r.header.hash));
            self.misread_blocks[class.index()].extend(key);
        }
    }

    /// Per class, the blocks whose records `misread` has hit.
    pub fn misread_blocks(&self) -> &[BTreeSet<BlockKey>; 3] {
        &self.misread_blocks
    }

    /// Flip a bit as `corrupt` says. Returns the offset of the byte.
    fn hit(&mut self, class: Class, at: u64) -> Option<u64> {
        self.forget_gone();
        let (start, end) = (
            self.log().storage().start(class),
            self.log().storage().end(class),
        );
        let len = end - start;
        if len == 0 {
            return None;
        }
        let rotted = &self.rotted[class.index()];
        let spared = &self.spared[class.index()];
        let fresh = (0..len)
            .map(|step| start + (at % len + step) % len)
            .find(|offset| !rotted.contains(offset) && !spared.iter().any(|r| r.contains(offset)));
        if let Some(offset) = fresh {
            self.rot(class, offset);
        }
        fresh
    }

    /// The device restarts over `storage`, or a copy of it: what `misread` hit there reads right.
    fn read_right(&self, storage: &mut MemStorage) {
        for class in Class::ALL {
            let held = storage.start(class)..storage.end(class);
            for offset in self.misread[class.index()].iter() {
                if held.contains(offset) {
                    storage.corrupt(class, *offset);
                }
            }
        }
    }

    /// The bytes that have rotted for good.
    fn rotted_for_good(&self) -> [BTreeSet<u64>; 3] {
        Class::ALL.map(|c| &self.rotted[c.index()] - &self.misread[c.index()])
    }

    fn rot(&mut self, class: Class, offset: u64) {
        self.log_mut().storage_mut().corrupt(class, offset);
        self.rotted[class.index()].insert(offset);
    }

    /// Flip a bit in each of `bits` bytes (2 to 8) of one edge of the newest record of a class.
    /// Nothing happens where the class does not end in a record that reads, or the record's
    /// other edge has rotted already.
    pub fn rot_edge(&mut self, class: Class, part: Edge, bits: u8) {
        self.forget_gone();
        let Ok(records) = self.log().front_records(class, u64::MAX) else {
            return;
        };
        let end = self.log().storage().end(class);
        let Some(newest) = records.last().filter(|r| r.next_offset == end) else {
            return;
        };
        let header = newest.offset..newest.offset + HEADER_LEN as u64;
        let trailer = end - TRAILER_LEN as u64..end;
        let (hit, other) = match part {
            Edge::Header => (header, trailer),
            Edge::Trailer => (trailer, header),
        };
        let rotted = &self.rotted[class.index()];
        if rotted.range(other.clone()).next().is_some() {
            return;
        }
        // Neither edge's length is a multiple of 11, so the steps reach every byte.
        let len = hit.end - hit.start;
        let bytes: Vec<u64> = (0..len)
            .map(|step| hit.start + (newest.header.first_seq + 11 * step) % len)
            .filter(|offset| !rotted.contains(offset))
            .take(usize::from(bits.clamp(2, 8)))
            .collect();
        for offset in bytes {
            self.rot(class, offset);
        }
        if !self.spared[class.index()].contains(&other) {
            self.spared[class.index()].push(other);
        }
    }

    /// `payload` as a frame signed by this device, whatever it holds: a faulty device.
    pub fn sign_frame(&self, payload: Vec<u8>) -> Vec<u8> {
        seal_one(ObjectKind::Frame, payload, &KeySigner::from_seed(self.seed))
    }

    /// Stop tracking rotted bytes the storage no longer holds: trimmed from the front, or
    /// truncated from the end. Only `DurableLog::open` truncates, so this is called after every
    /// open. The device has appended its declaration by then: a byte of it that lies where a
    /// rotted one was cut off counts as rotted, and is never hit.
    fn forget_gone(&mut self) {
        for class in Class::ALL {
            let (start, end) = (
                self.log().storage().start(class),
                self.log().storage().end(class),
            );
            self.rotted[class.index()].retain(|offset| (start..end).contains(offset));
            self.misread[class.index()].retain(|offset| (start..end).contains(offset));
            self.spared[class.index()].retain(|r| start <= r.start && r.end <= end);
        }
    }

    /// The monotonic clock jumps forward, as after a suspend.
    pub fn jump_clock(&mut self, ms: u64) {
        self.jumped = true;
        self.mono_ms = self.mono_ms.saturating_add(ms);
    }

    /// Power comes back, or the device restarts: reopen the log, start a new boot, drop the
    /// connection. Open blocks are lost, as in any restart.
    pub fn reboot(&mut self) {
        self.restart(None);
    }

    /// The device restarts, and the power is cut once `bytes` more bytes have reached storage,
    /// while it declares the time it was off. Then it restarts again.
    pub fn cut_at_boot(&mut self, bytes: u64) {
        self.restart(Some(bytes));
        self.restart(None);
    }

    fn restart(&mut self, cut_after: Option<u64>) {
        // The last write may have landed without a report.
        let _ = self.observe();
        let (newest, lost) = (self.newest, self.in_memory());
        self.jumped = false;
        let (mut storage, mut sink) = self.device.take().expect("device is present").into_parts();
        storage.power_on();
        self.read_right(&mut storage);
        self.rotted = self.rotted_for_good();
        self.misread = Default::default();
        // Opening the log only reads and truncates, which an armed cut does not stop: it falls in
        // what the recorder writes.
        if let Some(bytes) = cut_after {
            storage.cut_power_after(bytes);
        }
        sink.mem.power_cut();
        // `SinkLoss` arms one power cut.
        sink.mem.set_lose_on_power_cut(false);
        // The list of deferred applies was RAM, as was the control lane's state: a real shell
        // starts it again from what its sink says runs.
        sink.deferred.clear();
        self.boot_id += 1;
        let running = self.running_from_sink(&sink);
        let cfg = config(
            self.device_id,
            self.seed,
            self.boot_id,
            self.compression,
            running,
            self.control_lane,
        );
        let (device, sealed) = open(cfg, storage, sink, &self.baseline, self.mono_ms);
        self.device = Some(device);
        self.forget_gone();
        self.note_boot();
        self.note_restart(newest, lost);
        self.note(sealed);
        // The new device starts disconnected: only the hunt's view of the link is left to drop.
        self.forget_link();
        // The queued reports were RAM: nothing from before the reboot is sent.
        self.refusable_before.clear();
    }

    /// The device has just started again, its newest record being `newest`, and what it had in
    /// memory from `lost` on is gone.
    fn note_restart(&mut self, newest: Option<(u32, u64)>, lost: [Option<(u32, u64)>; 3]) {
        if let Some(from) = newest {
            let off = Span {
                from,
                to: (self.boot_id, self.mono_ms),
            };
            self.restarts.push(oracle::Restart { off, lost });
        }
    }

    /// What the device runs of each kind, by `ArtifactKind::index`, as its shell knows it after
    /// a reboot: the newest `sink` applied, else the factory's. Trust's entry is unused.
    fn running_from_sink(&self, sink: &HuntSink) -> [u32; 4] {
        let factory = if self.control_lane {
            RUNNING
        } else {
            RUNNING_WITHOUT_LANE
        };
        ArtifactKind::ALL.map(|kind| {
            sink.mem
                .applied()
                .iter()
                .filter(|(m, _)| m.kind == kind)
                .map(|(m, _)| m.version)
                .fold(factory[kind.index()], u32::max)
        })
    }

    /// Route Offers and Chunks to the control lane, and run the factory configuration,
    /// version 0. Call before anything is recorded: the device is opened again, in the same boot,
    /// over the same storage and sink with the lane on.
    pub fn enable_control(&mut self) {
        self.control_lane = true;
        let (storage, sink) = self.device.take().expect("device is present").into_parts();
        let cfg = config(
            self.device_id,
            self.seed,
            self.boot_id,
            self.compression,
            RUNNING,
            true,
        );
        let (device, _) = open(cfg, storage, sink, &self.baseline, self.mono_ms);
        self.device = Some(device);
    }

    /// The connection is gone, for the session and the control lane alike.
    fn drop_link(&mut self) {
        self.dev_mut().disconnect();
        self.forget_link();
    }

    /// The hunt's view of a connection that is gone: the device has dropped it already.
    fn forget_link(&mut self) {
        self.last_offer = None;
        self.trust_failed.clear();
        self.trust_withdrawn.clear();
        self.fetch_in_flight = None;
        // What may be refused is judged afresh each connection; a refusal queued and not yet
        // sent at this drop goes at the next connection's first poll, judged by what held here.
        let sent = std::mem::take(&mut self.refusals_sent);
        let before = std::mem::take(&mut self.refusable);
        self.refusable_before
            .extend(before.into_iter().filter(|(key, _)| !sent.contains(key)));
    }

    /// Note what of the last Offer the device may refuse for its signatures (`is_unverified`) as
    /// things stand: a manifest of a kind other than Trust, signed by a key its store lacks,
    /// while the offer holds no newer store that verifies and has not failed this connection;
    /// and forget what the store now verifies. That is the control lane's rule, stated from outside it: a device that refuses
    /// such a manifest while a store that may carry its key is on its way raises an alert nothing
    /// explains.
    fn note_refusable(&mut self) {
        let trust = self.device.as_ref().expect("device is present").trust();
        let unverified = |signed: &[u8]| verify_manifest(signed, trust).is_err_and(is_unverified);
        self.refusable.retain(|_, signed| unverified(signed));
        let Some(offer) = &self.last_offer else {
            return;
        };
        let offered: Vec<(Manifest, &Vec<u8>)> = offer
            .signed
            .iter()
            .filter_map(|signed| Some((read_manifest(signed)?, signed)))
            .collect();
        let pending = offered.iter().any(|(m, signed)| {
            m.kind == ArtifactKind::Trust
                && u64::from(m.version) > trust.version
                && !self.trust_failed.contains(&m.version)
                && !self.trust_withdrawn.contains(&m.version)
                && !self.knows_stale(m)
                && verify_manifest(signed, trust).is_ok()
        });
        if pending {
            return;
        }
        for (m, signed) in offered {
            if m.kind != ArtifactKind::Trust && unverified(signed) {
                self.refusable.insert((m.kind, m.version), signed.clone());
            }
        }
    }

    pub fn control_lane(&self) -> bool {
        self.control_lane
    }

    /// The version of `kind` the device runs: the control lane's, or its trust store's.
    pub fn running(&self, kind: ArtifactKind) -> u32 {
        self.dev().running(kind)
    }

    /// The trust store the device's anchor holds.
    pub fn trust_store(&self) -> &TrustStore {
        self.dev().trust()
    }

    pub fn sink(&self) -> &HuntSink {
        self.dev().sink()
    }

    pub fn sink_mut(&mut self) -> &mut HuntSink {
        self.dev_mut().sink_mut()
    }

    /// The device's gates open on every deferred apply: each is made active if the sink still
    /// holds its body, and fails otherwise. The reports go with the next active `poll`.
    /// Returns the (kind, version) of each that failed.
    pub fn finish_deferred(&mut self) -> Vec<(ArtifactKind, u32)> {
        let mut failed = Vec::new();
        for m in std::mem::take(&mut self.sink_mut().deferred) {
            let kind = m.kind;
            // Only what the control lane deferred and still allows: nothing else is made active,
            // or reported.
            let now = self.mono_ms;
            if !self.dev_mut().begin_activation(kind, m.version, now) {
                continue;
            }
            let held = self.sink().mem.partial(kind) == Some(&m);
            if held {
                let utc_ms = self.known_utc();
                self.sink_mut().installs.push(Install {
                    kind,
                    version: m.version,
                    utc_ms,
                });
                self.sink_mut().mem.apply_now(&m);
            } else {
                failed.push((kind, m.version));
            }
            let result = if held { Ok(()) } else { Err(Reason::Apply) };
            let taken = self.dev_mut().finish_activation(kind, m.version, result);
            assert!(taken, "{kind:?} {} was permitted", m.version);
        }
        failed
    }

    /// Everything the sink applied, oldest first, with each body's sha256.
    pub fn applied(&mut self) -> &[(Manifest, [u8; 32])] {
        let all = self
            .device
            .as_ref()
            .expect("device is present")
            .sink()
            .mem
            .applied();
        for (m, body) in &all[self.applied.len()..] {
            self.applied.push((m.clone(), Sha256::digest(body).into()));
        }
        &self.applied
    }

    /// Clear a pending power cut that has not fired, or reboot a device whose storage died.
    pub fn power_steady(&mut self) {
        if self.log().storage().is_dead() {
            self.reboot();
        } else {
            self.log_mut().storage_mut().power_on();
        }
    }

    pub fn phase(&self) -> Phase {
        self.dev().phase()
    }

    pub fn connected(&self) -> bool {
        self.dev().connected()
    }

    /// Start a connection whose channel binding is `binding`. Returns the Hello to send.
    pub fn connect(&mut self, binding: [u8; 32]) -> Option<Envelope> {
        let now = self.mono_ms;
        self.dev_mut().connect(binding, now)
    }

    pub fn disconnect(&mut self) {
        self.drop_link();
    }

    /// The shell's routing, which the device does: with the control lane on, an Offer or a
    /// Chunk in an open session goes to it, everything else to the session. The hunt notes
    /// what goes to the lane, and a storage death reboots. The predicate reads the device's own
    /// configuration, so it cannot drift from the routing it mirrors.
    pub fn receive(&mut self, msg: Envelope) -> Vec<Envelope> {
        let lane = self.dev().config().control_lane && self.dev().phase().is_open();
        let to_lane = match &msg.body {
            Some(Body::Offer(offer)) if lane => {
                self.last_offer = Some(offer.clone());
                for m in manifests(offer) {
                    if let Some(at) = m.fresh_until_ms {
                        let known = self.fresh_until.entry((m.kind, m.version)).or_insert(at);
                        *known = at.min(*known);
                    }
                }
                self.trust_withdrawn.clear();
                Some(Lane::Offer)
            }
            Some(Body::Chunk(chunk)) if lane => {
                // Any Chunk of the (kind, version) in flight answers its Fetch; an empty one for a
                // trust store withdraws it, as the control lane's `gone`.
                if self.fetch_in_flight == Some((chunk.kind, chunk.version)) {
                    self.fetch_in_flight = None;
                    if chunk.bytes.is_empty() && chunk.kind == ArtifactKind::Trust as u32 {
                        self.trust_withdrawn.insert(chunk.version);
                    }
                }
                Some(Lane::Chunk)
            }
            _ => None,
        };
        let now = self.mono_ms;
        let before = self.dev().server_anchors();
        let trust = self.before_call();
        let result = self.dev_mut().receive(msg, now);
        self.note_trust(trust);
        // The server's clock, from the Welcome of an authenticated session.
        self.server_anchors += self.dev().server_anchors() - before;
        if let Some(lane) = to_lane {
            self.note_refusable();
            // Writing a trust store may have met a power cut.
            if lane == Lane::Chunk && self.log().storage().is_dead() {
                self.reboot();
            }
            return Vec::new();
        }
        match result {
            Ok(out) => out,
            Err(_) => {
                // `Device::receive` has dropped the link already.
                if self.log().storage().is_dead() {
                    self.reboot();
                } else {
                    self.forget_link();
                }
                Vec::new()
            }
        }
    }

    /// Whatever is sealed goes in the next polls, without waiting for company.
    pub fn send_now(&mut self) {
        self.dev_mut().send_now();
    }

    /// The frames that are due first, then, with the control lane on and the session active, its
    /// reports and its one Fetch. A storage death reading blocks reboots, and nothing is sent.
    pub fn poll(&mut self) -> Vec<Envelope> {
        // A dead storage fails the frames, but the device still polls its control lane, which
        // may begin a download in the sink; a device whose storage died sends nothing and
        // reboots, so the sink is kept as it was before the poll. Reads never kill storage, so
        // only one dead already can be.
        let before = self.log().storage().is_dead().then(|| self.sink().clone());
        let now = self.mono_ms;
        let trust = self.before_call();
        let out = self.dev_mut().poll(now);
        self.note_trust(trust);
        if self.dev_mut().take_storage_fault().is_some()
            && let Some(sink) = before
        {
            *self.sink_mut() = sink;
            self.reboot();
            return Vec::new();
        }
        if self.control_lane && self.dev().phase().is_open() {
            let reports: Vec<&Report> = out
                .iter()
                .filter_map(|msg| match &msg.body {
                    Some(Body::Report(r)) => Some(r),
                    _ => None,
                })
                .collect();
            // A trust store that failed frees the refusals held for it, sent in the same poll.
            let ended: Vec<u32> = reports
                .iter()
                .filter(|r| {
                    r.kind == ArtifactKind::Trust as u32
                        && [Outcome::Failed as u32, Outcome::Refused as u32].contains(&r.outcome)
                })
                .map(|r| r.version)
                .collect();
            if !ended.is_empty() {
                self.trust_failed.extend(ended);
                self.note_refusable();
            }
            for r in &reports {
                let Some(kind) = ArtifactKind::from_u32(r.kind) else {
                    continue;
                };
                if r.outcome == Outcome::Refused as u32 {
                    self.refusals_sent.insert((kind, r.version));
                }
                if r.outcome == Outcome::Refused as u32
                    && UNVERIFIED.iter().any(|u| u32::from(u.code()) == r.reason)
                    && (self.refusable.contains_key(&(kind, r.version))
                        || self.refusable_before.contains_key(&(kind, r.version)))
                {
                    self.explained.push((kind, r.version, r.reason));
                }
                if r.outcome == Outcome::Refused as u32
                    && r.reason == u32::from(Refusal::Stale.code())
                    && let Some(now) = self.known_utc()
                    && self
                        .fresh_until
                        .get(&(kind, r.version))
                        .is_some_and(|fresh| now > *fresh)
                {
                    self.explained.push((kind, r.version, r.reason));
                }
            }
            // The first active poll sends everything queued before the last drop.
            self.refusable_before.clear();
            for msg in &out {
                if let Some(Body::Fetch(f)) = &msg.body {
                    self.last_fetch = Some(f.clone());
                    self.fetch_in_flight = Some((f.kind, f.version));
                }
            }
        }
        out
    }

    /// A second device made from an image of this one's storage, with the same key. It
    /// starts with this device's ledger of what the image holds, is a later boot, which its first
    /// block declares, and records differently.
    pub fn clone_device(&mut self, index: usize) -> HuntDevice {
        let held = self.observe();
        let boot_id = self.boot_id + 100;
        let running = ArtifactKind::ALL.map(|kind| self.dev().running(kind));
        let cfg = config(
            self.device_id,
            self.seed,
            boot_id,
            self.compression,
            running,
            self.control_lane,
        );
        // The image holds the sink's slots, but not what was deferred: RAM only. It carries the
        // trust slots too, so the clone's store is the one they hold.
        let sink = HuntSink {
            mem: self.sink().mem.clone(),
            ..HuntSink::default()
        };
        let mut image = self.log().storage().clone();
        // Taken from a storage whose power is cut, it is written to one whose power is on.
        if image.is_dead() {
            image.power_on();
        }
        self.read_right(&mut image);
        let (device, sealed) = open(cfg, image, sink, &self.baseline, self.mono_ms);
        // The image carries the original's rot, at the same offsets.
        let mut twin = HuntDevice {
            index,
            device_id: self.device_id,
            clone_of: Some(self.index),
            mono_ms: self.mono_ms,
            boot_id,
            ledger: held
                .map(|h| h.into_iter().flatten().collect())
                .unwrap_or_default(),
            newest: self.newest,
            restarts: Vec::new(),
            jumped: false,
            server_anchors: 0,
            seed: self.seed,
            compression: self.compression,
            device: Some(device),
            baseline: self.baseline.clone(),
            defs: defs(),
            step: self.step + 1_000_000 * (index as u64 + 1),
            rotted: self.rotted_for_good(),
            misread: Default::default(),
            misread_blocks: self.misread_blocks.clone(),
            spared: self.spared.clone(),
            anchoring: self.anchoring,
            truth: self.truth.clone(),
            given: BTreeMap::new(),
            boot_seqs: BTreeMap::new(),
            read: Default::default(),
            anchored_boot: None,
            control_lane: self.control_lane,
            last_fetch: None,
            applied: self.applied.clone(),
            last_offer: None,
            trust_failed: BTreeSet::new(),
            trust_withdrawn: BTreeSet::new(),
            refusable: BTreeMap::new(),
            refusable_before: BTreeMap::new(),
            fresh_until: BTreeMap::new(),
            refusals_sent: BTreeSet::new(),
            fetch_in_flight: None,
            explained: Vec::new(),
        };
        twin.forget_gone();
        twin.note_boot();
        // What the original has in memory is not lost with the image.
        twin.note_restart(self.newest, [None; 3]);
        twin.note(sealed);
        twin
    }
}
