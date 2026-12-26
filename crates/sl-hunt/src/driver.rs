//! Runs a scenario: devices, a server and the links between them, one op at a time, with the
//! oracle checking after each. The server is the reference server, the gateway, or the caller's own.
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

use prost::Message;
use sha2::{Digest, Sha256};
use sl_core::log::DECLARATION_RESERVE;
use sl_core::session::Phase;
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK};
use sl_proto::block::Block;
use sl_proto::cbor;
use sl_proto::frame::{self, SealedBlock};
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::record::Gap;
use sl_proto::refusal::Refusal;
use sl_proto::signed::{Kind, payload_one_unverified};
use sl_proto::trust::TrustStore;
use sl_proto::wire::{
    Body, Challenge, Chunk, DeviceState, Envelope, Mark, PROTOCOL_VERSION, Welcome, frame_charge,
};
use sl_server_core::store::{FrameRow, FrameStatus};
use sl_server_core::test_identity::{self, HARDWARE_ID, RELEASE_SEED, ROGUE_SEED};
use sl_server_core::types::Alert;
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::RefServer;
use sl_sim::refserver::SessionId;
use sl_sim::server::{Fault, NewServer, ProtocolServer};

use crate::device::{
    BlockKey, HOSTNAME, HuntDevice, UTC_BASE_MS, is_unverified, manifests, read_manifest,
    verify_manifest,
};
use crate::link::Link;
use crate::op::{Dir, FrameDamage, MAX_DEVICES, Op, Profile, Scenario};
use crate::oracle::{
    Account, Allowance, Answer, DevKey, DeviceView, Event, Expected, Failure, Heard, Invariant,
    Missing, OpenedFrame, Oracle, Said, Snapshot, Span, check_accounts,
};

pub use crate::op::GRANT;
/// Rounds of connect, pump and backup in the heal.
pub const HEAL_ROUNDS: usize = 8;
/// Exchanges one pump may take before it counts as a livelock.
const MAX_PUMP: usize = 10_000;
/// What a device records in a round of a `SlowRead`, enough to seal a block, and in how many
/// rounds. The rest of the rounds drain the link.
const SLOW_READ_SECONDS: u32 = 5;
const SLOW_READ_RECORDS: u32 = 24;

/// The kinds `Fleet` and `Pin` choose from, by `kind % 3`.
pub const RELEASE_KINDS: [ArtifactKind; 3] = [
    ArtifactKind::Tables,
    ArtifactKind::Firmware,
    ArtifactKind::Trust,
];
/// The kinds `Rotate` signs with the new key, by `kind % 2`.
pub const ROTATED_KINDS: [ArtifactKind; 2] = [ArtifactKind::Tables, ArtifactKind::Firmware];
/// The release key `Rotate` adds.
pub const ROTATED_SEED: [u8; 32] = [0x72; 32];

/// What the ops made the server publish and offer.
#[derive(Default)]
struct Published {
    /// The newest version of each kind, by `ArtifactKind::index`. Zero for none.
    newest: [u32; 4],
    /// The fleet default of each kind, by `ArtifactKind::index`.
    fleet: [Option<u32>; 4],
    /// What the ops pinned per device id and kind.
    pins: BTreeMap<(DevKey, ArtifactKind), u32>,
    /// A `Rotate` has run: every trust store published from then on holds key 2.
    rotated: bool,
}

impl Published {
    /// What the ops say a device running `running` (by `ArtifactKind::index`) is offered:
    /// per kind its pin, else the fleet default, if newer.
    fn intended(&self, device: &DevKey, running: [u32; 4]) -> Vec<(u32, u32)> {
        ArtifactKind::ALL
            .into_iter()
            .filter_map(|kind| {
                let v = self
                    .pins
                    .get(&(*device, kind))
                    .copied()
                    .or(self.fleet[kind.index()])?;
                (v > running[kind.index()]).then_some((kind as u32, v))
            })
            .collect()
    }
}

/// Hardware no device of the hunt is.
const OTHER_HARDWARE: &str = "sl-other";

/// The body of `kind` version `version`: up to 47 KiB and a little more, never empty, different
/// for every version. It depends on nothing else, so that a manifest signed for one scenario is
/// found again by the next: signing takes over a second.
fn artifact_body(kind: ArtifactKind, version: u32) -> Vec<u8> {
    // Version 2, the first most scenarios publish, is 40 KiB: three chunks.
    let len = (version * 20 % 48) * 1024 + 100 + version % 97;
    let salt = (kind as u32) << 24 ^ version;
    (0..len)
        .map(|i| (i.wrapping_mul(2_654_435_761) ^ salt).to_le_bytes()[1])
        .collect()
}

/// The `fresh_until` of the manifest of `kind` version `version`, and of the store in it: most
/// never expire, the rest within the minutes a device records in a scenario. By device time, which
/// starts at `UTC_BASE_MS`. It depends on nothing else, for `artifact_body`'s reason.
fn fresh_until(kind: ArtifactKind, version: u32) -> u64 {
    let n = u64::from(version) + kind.index() as u64;
    if n.is_multiple_of(3) {
        UTC_BASE_MS + 30_000 * (1 + n * 5 % 8)
    } else {
        u64::MAX
    }
}

/// The servers' wall clock at op 0: 2026-01-01T00:00:00Z. Op `k` runs at
/// `HUNT_EPOCH_MS + 1_000 * k`, on every server the driver runs.
pub const HUNT_EPOCH_MS: u64 = 1_767_225_600_000;

/// Which server a scenario runs against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// `sl_sim::refserver::RefServer`.
    Ref,
    /// `sl_sim::gateway::SimGateway`: the core on `MemStore`, reference limits.
    Gateway,
}

impl Target {
    pub fn parse(s: &str) -> Option<Target> {
        match s {
            "ref" => Some(Target::Ref),
            "gateway" => Some(Target::Gateway),
            _ => None,
        }
    }
}

/// What a passing run produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub ops: usize,
    /// Digest of every snapshot, in order. Same scenario, same digest.
    pub digest: [u8; 32],
}

/// One thing the server did to a device's connection, in the order it did it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    /// A message, encoded as the server emitted it.
    Msg(Vec<u8>),
    /// The server closed the session.
    Close,
}

impl Sent {
    /// The entry decoded, for a divergence report.
    pub fn describe(&self) -> String {
        match self {
            Sent::Msg(bytes) => match Envelope::decode(bytes.as_slice()) {
                Ok(msg) => describe(&msg),
                Err(_) => format!("undecodable {} bytes", bytes.len()),
            },
            Sent::Close => "Close".to_string(),
        }
    }
}

/// A block the server has, though not in `stored`: in quarantine, or released from it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SetAside {
    key: BlockKey,
    boot_id: u32,
    gaps: Vec<Gap>,
    /// The epoch of the frame it was in, if `DamageFrame` damaged that frame.
    damaged_in: Option<[u8; 16]>,
}

/// What one `DamageFrame` did: the message as it went on, field for field, and the blocks of the
/// good frame it was made from.
#[derive(Clone, Debug)]
struct Damaged {
    device_id: DevKey,
    class: Class,
    first_seq: u64,
    end_seq: u64,
    chain_after: Vec<u8>,
    frame: Vec<u8>,
    blocks: Vec<SetAside>,
}

impl Damaged {
    /// Whether a row holds this message and no other. An outer field's damage leaves the frame as
    /// it was, so the frame alone would also name the good message it was made from.
    fn is(&self, device_id: &DevKey, row: &FrameRow) -> bool {
        self.device_id == *device_id
            && self.class == row.class
            && self.first_seq == row.first_seq
            && self.end_seq == row.end_seq
            && self.chain_after == row.chain_after
            && self.frame == row.frame
    }
}

/// The blocks released from quarantine, per device id and class.
type Released = BTreeMap<DevKey, [Vec<SetAside>; 3]>;

/// The stored frames of a class already opened, in order: their bytes, and what they gave.
type Opened = Vec<(Vec<u8>, OpenedFrame)>;

pub struct Driver<S: ProtocolServer = RefServer> {
    pub server: S,
    pub devices: Vec<HuntDevice>,
    pub links: Vec<Link>,
    /// Per device, everything the server sent it and every close, as the server emitted
    /// them: before a link queue drops anything, and including what went to a session that
    /// had already ended. Session ids are left out; a device never sees them.
    transcripts: Vec<Vec<Sent>>,
    /// Which device each session the server ever opened belongs to.
    session_device: BTreeMap<SessionId, usize>,
    /// The device each session's first Hello named, as it reached the server: damage on the way
    /// may have changed it.
    named: BTreeMap<SessionId, DevKey>,
    /// How much of the server's alert log has been looked at for `Event::Fight`.
    alerts_seen: usize,
    events: Vec<Event>,
    oracle: Oracle,
    trace: bool,
    digest: Sha256,
    /// Set by a pump that never went quiet: the device it was pumping.
    livelock: Option<usize>,
    /// Connections opened so far, so each gets its own channel binding.
    connections: u64,
    published: Published,
    /// Set in the heal by a device that does not run what it was last offered (`OfferStuck`).
    stuck: Option<String>,
    /// How `DamageFrame` damages each device's next good frames, one each, in order.
    to_damage: BTreeMap<usize, VecDeque<FrameDamage>>,
    /// Every frame `DamageFrame` has damaged, but for `Envelope`'s, which no server keeps.
    damaged: Vec<Damaged>,
    /// What an operator let go of that had counted as delivered, now and in the last backup.
    released: Released,
    released_backed: Released,
    /// Stored frames opened so far, so that a snapshot opens each once.
    opened: BTreeMap<(DevKey, usize), Opened>,
    /// The devices that speak the old protocol.
    old_protocol: BTreeSet<usize>,
    /// The log capacity of every device, in bytes.
    capacity: u64,
    /// For how many more ops the server holds its commits.
    held_ticks: u32,
}

/// Run a scenario to the end and through the heal, on the reference server.
pub fn run(s: &Scenario) -> Result<Report, Failure> {
    run_on(s, Target::Ref)
}

/// Run a scenario and print every op, message and snapshot summary.
pub fn run_traced(s: &Scenario) -> Result<Report, Failure> {
    run_traced_on(s, Target::Ref)
}

pub fn run_on(s: &Scenario, target: Target) -> Result<Report, Failure> {
    run_with(s, target, false)
}

pub fn run_traced_on(s: &Scenario, target: Target) -> Result<Report, Failure> {
    run_with(s, target, true)
}

/// The server a profile's scenarios run against: its grant, and its quarantine quota.
pub fn server_for<S: NewServer>(profile: Profile) -> S {
    S::with_quarantine_quota(HOSTNAME, profile.grant(), profile.quarantine_quota())
}

fn run_with(s: &Scenario, target: Target, trace: bool) -> Result<Report, Failure> {
    match target {
        Target::Ref => run_on_server::<RefServer>(s, trace),
        Target::Gateway => run_on_server::<SimGateway>(s, trace),
    }
}

/// Run a scenario to the end and through the heal on a new `S`. For servers this crate does not
/// know; `run_on` is the same for the two it does.
pub fn run_on_server<S: NewServer>(s: &Scenario, trace: bool) -> Result<Report, Failure> {
    Driver::with_server(server_for::<S>(s.profile), s.devices, s.capacity, s.zstd).run_ops(s, trace)
}

/// Run a scenario and panic with the failure, if any. What a finding's test calls.
pub fn check(s: &Scenario) {
    check_on(s, Target::Ref)
}

pub fn check_on(s: &Scenario, target: Target) {
    if let Err(f) = run_on(s, target) {
        panic!("{f}");
    }
}

/// Whether every frame an honest device sends must be taken: nothing in the scenario can
/// make one unacceptable. A frame can be refused for damage (corruption, byzantine ops), a
/// conflict (clones, restores, power cuts, reboots), a state that takes no data, a failed or
/// stale commit (`CommitFail`, a crash), or because the server and device lost count of
/// sequences across a restart. What is left is credit: a server that closes a session in
/// answer to a frame here closed one that kept to its credit (`CreditClose`).
pub fn honest(s: &Scenario) -> bool {
    s.ops.iter().all(|op| {
        matches!(
            op,
            Op::Record { .. }
                | Op::Flush { .. }
                | Op::Connect { .. }
                | Op::Deliver { .. }
                | Op::Pump { .. }
                | Op::Cut { .. }
                | Op::JumpClock { .. }
                | Op::Backup
                | Op::CommitDelay { .. }
                | Op::SlowRead { .. }
        )
    })
}

/// Whether nothing in the scenario should raise an alert. A gateway crash can leave an
/// epoch committed that no device was told about, and the next Hello replaces it with an
/// alert. The control lane's alerts (`Alert::Artifact`) are not counted here: in
/// the control profile each must be explained by what caused it (`oracle::Expected`).
pub fn quiet(s: &Scenario) -> bool {
    !s.ops.iter().any(|op| {
        op.is_byzantine()
            || matches!(
                op,
                Op::CloneDevice { .. }
                    | Op::Corrupt { .. }
                    | Op::Restore
                    | Op::GatewayCrash { .. }
                    | Op::DamageFrame { .. }
                    | Op::RotEdge { .. }
                    | Op::Misread { .. }
            )
    })
}

/// A block of a good frame.
fn set_aside(block: &SealedBlock) -> SetAside {
    let decoded = Block::decode_bounded(&block.encoded, block.count).expect("the frame opened");
    SetAside {
        key: (block.first_seq, frame::block_hash(&block.encoded)),
        boot_id: decoded.boot_id,
        gaps: decoded.gaps,
        damaged_in: None,
    }
}

/// The blocks of a signed frame, if it opens as one of this device and class.
fn open_as(id: &DevKey, class: Class, public_key: &[u8; 32], signed: &[u8]) -> OpenedFrame {
    let opened = frame::open(signed, public_key).map_err(|refusal| format!("{refusal:?}"))?;
    if opened.header.device_id != *id || opened.header.class != class {
        return Err("it is another device's or class's".into());
    }
    Ok(opened
        .blocks
        .iter()
        .map(|b| (b.first_seq, frame::block_hash(&b.encoded)))
        .collect())
}

/// What the gaps of one P0 block declare: the sequences lost, per class, and the time missing.
fn note_gaps(
    block: BlockKey,
    boot_id: u32,
    gaps: &[Gap],
    declared: &mut [Vec<(u64, u64)>; 3],
    missing: &mut Vec<Missing>,
) {
    for gap in gaps {
        // Time the device was off loses no records.
        if gap.lost_records > 0
            && let Some(ranges) = declared.get_mut(usize::from(gap.lost_class))
        {
            ranges.push((
                gap.lost_first_seq,
                gap.lost_first_seq.saturating_add(gap.lost_records),
            ));
        }
        if gap.lost_records == 0 || usize::from(gap.lost_class) == Class::P0.index() {
            missing.push(Missing {
                block,
                span: Span {
                    from: (gap.from_boot, gap.from_mono_ms),
                    to: (boot_id, gap.to_mono_ms),
                },
            });
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic".to_string()
    }
}

fn describe(msg: &Envelope) -> String {
    match &msg.body {
        Some(Body::Frame(f)) => format!(
            "Frame(class {} seq {}..{} {} bytes)",
            f.class,
            f.first_seq,
            f.end_seq,
            f.frame.len()
        ),
        Some(Body::Ack(a)) => format!(
            "Ack(class {} committed {} backed {})",
            a.class, a.committed_next, a.backed_up_next
        ),
        Some(Body::Welcome(w)) => format!(
            "Welcome(epoch {:02x?} marks {:?})",
            &w.epoch[..w.epoch.len().min(4)],
            w.marks
                .iter()
                .map(|m| (m.class, m.committed_next, m.backed_up_next))
                .collect::<Vec<_>>()
        ),
        Some(Body::Credit(c)) => format!("Credit(class {} {} bytes)", c.class, c.bytes),
        Some(Body::Offer(o)) => format!(
            "Offer({:?})",
            manifests(o)
                .map(|m| (m.kind as u32, m.version))
                .collect::<Vec<_>>()
        ),
        Some(Body::Fetch(f)) => format!(
            "Fetch(kind {} version {} offset {})",
            f.kind, f.version, f.offset
        ),
        Some(Body::Chunk(c)) => format!(
            "Chunk(kind {} version {} offset {} +{})",
            c.kind,
            c.version,
            c.offset,
            c.bytes.len()
        ),
        Some(Body::Report(r)) => format!(
            "Report(kind {} version {} outcome {} reason {})",
            r.kind, r.version, r.outcome, r.reason
        ),
        Some(other) => format!("{other:?}").chars().take(40).collect(),
        None => "Empty".to_string(),
    }
}

impl Driver<RefServer> {
    pub fn new(devices: usize, capacity: u64, zstd: bool) -> Self {
        Self::with_server(RefServer::new(HOSTNAME, GRANT), devices, capacity, zstd)
    }
}

impl Driver<SimGateway> {
    pub fn gateway(devices: usize, capacity: u64, zstd: bool) -> Self {
        Self::with_server(
            SimGateway::with_grant(HOSTNAME, GRANT),
            devices,
            capacity,
            zstd,
        )
    }
}

impl<S: ProtocolServer> Driver<S> {
    pub fn with_server(mut server: S, devices: usize, capacity: u64, zstd: bool) -> Self {
        let devices: Vec<HuntDevice> = (0..devices)
            .map(|i| HuntDevice::new(i, capacity, zstd))
            .collect();
        for d in &devices {
            let reg =
                test_identity::registration(&d.device_id, d.public_key(), DeviceState::Active);
            server.register(d.device_id, reg);
        }
        Self {
            server,
            links: (0..devices.len()).map(|_| Link::default()).collect(),
            transcripts: vec![Vec::new(); devices.len()],
            session_device: BTreeMap::new(),
            named: BTreeMap::new(),
            alerts_seen: 0,
            devices,
            events: Vec::new(),
            oracle: Oracle::new(),
            trace: false,
            digest: Sha256::new(),
            livelock: None,
            connections: 0,
            published: Published::default(),
            stuck: None,
            to_damage: BTreeMap::new(),
            damaged: Vec::new(),
            released: Released::new(),
            released_backed: Released::new(),
            opened: BTreeMap::new(),
            old_protocol: BTreeSet::new(),
            capacity,
            held_ticks: 0,
        }
    }

    /// Hold the run to what the scenario promises: an honest scenario (`honest`) must see no
    /// session closed in answer to a frame. The control profile's devices route Offers and
    /// Chunks to their control lane, and learn the time. Call before the first op.
    pub fn expect(&mut self, s: &Scenario) {
        self.oracle.frames_taken = honest(s);
        self.oracle.allowance = Some(Allowance {
            grant: s.profile.grant(),
            quota: s.profile.quarantine_quota(),
        });
        if s.profile == Profile::Control {
            self.enable_control();
            for d in &mut self.devices {
                d.anchoring = true;
            }
            self.oracle.artifact_alerts = true;
        }
    }

    /// Devices route Offers and Chunks to their control lane. Call before the first op.
    pub fn enable_control(&mut self) {
        for d in &mut self.devices {
            d.enable_control();
        }
    }

    fn run_ops(mut self, s: &Scenario, trace: bool) -> Result<Report, Failure> {
        self.trace = trace;
        self.expect(s);
        for (i, op) in s.ops.iter().enumerate() {
            if trace {
                println!("#{i} {op:?}");
            }
            self.op_step(i, op)?;
        }
        let n = s.ops.len();
        self.heal_step(n)?;
        let snap = self.snapshot();
        self.finish(n, &snap, quiet(s))?;
        Ok(Report {
            ops: n,
            digest: self.digest.finalize().into(),
        })
    }

    /// Apply op `index` and check the invariants; the snapshot they were checked on.
    pub fn op_step(&mut self, index: usize, op: &Op) -> Result<Snapshot, Failure> {
        self.step(index, op.kind(), |d| d.apply(op))
    }

    /// Heal, and check the invariants that hold after every op.
    pub fn heal_step(&mut self, index: usize) -> Result<Snapshot, Failure> {
        self.step(index, "Heal", |d| d.heal())
    }

    /// The blocks the server has in quarantine, of a device and class whose rows are `rows`. Two
    /// kinds of row count, and no other:
    ///
    /// - A frame that opens under its device's key and was signed for another epoch than the
    ///   server's current one. A row does not say which epoch it arrived under, so one set aside
    ///   before the epoch last changed does count. Its gaps are not read.
    /// - A message `DamageFrame` damaged, by the driver's own record of it, whatever the server
    ///   says of the row. It counts for the blocks of the good frame it was made from.
    ///
    /// A frame of the current epoch that nobody damaged belonged in `stored`: a server that set
    /// it aside has not taken it, whatever it calls it.
    fn set_aside_blocks(&self, id: &DevKey, class: Class, rows: &[FrameRow]) -> Vec<SetAside> {
        if rows.iter().all(|row| row.status == FrameStatus::Stored) {
            return Vec::new();
        }
        let current = self.server.epoch(id);
        let mut blocks = Vec::new();
        for row in rows.iter().filter(|r| r.status != FrameStatus::Stored) {
            if let Some(made) = self.damaged.iter().find(|d| d.is(id, row)) {
                blocks.extend(made.blocks.iter().cloned());
            } else if let Ok(opened) = frame::open(&row.frame, &self.public_key(id))
                && opened.header.class == class
                && Some(opened.header.epoch) != current
            {
                blocks.extend(opened.blocks.iter().map(|b| SetAside {
                    gaps: Vec::new(),
                    ..set_aside(b)
                }));
            }
        }
        blocks
    }

    /// The key every device of this id signs with.
    fn public_key(&self, id: &DevKey) -> [u8; 32] {
        self.devices
            .iter()
            .find(|d| d.device_id == *id)
            .expect("the id is a device's")
            .public_key()
    }

    /// What each stored frame of a device and class opens to, in order. A frame opened before, at
    /// the same place, is not opened again: frames are only ever added, but for a restore or a
    /// release, after which the bytes differ from there on.
    fn open_stored(&mut self, id: &DevKey, class: Class, rows: &[FrameRow]) -> Vec<OpenedFrame> {
        let public_key = self.public_key(id);
        let known = self.opened.entry((*id, class.index())).or_default();
        let stored = rows.iter().filter(|r| r.status == FrameStatus::Stored);
        let mut n = 0;
        for (at, row) in stored.enumerate() {
            n = at + 1;
            if known.get(at).is_some_and(|(bytes, _)| *bytes == row.frame) {
                continue;
            }
            known.truncate(at);
            known.push((
                row.frame.clone(),
                open_as(id, class, &public_key, &row.frame),
            ));
        }
        known.truncate(n);
        known.iter().map(|(_, opened)| opened.clone()).collect()
    }

    /// Check what must hold once the world has healed.
    pub fn finish(&mut self, index: usize, snap: &Snapshot, quiet: bool) -> Result<(), Failure> {
        self.oracle.finish(index, snap, quiet)?;
        // The recorder promises nothing in a smaller store: it may have no room to declare a loss.
        if self.capacity < 2 * DECLARATION_RESERVE {
            return Ok(());
        }
        let accounts: Vec<Account> = self.devices.iter().map(HuntDevice::account).collect();
        check_accounts(index, snap, &accounts)
    }

    /// Apply one op, catch any panic, then snapshot and check.
    fn step(
        &mut self,
        index: usize,
        kind: &'static str,
        f: impl FnOnce(&mut Self),
    ) -> Result<Snapshot, Failure> {
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.server.set_clock(HUNT_EPOCH_MS + 1_000 * index as u64);
            f(self);
            self.server.tick();
            self.held_ticks = self.held_ticks.saturating_sub(1);
            self.route_deferred();
            self.sync_links();
            for d in &mut self.devices {
                for (kind, version, reason) in std::mem::take(&mut d.explained) {
                    self.events.push(Event::Expect {
                        device_id: d.device_id,
                        why: Expected::Refused(kind, version, reason),
                    });
                }
            }
        }));
        if let Err(payload) = result {
            return Err(Failure {
                invariant: Invariant::Panic,
                op_index: index,
                op_kind: kind,
                detail: panic_message(payload.as_ref()),
            });
        }
        if let Some(f) = self.livelock.take() {
            return Err(Failure {
                invariant: Invariant::Livelock,
                op_index: index,
                op_kind: kind,
                detail: format!("device {f} never went quiet"),
            });
        }
        if let Some(detail) = self.stuck.take() {
            return Err(Failure {
                invariant: Invariant::OfferStuck,
                op_index: index,
                op_kind: kind,
                detail,
            });
        }
        let snap = self.snapshot();
        let events = std::mem::take(&mut self.events);
        if self.trace {
            for e in &events {
                println!("    event {e:?}");
            }
        }
        self.oracle.observe(index, kind, &snap, &events)?;
        Ok(snap)
    }

    pub fn apply(&mut self, op: &Op) {
        let valid = |dev: usize, d: &Self| dev < d.devices.len();
        match *op {
            Op::Record { dev, seconds } if valid(dev, self) => self.devices[dev].record(seconds),
            Op::Flush { dev } if valid(dev, self) => self.devices[dev].flush(),
            Op::Connect { dev } if valid(dev, self) => self.connect(dev),
            Op::Deliver { dev, dir, n } if valid(dev, self) => match dir {
                Dir::Up => {
                    self.deliver_up(dev, n as usize);
                }
                Dir::Down => {
                    self.deliver_down(dev, n as usize);
                }
            },
            Op::Pump { dev } if valid(dev, self) => self.pump(dev),
            Op::Cut { dev } if valid(dev, self) => self.cut(dev),
            Op::PowerCut { dev, after_bytes } if valid(dev, self) => {
                self.devices[dev].cut_power_after(after_bytes)
            }
            Op::Reboot { dev } if valid(dev, self) => self.devices[dev].reboot(),
            Op::Corrupt { dev, class, at } if valid(dev, self) => {
                let class = Class::ALL[usize::from(class) % 3];
                self.devices[dev].corrupt(class, at);
            }
            Op::JumpClock { dev, ms } if valid(dev, self) => self.devices[dev].jump_clock(ms),
            Op::Backup => self.backup(),
            Op::Restore => {
                self.server.restore_from_backup();
                self.released = self.released_backed.clone();
                self.drop_all_links();
                self.events.push(Event::Restore);
            }
            Op::ServerRestart => {
                for link in &self.links {
                    if let Some(sid) = link.sid {
                        self.server.disconnect(sid);
                    }
                }
                self.drop_all_links();
            }
            Op::SetState { dev, state } if valid(dev, self) => {
                let state = DeviceState::try_from(state).unwrap_or(DeviceState::Active);
                let device_id = self.devices[dev].device_id;
                self.server.set_state(&device_id, state);
                self.events.push(Event::State { device_id, state });
            }
            Op::CloneDevice { dev } if valid(dev, self) && self.devices.len() < MAX_DEVICES => {
                let index = self.devices.len();
                let twin = self.devices[dev].clone_device(index);
                self.devices.push(twin);
                self.links.push(Link::default());
                self.transcripts.push(Vec::new());
            }
            Op::Duplicate { dev, dir } if valid(dev, self) => self.links[dev].duplicate(dir),
            Op::Reorder { dev, dir } if valid(dev, self) => self.links[dev].reorder(dir),
            Op::BitFlip { dev, dir, at } if valid(dev, self) => self.links[dev].bit_flip(dir, at),
            Op::Replay { dev, dir, pick } if valid(dev, self) && self.links[dev].is_open() => {
                self.links[dev].replay(dir, pick)
            }
            Op::CommitDelay { ops } => {
                self.hold_commits(ops);
            }
            Op::CommitFail { dev, all } if valid(dev, self) => {
                let device = (!all).then(|| self.devices[dev].device_id);
                self.server.inject(Fault::CommitFail { device });
                self.events.push(Event::CommitFault);
            }
            Op::GatewayCrash { keep } => {
                // False on the reference server, whose sessions then stay up.
                let crashed = self.server.inject(Fault::Crash {
                    keep_in_flight: keep,
                });
                if crashed {
                    self.held_ticks = 0;
                    self.events.push(Event::CommitFault);
                    self.drop_all_links();
                }
            }
            Op::SlowRead {
                dev,
                rounds,
                release,
            } if valid(dev, self) => self.slow_read(dev, rounds, release),
            Op::Relay { dev } if valid(dev, self) => self.relay(dev),
            Op::ForgedServer { dev } if valid(dev, self) => self.forged_server(dev),
            Op::Publish { kind } => {
                self.publish_signed(ArtifactKind::ALL[usize::from(kind) % 4], RELEASE_SEED);
            }
            Op::Fleet { kind, set } => {
                let kind = RELEASE_KINDS[usize::from(kind) % 3];
                match (set, self.published.newest[kind.index()]) {
                    (false, _) => self.set_fleet(kind, None),
                    (true, 0) => {}
                    (true, v) => self.set_fleet(kind, Some(v)),
                }
            }
            Op::Pin { dev, kind, set } if valid(dev, self) => {
                let kind = RELEASE_KINDS[usize::from(kind) % 3];
                let id = self.devices[dev].device_id;
                match (set, self.published.newest[kind.index()]) {
                    (false, _) => {
                        self.published.pins.remove(&(id, kind));
                        self.server.set_device_artifact(&id, kind, None);
                    }
                    (true, 0) => {}
                    (true, v) => {
                        self.published.pins.insert((id, kind), v);
                        self.server.set_device_artifact(&id, kind, Some(v));
                    }
                }
            }
            Op::ConfigSet { dev } if valid(dev, self) => {
                let kind = ArtifactKind::Configuration;
                let v = self.published.newest[kind.index()];
                if v > 0 {
                    let id = self.devices[dev].device_id;
                    self.published.pins.insert((id, kind), v);
                    self.server.set_device_artifact(&id, kind, Some(v));
                }
            }
            Op::ForgeOffer { dev, how } if valid(dev, self) => self.forge_offer(dev, how),
            Op::ForgeChunk { dev, how } if valid(dev, self) => self.forge_chunk(dev, how),
            Op::SinkLoss { dev } if valid(dev, self) => {
                self.devices[dev].sink_mut().mem.set_lose_on_power_cut(true)
            }
            Op::Defer { dev, on } if valid(dev, self) => {
                self.devices[dev].sink_mut().mem.set_defer(on)
            }
            Op::FinishDeferred { dev } if valid(dev, self) => self.finish_deferred(dev),
            Op::Rotate { kind } => self.rotate(kind),
            Op::DamageFrame { device, how } if valid(device, self) => {
                self.to_damage.entry(device).or_default().push_back(how);
                self.queue_up(device);
            }
            Op::RotEdge {
                device,
                class,
                part,
                bits,
            } if valid(device, self) => {
                let class = Class::ALL[usize::from(class) % 3];
                self.devices[device].rot_edge(class, part, bits);
            }
            Op::Misread { device, class, at } if valid(device, self) => {
                let class = Class::ALL[usize::from(class) % 3];
                self.devices[device].misread(class, at);
            }
            Op::CutAtBoot { device, bytes } if valid(device, self) => {
                self.devices[device].cut_at_boot(bytes)
            }
            Op::ReleaseQuarantine { device, class } if valid(device, self) => {
                let id = self.devices[device].device_id;
                self.release_quarantine(&id, Class::ALL[usize::from(class) % 3]);
            }
            Op::OldProtocol { device, on } if valid(device, self) => {
                if on {
                    self.old_protocol.insert(device);
                } else {
                    self.old_protocol.remove(&device);
                }
            }
            _ => {}
        }
    }

    /// `Op::DamageFrame`: the first frame in device `i`'s up queue that opens and that its
    /// message describes truly. False if none waits there.
    fn damage_frame(&mut self, i: usize, how: FrameDamage) -> bool {
        if !self.links[i].is_open() || self.links[i].server_closed {
            return false;
        }
        let public_key = self.devices[i].public_key();
        let good = self.links[i].up.iter().enumerate().find_map(|(at, bytes)| {
            let Body::Frame(msg) = Envelope::decode(bytes.as_slice()).ok()?.body? else {
                return None;
            };
            let opened = frame::open(&msg.frame, &public_key).ok()?;
            let h = &opened.header;
            let true_to_it = msg.check == msg.clone().with_check().check
                && msg.class == h.class as u32
                && (msg.first_seq, msg.end_seq) == (h.first_seq, h.end_seq)
                && msg.chain_after == h.chain_after;
            true_to_it.then_some((at, msg, opened))
        });
        let Some((at, mut msg, opened)) = good else {
            return false;
        };
        match how {
            FrameDamage::Envelope => {
                let middle = msg.frame.len() / 2;
                msg.frame[middle] ^= 1;
            }
            // The signature ends the object.
            FrameDamage::Signature => *msg.frame.last_mut().expect("a frame has bytes") ^= 1,
            FrameDamage::Codec => msg.frame = self.unknown_codec(i, &msg.frame),
            FrameDamage::OuterFirst => msg.first_seq += 1,
            FrameDamage::OuterEnd if msg.end_seq.is_multiple_of(2) => msg.end_seq -= 1,
            FrameDamage::OuterEnd => msg.end_seq += 1,
            FrameDamage::OuterChain => msg.chain_after[0] ^= 1,
        }
        if how != FrameDamage::Envelope {
            msg = msg.with_check();
            self.damaged.push(Damaged {
                device_id: self.devices[i].device_id,
                class: opened.header.class,
                first_seq: msg.first_seq,
                end_seq: msg.end_seq,
                chain_after: msg.chain_after.clone(),
                frame: msg.frame.clone(),
                blocks: opened
                    .blocks
                    .iter()
                    .map(|b| SetAside {
                        damaged_in: Some(opened.header.epoch),
                        ..set_aside(b)
                    })
                    .collect(),
            });
        }
        let damaged = Envelope::of(Body::Frame(msg));
        if self.trace {
            println!("    dev {i} damaged ({how:?}) {}", describe(&damaged));
        }
        self.links[i].up[at] = damaged.encode_to_vec();
        true
    }

    /// `signed`, a frame of device `i`, naming a compression that does not exist, and signed again.
    fn unknown_codec(&self, i: usize, signed: &[u8]) -> Vec<u8> {
        /// The payload's field for the compression (spec 3.3).
        const COMPRESSION: u64 = 8;
        const FIELDS: [u64; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let payload = payload_one_unverified(signed, Kind::Frame, frame::MAX_FRAME_BYTES)
            .expect("a good frame has a payload");
        let fields =
            cbor::decode(&payload, frame::MAX_FRAME_BYTES, &FIELDS).expect("a good payload");
        let changed = FIELDS
            .into_iter()
            .map(|key| {
                let value = match key {
                    COMPRESSION => cbor::uint(9),
                    _ => fields.req(key).expect("every field is there").clone(),
                };
                (key, value)
            })
            .collect();
        self.devices[i].sign_frame(cbor::encode(&cbor::map(changed)))
    }

    /// The operator lets go of what is quarantined of a device and class. The server had those
    /// bytes, so what counted as delivered still does.
    fn release_quarantine(&mut self, id: &DevKey, class: Class) {
        if self.server.quarantined(id, class) == 0 {
            return;
        }
        let rows = self.server.frames(id, class);
        let gone = self.set_aside_blocks(id, class, &rows);
        self.released.entry(*id).or_default()[class.index()].extend(gone);
        let sent = self.server.release_quarantined(id, class);
        for (sid, msg) in sent {
            self.record(sid, std::slice::from_ref(&msg), false);
            if let Some(i) = self
                .links
                .iter()
                .position(|l| l.sid == Some(sid) && !l.server_closed)
            {
                self.send_down_unrecorded(i, &msg);
            }
        }
        self.route_deferred();
        let up = self.links.iter().zip(&self.devices);
        let open = up
            .filter(|(l, d)| d.device_id == *id && !l.server_closed)
            .filter_map(|(l, _)| l.sid)
            .collect();
        self.events.push(Event::Released {
            device_id: *id,
            class,
            open,
            kept: self.kept(id, class),
            settled: self.held_ticks == 0,
        });
    }

    /// The bytes the server keeps in quarantine of a device and class.
    fn kept(&self, id: &DevKey, class: Class) -> u64 {
        if self.server.quarantined(id, class) == 0 {
            return 0;
        }
        let rows = self.server.frames(id, class);
        let set_aside = rows.iter().filter(|r| r.status != FrameStatus::Stored);
        set_aside.map(|r| r.frame.len() as u64).sum()
    }

    /// A server that can hold its commits does so for `ticks` ops, or more if it was to already.
    /// False if it cannot.
    fn hold_commits(&mut self, ticks: u32) -> bool {
        let held = self.server.inject(Fault::CommitDelay { ops: ticks });
        if held {
            self.held_ticks = self.held_ticks.max(ticks);
        }
        held
    }

    /// The server applies the commits it holds, and holds no more.
    fn release_commits(&mut self) {
        self.server.inject(Fault::CommitRelease);
        self.held_ticks = 0;
        self.route_deferred();
    }

    /// Publish the next version of `kind`, signed by release key `signer`, and return it.
    /// Versions start above what every device runs from the factory: 1 for configuration, 2 for
    /// the rest. A trust store is always signed by the test release key and keeps it, so every
    /// manifest signed later still verifies, and holds the rotated key once a `Rotate` has run.
    fn publish_signed(&mut self, kind: ArtifactKind, signer: [u8; 32]) -> u32 {
        let factory = u32::from(kind != ArtifactKind::Configuration);
        let version = self.published.newest[kind.index()].max(factory) + 1;
        self.published.newest[kind.index()] = version;
        let mut store = None;
        let body = if kind == ArtifactKind::Trust {
            let keys: &[[u8; 32]] = if self.published.rotated {
                &[RELEASE_SEED, ROTATED_SEED]
            } else {
                &[RELEASE_SEED]
            };
            let next = TrustStore {
                fresh_until_ms: fresh_until(kind, version),
                ..test_identity::store_of(version.into(), keys)
            };
            store = Some(next.to_payload());
            test_identity::sign_store(&next, &[RELEASE_SEED])
        } else {
            artifact_body(kind, version)
        };
        let manifest = Manifest {
            fresh_until_ms: Some(fresh_until(kind, version)),
            ..test_identity::manifest_for(kind, version, &body)
        };
        let signed = test_identity::sign_manifest(&manifest, &[signer]);
        if self.trace {
            println!(
                "    publish {kind:?} version {version} ({} bytes)",
                body.len()
            );
        }
        self.server.publish(&signed, &body);
        self.events.push(Event::Published {
            kind,
            version,
            signed,
            sha256: manifest.sha256,
            store,
        });
        version
    }

    /// The fleet default of `kind` becomes `version`, or is dropped.
    fn set_fleet(&mut self, kind: ArtifactKind, version: Option<u32>) {
        self.published.fleet[kind.index()] = version;
        self.server.set_fleet(kind, HARDWARE_ID, version);
    }

    /// A release-key rotation (`Op::Rotate`): a trust store adding key 2, then the next
    /// `ROTATED_KINDS[kind % 2]` signed by key 2, both made fleet defaults, the store first. A
    /// device offline through it is offered both at its next Hello, and must take both in that
    /// session; one online is offered the store, then both.
    fn rotate(&mut self, kind: u8) {
        self.published.rotated = true;
        let store = self.publish_signed(ArtifactKind::Trust, RELEASE_SEED);
        let kind = ROTATED_KINDS[usize::from(kind) % 2];
        let version = self.publish_signed(kind, ROTATED_SEED);
        self.set_fleet(ArtifactKind::Trust, Some(store));
        self.set_fleet(kind, Some(version));
    }

    /// A byzantine server's Offer, at the head of the down queue and taken at once by an active
    /// device: the last genuine offer, and one manifest the device must
    /// refuse, for `ArtifactKind::ALL[how / 4 % 4]`: signed by a key no store holds, one
    /// version older than it runs (validly signed; a forged one where nothing is older), for
    /// other hardware, or a configuration or trust store over its size limit. Bodies depend on
    /// kind and version alone, as `artifact_body`'s do and for its reason.
    fn forge_offer(&mut self, i: usize, how: u8) {
        if !self.links[i].is_open() {
            return;
        }
        let d = &self.devices[i];
        let kind = ArtifactKind::ALL[usize::from(how / 4) % 4];
        let newer = |kind: ArtifactKind| d.running(kind) + 1_000;
        // A trust store the device would refuse too, were it ever to fetch it.
        let body_for = |kind: ArtifactKind, version: u32| match kind {
            ArtifactKind::Trust => test_identity::sign_store(
                &test_identity::store_of(version.into(), &[RELEASE_SEED]),
                &[ROGUE_SEED],
            ),
            _ => vec![version as u8; 64],
        };
        let forged_sig = || {
            let body = body_for(kind, newer(kind));
            let m = test_identity::manifest_for(kind, newer(kind), &body);
            (Refusal::ThresholdNotMet, m, ROGUE_SEED, body)
        };
        let (reason, m, signer, body) = match how % 4 {
            0 => forged_sig(),
            1 => match d.running(kind).checked_sub(1) {
                Some(older) => {
                    let body = body_for(kind, older);
                    let m = test_identity::manifest_for(kind, older, &body);
                    (Refusal::NotNewer, m, RELEASE_SEED, body)
                }
                None => forged_sig(),
            },
            2 => {
                let body = body_for(kind, newer(kind));
                let m = Manifest {
                    hardware_id: OTHER_HARDWARE.into(),
                    ..test_identity::manifest_for(kind, newer(kind), &body)
                };
                (Refusal::WrongHardware, m, RELEASE_SEED, body)
            }
            _ => {
                let kind =
                    [ArtifactKind::Configuration, ArtifactKind::Trust][usize::from(how / 4) % 2];
                let big = vec![0x5A; kind.max_size() as usize + 1];
                let m = test_identity::manifest_for(kind, newer(kind), &big);
                (Refusal::TooLarge, m, RELEASE_SEED, big)
            }
        };
        if self.trace {
            println!(
                "    dev {i} <- forged Offer: {:?} version {}, to refuse as {reason:?}",
                m.kind, m.version
            );
        }
        let signed = test_identity::sign_manifest(&m, &[signer]);
        self.offer_forged(i, signed, body, reason);
    }

    /// A byzantine server offers device `i` the forged manifest `signed` beside the last genuine
    /// offer, as `send_forged` sends, and keeps `body` to serve if the device fetches it. The
    /// device must refuse it for `reason`, which the oracle then expects it to report.
    pub fn offer_forged(&mut self, i: usize, signed: Vec<u8>, body: Vec<u8>, reason: Refusal) {
        let manifest = read_manifest(&signed).expect("a forgery the device can read");
        self.events.push(Event::Expect {
            device_id: self.devices[i].device_id,
            why: Expected::Refused(manifest.kind, manifest.version, reason.code().into()),
        });
        let mut offer = self.links[i].offer.clone().unwrap_or_default();
        offer.signed.push(signed);
        self.links[i].forged.push((manifest, body));
        self.send_forged(i, Envelope::of(Body::Offer(offer)).encode_to_vec());
    }

    /// The byzantine server's answer to a Fetch of something it forged and the honest server
    /// never offered on this connection: a correct chunk of the forged body. The honest server
    /// never sees that Fetch. `None` for any other message.
    fn serve_forged(&self, i: usize, msg: &Envelope) -> Option<Envelope> {
        let Some(Body::Fetch(f)) = &msg.body else {
            return None;
        };
        let matches = |m: &Manifest| m.kind as u32 == f.kind && m.version == f.version;
        let link = &self.links[i];
        if link.offer.iter().flat_map(manifests).any(|m| matches(&m)) {
            return None;
        }
        let (_, body) = link.forged.iter().rev().find(|(m, _)| matches(m))?;
        let start = (f.offset as usize).min(body.len());
        let end = (start + MAX_CHUNK).min(body.len());
        Some(Envelope::of(Body::Chunk(Chunk {
            kind: f.kind,
            version: f.version,
            offset: f.offset,
            bytes: body[start..end].to_vec(),
        })))
    }

    /// Device `i`'s gates open on what it deferred; an apply whose body is gone fails, which the
    /// oracle then expects it to report.
    fn finish_deferred(&mut self, i: usize) {
        for (kind, version) in self.devices[i].finish_deferred() {
            self.events.push(Event::Expect {
                device_id: self.devices[i].device_id,
                why: Expected::Apply(kind, version),
            });
        }
    }

    /// A forged message goes to the head of device `i`'s down queue. An active device takes it
    /// at once, before anything can cut the link: what it does with it is the point.
    fn send_forged(&mut self, i: usize, bytes: Vec<u8>) {
        self.links[i].down.push_front(bytes);
        if self.devices[i].phase() == Phase::Active {
            self.deliver_down(i, 1);
        }
    }

    /// A byzantine server's Chunk: the first one in the down queue, changed where it stands,
    /// or else one answering the device's last Fetch, sent as `send_forged` sends, with its
    /// bytes corrupt, its offset wrong, or running past `MAX_CHUNK` and the body (`how % 3`).
    fn forge_chunk(&mut self, i: usize, how: u8) {
        if !self.links[i].is_open() {
            return;
        }
        let queued = self.links[i]
            .down
            .iter()
            .enumerate()
            .find_map(
                |(at, bytes)| match Envelope::decode(bytes.as_slice()).ok()?.body? {
                    Body::Chunk(c) if !c.bytes.is_empty() => Some((at, c)),
                    _ => None,
                },
            );
        let (at, mut chunk) = match queued {
            Some((at, c)) => (Some(at), c),
            None => {
                let Some(f) = self.devices[i].last_fetch.clone() else {
                    return;
                };
                let size = self.links[i]
                    .offer
                    .iter()
                    .flat_map(manifests)
                    .find(|m| m.kind as u32 == f.kind && m.version == f.version)
                    .map_or(f.offset + 1024, |m| m.size);
                let len = size.saturating_sub(f.offset).clamp(1, MAX_CHUNK as u64) as usize;
                let chunk = Chunk {
                    kind: f.kind,
                    version: f.version,
                    offset: f.offset,
                    bytes: vec![0xA5; len],
                };
                (None, chunk)
            }
        };
        let what = match how % 3 {
            0 => {
                let n = chunk.bytes.len();
                chunk.bytes[usize::from(how) % n] ^= 0xff;
                "corrupt"
            }
            1 => {
                chunk.offset = if chunk.offset > 0 && how.is_multiple_of(2) {
                    chunk.offset - 1
                } else {
                    chunk.offset + 1
                };
                "wrong offset"
            }
            _ => {
                chunk.bytes.extend(std::iter::repeat_n(0x5A, MAX_CHUNK));
                "overrun"
            }
        };
        if self.trace {
            println!(
                "    dev {i} <- forged Chunk: {what}, kind {} version {} offset {} ({} bytes)",
                chunk.kind,
                chunk.version,
                chunk.offset,
                chunk.bytes.len()
            );
        }
        if let Some(kind) = ArtifactKind::from_u32(chunk.kind) {
            self.events.push(Event::Expect {
                device_id: self.devices[i].device_id,
                why: Expected::Hash(kind, chunk.version),
            });
        }
        let bytes = Envelope::of(Body::Chunk(chunk)).encode_to_vec();
        match at {
            Some(at) => self.links[i].down[at] = bytes,
            None => self.send_forged(i, bytes),
        }
    }

    /// `OfferStuck`, after the heal's last pump of device `i`: connected, its server last
    /// offered it exactly what the ops say it should be offered (`Published::intended`, from
    /// what it ran at its Hello), and it runs, of every kind offered, that version, unless it
    /// deferred the apply or knows the artifact to be stale.
    fn check_offer_run(&mut self, i: usize) {
        if self.stuck.is_some()
            || !self.links[i].is_open()
            || self.devices[i].phase() != Phase::Active
        {
            return;
        }
        let offer = self.links[i].offer.clone().unwrap_or_default();
        let d = &self.devices[i];
        // The servers' targeting, against what the ops asked for.
        let offered: Vec<(u32, u32)> = manifests(&offer)
            .map(|m| (m.kind as u32, m.version))
            .collect();
        let intended = self
            .published
            .intended(&d.device_id, self.links[i].hello_running);
        if offered != intended {
            self.stuck = Some(format!(
                "device {i} was offered {offered:?} (kind, version), and the ops say {intended:?}"
            ));
            return;
        }
        for signed in &offer.signed {
            let Some(m) = read_manifest(signed) else {
                continue;
            };
            let kind = m.kind;
            // Signed by a key the device's store lacks, and no store it was offered adds it
            // (a pin or fleet default held an older store): it cannot run it.
            if verify_manifest(signed, d.trust_store()).is_err_and(is_unverified) {
                continue;
            }
            // It must refuse it: as `Stale`, once it knows the time.
            if d.knows_stale(&m) {
                continue;
            }
            let deferred = d
                .sink()
                .deferred
                .iter()
                .any(|x| x.kind == kind && x.version == m.version);
            if !deferred && d.running(kind) != m.version {
                self.stuck = Some(format!(
                    "device {i} was offered {kind:?} version {} and runs {}",
                    m.version,
                    d.running(kind)
                ));
                return;
            }
        }
    }

    fn connect(&mut self, i: usize) {
        self.cut(i);
        self.connections += 1;
        let binding = sl_sim::binding(i as u32, self.connections);
        let Some(mut hello) = self.devices[i].connect(binding) else {
            return;
        };
        self.speak_old(i, &mut hello);
        let sid = self.server.connect(binding);
        self.session_device.insert(sid, i);
        self.links[i].sid = Some(sid);
        self.links[i].hello_running = ArtifactKind::ALL.map(|k| self.devices[i].running(k));
        self.send(i, Dir::Up, &hello);
    }

    /// The Hello of a device that `OldProtocol` holds back names protocol 1 alone.
    fn speak_old(&self, i: usize, hello: &mut Envelope) {
        if self.old_protocol.contains(&i)
            && let Some(Body::Hello(h)) = &mut hello.body
        {
            h.protocol_versions = vec![PROTOCOL_VERSION - 1];
        }
    }

    /// A man in the middle: the device's TLS channel ends at the relay, which opens another to
    /// the server and forwards every message unchanged. The two channels' bindings differ.
    fn relay(&mut self, i: usize) {
        self.cut(i);
        self.connections += 1;
        let binding = sl_sim::binding(i as u32, self.connections);
        let Some(mut hello) = self.devices[i].connect(binding) else {
            return;
        };
        self.speak_old(i, &mut hello);
        let mut server_side = binding;
        server_side[0] ^= 0xff;
        let sid = self.server.connect(server_side);
        self.session_device.insert(sid, i);
        self.links[i].sid = Some(sid);
        self.links[i].impostor = true;
        self.send(i, Dir::Up, &hello);
    }

    /// A server whose certificate no trusted release key made, on the device's own channel:
    /// it sends a Challenge signed for that channel, then a Welcome claiming every class backed
    /// up to the device's end, in the device's own epoch. The device must refuse the Challenge,
    /// so the Welcome reaches a device with no session, which ignores it. The real server sees
    /// nothing of this, and nothing here goes into a transcript.
    fn forged_server(&mut self, i: usize) {
        self.cut(i);
        self.connections += 1;
        let binding = sl_sim::binding(i as u32, self.connections);
        if self.devices[i].connect(binding).is_none() {
            return;
        }
        self.links[i].impostor = true;
        let rogue = test_identity::identity_with(1, &[HOSTNAME], &ROGUE_SEED);
        let nonce = [0x42u8; 32];
        let device = self.devices[i].device_id;
        let challenge = Challenge {
            nonce: nonce.to_vec(),
            identity_cert: rogue.cert().to_vec(),
            identity_sig: rogue
                .sign_challenge(&binding, &nonce, &device, HOSTNAME)
                .to_vec(),
        };
        if self.trace {
            println!("    dev {i} <- forged Challenge");
        }
        // The replies, if any, go to the impostor, which drops them.
        let _ = self.receive(i, Envelope::of(Body::Challenge(challenge)));
        let log = self.devices[i].log();
        let welcome = Welcome {
            protocol_version: PROTOCOL_VERSION,
            state: DeviceState::Active as i32,
            server_time_ms: 1,
            epoch: log.epoch().map_or_else(|| vec![0xEE; 16], |e| e.to_vec()),
            marks: Class::ALL
                .map(|c| {
                    let end = log.next_seq(c);
                    Mark {
                        class: c as u32,
                        committed_next: end,
                        backed_up_next: end,
                        chain: vec![],
                    }
                })
                .to_vec(),
            check: vec![],
            ..Default::default()
        }
        .with_check();
        if self.trace {
            println!(
                "    dev {i} <- forged {}",
                describe(&Envelope::of(Body::Welcome(welcome.clone())))
            );
        }
        let _ = self.receive(i, Envelope::of(Body::Welcome(welcome)));
    }

    /// Device `i` takes `msg`. A Server anchor it takes on an impostor's connection is counted
    /// for the oracle (S1).
    fn receive(&mut self, i: usize, msg: Envelope) -> Vec<Envelope> {
        let before = self.devices[i].server_anchors;
        let out = self.devices[i].receive(msg);
        if self.links[i].impostor {
            self.links[i].impostor_anchors += self.devices[i].server_anchors - before;
        }
        out
    }

    /// The connection breaks: the server forgets the session, the device notices, and
    /// whatever was in flight is gone.
    fn cut(&mut self, i: usize) {
        if let Some(sid) = self.links[i].sid {
            self.server.disconnect(sid);
        }
        self.links[i].reset();
        self.devices[i].disconnect();
    }

    fn drop_all_links(&mut self) {
        for i in 0..self.devices.len() {
            self.links[i].reset();
            self.devices[i].disconnect();
        }
    }

    fn send(&mut self, i: usize, dir: Dir, msg: &Envelope) {
        if self.trace {
            let arrow = if dir == Dir::Up { "->" } else { "<-" };
            println!("    dev {i} {arrow} {}", describe(msg));
        }
        self.links[i].send(dir, msg.encode_to_vec());
    }

    /// Queue what the server sent device `i`, noting a Welcome for the oracle.
    fn send_down(&mut self, i: usize, out: &Envelope) {
        self.transcripts[i].push(Sent::Msg(out.encode_to_vec()));
        self.send_down_unrecorded(i, out);
    }

    /// Note in the transcript of the session's device what the server emitted for it,
    /// whether or not that session is still connected.
    fn record(&mut self, sid: SessionId, out: &[Envelope], close: bool) {
        self.judge(sid, (Heard::Nothing, None), out, close, false);
        let Some(&i) = self.session_device.get(&sid) else {
            return;
        };
        for msg in out {
            self.transcripts[i].push(Sent::Msg(msg.encode_to_vec()));
        }
        if close {
            self.transcripts[i].push(Sent::Close);
        }
    }

    /// Give the oracle what the server just did on session `sid`, to judge against the state of
    /// the device its Hello named. One whose Hello named no device of the hunt gets nothing that
    /// a state decides. `heard` is what it answers, and of a frame its class and cost.
    fn judge(
        &mut self,
        sid: SessionId,
        (heard, cost): (Heard, Option<(Class, u64)>),
        out: &[Envelope],
        closed: bool,
        alerted: bool,
    ) {
        let alerts = self.server.alerts();
        for alert in alerts.get(self.alerts_seen..).unwrap_or_default() {
            if let Alert::EpochFight(device_id) = alert {
                self.events.push(Event::Fight {
                    device_id: *device_id,
                });
            }
        }
        self.alerts_seen = alerts.len();
        let Some(&device_id) = self.named.get(&sid) else {
            return;
        };
        let said = out
            .iter()
            .map(|msg| match &msg.body {
                Some(Body::Challenge(_)) => Said::Challenge,
                Some(Body::Welcome(w)) => Said::Welcome(w.state),
                Some(Body::UpdateRequired(_)) => Said::UpdateRequired,
                Some(Body::Credit(c)) => Said::Credit(c.class, c.bytes),
                _ => Said::Other,
            })
            .collect();
        self.events.push(Event::Answer(Answer {
            device_id,
            sid,
            heard,
            said,
            closed,
            alerted,
            kept: Class::ALL.map(|c| self.kept(&device_id, c)),
            cost,
            settled: self.held_ticks == 0,
        }));
    }

    /// Queue a message the transcript already holds.
    fn send_down_unrecorded(&mut self, i: usize, out: &Envelope) {
        if let Some(Body::Welcome(w)) = &out.body {
            self.events.push(Event::Welcome {
                device_id: self.devices[i].device_id,
                epoch: w.epoch.clone(),
            });
        }
        if let Some(Body::Offer(o)) = &out.body {
            self.links[i].offer = Some(o.clone());
        }
        self.send(i, Dir::Down, out);
    }

    /// Deliver what the server produced outside an exchange: commits that completed late,
    /// sessions closed by another's failed commit.
    fn route_deferred(&mut self) {
        for deferred in self.server.take_deferred() {
            self.record(deferred.sid, &deferred.out, deferred.close);
            let Some(i) = self
                .links
                .iter()
                .position(|l| l.sid == Some(deferred.sid) && !l.server_closed)
            else {
                continue;
            };
            for out in &deferred.out {
                self.send_down_unrecorded(i, out);
            }
            if deferred.close {
                self.links[i].server_closed = true;
                self.links[i].up.clear();
            }
        }
    }

    /// Queue whatever device `i` has to send.
    fn queue_up(&mut self, i: usize) {
        if self.devices[i].connected() {
            for msg in self.devices[i].poll() {
                self.send(i, Dir::Up, &msg);
            }
        }
        while let Some(&how) = self.to_damage.get(&i).and_then(VecDeque::front)
            && self.damage_frame(i, how)
        {
            self.to_damage.get_mut(&i).map(VecDeque::pop_front);
        }
    }

    /// Deliver up to `n` messages from device `i` to the server, after queueing whatever
    /// the device has to send. Returns how many were delivered.
    fn deliver_up(&mut self, i: usize, n: usize) -> usize {
        let Some(sid) = self.links[i].sid else {
            return 0;
        };
        if self.links[i].server_closed {
            return 0;
        }
        self.queue_up(i);
        let mut delivered = 0;
        while delivered < n {
            let Some(bytes) = self.links[i].up.pop_front() else {
                break;
            };
            delivered += 1;
            let Ok(msg) = Envelope::decode(bytes.as_slice()) else {
                self.cut(i);
                break;
            };
            if let Some(chunk) = self.serve_forged(i, &msg) {
                if self.trace {
                    println!("    dev {i} <- forged body {}", describe(&chunk));
                }
                self.send(i, Dir::Down, &chunk);
                continue;
            }
            let frame = matches!(msg.body, Some(Body::Frame(_)));
            let cost = match &msg.body {
                Some(Body::Frame(f)) => {
                    Class::from_u32(f.class).map(|class| (class, frame_charge(f.frame.len())))
                }
                _ => None,
            };
            let heard = match &msg.body {
                Some(Body::Auth(_)) => Heard::Auth,
                Some(Body::Frame(_)) => Heard::Frame,
                Some(Body::Resync(_)) => Heard::Resync,
                _ => Heard::Other,
            };
            if let Some(Body::Hello(hello)) = &msg.body
                && let Ok(id) = DevKey::try_from(hello.device_id.as_slice())
                && self.devices.iter().any(|d| d.device_id == id)
            {
                self.named.entry(sid).or_insert(id);
            }
            let alerts = self.server.alerts().len();
            let reply = self.server.on_message(sid, msg);
            let alerted = self.server.alerts()[alerts..].iter().any(|a| {
                matches!(
                    a,
                    Alert::BadSignature(_) | Alert::WrongHardware(_) | Alert::RevokedDevice(_)
                )
            });
            self.judge(sid, (heard, cost), &reply.out, reply.close, alerted);
            for out in &reply.out {
                self.send_down(i, out);
            }
            if reply.close {
                self.transcripts[i].push(Sent::Close);
                if frame {
                    self.events.push(Event::ClosedOnFrame { device: i });
                }
            }
            self.route_deferred();
            if reply.close {
                self.links[i].server_closed = true;
                self.links[i].up.clear();
                break;
            }
        }
        delivered
    }

    /// Deliver up to `n` messages from the server to device `i`. Returns how many.
    fn deliver_down(&mut self, i: usize, n: usize) -> usize {
        if self.links[i].sid.is_none() {
            return 0;
        }
        let mut delivered = 0;
        while delivered < n {
            let Some(bytes) = self.links[i].down.pop_front() else {
                break;
            };
            delivered += 1;
            let Ok(msg) = Envelope::decode(bytes.as_slice()) else {
                self.cut(i);
                return delivered;
            };
            let out = self.receive(i, msg);
            if !self.devices[i].connected() {
                // The device closed the connection, or lost power.
                self.cut(i);
                return delivered;
            }
            for msg in out {
                self.send(i, Dir::Up, &msg);
            }
        }
        if self.links[i].server_closed && self.links[i].down.is_empty() {
            self.cut(i);
        }
        delivered
    }

    fn pump(&mut self, i: usize) {
        for _ in 0..MAX_PUMP {
            let up = self.deliver_up(i, usize::MAX);
            let down = self.deliver_down(i, usize::MAX);
            if up == 0 && down == 0 {
                return;
            }
        }
        self.livelock = Some(i);
    }

    /// The device sends whatever its credit allows, in the first rounds a new block per class each
    /// time without waiting for company, and reads one message from the server per round, so Credits queue on the
    /// link while it spends what it has. A server that can
    /// hold its commits holds them throughout, applying them every `release` rounds and at
    /// the end, so Credits come back in bursts behind a commit backlog.
    fn slow_read(&mut self, i: usize, rounds: u32, release: u32) {
        let held = self.hold_commits(u32::MAX);
        for round in 1..=rounds {
            if round <= SLOW_READ_RECORDS && self.links[i].is_open() {
                self.devices[i].record(SLOW_READ_SECONDS);
                self.devices[i].send_now();
            }
            let up = self.deliver_up(i, usize::MAX);
            if held && round % release.max(1) == 0 {
                self.release_commits();
                self.hold_commits(u32::MAX);
            }
            let down = self.deliver_down(i, 1);
            if up == 0 && down == 0 && self.links[i].down.is_empty() {
                break;
            }
        }
        if held {
            self.release_commits();
        }
    }

    fn backup(&mut self) {
        for (sid, ack) in self.server.advance_backup() {
            self.record(sid, std::slice::from_ref(&ack), false);
            if let Some(i) = self
                .links
                .iter()
                .position(|l| l.sid == Some(sid) && !l.server_closed)
            {
                self.send(i, Dir::Down, &ack);
            }
        }
        self.route_deferred();
        self.released_backed = self.released.clone();
        self.events.push(Event::Backup);
    }

    /// A device that disconnected on its own (a reboot, a protocol error) takes its link down.
    fn sync_links(&mut self) {
        for i in 0..self.devices.len() {
            if self.links[i].is_open() && !self.devices[i].connected() {
                self.cut(i);
            }
        }
    }

    /// Faults stop: the server finishes what it holds, power is steady, every device is
    /// active, speaks the current protocol and seals what it has, every quarantine is released
    /// (or a full one would hold its class for good), and everyone connects, uploads and backs up
    /// until nothing changes.
    fn heal(&mut self) {
        self.server.quiesce();
        self.held_ticks = 0;
        self.route_deferred();
        let ids: BTreeSet<DevKey> = self.devices.iter().map(|d| d.device_id).collect();
        for id in &ids {
            // First, while the sessions that wait for the credit are still open.
            for class in Class::ALL {
                self.release_quarantine(id, class);
            }
            self.server.set_state(id, DeviceState::Active);
            self.events.push(Event::State {
                device_id: *id,
                state: DeviceState::Active,
            });
        }
        self.old_protocol.clear();
        self.to_damage.clear();
        for i in 0..self.devices.len() {
            self.cut(i);
            self.devices[i].power_steady();
            // The device's gates open: what it deferred is applied, and nothing more waits.
            if self.devices[i].control_lane() {
                self.devices[i].sink_mut().mem.set_defer(false);
                self.finish_deferred(i);
            }
        }
        for round in 0..HEAL_ROUNDS {
            for i in 0..self.devices.len() {
                // A running device seals what it has each tick. Sealing can evict, and the
                // gap that reports it goes into a block that the next round seals.
                self.devices[i].flush();
                self.connect(i);
                // Nothing waits for company: no more is coming.
                self.devices[i].send_now();
                self.pump(i);
                if round + 1 == HEAL_ROUNDS {
                    self.check_offer_run(i);
                }
            }
            self.backup();
            for i in 0..self.devices.len() {
                self.pump(i);
            }
        }
        for i in 0..self.devices.len() {
            self.cut(i);
        }
    }

    /// Per device index, what the server sent it so far and every close.
    pub fn transcripts(&self) -> &[Vec<Sent>] {
        &self.transcripts
    }

    /// Everything the oracle may look at. Observing a device also teaches its ledger every
    /// record its log holds.
    pub fn snapshot(&mut self) -> Snapshot {
        let alerts = self.server.alerts();
        let mut snap = Snapshot {
            alerts: alerts.len(),
            alert_log: alerts.to_vec(),
            ..Snapshot::default()
        };
        for (d, link) in self.devices.iter_mut().zip(&self.links) {
            let held = d.observe();
            snap.devices.push(DeviceView {
                device_id: d.device_id,
                ledger: d.ledger.clone(),
                held,
                phase: d.phase(),
                impostor: link.impostor,
                impostor_anchors: link.impostor_anchors,
                applied: d.applied().to_vec(),
                installs: d.sink().installs.clone(),
                trust: d.trust_store().clone(),
            });
            snap.restarts.push(d.restarts.clone());
            let misread = snap.misread.entry(d.device_id).or_default();
            for (all, hit) in misread.iter_mut().zip(d.misread_blocks()) {
                all.extend(hit);
            }
        }
        let ids: BTreeSet<DevKey> = self.devices.iter().map(|d| d.device_id).collect();
        for id in ids {
            let mut stored: [Vec<BlockKey>; 3] = Default::default();
            let mut declared: [Vec<(u64, u64)>; 3] = Default::default();
            let mut committed = [0u64; 3];
            let mut missing: Vec<Missing> = Vec::new();
            let mut frames: [Vec<OpenedFrame>; 3] = Default::default();
            let mut aside: [Vec<BlockKey>; 3] = Default::default();
            let mut damaged_before: [HashSet<BlockKey>; 3] = Default::default();
            let epoch = self.server.epoch(&id);
            for class in Class::ALL {
                for block in self.server.stored(&id, class).iter() {
                    stored[class.index()].push((block.first_seq, block.hash));
                    let key = (block.first_seq, block.hash);
                    note_gaps(
                        key,
                        block.block.boot_id,
                        &block.block.gaps,
                        &mut declared,
                        &mut missing,
                    );
                }
                let rows = self.server.frames(&id, class);
                frames[class.index()] = self.open_stored(&id, class, &rows);
                let mut others = self.set_aside_blocks(&id, class, &rows);
                if let Some(released) = self.released.get(&id) {
                    others.extend(released[class.index()].iter().cloned());
                }
                for b in others {
                    aside[class.index()].push(b.key);
                    if b.damaged_in.is_some_and(|e| Some(e) != epoch) {
                        damaged_before[class.index()].insert(b.key);
                    }
                    note_gaps(b.key, b.boot_id, &b.gaps, &mut declared, &mut missing);
                }
                committed[class.index()] = self.server.committed_next(&id, class);
            }
            self.digest.update(id);
            for (c, s) in stored.iter().enumerate() {
                self.digest.update([c as u8]);
                self.digest.update((s.len() as u64).to_le_bytes());
                if let Some(last) = s.last() {
                    self.digest.update(last.0.to_le_bytes());
                    self.digest.update(last.1);
                }
            }
            snap.stored.insert(id, stored);
            snap.declared.insert(id, declared);
            snap.committed.insert(id, committed);
            snap.epochs.insert(id, epoch);
            snap.quarantined.insert(id, aside);
            snap.damaged_before.insert(id, damaged_before);
            snap.frames.insert(id, frames);
            snap.missing.insert(id, missing);
        }
        for d in &snap.devices {
            self.digest.update((d.ledger.len() as u64).to_le_bytes());
        }
        snap
    }
}
