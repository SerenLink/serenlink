//! Runs a scenario: devices, a server and the links between them, one op at a time, with the
//! oracle checking after each. The server is the reference server or the gateway.
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use prost::Message;
use sha2::{Digest, Sha256};
use sl_core::session::Phase;
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Manifest, Reason, verify_manifest};
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::ids::Class;
use sl_proto::trust::{ReleaseKey, SignedTrustStore, TrustStore};
use sl_proto::wire::{
    Body, Challenge, Chunk, DeviceState, Envelope, Mark, Offer, PROTOCOL_VERSION, Welcome,
};
use sl_server_core::test_identity::{self, RELEASE_KEY_ID, RELEASE_SEED, ROGUE_SEED, SERIAL};
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::RefServer;
use sl_sim::refserver::SessionId;
use sl_sim::server::{Fault, NewServer, ProtocolServer};

use crate::device::{HOSTNAME, HuntDevice};
use crate::link::Link;
use crate::op::{Dir, MAX_DEVICES, Op, Profile, Scenario};
use crate::oracle::{DevKey, DeviceView, Event, Expected, Failure, Invariant, Oracle, Snapshot};

pub use crate::op::GRANT;
/// Rounds of connect, pump and backup in the heal.
pub const HEAL_ROUNDS: usize = 8;
/// Exchanges one pump may take before it counts as a livelock.
const MAX_PUMP: usize = 10_000;

/// The kinds `Fleet` and `Pin` choose from, by `kind % 3`.
pub const RELEASE_KINDS: [ArtifactKind; 3] = [
    ArtifactKind::Tables,
    ArtifactKind::Firmware,
    ArtifactKind::Trust,
];
/// The kinds `Rotate` signs with the new key, by `kind % 2`.
pub const ROTATED_KINDS: [ArtifactKind; 2] = [ArtifactKind::Tables, ArtifactKind::Firmware];
/// The release key `Rotate` adds: its id, and the seed of its signing key.
pub const ROTATED_KEY_ID: u32 = 2;
pub const ROTATED_SEED: [u8; 32] = [0x72; 32];

/// The newest version the driver published of each kind: by `ArtifactKind::index` for the
/// release kinds, by device id for configuration. Zero for none.
#[derive(Default)]
struct Published {
    release: [u32; 4],
    config: BTreeMap<DevKey, u32>,
    /// What the ops made the fleet default of each release kind, by `ArtifactKind::index`.
    fleet: [Option<u32>; 4],
    /// What the ops pinned per device id and release kind, and each configuration set.
    pins: BTreeMap<(DevKey, ArtifactKind), u32>,
    /// A `Rotate` has run: every trust store published from then on holds key 2.
    rotated: bool,
}

impl Published {
    /// What the ops say a device running `running` (by `ArtifactKind::index`) is offered:
    /// per kind its pin or configuration, else (release kinds) the fleet default, if newer.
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

/// A body for `kind` version `version` (and `device_id`, for a configuration): `size_kb` KiB
/// and a little more, never empty, different for every version.
fn artifact_body(kind: ArtifactKind, version: u32, device_id: &[u8], size_kb: u32) -> Vec<u8> {
    let len = size_kb as usize * 1024 + 100 + version as usize % 97;
    let salt =
        (kind as u32) << 24 ^ version ^ u32::from(device_id.first().copied().unwrap_or(0)) << 16;
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) ^ salt).to_le_bytes()[1])
        .collect()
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

fn run_with(s: &Scenario, target: Target, trace: bool) -> Result<Report, Failure> {
    let grant = s.profile.grant();
    match target {
        Target::Ref => Driver::with_server(
            RefServer::new(HOSTNAME, grant),
            s.devices,
            s.capacity,
            s.zstd,
        )
        .run_ops(s, trace),
        Target::Gateway => Driver::with_server(
            SimGateway::with_grant(HOSTNAME, grant),
            s.devices,
            s.capacity,
            s.zstd,
        )
        .run_ops(s, trace),
    }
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

/// Whether every batch an honest device sends must be taken: nothing in the scenario can
/// make one unacceptable. A batch can be refused for damage (corruption, byzantine ops), a
/// conflict (clones, restores, power cuts, reboots), a state that takes no data, a failed or
/// stale commit (`CommitFail`, a crash), or because the server and device lost count of
/// sequences across a restart. What is left is credit: a server that closes a session in
/// answer to a batch here closed one that kept to its credit (`CreditClose`).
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
                Op::CloneDevice { .. } | Op::Corrupt { .. } | Op::Restore | Op::GatewayCrash { .. }
            )
    })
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
        Some(Body::Batch(b)) => format!("Batch(class {} seq {}+{})", b.class, b.first_seq, b.count),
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
            o.manifests
                .iter()
                .map(|m| (m.kind, m.version))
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
            server.register(d.device_id, d.public_key(), DeviceState::Active);
        }
        Self {
            server,
            links: (0..devices.len()).map(|_| Link::default()).collect(),
            transcripts: vec![Vec::new(); devices.len()],
            session_device: BTreeMap::new(),
            devices,
            events: Vec::new(),
            oracle: Oracle::new(),
            trace: false,
            digest: Sha256::new(),
            livelock: None,
            connections: 0,
            published: Published::default(),
            stuck: None,
        }
    }

    /// Hold the run to what the scenario promises: an honest scenario (`honest`) must see no
    /// session closed in answer to a batch. The control profile's devices route Offers and
    /// Chunks to their control lane. Call before the first op.
    pub fn expect(&mut self, s: &Scenario) {
        self.oracle.batches_taken = honest(s);
        if s.profile == Profile::Control {
            self.enable_control();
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

    /// Check what must hold once the world has healed.
    pub fn finish(&mut self, index: usize, snap: &Snapshot, quiet: bool) -> Result<(), Failure> {
        self.oracle.finish(index, snap, quiet)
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
            self.route_deferred();
            self.sync_links();
            for d in &mut self.devices {
                for (kind, version) in std::mem::take(&mut d.explained) {
                    self.events.push(Event::Expect {
                        device_id: d.device_id,
                        why: Expected::Refused(kind, version, Reason::Signature),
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
                // A trust store being written when the power goes fails `Storage`.
                if self.devices[dev].control_lane() {
                    self.events.push(Event::Expect {
                        device_id: self.devices[dev].device_id,
                        why: Expected::Storage,
                    });
                }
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
                self.server.set_state(&self.devices[dev].device_id, state);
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
                self.server.inject(Fault::CommitDelay { ops });
            }
            Op::CommitFail { dev, all } if valid(dev, self) => {
                let device = (!all).then(|| self.devices[dev].device_id);
                self.server.inject(Fault::CommitFail { device });
            }
            Op::GatewayCrash { keep } => {
                // False on the reference server, whose sessions then stay up.
                let crashed = self.server.inject(Fault::Crash {
                    keep_in_flight: keep,
                });
                if crashed {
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
            Op::Publish { dev, kind, size_kb } if valid(dev, self) => {
                self.publish(dev, kind, size_kb)
            }
            Op::Fleet { kind, set } => {
                let kind = RELEASE_KINDS[usize::from(kind) % 3];
                match (set, self.published.release[kind.index()]) {
                    (false, _) => self.set_fleet(kind, None),
                    (true, 0) => {}
                    (true, v) => self.set_fleet(kind, Some(v)),
                }
            }
            Op::Pin { dev, kind, set } if valid(dev, self) => {
                let kind = RELEASE_KINDS[usize::from(kind) % 3];
                let id = self.devices[dev].device_id;
                match (set, self.published.release[kind.index()]) {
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
                let id = self.devices[dev].device_id;
                if let Some(&v) = self.published.config.get(&id) {
                    self.published
                        .pins
                        .insert((id, ArtifactKind::Configuration), v);
                    self.server
                        .set_device_artifact(&id, ArtifactKind::Configuration, Some(v));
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
            Op::Rotate { kind, size_kb } => self.rotate(kind, size_kb),
            _ => {}
        }
    }

    /// Publish the next version of `ArtifactKind::ALL[kind % 4]`. Release kinds start at 2,
    /// above what every device runs from the factory (and the baseline trust store's 1); a
    /// configuration is `dev`'s and starts at 1. A trust store keeps the test release key, so
    /// every manifest signed later still verifies under it.
    fn publish(&mut self, dev: usize, kind: u8, size_kb: u32) {
        let kind = ArtifactKind::ALL[usize::from(kind) % 4];
        self.publish_signed(dev, kind, size_kb, (RELEASE_KEY_ID, RELEASE_SEED));
    }

    /// Publish the next version of `kind`, a release kind signed by release key `key` (its id
    /// and seed), and return that version. A trust store is signed by key 1, and holds key 2
    /// once a `Rotate` has run.
    fn publish_signed(
        &mut self,
        dev: usize,
        kind: ArtifactKind,
        size_kb: u32,
        key: (u32, [u8; 32]),
    ) -> u32 {
        let mut store = None;
        let (manifest, body) = match kind {
            ArtifactKind::Configuration => {
                let id = self.devices[dev].device_id;
                let version = self.published.config.get(&id).copied().unwrap_or(0) + 1;
                self.published.config.insert(id, version);
                let body = artifact_body(kind, version, &id, size_kb);
                let manifest =
                    Manifest::sign_config(&id, version, &body, &test_identity::identity(HOSTNAME));
                (manifest, body)
            }
            _ => {
                let version = self.published.release[kind.index()].max(1) + 1;
                self.published.release[kind.index()] = version;
                let body = if kind == ArtifactKind::Trust {
                    let mut next = TrustStore {
                        version,
                        ..test_identity::trust()
                    };
                    if self.published.rotated {
                        next.release_keys.push(ReleaseKey {
                            id: ROTATED_KEY_ID,
                            pubkey: KeySigner::from_seed(ROTATED_SEED).public_key().to_vec(),
                        });
                    }
                    let signed = SignedTrustStore::sign(&next, RELEASE_KEY_ID, &RELEASE_SEED);
                    store = Some(signed.body.clone());
                    signed.to_bytes()
                } else {
                    artifact_body(kind, version, &[], size_kb)
                };
                let manifest = Manifest::sign_release(kind, version, &body, key.0, &key.1);
                (manifest, body)
            }
        };
        if self.trace {
            println!(
                "    publish {kind:?} version {} ({} bytes)",
                manifest.version,
                body.len()
            );
        }
        let version = manifest.version;
        self.events.push(Event::Published {
            kind,
            version,
            device_id: manifest.device_id.clone(),
            sha256: manifest
                .sha()
                .expect("a manifest made here has a 32-byte hash"),
            store,
        });
        self.server.publish(manifest, body);
        version
    }

    /// The fleet default of release kind `kind` becomes `version`, or is dropped.
    fn set_fleet(&mut self, kind: ArtifactKind, version: Option<u32>) {
        self.published.fleet[kind.index()] = version;
        self.server.set_fleet(kind, version);
    }

    /// A release-key rotation (`Op::Rotate`): a trust store adding key 2, then the next
    /// `ROTATED_KINDS[kind % 2]` signed by key 2, both made fleet defaults, the store first. A
    /// device offline through it is offered both at its next Hello, and must take both in that
    /// session; one online is offered the store, then both.
    fn rotate(&mut self, kind: u8, size_kb: u32) {
        self.published.rotated = true;
        let store = self.publish_signed(0, ArtifactKind::Trust, 0, (RELEASE_KEY_ID, RELEASE_SEED));
        let kind = ROTATED_KINDS[usize::from(kind) % 2];
        let version = self.publish_signed(0, kind, size_kb, (ROTATED_KEY_ID, ROTATED_SEED));
        self.set_fleet(ArtifactKind::Trust, Some(store));
        self.set_fleet(kind, Some(version));
    }

    /// A byzantine server's Offer, at the head of the down queue and taken at once by an active
    /// device: the last genuine offer, and one manifest the device must
    /// refuse, for `ArtifactKind::ALL[how / 4 % 4]`: signed by a key no store trusts, one
    /// version older than it runs (validly signed; a forged one where nothing is older),
    /// another device's configuration, or a configuration or trust store over its size limit.
    fn forge_offer(&mut self, i: usize, how: u8) {
        if !self.links[i].is_open() {
            return;
        }
        let d = &self.devices[i];
        let id = d.device_id;
        let kind = ArtifactKind::ALL[usize::from(how / 4) % 4];
        let identity = test_identity::identity(HOSTNAME);
        let rogue = test_identity::identity_with(SERIAL, &[HOSTNAME], &ROGUE_SEED);
        // A body for a forged manifest of `kind`: a trust store is one, signed by the rogue key.
        let body_for = |kind: ArtifactKind, version: u32| {
            if kind == ArtifactKind::Trust {
                let store = TrustStore {
                    version,
                    ..test_identity::trust()
                };
                SignedTrustStore::sign(&store, RELEASE_KEY_ID, &ROGUE_SEED).to_bytes()
            } else {
                vec![how; 64]
            }
        };
        let sign = |kind: ArtifactKind, version: u32, body: Vec<u8>, seed: &[u8; 32]| {
            let m = if kind.is_release() {
                Manifest::sign_release(kind, version, &body, RELEASE_KEY_ID, seed)
            } else if *seed == RELEASE_SEED {
                Manifest::sign_config(&id, version, &body, &identity)
            } else {
                Manifest::sign_config(&id, version, &body, &rogue)
            };
            (m, body)
        };
        let forged_sig = || {
            let v = d.running(kind) + 1_000;
            sign(kind, v, body_for(kind, v), &ROGUE_SEED)
        };
        let (what, (forged, body)) = match how % 4 {
            0 => ("forged signature", forged_sig()),
            1 => match d.running(kind).checked_sub(1) {
                Some(older) => (
                    "older version",
                    sign(kind, older, body_for(kind, older), &RELEASE_SEED),
                ),
                None => ("forged signature", forged_sig()),
            },
            2 => {
                let mut other = id;
                other[15] ^= 0xff;
                let v = d.running(ArtifactKind::Configuration) + 1_000;
                let body = vec![how; 64];
                (
                    "another device's configuration",
                    (Manifest::sign_config(&other, v, &body, &identity), body),
                )
            }
            _ => {
                let kind =
                    [ArtifactKind::Configuration, ArtifactKind::Trust][usize::from(how / 4) % 2];
                let big = vec![how; kind.max_size() as usize + 1];
                (
                    "oversize",
                    sign(kind, d.running(kind) + 1_000, big, &RELEASE_SEED),
                )
            }
        };
        if self.trace {
            println!(
                "    dev {i} <- forged Offer: {what}, kind {} version {}",
                forged.kind, forged.version
            );
        }
        let reason = match what {
            "forged signature" => Reason::Signature,
            "older version" => Reason::NotNewer,
            "another device's configuration" => Reason::WrongDevice,
            _ => Reason::TooBig,
        };
        self.offer_forged(i, forged, body, reason);
    }

    /// A byzantine server offers device `i` the forged `manifest` beside the last genuine
    /// offer, as `send_forged` sends, and keeps `body` to serve if the device fetches it. The
    /// device must refuse it for `reason`, which the oracle then expects it to report.
    pub fn offer_forged(&mut self, i: usize, manifest: Manifest, body: Vec<u8>, reason: Reason) {
        if let Some(kind) = manifest.kind() {
            self.events.push(Event::Expect {
                device_id: self.devices[i].device_id,
                why: Expected::Refused(kind, manifest.version, reason),
            });
        }
        let mut manifests = self.links[i]
            .offer
            .as_ref()
            .map(|o| o.manifests.clone())
            .unwrap_or_default();
        manifests.push(manifest.clone());
        self.links[i].forged.push((manifest, body));
        let msg = Envelope::of(Body::Offer(Offer {
            manifests,
            ..Default::default()
        }));
        self.send_forged(i, msg.encode_to_vec());
    }

    /// The byzantine server's answer to a Fetch of something it forged and the honest server
    /// never offered on this connection: a correct chunk of the forged body. The honest server
    /// never sees that Fetch. `None` for any other message.
    fn serve_forged(&self, i: usize, msg: &Envelope) -> Option<Envelope> {
        let Some(Body::Fetch(f)) = &msg.body else {
            return None;
        };
        let matches = |m: &Manifest| m.kind == f.kind && m.version == f.version;
        let link = &self.links[i];
        if link.offer.iter().flat_map(|o| &o.manifests).any(matches) {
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
                    .flat_map(|o| &o.manifests)
                    .find(|m| m.kind == f.kind && m.version == f.version)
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
    /// deferred the apply.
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
        let offered: Vec<(u32, u32)> = offer
            .manifests
            .iter()
            .map(|m| (m.kind, m.version))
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
        for m in &offer.manifests {
            let Some(kind) = m.kind() else { continue };
            // Signed by a key the device's store lacks, and no store it was offered adds it
            // (a pin or fleet default held an older store): it cannot run it.
            if verify_manifest(m, d.trust_store(), &d.device_id)
                .is_err_and(|e| e.reason() == Reason::Signature)
            {
                continue;
            }
            let deferred = d
                .sink()
                .deferred
                .iter()
                .any(|x| x.kind() == Some(kind) && x.version == m.version);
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
        let Some(hello) = self.devices[i].connect(binding) else {
            return;
        };
        let sid = self.server.connect(binding);
        self.session_device.insert(sid, i);
        self.links[i].sid = Some(sid);
        self.links[i].hello_running = ArtifactKind::ALL.map(|k| self.devices[i].running(k));
        self.send(i, Dir::Up, &hello);
    }

    /// A man in the middle: the device's TLS channel ends at the relay, which opens another to
    /// the server and forwards every message unchanged. The two channels' bindings differ.
    fn relay(&mut self, i: usize) {
        self.cut(i);
        self.connections += 1;
        let binding = sl_sim::binding(i as u32, self.connections);
        let Some(hello) = self.devices[i].connect(binding) else {
            return;
        };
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

    /// Deliver up to `n` messages from device `i` to the server, after queueing whatever
    /// the device has to send. Returns how many were delivered.
    fn deliver_up(&mut self, i: usize, n: usize) -> usize {
        let Some(sid) = self.links[i].sid else {
            return 0;
        };
        if self.links[i].server_closed {
            return 0;
        }
        if self.devices[i].connected() {
            for msg in self.devices[i].poll() {
                self.send(i, Dir::Up, &msg);
            }
        }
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
            let batch = matches!(msg.body, Some(Body::Batch(_)));
            let reply = self.server.on_message(sid, msg);
            for out in &reply.out {
                self.send_down(i, out);
            }
            if reply.close {
                self.transcripts[i].push(Sent::Close);
                if batch {
                    self.events.push(Event::ClosedOnBatch { device: i });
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

    /// The device sends whatever its credit allows and reads one message from the server per
    /// round, so Credits queue on the link while it spends what it has. A server that can
    /// hold its commits holds them throughout, applying them every `release` rounds and at
    /// the end, so Credits come back in bursts behind a commit backlog.
    fn slow_read(&mut self, i: usize, rounds: u32, release: u32) {
        let held = self.server.inject(Fault::CommitDelay { ops: u32::MAX });
        for round in 1..=rounds {
            let up = self.deliver_up(i, usize::MAX);
            if held && round % release.max(1) == 0 {
                self.server.inject(Fault::CommitRelease);
                self.route_deferred();
            }
            let down = self.deliver_down(i, 1);
            if up == 0 && down == 0 && self.links[i].down.is_empty() {
                break;
            }
        }
        if held {
            self.server.inject(Fault::CommitRelease);
            self.route_deferred();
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
    /// active and seals what it has, and everyone connects, uploads and backs up until
    /// nothing changes.
    fn heal(&mut self) {
        self.server.quiesce();
        self.route_deferred();
        let ids: BTreeSet<DevKey> = self.devices.iter().map(|d| d.device_id).collect();
        for id in &ids {
            self.server.set_state(id, DeviceState::Active);
        }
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
    /// frame its log holds.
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
                trust: d.trust_store().clone(),
            });
        }
        let ids: BTreeSet<DevKey> = self.devices.iter().map(|d| d.device_id).collect();
        for id in ids {
            let mut stored: [Vec<[u8; 16]>; 3] = Default::default();
            let mut declared: [Vec<(u64, u64)>; 3] = Default::default();
            let mut committed = [0u64; 3];
            for class in Class::ALL {
                for block in self.server.stored(&id, class).iter() {
                    stored[class.index()].push(block.hash);
                    for gap in &block.block.gaps {
                        if gap.lost_records > 0 && usize::from(gap.lost_class) < 3 {
                            declared[usize::from(gap.lost_class)].push((
                                gap.lost_first_seq,
                                gap.lost_first_seq.saturating_add(gap.lost_records),
                            ));
                        }
                    }
                }
                committed[class.index()] = self.server.committed_next(&id, class);
            }
            self.digest.update(id);
            for (c, s) in stored.iter().enumerate() {
                self.digest.update([c as u8]);
                self.digest.update((s.len() as u64).to_le_bytes());
                if let Some(last) = s.last() {
                    self.digest.update(last);
                }
            }
            snap.stored.insert(id, stored);
            snap.declared.insert(id, declared);
            snap.committed.insert(id, committed);
            snap.epochs.insert(id, self.server.epoch(&id));
        }
        for d in &snap.devices {
            self.digest.update((d.ledger.len() as u64).to_le_bytes());
        }
        snap
    }
}
