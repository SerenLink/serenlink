//! An in-memory server that states the server half of the protocol on its own: it shares data
//! types with `sl-server-core`, never a decision. It is the oracle the simulator checks
//! devices against, and the behaviour the real gateway has to match: handshake, epochs, marks,
//! quarantine, backup, and the server half of the control lane. `sl-sim/tests/` is the suite the
//! gateway is run against, on `RefServer` and on `SyncGateway`; under `Config::reference` the
//! two send the same bytes, so change a protocol rule in both, in one commit.
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Outcome};
use sl_proto::auth::{auth_message, verify};
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{ChainHash, block_hash, open};
use sl_proto::v2::identity::ServerIdentity;
use sl_proto::v2::manifest::{MAX_MANIFEST_BYTES, Manifest};
use sl_proto::v2::signed::{Kind, payload_unverified};
use sl_proto::wire::{
    Ack, Body, Challenge, Chunk, Credit, DeviceState, Envelope, Fetch, Frame, Hello, Mark, Offer,
    PROTOCOL_VERSION, Report, UpdateRequired, Welcome,
};
use sl_server_core::check::QuarantineReason;
use sl_server_core::store::{
    ArtifactReport, ArtifactSet, Fleet, FrameRow, FrameStatus, Published, Registration,
};

pub use sl_server_core::types::{Alert, Deferred, DeviceKey, Reply, SessionId, StoredBlock};

use crate::server::{NewServer, ProtocolServer};

/// Most sequence numbers one frame may cover.
const FRAME_RECORDS: u64 = 65_536;
/// Largest signed frame.
const FRAME_BYTES: usize = 264 * 1024;
/// Length of the check a frame carries.
const CHECK_BYTES: usize = 8;
/// What the smallest frame costs of its class's credit.
const MIN_CHARGE: usize = 4096;
/// Most quarantined bytes kept per device and class before the class gets no more credit, unless
/// `with_quarantine_quota` says otherwise.
pub const QUARANTINE_QUOTA: usize = 8 << 20;
/// A Hello names one cursor per class.
const MAX_CURSORS: usize = 3;
const MAX_VERSIONS: usize = 8;
/// Longest hardware id, in bytes; an empty one names nothing.
const MAX_HARDWARE_ID: usize = 64;

#[derive(Clone, Default)]
struct ClassState {
    committed_next: u64,
    backed_up_next: u64,
    /// `chain_after` of the last committed frame.
    chain: Option<ChainHash>,
    /// Every frame taken past the mark, in arrival order, less the quarantined ones released.
    frames: Vec<FrameRow>,
    stored: Vec<StoredBlock>,
    /// First sequence and hash of every stored block; stands in for the database's primary key.
    seen: HashSet<(u64, ChainHash)>,
}

impl ClassState {
    fn quarantined(&self) -> impl Iterator<Item = &FrameRow> {
        self.frames
            .iter()
            .filter(|row| matches!(row.status, FrameStatus::Quarantined(_)))
    }

    /// Whether one more whole frame fits in the quota. Without that the class gets no credit.
    fn has_room(&self, quota: usize) -> bool {
        let kept: usize = self.quarantined().map(|row| row.frame.len()).sum();
        kept + FRAME_BYTES <= quota
    }
}

#[derive(Clone)]
struct DeviceRec {
    public_key: [u8; 32],
    /// What every manifest it is offered must name.
    hardware_id: String,
    /// The signed certificate issued to the device: the hardware its Hello must name is in it.
    certificate: Vec<u8>,
    state: DeviceState,
    epoch: Option<[u8; 16]>,
    classes: [ClassState; 3],
}

impl DeviceRec {
    fn start_epoch(&mut self, epoch: [u8; 16]) {
        self.epoch = Some(epoch);
        for class in &mut self.classes {
            class.committed_next = 0;
            class.backed_up_next = 0;
            class.chain = None;
        }
    }
}

struct Active {
    device: DeviceKey,
    /// The highest protocol version both sides speak. `None`: there is none still served, and
    /// the session has the control lane alone.
    protocol: Option<u32>,
    /// Upload allowance outstanding per class. A frame is committed and its whole cost handed
    /// back in the reply, so between messages this is the grant, less what is withheld. A frame
    /// may overdraw it; one for a class with nothing left is a protocol violation.
    credit: [i64; 3],
    /// Credit held back while the class's quarantine has no room for another frame.
    withheld: [u64; 3],
    /// A `Resync` is an answer to the Welcome and to nothing else.
    may_resync: bool,
    /// What the Hello said the device runs, by `ArtifactKind::index`.
    versions: [u32; 4],
    /// The set last sent in an `Offer`; empty before the first. A `Fetch` is answered only
    /// for what is in it. A `Fetch` is answered at once, so none is ever outstanding.
    offered: ArtifactSet,
}

enum Phase {
    AwaitHello,
    AwaitAuth {
        device: DeviceKey,
        nonce: [u8; 32],
        hello: Hello,
    },
    Active(Active),
}

pub struct RefServer {
    hostname: String,
    /// Initial upload allowance per class, in bytes.
    grant: [u64; 3],
    /// What every Challenge proves, for the session's channel.
    identity: ServerIdentity,
    devices: BTreeMap<DeviceKey, DeviceRec>,
    backup: BTreeMap<DeviceKey, DeviceRec>,
    sessions: BTreeMap<SessionId, Phase>,
    /// Each live connection's channel binding, which its device's Auth must sign.
    bindings: BTreeMap<SessionId, [u8; 32]>,
    next_session: SessionId,
    counter: u64,
    /// The wall clock every Welcome is stamped with; it never goes back, as the core's.
    now_ms: u64,
    pub alerts: Vec<Alert>,
    /// Messages and reports skipped because only a later protocol knows them.
    pub skipped: u64,
    /// The protocol versions spoken.
    versions: Vec<u32>,
    /// A device that shares none this high may only update.
    min_full_version: u32,
    /// Quarantined bytes kept per device and class before the class gets no more credit.
    quarantine_quota: usize,
    /// Every accepted frame, in arrival order.
    pub arrivals: Vec<(DeviceKey, Class)>,
    /// Artifact bodies by their sha256. Artifacts, the fleet, pins and reports are kept apart
    /// from the devices: a restore keeps them, as it keeps the registry.
    bodies: BTreeMap<[u8; 32], Vec<u8>>,
    /// Every manifest published.
    published: Vec<Published>,
    fleet: Fleet,
    pins: BTreeMap<DeviceKey, ArtifactSet>,
    /// What each device last reported of each kind.
    reports: BTreeMap<(DeviceKey, ArtifactKind), ArtifactReport>,
    /// Offers that became due outside a session's own exchange.
    deferred: Vec<Deferred>,
}

impl RefServer {
    /// A server with the test identity for `hostname`, which the test trust store trusts.
    pub fn new(hostname: &str, grant: [u64; 3]) -> Self {
        Self::with_identity(
            hostname,
            grant,
            sl_server_core::test_identity::identity(hostname),
        )
    }

    pub fn with_identity(hostname: &str, grant: [u64; 3], identity: ServerIdentity) -> Self {
        Self {
            hostname: hostname.into(),
            grant,
            identity,
            devices: BTreeMap::new(),
            backup: BTreeMap::new(),
            sessions: BTreeMap::new(),
            bindings: BTreeMap::new(),
            next_session: 1,
            counter: 0,
            now_ms: 0,
            alerts: Vec::new(),
            skipped: 0,
            versions: vec![PROTOCOL_VERSION],
            min_full_version: 0,
            quarantine_quota: QUARANTINE_QUOTA,
            arrivals: Vec::new(),
            bodies: BTreeMap::new(),
            published: Vec::new(),
            fleet: Fleet::new(),
            pins: BTreeMap::new(),
            reports: BTreeMap::new(),
            deferred: Vec::new(),
        }
    }

    pub fn register(&mut self, device: DeviceKey, reg: Registration) {
        let rec = DeviceRec {
            public_key: reg.public_key,
            hardware_id: reg.hardware_id,
            certificate: reg.certificate,
            state: reg.state,
            epoch: None,
            classes: Default::default(),
        };
        self.devices.insert(device, rec.clone());
        self.backup.insert(device, rec);
    }

    /// Change a device's state. Its session, if it has one, is closed: the device learns
    /// its state and its allowance from the Welcome of the next one, so nothing sent under
    /// the old state is left half-handled.
    pub fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
        for map in [&mut self.devices, &mut self.backup] {
            if let Some(rec) = map.get_mut(device) {
                rec.state = state;
            }
        }
        self.sessions
            .retain(|_, phase| !matches!(phase, Phase::Active(a) if a.device == *device));
        self.forget_closed_bindings();
    }

    /// The wall clock the server stamps Welcomes with. Like the core's, it only goes forward.
    pub fn set_clock(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
    }

    /// A connection is up; `binding` is its channel binding.
    pub fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        let sid = self.next_session;
        self.next_session += 1;
        self.sessions.insert(sid, Phase::AwaitHello);
        self.bindings.insert(sid, binding);
        sid
    }

    /// The connection is gone, and so is whatever was waiting to be sent on it.
    pub fn disconnect(&mut self, sid: SessionId) {
        self.sessions.remove(&sid);
        self.bindings.remove(&sid);
        self.deferred.retain(|d| d.sid != sid);
    }

    /// Drops the bindings of sessions that were evicted. Session ids are never reused, so a
    /// stale entry is only memory, never a wrong answer.
    fn forget_closed_bindings(&mut self) {
        let sessions = &self.sessions;
        self.bindings.retain(|sid, _| sessions.contains_key(sid));
    }

    /// The answer to `msg`, after whatever was already waiting for the session.
    pub fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        let mut reply = self.answer(sid, msg);
        let mut out = self.take_deferred_for(sid);
        out.append(&mut reply.out);
        reply.out = out;
        reply
    }

    fn answer(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        let Some(phase) = self.sessions.remove(&sid) else {
            return Reply::close();
        };
        let Some(body) = msg.body else {
            // A message only a later protocol has. Where one is expected by name it is wrong;
            // in an open session it is passed over, and nothing else about the session moves.
            if matches!(phase, Phase::Active(_)) {
                self.skipped += 1;
                self.sessions.insert(sid, phase);
                return Reply::default();
            }
            return Reply::close();
        };
        match (phase, body) {
            (Phase::AwaitHello, Body::Hello(hello)) => {
                let Ok(device) = DeviceKey::try_from(hello.device_id.as_slice()) else {
                    return Reply::close();
                };
                // Nothing is kept for a peer that has not proved who it is beyond one
                // bounded Hello.
                if hello.cursors.len() > MAX_CURSORS
                    || hello.protocol_versions.len() > MAX_VERSIONS
                    || hello.hardware_id.is_empty()
                    || hello.hardware_id.len() > MAX_HARDWARE_ID
                {
                    return Reply::close();
                }
                let nonce = self.fresh();
                self.sessions.insert(
                    sid,
                    Phase::AwaitAuth {
                        device,
                        nonce,
                        hello,
                    },
                );
                let binding = self.bindings.get(&sid).copied().unwrap_or_default();
                let sig = self
                    .identity
                    .sign_challenge(&binding, &nonce, &device, &self.hostname);
                let challenge = Challenge {
                    nonce: nonce.to_vec(),
                    identity_cert: self.identity.cert().to_vec(),
                    identity_sig: sig.to_vec(),
                };
                Reply::send(vec![Envelope::of(Body::Challenge(challenge))])
            }
            (
                Phase::AwaitAuth {
                    device,
                    nonce,
                    hello,
                },
                Body::Auth(auth),
            ) => self.finish_handshake(sid, device, nonce, &hello, &auth.signature),
            (Phase::Active(mut active), Body::Frame(frame)) if active.protocol.is_some() => {
                let reply = self.on_frame(&mut active, frame);
                if !reply.close {
                    active.may_resync = false;
                    self.sessions.insert(sid, Phase::Active(active));
                }
                reply
            }
            (Phase::Active(active), Body::Resync(_)) if active.may_resync => {
                // The device says our marks are not its history. Believe it: start over.
                let device = active.device;
                self.alerts.push(Alert::Diverged(device));
                let epoch = self.fresh_epoch();
                let Some(dev) = self.devices.get_mut(&device) else {
                    return Reply::close();
                };
                dev.start_epoch(epoch);
                let protocol = active.protocol.unwrap_or_default();
                Reply::send(self.activate(sid, &device, protocol, false, active.versions))
            }
            (Phase::Active(mut active), Body::Fetch(fetch)) => {
                // Like a Frame, a Fetch ends the window in which a Resync may answer the Welcome.
                active.may_resync = false;
                let reply = self.on_fetch(&active, fetch);
                if !reply.close {
                    self.sessions.insert(sid, Phase::Active(active));
                }
                reply
            }
            (Phase::Active(active), Body::Report(report))
                if ArtifactKind::from_u32(report.kind).is_none()
                    || Outcome::from_u32(report.outcome).is_none() =>
            {
                // About something only a later protocol has: passed over, as such a message is.
                self.skipped += 1;
                self.sessions.insert(sid, Phase::Active(active));
                Reply::default()
            }
            (Phase::Active(mut active), Body::Report(report)) => {
                active.may_resync = false;
                // What the device says it applied it runs: later Offers this session are
                // filtered by it (the gateway's core does the same).
                if report.outcome == Outcome::Applied as u32
                    && let Some(kind) = ArtifactKind::from_u32(report.kind)
                {
                    let v = &mut active.versions[kind.index()];
                    *v = (*v).max(report.version);
                }
                let reply = self.on_report(active.device, report);
                if !reply.close {
                    self.sessions.insert(sid, Phase::Active(active));
                }
                reply
            }
            _ => Reply::close(),
        }
    }

    /// One chunk of what the session was last offered, sent at
    /// once. Chunks are not charged to credit: credit governs the uplink.
    fn on_fetch(&self, active: &Active, fetch: Fetch) -> Reply {
        let offered = ArtifactKind::from_u32(fetch.kind)
            .and_then(|kind| active.offered.get(&kind))
            .map(|p| &p.manifest)
            .filter(|m| m.version == fetch.version);
        let Some(m) = offered else {
            // Not offered, or no longer: an empty chunk says so.
            let chunk = Chunk {
                kind: fetch.kind,
                version: fetch.version,
                offset: fetch.offset,
                bytes: Vec::new(),
            };
            return Reply::send(vec![Envelope::of(Body::Chunk(chunk))]);
        };
        // Asking at or past the end is a protocol error.
        if fetch.offset >= m.size {
            return Reply::close();
        }
        let Some(body) = self.bodies.get(&m.sha256) else {
            return Reply::close();
        };
        let start = fetch.offset as usize;
        let len = (m.size - fetch.offset).min(MAX_CHUNK as u64) as usize;
        let chunk = Chunk {
            kind: fetch.kind,
            version: fetch.version,
            offset: fetch.offset,
            bytes: body[start..start + len].to_vec(),
        };
        Reply::send(vec![Envelope::of(Body::Chunk(chunk))])
    }

    /// Kept, the newest per device and kind; a refusal or a failure is alerted.
    /// A report of a version never offered is kept all the same.
    fn on_report(&mut self, device: DeviceKey, report: Report) -> Reply {
        let (Some(kind), Some(outcome)) = (
            ArtifactKind::from_u32(report.kind),
            Outcome::from_u32(report.outcome),
        ) else {
            return Reply::close();
        };
        let record = ArtifactReport {
            device,
            kind,
            version: report.version,
            outcome,
            reason: report.reason,
            at_ms: self.now_ms,
        };
        self.reports.insert((device, kind), record);
        if matches!(outcome, Outcome::Refused | Outcome::Failed) {
            self.alerts.push(Alert::Artifact {
                device,
                kind,
                version: report.version,
                outcome,
                reason: report.reason,
            });
        }
        Reply::send(Vec::new())
    }

    /// Publish an artifact. Nothing checks its signature: a device must refuse a forged one.
    pub fn publish(&mut self, signed: &[u8], body: &[u8]) {
        let manifest = payload_unverified(signed, Kind::ReleaseManifest, MAX_MANIFEST_BYTES)
            .and_then(|payload| Manifest::from_payload(&payload))
            .expect("a manifest that can be read");
        assert!(manifest.version > 0, "version 0 is never published");
        assert!(
            manifest.body_matches(body),
            "the body is the one the manifest describes"
        );
        let (kind, version) = (manifest.kind, manifest.version);
        assert!(
            self.find(kind, &manifest.hardware_id, version).is_none(),
            "{kind:?} version {version} is already published for {}",
            manifest.hardware_id
        );
        self.bodies.insert(manifest.sha256, body.to_vec());
        self.published.push(Published {
            manifest,
            signed: signed.to_vec(),
        });
    }

    /// The published `version` of `kind` for `hardware_id`.
    fn find(&self, kind: ArtifactKind, hardware_id: &str, version: u32) -> Option<Published> {
        self.published
            .iter()
            .find(|p| {
                p.manifest.kind == kind
                    && p.manifest.version == version
                    && p.manifest.hardware_id == hardware_id
            })
            .cloned()
    }

    /// Set or drop the default of `kind` for the devices of `hardware_id`; every active session
    /// whose offer this changes is offered again.
    pub fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>) {
        let key = (kind, hardware_id.to_string());
        match version {
            Some(v) => {
                let p = self.find(kind, hardware_id, v).unwrap_or_else(|| {
                    panic!("{kind:?} version {v} is not published for {hardware_id}")
                });
                self.fleet.insert(key, p);
            }
            None => {
                self.fleet.remove(&key);
            }
        }
        self.reoffer(None);
    }

    /// Pin `kind` for `device` to a version published for its hardware (`None` clears the pin);
    /// its session, if it has one, is offered again.
    pub fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        let rec = self.devices.get(device).expect("a registered device");
        let pinned = version.map(|v| {
            self.find(kind, &rec.hardware_id, v)
                .unwrap_or_else(|| panic!("{kind:?} version {v} is not published"))
        });
        let pins = self.pins.entry(*device).or_default();
        match pinned {
            Some(p) => pins.insert(kind, p),
            None => pins.remove(&kind),
        };
        self.reoffer(Some(*device));
    }

    /// What the device last reported of each kind, in kind order.
    pub fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        self.reports
            .range((*device, ArtifactKind::Configuration)..=(*device, ArtifactKind::Trust))
            .map(|(_, r)| r.clone())
            .collect()
    }

    /// Messages that became due outside a session's own exchange, in order.
    pub fn take_deferred(&mut self) -> Vec<Deferred> {
        std::mem::take(&mut self.deferred)
    }

    /// What a device is offered of each kind: its pin, or else the default for its hardware; but
    /// nothing that is not newer than what it runs.
    fn wanted(&self, device: &DeviceKey, versions: &[u32; 4]) -> ArtifactSet {
        let mut set = ArtifactSet::new();
        let Some(rec) = self.devices.get(device) else {
            return set;
        };
        for kind in ArtifactKind::ALL {
            let pinned = self.pins.get(device).and_then(|pins| pins.get(&kind));
            let default = self.fleet.get(&(kind, rec.hardware_id.clone()));
            if let Some(p) = pinned.or(default)
                && p.manifest.version > versions[kind.index()]
            {
                set.insert(kind, p.clone());
            }
        }
        set
    }

    /// Offer every active session (or `only` the device's) what it is now offered, if that
    /// is not what it was last sent, an empty set included: that tells the device to stop.
    fn reoffer(&mut self, only: Option<DeviceKey>) {
        let sids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in sids {
            let Some(Phase::Active(active)) = self.sessions.get(&sid) else {
                continue;
            };
            if only.is_some_and(|device| device != active.device) {
                continue;
            }
            let now = self.wanted(&active.device, &active.versions);
            if now == active.offered {
                continue;
            }
            let msg = offer(&now);
            if let Some(Phase::Active(active)) = self.sessions.get_mut(&sid) {
                active.offered = now;
            }
            self.defer(sid, msg);
        }
    }

    fn defer(&mut self, sid: SessionId, msg: Envelope) {
        if let Some(last) = self.deferred.last_mut()
            && last.sid == sid
        {
            last.out.push(msg);
            return;
        }
        self.deferred.push(Deferred {
            sid,
            out: vec![msg],
            close: false,
        });
    }

    /// Take everything waiting for `sid` out of `deferred`, in order, leaving the rest.
    fn take_deferred_for(&mut self, sid: SessionId) -> Vec<Envelope> {
        let (mine, rest): (Vec<Deferred>, Vec<Deferred>) = std::mem::take(&mut self.deferred)
            .into_iter()
            .partition(|d| d.sid == sid);
        self.deferred = rest;
        mine.into_iter().flat_map(|d| d.out).collect()
    }

    /// Mark everything committed as backed up, snapshot, and tell the active sessions.
    pub fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        for dev in self.devices.values_mut() {
            for class in &mut dev.classes {
                class.backed_up_next = class.committed_next;
            }
        }
        self.backup = self.devices.clone();

        let mut out = Vec::new();
        let active: Vec<(SessionId, DeviceKey)> = self
            .sessions
            .iter()
            .filter_map(|(sid, phase)| match phase {
                Phase::Active(a) if a.protocol.is_some() => Some((*sid, a.device)),
                _ => None,
            })
            .collect();
        for (sid, device) in active {
            // What was already waiting for the session goes out ahead of its Acks.
            out.extend(self.take_deferred_for(sid).into_iter().map(|m| (sid, m)));
            for class in Class::ALL {
                let state = &self.devices[&device].classes[class.index()];
                let ack = Ack {
                    class: class as u32,
                    committed_next: state.committed_next,
                    backed_up_next: state.backed_up_next,
                    check: Vec::new(),
                }
                .with_check();
                out.push((sid, Envelope::of(Body::Ack(ack))));
            }
        }
        out
    }

    /// Lose everything since the last backup, as a point-in-time restore would.
    pub fn restore_from_backup(&mut self) {
        self.devices = self.backup.clone();
        self.sessions.clear();
        self.bindings.clear();
        self.deferred.clear();
    }

    pub fn stored(&self, device: &DeviceKey, class: Class) -> &[StoredBlock] {
        &self.devices[device].classes[class.index()].stored
    }

    pub fn stored_hashes(&self, device: &DeviceKey, class: Class) -> Vec<ChainHash> {
        self.stored(device, class).iter().map(|b| b.hash).collect()
    }

    pub fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.devices[device].classes[class.index()]
            .quarantined()
            .count()
    }

    /// Every frame of the class taken past the mark, in order, as it is kept.
    pub fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        self.devices
            .get(device)
            .map(|dev| dev.classes[class.index()].frames.clone())
            .unwrap_or_default()
    }

    /// Let the class's quarantined frames go. Its marks stay, and its session is given the
    /// credit that was withheld from it.
    pub fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        let Some(dev) = self.devices.get_mut(device) else {
            return Vec::new();
        };
        dev.classes[class.index()]
            .frames
            .retain(|row| row.status == FrameStatus::Stored);
        let session = self
            .sessions
            .iter_mut()
            .find_map(|(sid, phase)| match phase {
                Phase::Active(a) if a.device == *device => Some((*sid, a)),
                _ => None,
            });
        let Some((sid, active)) = session else {
            return Vec::new();
        };
        let bytes = std::mem::take(&mut active.withheld[class.index()]);
        if bytes == 0 {
            return Vec::new();
        }
        let balance = &mut active.credit[class.index()];
        *balance = balance.saturating_add_unsigned(bytes);
        let mut out = self.take_deferred_for(sid);
        out.push(credit(class, bytes));
        out.into_iter().map(|msg| (sid, msg)).collect()
    }

    pub fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.devices[device].classes[class.index()].committed_next
    }

    fn finish_handshake(
        &mut self,
        sid: SessionId,
        device: DeviceKey,
        nonce: [u8; 32],
        hello: &Hello,
        signature: &[u8],
    ) -> Reply {
        let Some(rec) = self.devices.get(&device) else {
            // No such device: refused as a bad signature is, but with nothing to alert about.
            return Reply::close();
        };
        let Some(binding) = self.bindings.get(&sid).copied() else {
            return Reply::close();
        };
        let message = auth_message(&nonce, &device, &self.hostname, &binding);
        if !verify(&rec.public_key, &message, signature) {
            self.alerts.push(Alert::BadSignature(device));
            return Reply::close();
        }

        // Only now is anything said about the device, for only now is it known who asks.
        if rec.state == DeviceState::Revoked {
            self.alerts.push(Alert::RevokedDevice(device));
            return Reply::close();
        }
        if certified_hardware(&rec.certificate).as_deref() != Some(hello.hardware_id.as_str()) {
            self.alerts.push(Alert::WrongHardware(device));
            return Reply::close();
        }

        // This is the device's session from here on, whichever kind it is.
        self.sessions
            .retain(|_, phase| !matches!(phase, Phase::Active(a) if a.device == device));
        self.forget_closed_bindings();
        let versions = hello_versions(hello);
        let highest = hello
            .protocol_versions
            .iter()
            .filter(|v| self.versions.contains(v))
            .max();
        let Some(protocol) = highest.copied().filter(|v| *v >= self.min_full_version) else {
            return Reply::send(self.update_only(sid, &device, versions));
        };

        let hello_epoch = <[u8; 16]>::try_from(hello.epoch.as_slice()).ok();
        let fresh_epoch = self.fresh_epoch();
        let Some(dev) = self.devices.get_mut(&device) else {
            return Reply::close();
        };

        if dev.epoch.is_none() || hello_epoch != dev.epoch {
            if dev.epoch.is_some() && hello_epoch.is_some() {
                self.alerts.push(Alert::StaleEpoch(device));
            }
            dev.start_epoch(fresh_epoch);
        } else {
            let behind = hello.cursors.iter().any(|cursor| {
                Class::from_u32(cursor.class).is_some_and(|class| {
                    cursor.next_seq < dev.classes[class.index()].committed_next
                })
            });
            if behind {
                self.alerts.push(Alert::CursorBelowMark(device));
                dev.start_epoch(fresh_epoch);
            }
        }

        Reply::send(self.activate(sid, &device, protocol, true, versions))
    }

    /// The device speaks no version still served: tell it which are, and offer it what is newer
    /// than `versions`, even if that is nothing. Its epoch and marks stay as they are.
    fn update_only(
        &mut self,
        sid: SessionId,
        device: &DeviceKey,
        versions: [u32; 4],
    ) -> Vec<Envelope> {
        let offered = self.wanted(device, &versions);
        let required = UpdateRequired {
            protocol_versions: self.versions.clone(),
        };
        let out = vec![
            Envelope::of(Body::UpdateRequired(required)),
            offer(&offered),
        ];
        self.sessions.insert(
            sid,
            Phase::Active(Active {
                device: *device,
                protocol: None,
                credit: [0; 3],
                withheld: [0; 3],
                may_resync: false,
                versions,
                offered,
            }),
        );
        out
    }

    /// Make the session active: it holds the credit the Welcome grants, and is offered what
    /// is newer than `versions`. Returns the Welcome, its Credits and, if anything is newer,
    /// the Offer.
    fn activate(
        &mut self,
        sid: SessionId,
        device: &DeviceKey,
        protocol: u32,
        may_resync: bool,
        versions: [u32; 4],
    ) -> Vec<Envelope> {
        let mut out = vec![self.welcome(device, protocol)];
        let dev = &self.devices[device];
        let (mut allowed, mut withheld) = ([0; 3], [0; 3]);
        for class in Class::ALL {
            let grant = self.grant[class.index()];
            if !takes_data(dev.state) {
                continue;
            }
            if dev.classes[class.index()].has_room(self.quarantine_quota) {
                allowed[class.index()] = 0i64.saturating_add_unsigned(grant);
                out.push(credit(class, grant));
            } else {
                withheld[class.index()] = grant;
            }
        }
        // The first Offer only if there is something in it.
        let offered = self.wanted(device, &versions);
        if !offered.is_empty() {
            out.push(offer(&offered));
        }
        self.sessions.insert(
            sid,
            Phase::Active(Active {
                device: *device,
                protocol: Some(protocol),
                credit: allowed,
                withheld,
                may_resync,
                versions,
                offered,
            }),
        );
        out
    }

    /// The Welcome for a device's current epoch and marks.
    fn welcome(&self, device: &DeviceKey, protocol: u32) -> Envelope {
        let dev = &self.devices[device];
        let marks = Class::ALL
            .map(|class| {
                let state = &dev.classes[class.index()];
                Mark {
                    class: class as u32,
                    committed_next: state.committed_next,
                    backed_up_next: state.backed_up_next,
                    chain: state.chain.map(|c| c.to_vec()).unwrap_or_default(),
                }
            })
            .to_vec();
        let welcome = Welcome {
            protocol_version: protocol,
            state: dev.state as i32,
            server_time_ms: self.now_ms,
            epoch: dev.epoch.unwrap_or_default().to_vec(),
            marks,
            check: Vec::new(),
            protocol_versions: self.versions.clone(),
        }
        .with_check();
        Envelope::of(Body::Welcome(welcome))
    }

    /// A frame, against the table of spec 5.3 in its order: the first finding that applies
    /// decides. One that is refused closes the session, for the device has already moved its
    /// cursor past it; it sends the frame again from the marks of the next Welcome.
    fn on_frame(&mut self, active: &mut Active, msg: Frame) -> Reply {
        let device = active.device;
        let Some(dev) = self.devices.get_mut(&device) else {
            return Reply::close();
        };

        // Malformed: nothing in it can be placed.
        let Some(class) = Class::from_u32(msg.class) else {
            return Reply::close();
        };
        let Some(cursor) = msg.cursor_seq else {
            return Reply::close();
        };
        let Ok(chain_after) = ChainHash::try_from(msg.chain_after.as_slice()) else {
            return Reply::close();
        };
        if msg.check.len() != CHECK_BYTES
            || msg.frame.len() > FRAME_BYTES
            || msg.end_seq <= msg.first_seq
            || msg.end_seq - msg.first_seq > FRAME_RECORDS
        {
            return Reply::close();
        }

        // Damaged on the way. Without the check a changed `first_seq` would pass for a jump the
        // device made, and the mark would move over records the server does not hold.
        if !msg.is_intact() {
            self.alerts
                .push(Alert::Damaged(device, class, msg.first_seq));
            return Reply::close();
        }

        // Nothing may be sent for the class now.
        let i = class.index();
        if active.credit[i] <= 0 || !takes_data(dev.state) {
            return Reply::close();
        }
        let Some(epoch) = dev.epoch else {
            return Reply::close();
        };
        let state = &mut dev.classes[i];
        let mark = state.committed_next;

        if msg.end_seq > mark {
            // New. The device's cursor stood at the mark, even if it then stepped over
            // sequences it no longer holds. Anywhere else, frames between are missing or on
            // their way, and taking this one would turn them into resends when they arrive:
            // acknowledged, never stored.
            if cursor != mark {
                self.alerts
                    .push(Alert::OutOfOrder(device, class, msg.first_seq));
                return Reply::close();
            }
        }

        let other_chain = |chain: ChainHash| state.chain.is_some_and(|held| held != chain);
        let conflict = if msg.end_seq <= mark {
            // A resend, however its records are grouped this time. Only where the last frame
            // ended is there a chain to compare.
            msg.end_seq == mark && other_chain(chain_after)
        } else {
            msg.first_seq < mark
        };
        // Whether it can be believed is asked of a new frame only.
        let mut read = None;
        let mut broken = false;
        if !conflict && msg.end_seq > mark {
            let opened = match open(&msg.frame, &dev.public_key) {
                Err(refusal) => Err(QuarantineReason::Refused(refusal)),
                Ok(opened) => {
                    let h = &opened.header;
                    if h.class != class
                        || h.first_seq != msg.first_seq
                        || h.end_seq != msg.end_seq
                        || h.chain_after != chain_after
                    {
                        Err(QuarantineReason::OuterMismatch)
                    } else if h.device_id != device {
                        Err(QuarantineReason::WrongDevice)
                    } else if h.epoch != epoch {
                        Err(QuarantineReason::WrongEpoch)
                    } else {
                        Ok(opened)
                    }
                }
            };
            // One that starts where the last one ended goes on from its chain. One that starts
            // above it is a jump: the device declared what it lost, and there is no chain to
            // hold it to.
            broken = msg.first_seq == mark
                && opened
                    .as_ref()
                    .is_ok_and(|frame| other_chain(frame.header.chain_before));
            read = Some(opened);
        }
        if conflict || broken {
            dev.epoch = None;
            self.alerts
                .push(Alert::HashConflict(device, class, msg.first_seq));
            return Reply::close();
        }

        let cost = msg.frame.len().max(MIN_CHARGE) as u64;
        if let Some(opened) = read {
            let (status, boot_ids) = match opened {
                Ok(frame) => {
                    for sealed in &frame.blocks {
                        let hash = block_hash(&sealed.encoded);
                        if state.seen.insert((sealed.first_seq, hash)) {
                            state.stored.push(StoredBlock {
                                epoch,
                                first_seq: sealed.first_seq,
                                hash,
                                block: Block::decode_bounded(&sealed.encoded, sealed.count)
                                    .expect("`open` has read every block"),
                            });
                        }
                    }
                    (FrameStatus::Stored, frame.header.boot_ids)
                }
                Err(reason) => {
                    // Kept as it came. The mark moves: sending it again brings the same bytes.
                    self.alerts
                        .push(Alert::Quarantined(device, class, msg.first_seq, reason));
                    (FrameStatus::Quarantined(reason), Vec::new())
                }
            };
            state.committed_next = msg.end_seq;
            state.chain = Some(chain_after);
            state.frames.push(FrameRow {
                class,
                first_seq: msg.first_seq,
                end_seq: msg.end_seq,
                cursor_seq: cursor,
                chain_after,
                boot_ids,
                status,
                frame: msg.frame,
                received_at_ms: self.now_ms,
            });
            self.arrivals.push((device, class));
        }

        // Every Ack, Welcome and Rewind carries a check over its fields. The device trims and
        // skips on their word, and would otherwise believe a mark damaged on the way.
        let ack = Ack {
            class: msg.class,
            committed_next: state.committed_next,
            backed_up_next: state.backed_up_next,
            check: Vec::new(),
        }
        .with_check();
        let mut out = vec![Envelope::of(Body::Ack(ack))];
        // The frame is dealt with, so all it cost goes back, unless the quarantine is full.
        if state.has_room(self.quarantine_quota) {
            out.push(credit(class, cost));
        } else {
            active.credit[i] = active.credit[i].saturating_sub_unsigned(cost);
            active.withheld[i] += cost;
        }
        Reply::send(out)
    }

    /// Deterministic stand-in for random bytes, so that scenarios replay exactly. A real
    /// server draws nonces and epochs from the operating system's random source.
    fn fresh(&mut self) -> [u8; 32] {
        self.counter += 1;
        Sha256::digest(self.counter.to_le_bytes()).into()
    }

    fn fresh_epoch(&mut self) -> [u8; 16] {
        let mut epoch = [0u8; 16];
        epoch.copy_from_slice(&self.fresh()[..16]);
        epoch
    }
}

/// What the Hello says the device runs, by `ArtifactKind::index`.
fn hello_versions(hello: &Hello) -> [u32; 4] {
    ArtifactKind::ALL.map(|kind| match kind {
        ArtifactKind::Configuration => hello.config_version,
        ArtifactKind::Tables => hello.table_version,
        ArtifactKind::Firmware => hello.firmware_version,
        ArtifactKind::Trust => hello.trust_version,
    })
}

fn credit(class: Class, bytes: u64) -> Envelope {
    Envelope::of(Body::Credit(Credit {
        class: class as u32,
        bytes,
    }))
}

/// An Offer of `set`, in kind order.
fn offer(set: &ArtifactSet) -> Envelope {
    Envelope::of(Body::Offer(Offer {
        signed: set.values().map(|p| p.signed.clone()).collect(),
    }))
}

/// Whether a device in `state` may upload. It is all classes or none (spec 5.4).
fn takes_data(state: DeviceState) -> bool {
    match state {
        DeviceState::Active | DeviceState::Stolen => true,
        DeviceState::Unclaimed | DeviceState::Hold | DeviceState::Revoked => false,
    }
}

/// The hardware a device certificate names; `None` for one that cannot be read. The certificate is
/// our own, from the registry, so its signature is not checked.
fn certified_hardware(certificate: &[u8]) -> Option<String> {
    Some(DeviceCert::read_unverified(certificate).ok()?.hardware_id)
}

impl ProtocolServer for RefServer {
    fn register(&mut self, device: DeviceKey, reg: Registration) {
        RefServer::register(self, device, reg)
    }

    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
        RefServer::set_state(self, device, state)
    }

    fn set_clock(&mut self, now_ms: u64) {
        RefServer::set_clock(self, now_ms)
    }

    fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        RefServer::connect(self, binding)
    }

    fn disconnect(&mut self, sid: SessionId) {
        RefServer::disconnect(self, sid)
    }

    fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        RefServer::on_message(self, sid, msg)
    }

    fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        RefServer::advance_backup(self)
    }

    fn restore_from_backup(&mut self) {
        RefServer::restore_from_backup(self)
    }

    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        Cow::Borrowed(RefServer::stored(self, device, class))
    }

    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        RefServer::quarantined(self, device, class)
    }

    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        RefServer::frames(self, device, class)
    }

    fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        RefServer::release_quarantined(self, device, class)
    }

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        RefServer::committed_next(self, device, class)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
        self.devices.get(device).and_then(|d| d.epoch)
    }

    fn alerts(&self) -> &[Alert] {
        &self.alerts
    }

    fn skipped(&self) -> u64 {
        self.skipped
    }

    fn arrivals(&self) -> &[(DeviceKey, Class)] {
        &self.arrivals
    }

    fn take_deferred(&mut self) -> Vec<Deferred> {
        RefServer::take_deferred(self)
    }

    fn publish(&mut self, signed: &[u8], body: &[u8]) {
        RefServer::publish(self, signed, body)
    }

    fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>) {
        RefServer::set_fleet(self, kind, hardware_id, version)
    }

    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        RefServer::set_device_artifact(self, device, kind, version)
    }

    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        RefServer::reports(self, device)
    }
}

impl NewServer for RefServer {
    fn with_versions(
        hostname: &str,
        grant: [u64; 3],
        protocol_versions: Vec<u32>,
        min_full_version: u32,
    ) -> Self {
        RefServer {
            versions: protocol_versions,
            min_full_version,
            ..RefServer::new(hostname, grant)
        }
    }

    fn with_quarantine_quota(hostname: &str, grant: [u64; 3], quota: u64) -> Self {
        RefServer {
            quarantine_quota: usize::try_from(quota).unwrap_or(usize::MAX),
            ..RefServer::new(hostname, grant)
        }
    }
}
