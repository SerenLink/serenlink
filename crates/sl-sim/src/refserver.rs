//! An in-memory server that states the server half of the protocol on its own: it shares data
//! types with `sl-server-core`, never a decision. It is the oracle the simulator checks
//! devices against, and the behaviour the real gateway has to match: handshake, epochs, marks,
//! quarantine, backup, and the server half of the control lane. `sl-sim/tests/` is the suite the
//! gateway is run against, on `RefServer` and on `SyncGateway`; under `Config::reference` the
//! two send the same bytes, so change a protocol rule in both, in one commit.
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Manifest, Outcome, Reason, body_matches};
use sl_proto::auth::{auth_message, verify};
use sl_proto::block::{Block, MAX_BLOCK_BYTES, block_hash, chain_hash};
use sl_proto::compress::{Compression, decompress};
use sl_proto::identity::ServerIdentity;
use sl_proto::ids::Class;
use sl_proto::wire::{
    Ack, Batch, Body, Challenge, Chunk, Credit, DeviceState, Envelope, Fetch, Hello, Mark, Offer,
    PROTOCOL_VERSION, Report, Welcome,
};
use sl_server_core::store::{ArtifactReport, ArtifactSet};

pub use sl_server_core::types::{Alert, Deferred, DeviceKey, Reply, SessionId, StoredBlock};

use crate::server::{NewServer, ProtocolServer};

/// Most records one batch may claim. A batch claiming more is set aside undecoded, and a
/// block is decoded only as far as the records its batch claims.
pub const MAX_RECORDS: u32 = 1 << 16;
/// Most undecodable bytes kept per device and class. Beyond it only the alert is kept.
pub const QUARANTINE_QUOTA: usize = 8 << 20;
/// A Hello names one cursor per class.
const MAX_CURSORS: usize = 3;
const MAX_VERSIONS: usize = 8;
/// The frame format whose payload is a block this server can read.
const FRAME_FORMAT: u32 = 1;

#[derive(Clone, Default)]
struct ClassState {
    committed_next: u64,
    backed_up_next: u64,
    /// First sequence and hash of the last committed batch.
    last: Option<(u64, [u8; 16])>,
    /// Chain value of the last committed batch.
    chain: Option<[u8; 16]>,
    stored: Vec<StoredBlock>,
    /// Hashes of stored blocks; stands in for the database's primary key.
    seen: HashSet<[u8; 16]>,
    quarantined: Vec<Vec<u8>>,
    quarantined_bytes: usize,
}

#[derive(Clone)]
struct DeviceRec {
    public_key: [u8; 32],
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
            class.last = None;
            class.chain = None;
        }
    }
}

struct Active {
    device: DeviceKey,
    /// Upload allowance outstanding per class. A batch for a class with none is a protocol
    /// violation. Every batch is committed and its whole cost handed back in the reply, so
    /// between messages this is always the grant.
    credit: [u64; 3],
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
    /// Every accepted batch, in arrival order.
    pub arrivals: Vec<(DeviceKey, Class)>,
    /// Artifact bodies by their sha256. Artifacts, the fleet, pins and reports are kept apart
    /// from the devices: a restore keeps them, as it keeps the registry.
    bodies: BTreeMap<[u8; 32], Vec<u8>>,
    /// Every manifest published.
    published: Vec<Manifest>,
    /// The fleet default of each release kind that has one.
    fleet: ArtifactSet,
    /// Each device's pins (release kinds) and configuration.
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
            arrivals: Vec::new(),
            bodies: BTreeMap::new(),
            published: Vec::new(),
            fleet: ArtifactSet::new(),
            pins: BTreeMap::new(),
            reports: BTreeMap::new(),
            deferred: Vec::new(),
        }
    }

    pub fn register(&mut self, device: DeviceKey, public_key: [u8; 32], state: DeviceState) {
        let rec = DeviceRec {
            public_key,
            state,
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
                    || !hello.protocol_versions.contains(&PROTOCOL_VERSION)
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
            (Phase::Active(mut active), Body::Batch(batch)) => {
                let reply = self.on_batch(active.device, &active.credit, batch);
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
                Reply::send(self.activate(sid, &device, false, active.versions))
            }
            (Phase::Active(mut active), Body::Fetch(fetch)) => {
                // Like a Batch, a Fetch ends the window in which a Resync may answer the Welcome.
                active.may_resync = false;
                let reply = self.on_fetch(&active, fetch);
                if !reply.close {
                    self.sessions.insert(sid, Phase::Active(active));
                }
                reply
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
        let Some(body) = m.sha().and_then(|sha| self.bodies.get(&sha)) else {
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
        let reason = Reason::from_u32(report.reason).unwrap_or(Reason::None);
        let record = ArtifactReport {
            device,
            kind,
            version: report.version,
            outcome,
            reason,
            at_ms: self.now_ms,
        };
        self.reports.insert((device, kind), record);
        if matches!(outcome, Outcome::Refused | Outcome::Failed) {
            self.alerts.push(Alert::Artifact {
                device,
                kind,
                version: report.version,
                outcome,
                reason,
            });
        }
        Reply::send(Vec::new())
    }

    /// Publish an artifact. Nothing checks its signature: a device must refuse a forged one.
    pub fn publish(&mut self, manifest: Manifest, body: Vec<u8>) {
        let kind = manifest.kind().expect("an artifact of a known kind");
        assert!(manifest.version > 0, "version 0 is never published");
        assert!(
            body_matches(&manifest, &body),
            "the body is the one the manifest describes"
        );
        if kind.is_release() {
            assert!(
                manifest.device_id.is_empty(),
                "a release kind names no device"
            );
        } else {
            let device = DeviceKey::try_from(manifest.device_id.as_slice())
                .expect("a configuration names one device");
            assert!(
                self.devices.contains_key(&device),
                "a configuration for a registered device"
            );
        }
        assert!(
            self.find(&manifest.device_id, kind, manifest.version)
                .is_none(),
            "{kind:?} version {} is already published",
            manifest.version
        );
        let sha = manifest
            .sha()
            .expect("the body matched, so the hash is 32 bytes");
        self.bodies.insert(sha, body);
        self.published.push(manifest);
    }

    /// The published `version` of `kind`: a release, or the configuration of `device_id`.
    fn find(&self, device_id: &[u8], kind: ArtifactKind, version: u32) -> Option<Manifest> {
        self.published
            .iter()
            .find(|m| {
                m.kind() == Some(kind)
                    && m.version == version
                    && (kind.is_release() || m.device_id == device_id)
            })
            .cloned()
    }

    /// Set or drop the fleet default of a release kind; every active session whose offer
    /// this changes is offered again.
    pub fn set_fleet(&mut self, kind: ArtifactKind, version: Option<u32>) {
        assert!(kind.is_release(), "{kind:?} has no fleet default");
        match version {
            Some(v) => {
                let m = self
                    .find(&[], kind, v)
                    .unwrap_or_else(|| panic!("{kind:?} version {v} is not published"));
                self.fleet.insert(kind, m);
            }
            None => {
                self.fleet.remove(&kind);
            }
        }
        self.reoffer(None);
    }

    /// Pin a release kind for `device`, or set its configuration (`None` clears it); its
    /// session, if it has one, is offered again.
    pub fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        assert!(self.devices.contains_key(device), "a registered device");
        let manifest = version.map(|v| {
            self.find(device, kind, v)
                .unwrap_or_else(|| panic!("{kind:?} version {v} is not published"))
        });
        let pins = self.pins.entry(*device).or_default();
        match manifest {
            Some(m) => pins.insert(kind, m),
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

    /// What a device is offered: per release kind its pin, else the fleet default; its
    /// configuration; each only if newer than what the Hello said it runs.
    fn wanted(&self, device: &DeviceKey, versions: &[u32; 4]) -> ArtifactSet {
        let mut set = ArtifactSet::new();
        for kind in ArtifactKind::ALL {
            let pinned = self.pins.get(device).and_then(|pins| pins.get(&kind));
            let fleet = if kind.is_release() {
                self.fleet.get(&kind)
            } else {
                None
            };
            if let Some(m) = pinned.or(fleet)
                && m.version > versions[kind.index()]
            {
                set.insert(kind, m.clone());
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
                Phase::Active(a) => Some((*sid, a.device)),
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

    pub fn stored_hashes(&self, device: &DeviceKey, class: Class) -> Vec<[u8; 16]> {
        self.stored(device, class).iter().map(|b| b.hash).collect()
    }

    pub fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.devices[device].classes[class.index()]
            .quarantined
            .len()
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

        self.sessions
            .retain(|_, phase| !matches!(phase, Phase::Active(a) if a.device == device));
        let versions = hello_versions(hello);
        let out = self.activate(sid, &device, true, versions);
        self.forget_closed_bindings();
        Reply::send(out)
    }

    /// Make the session active: it holds the credit the Welcome grants, and is offered what
    /// is newer than `versions`. Returns the Welcome, its Credits and, if anything is newer,
    /// the Offer.
    fn activate(
        &mut self,
        sid: SessionId,
        device: &DeviceKey,
        may_resync: bool,
        versions: [u32; 4],
    ) -> Vec<Envelope> {
        let state = self.devices[device].state;
        let credit = Class::ALL.map(|class| {
            if accepts(state, class) {
                self.grant[class.index()]
            } else {
                0
            }
        });
        let mut out = self.welcome(device);
        // The first Offer only if there is something in it.
        let offered = self.wanted(device, &versions);
        if !offered.is_empty() {
            out.push(offer(&offered));
        }
        self.sessions.insert(
            sid,
            Phase::Active(Active {
                device: *device,
                credit,
                may_resync,
                versions,
                offered,
            }),
        );
        out
    }

    /// The Welcome for a device's current epoch and marks, followed by its credit.
    fn welcome(&self, device: &DeviceKey) -> Vec<Envelope> {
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
            protocol_version: PROTOCOL_VERSION,
            state: dev.state as i32,
            server_time_ms: self.now_ms,
            epoch: dev.epoch.unwrap_or_default().to_vec(),
            marks,
            check: Vec::new(),
            ..Default::default()
        }
        .with_check();
        let mut out = vec![Envelope::of(Body::Welcome(welcome))];
        for class in Class::ALL {
            if accepts(dev.state, class) {
                let credit = Credit {
                    class: class as u32,
                    bytes: self.grant[class.index()],
                };
                out.push(Envelope::of(Body::Credit(credit)));
            }
        }
        out
    }

    fn on_batch(&mut self, device: DeviceKey, credit: &[u64; 3], batch: Batch) -> Reply {
        let Some(class) = Class::from_u32(batch.class) else {
            return Reply::close();
        };
        let Some(dev) = self.devices.get_mut(&device) else {
            return Reply::close();
        };
        // The header is believed only if it matches the check the device took over it. A
        // field changed on the way is otherwise taken at its word: a higher `first_seq` as a
        // jump the device made, another `format_version` as a format to set aside, and
        // either moves the mark past records the server does not hold.
        if batch.check.is_empty() {
            return Reply::close();
        }
        if batch.check != batch.header_check() {
            self.alerts
                .push(Alert::Damaged(device, class, batch.first_seq));
            return Reply::close();
        }
        // A batch of no records covers no sequence numbers, and would read as a resend of
        // whatever ends where it starts. It is malformed.
        if batch.count == 0 {
            return Reply::close();
        }
        // A batch is never dropped without an answer: the device has already moved its
        // cursor past it. One the protocol does not allow closes the session, and the
        // device sends it again from the marks of the next Welcome.
        let outstanding = credit[class.index()];
        if outstanding == 0 || !accepts(dev.state, class) || batch.block.len() > MAX_BLOCK_BYTES {
            return Reply::close();
        }
        let Some(epoch) = dev.epoch else {
            return Reply::close();
        };
        // A batch that does not say where the device's cursor stood is malformed, like one
        // without a hash. Every device states it; without it a batch that overtook another
        // cannot be told from a jump the device made.
        let (Ok(hash), Ok(chain), Some(end), Some(cursor_seq)) = (
            <[u8; 16]>::try_from(batch.hash.as_slice()),
            <[u8; 16]>::try_from(batch.chain.as_slice()),
            batch.first_seq.checked_add(u64::from(batch.count)),
            batch.cursor_seq,
        ) else {
            return Reply::close();
        };
        let state = &mut dev.classes[class.index()];

        // A batch that is not a resend continues from the mark, as the device sees it. The
        // device may have stepped over sequences it no longer holds, and then `first_seq` is
        // above the mark, but its cursor stood at the mark all the same. A cursor anywhere
        // else means the batches between are missing or still on their way. Taking this one
        // would make them look like resends when they arrive: acknowledged, never stored.
        if batch.first_seq >= state.committed_next
            && end > state.committed_next
            && cursor_seq != state.committed_next
        {
            self.alerts
                .push(Alert::OutOfOrder(device, class, batch.first_seq));
            return Reply::close();
        }

        let conflict = if end <= state.committed_next {
            // A resend. Only the last commit can be compared by content.
            matches!(state.last, Some((first_seq, last_hash)) if first_seq == batch.first_seq && last_hash != hash)
        } else if batch.first_seq < state.committed_next {
            true
        } else if batch.first_seq == state.committed_next {
            // A direct continuation must chain from the last commit.
            state
                .chain
                .is_some_and(|prev| chain_hash(&prev, batch.first_seq, batch.count, &hash) != chain)
        } else {
            // A jump the device says it made (eviction or corruption): nothing to chain from.
            false
        };
        if conflict {
            dev.epoch = None;
            self.alerts
                .push(Alert::HashConflict(device, class, batch.first_seq));
            return Reply::close();
        }

        if end > state.committed_next {
            match decode(&batch, &hash) {
                Decoded::Block(block) => {
                    if state.seen.insert(hash) {
                        state.stored.push(StoredBlock {
                            epoch,
                            first_seq: batch.first_seq,
                            hash,
                            block,
                        });
                    }
                }
                unread @ (Decoded::Unreadable | Decoded::UnknownFormat) => {
                    if state.quarantined_bytes + batch.block.len() <= QUARANTINE_QUOTA {
                        state.quarantined_bytes += batch.block.len();
                        state.quarantined.push(batch.block.clone());
                    }
                    // A format this server does not read is visible apart from other
                    // quarantines.
                    self.alerts.push(match unread {
                        Decoded::UnknownFormat => {
                            Alert::UnknownFormat(device, class, batch.first_seq)
                        }
                        _ => Alert::Quarantined(device, class, batch.first_seq),
                    });
                }
                Decoded::Damaged => {
                    // The device hashed the block when it sealed it, and checks its stored
                    // copy before sending. Bytes that do not match were damaged after that,
                    // so the device still holds a good copy. Keeping these, or moving the
                    // mark past them, would let it trim that copy. The session ends instead
                    // and the device sends the batch again from the next Welcome's marks.
                    self.alerts
                        .push(Alert::Damaged(device, class, batch.first_seq));
                    return Reply::close();
                }
            }
            state.committed_next = end;
            state.last = Some((batch.first_seq, hash));
            state.chain = Some(chain);
            self.arrivals.push((device, class));
        }

        // Every Ack, Welcome and Rewind carries a check over its fields. The device trims and
        // skips on their word, and would otherwise believe a mark damaged on the way.
        let ack = Ack {
            class: batch.class,
            committed_next: state.committed_next,
            backed_up_next: state.backed_up_next,
            check: Vec::new(),
        }
        .with_check();
        // Hand back what the batch cost: its whole length, as the device counts it. A frame
        // larger than the allowance overdraws it and is handed back in full, so the allowance
        // never grows.
        let credit = Credit {
            class: batch.class,
            bytes: batch.block.len() as u64,
        };
        Reply::send(vec![
            Envelope::of(Body::Ack(ack)),
            Envelope::of(Body::Credit(credit)),
        ])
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

/// An Offer of `set`, in kind order.
fn offer(set: &ArtifactSet) -> Envelope {
    Envelope::of(Body::Offer(Offer {
        manifests: set.values().cloned().collect(),
        ..Default::default()
    }))
}

fn accepts(state: DeviceState, class: Class) -> bool {
    match state {
        DeviceState::Active | DeviceState::Stolen => true,
        DeviceState::Hold => class == Class::P0,
        DeviceState::Unclaimed | DeviceState::Revoked => false,
    }
}

/// What the server makes of the block inside a batch.
enum Decoded {
    Block(Block),
    /// Nothing says the bytes are other than what the device sealed, and this server still
    /// cannot read them: more records than a batch may
    /// claim, or a block that matches its hash and does not decode to the records claimed.
    /// Sending it again would bring the same bytes, so it is set aside and the mark moves.
    Unreadable,
    /// A frame format this server does not read. Set aside without its hash checked: a later
    /// format may hash its block differently.
    UnknownFormat,
    /// The bytes are not the ones the hash was taken over: they do not decompress, or they
    /// decompress to something else, or the compression is one this server cannot undo and
    /// so cannot check. Sending it again can bring the right ones.
    Damaged,
}

/// Read the block inside a batch. The claim is the limit the block is decoded against: a
/// block holding more is given up on at the count that says so, before anything is allocated
/// for it, so a batch that understates its count buys no more work than one that tells the
/// truth.
fn decode(batch: &Batch, hash: &[u8; 16]) -> Decoded {
    if batch.format_version != FRAME_FORMAT {
        return Decoded::UnknownFormat;
    }
    if batch.count > MAX_RECORDS {
        return Decoded::Unreadable;
    }
    let compression = u8::try_from(batch.compression)
        .ok()
        .and_then(Compression::from_u8);
    let Some(Ok(raw)) = compression.map(|c| decompress(c, &batch.block, MAX_BLOCK_BYTES)) else {
        return Decoded::Damaged;
    };
    if &block_hash(&raw) != hash {
        return Decoded::Damaged;
    }
    match Block::decode_bounded(&raw, batch.count) {
        Ok(block) if block.record_count() == batch.count => Decoded::Block(block),
        _ => Decoded::Unreadable,
    }
}

impl ProtocolServer for RefServer {
    fn register(&mut self, device: DeviceKey, public_key: [u8; 32], state: DeviceState) {
        RefServer::register(self, device, public_key, state)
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

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        RefServer::committed_next(self, device, class)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
        self.devices.get(device).and_then(|d| d.epoch)
    }

    fn alerts(&self) -> &[Alert] {
        &self.alerts
    }

    fn arrivals(&self) -> &[(DeviceKey, Class)] {
        &self.arrivals
    }

    fn take_deferred(&mut self) -> Vec<Deferred> {
        RefServer::take_deferred(self)
    }

    fn publish(&mut self, manifest: Manifest, body: Vec<u8>) {
        RefServer::publish(self, manifest, body)
    }

    fn set_fleet(&mut self, kind: ArtifactKind, version: Option<u32>) {
        RefServer::set_fleet(self, kind, version)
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
    fn with_grant(hostname: &str, grant: [u64; 3]) -> Self {
        RefServer::new(hostname, grant)
    }
}
