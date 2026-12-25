//! The protocol as a synchronous state machine. It does no I/O, reads no clock and
//! draws no randomness of its own: it is fed messages, store results and the time, and
//! answers with `Output`s for an executor to carry out. The same machine runs under the hunt
//! in-process and in production.
//!
//! The rules are the reference server's (`sl_sim::refserver`), in its order, with what a
//! pipeline needs: a frame is checked against what has been *accepted* (handed to the
//! executor), and acknowledged only once what it covers has *committed*.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sl_proto::artifact::{self, ArtifactKind, MAX_CHUNK};
use sl_proto::auth::{auth_message, verify};
use sl_proto::device_cert::DeviceCert;
use sl_proto::frame::{ChainHash, MAX_FRAME_BYTES};
use sl_proto::identity::ServerIdentity;
use sl_proto::ids::Class;
use sl_proto::wire::{
    Ack, Body, Challenge, Chunk, Credit, DeviceState, Envelope, Fetch, Hello, Mark, Offer,
    PROTOCOL_VERSION, Report, UpdateRequired, Welcome, frame_charge,
};

use crate::admission::{Admission, AdmitAll};
use crate::check::{Place, QuarantineReason, Verdict, check_frame, place};
use crate::entropy::Entropy;
use crate::limits::{DamageLedger, EpochLedger, Limits};
use crate::store::{
    ArtifactReport, ArtifactSet, ClassRecord, CommitId, CommitKind, CommitRequest, CommitResult,
    DeviceRecord, EpochReason, Fleet, FrameRow, FrameStatus, Outcome, Published, StoreError,
};
use crate::types::{Alert, DeviceKey, Epoch, Lsn, SessionId};

/// A Hello names one cursor per class.
const MAX_CURSORS: usize = 3;
const MAX_VERSIONS: usize = 8;
/// Bytes of a hardware id, which is never empty.
const MAX_HARDWARE_ID: usize = 64;
/// Messages kept for a session while it waits on a load or a commit. A device sends nothing
/// while it waits for a Challenge or a Welcome, so more than this is not a device following
/// the protocol.
const MAX_HELD: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The name devices connect to; part of what they sign.
    pub hostname: String,
    /// Upload allowance granted per class at the start of a session, in bytes.
    pub grant: [u64; 3],
    pub limits: Limits,
    /// The key and certificate every Challenge proves, for the session's channel.
    pub identity: ServerIdentity,
    /// How long an id the store does not know is remembered as unknown, in core milliseconds.
    pub unknown_ttl_ms: u64,
    /// Most unknown ids remembered; past it the entry expiring first is dropped.
    pub unknown_max: usize,
    /// Drop a quiet device's record once it has been idle this long; `None` never. Dropping
    /// is a one-device `restart`: the next Hello loads the record again. An hour in
    /// `Config::production`; `Config::reference` has 0, so every test on `SyncGateway`
    /// exercises the drop.
    pub idle_evict_ms: Option<u64>,
    /// The first commit id and the step between ids. Cores that share a store take disjoint
    /// sequences; ids never reach the wire.
    pub commit_ids: (CommitId, CommitId),
    /// Whether anything reports archived positions (`on_archived`). Without a witness no
    /// backup mark is ever taken, so committed ends are not queued for one, and a queue that
    /// would never empty does not keep a device from being dropped.
    pub backups_witnessed: bool,
    /// The fleet defaults, as the store held them at start; `Core::on_fleet` keeps them
    /// current. Empty in both constructors.
    pub fleet: Fleet,
    /// The protocol versions spoken, as every `Welcome` and `UpdateRequired` lists them.
    pub protocol_versions: Vec<u32>,
    /// A device whose highest shared version is below this gets an update-only session. The
    /// shell takes it from the trust store it serves; 0 in both constructors: none is retired.
    pub min_full_version: u32,
}

impl Config {
    pub fn production(hostname: &str, grant: [u64; 3], identity: ServerIdentity) -> Self {
        Self {
            hostname: hostname.into(),
            grant,
            limits: Limits::production(),
            identity,
            unknown_ttl_ms: 60_000,
            unknown_max: 4_096,
            idle_evict_ms: Some(3_600_000),
            commit_ids: (1, 1),
            backups_witnessed: true,
            fleet: Fleet::new(),
            protocol_versions: vec![PROTOCOL_VERSION],
            min_full_version: 0,
        }
    }

    /// The gateway with the limits the reference server lacks turned off, so that the two
    /// can be compared message for message.
    pub fn reference(hostname: &str, grant: [u64; 3]) -> Self {
        Self {
            hostname: hostname.into(),
            grant,
            limits: Limits::reference(),
            identity: crate::test_identity::identity(hostname),
            unknown_ttl_ms: 60_000,
            unknown_max: 4_096,
            idle_evict_ms: Some(0),
            commit_ids: (1, 1),
            backups_witnessed: true,
            fleet: Fleet::new(),
            protocol_versions: vec![PROTOCOL_VERSION],
            min_full_version: 0,
        }
    }
}

/// What the core asks for. The executor carries each out and reports back through `on_*`.
#[derive(Clone, Debug, PartialEq)]
pub enum Output {
    Send(SessionId, Envelope),
    /// Close the session: the answer to its own message.
    Close(SessionId),
    /// Close the session: a newer one proved the same device, or the device's state changed.
    Evict(SessionId),
    /// Close the session: the device proved itself but may not have a session now (its
    /// reconnect allowance or a backoff). Closed like `Close`; the shell ends it as refused.
    Refuse(SessionId),
    /// Record the alert.
    Alert(Alert),
    /// Read the device; answer with `on_loaded`.
    Load {
        device: DeviceKey,
        epochs_since_ms: u64,
    },
    /// Apply it, in order with the device's other commits; answer with `on_committed`.
    Commit(CommitRequest),
    /// Write the backup marks into the device's cursors.
    RecordBackup {
        device: DeviceKey,
        epoch: Epoch,
        backed_up_next: [u64; 3],
    },
    /// Refuse the device's sessions until then (repeated damage).
    Backoff {
        device: DeviceKey,
        until_ms: u64,
    },
    /// Read `len` bytes of the artifact at `offset`; answer with `on_chunk_read`.
    ReadChunk {
        sid: SessionId,
        device: DeviceKey,
        sha256: [u8; 32],
        offset: u64,
        len: u32,
    },
    /// Keep the device's report (advisory, outside any commit group).
    RecordReport(ArtifactReport),
}

#[derive(Clone, Debug, Default)]
struct ClassState {
    committed_next: u64,
    backed_up_next: u64,
    /// `chain_after` of the last committed frame.
    chain: Option<ChainHash>,
    /// The end of the frames accepted, committed or not, and the chain there.
    accepted_next: u64,
    accepted_chain: Option<ChainHash>,
    /// Committed ends not yet archived, with the position of their commit; answers come in
    /// commit order, so positions never fall from front to back. Always empty without a witness
    /// (`Config::backups_witnessed`). At most `Limits::unbacked_max` entries: past it a commit
    /// joins the newest one, so a backup mark may move later than it could have, never earlier.
    unbacked: VecDeque<(u64, Lsn)>,
}

impl ClassState {
    fn loaded(rec: &ClassRecord, witnessed: bool) -> Self {
        let mut unbacked = VecDeque::new();
        if witnessed && rec.backed_up_next < rec.committed_next {
            unbacked.push_back((rec.committed_next, rec.commit_lsn));
        }
        Self {
            committed_next: rec.committed_next,
            backed_up_next: rec.backed_up_next,
            chain: rec.chain,
            accepted_next: rec.committed_next,
            accepted_chain: rec.chain,
            unbacked,
        }
    }

    /// Queue a committed end until `lsn` is archived. In a queue of `max` entries it joins the
    /// newest, which keeps the later end and the later position.
    fn queue_unbacked(&mut self, end_seq: u64, lsn: Lsn, max: Option<usize>) {
        let full = max.is_some_and(|max| self.unbacked.len() >= max);
        match self.unbacked.back_mut() {
            Some((end, at)) if full => {
                *end = end_seq.max(*end);
                *at = lsn.max(*at);
            }
            _ => self.unbacked.push_back((end_seq, lsn)),
        }
    }

    /// Forget what was accepted and never committed.
    fn rewind(&mut self) {
        self.accepted_next = self.committed_next;
        self.accepted_chain = self.chain;
    }
}

/// A commit the executor has not answered yet.
enum InFlight {
    Frame {
        class: Class,
        end_seq: u64,
        chain: ChainHash,
        /// The frame's length if it is quarantined, else 0.
        kept_bytes: u64,
    },
    NewEpoch {
        epoch: Epoch,
        issued_at_ms: u64,
    },
    /// Memory gives the epoch up only once the store has (a failed retirement leaves both
    /// holding it).
    Retire {
        epoch: Epoch,
    },
    /// Memory takes the state only once the store has, and only if nothing changed it since.
    SetState {
        from: DeviceState,
        to: DeviceState,
    },
}

struct Device {
    public_key: [u8; 32],
    /// What every manifest it is offered must name.
    hardware_id: String,
    /// The hardware its certificate names, which its Hello must name too. `None` for a
    /// certificate that cannot be read: no Hello agrees with it.
    certified_hardware: Option<String>,
    state: DeviceState,
    epoch: Option<Epoch>,
    retired: bool,
    classes: [ClassState; 3],
    /// Of the quarantined frames the store keeps, and of those on their way to it.
    quarantined_bytes: [u64; 3],
    epochs: EpochLedger,
    damage: DamageLedger,
    in_flight: BTreeMap<CommitId, InFlight>,
    /// The session that last proved itself for this device, while it lasts.
    session: Option<SessionId>,
    /// The store answered `Stale`: load the device again once nothing of it is in flight.
    reload: bool,
    /// The registry replaced the record this was loaded from: its key may be out of date, so
    /// no Hello is challenged from it. Hellos wait, and the load is issued once it is dropped.
    reregistered: bool,
    /// When a session of the device last did something, or ended.
    last_active_ms: u64,
    /// Its pins.
    artifacts: ArtifactSet,
}

impl Device {
    fn from_record(rec: DeviceRecord, now_ms: u64, witnessed: bool) -> Self {
        Self {
            public_key: rec.public_key,
            hardware_id: rec.hardware_id,
            certified_hardware: certified_hardware(&rec.certificate),
            state: rec.state,
            epoch: rec.epoch,
            retired: rec.retired,
            classes: rec.classes.map(|c| ClassState::loaded(&c, witnessed)),
            quarantined_bytes: rec.quarantined_bytes,
            epochs: EpochLedger::from_issued(rec.epochs_issued_ms),
            damage: DamageLedger::default(),
            in_flight: BTreeMap::new(),
            session: None,
            reload: false,
            reregistered: false,
            last_active_ms: now_ms,
            artifacts: rec.artifacts,
        }
    }

    /// Whether the class may be given credit: one more whole frame still fits in what may be
    /// quarantined (spec 5.3).
    fn has_room(&self, class: Class, quota: u64) -> bool {
        self.quarantined_bytes[class.index()].saturating_add(MAX_FRAME_BYTES as u64) <= quota
    }
}

struct PendingAck {
    end_seq: u64,
    credit: u64,
}

/// What a session speaks and what its device runs, as its Hello and its reports say.
#[derive(Clone, Copy)]
struct Terms {
    /// The highest protocol version both sides speak.
    protocol: u32,
    /// Artifact versions, by `ArtifactKind::index`.
    versions: [u32; 4],
}

/// The control lane of a session. An update-only session has nothing else.
struct Lane {
    device: DeviceKey,
    /// What the Hello said the device runs, by `ArtifactKind::index`, and what it reported
    /// applied since.
    versions: [u32; 4],
    /// The set last sent in an `Offer`; empty before the first.
    offered: ArtifactSet,
    /// The Fetch whose chunk is being read: (kind, version, offset).
    fetching: Option<(ArtifactKind, u32, u64)>,
}

struct ActiveSession {
    lane: Lane,
    /// The protocol version the Welcome named.
    protocol: u32,
    /// Upload allowance outstanding per class, as the device counts it: a frame costs its
    /// `frame_charge`, so the balance can fall below zero by less than one frame. It equals the
    /// device's balance plus the Credits on their way to it.
    credit: [i64; 3],
    /// Credit due to the device and held back while its class has no room for another
    /// quarantined frame: the session's grant, and what frames of it cost.
    withheld: [u64; 3],
    /// A `Resync` is an answer to the Welcome and to nothing else.
    may_resync: bool,
    /// Acks owed, per class, in arrival order.
    pending: [VecDeque<PendingAck>; 3],
}

impl ActiveSession {
    /// Give the class `bytes` of credit; the message that says so.
    fn give(&mut self, sid: SessionId, class: Class, bytes: u64) -> Output {
        let balance = &mut self.credit[class.index()];
        *balance = balance.saturating_add(i64::try_from(bytes).unwrap_or(i64::MAX));
        let credit = Credit {
            class: class as u32,
            bytes,
        };
        Output::Send(sid, Envelope::of(Body::Credit(credit)))
    }
}

enum Phase {
    AwaitHello,
    Loading {
        device: DeviceKey,
        hello: Hello,
    },
    AwaitAuth {
        device: DeviceKey,
        nonce: [u8; 32],
        hello: Hello,
    },
    /// Proved; waiting for the device's commits in flight before the epoch is decided.
    Quiescing {
        device: DeviceKey,
        hello: Hello,
        protocol: u32,
    },
    /// Waiting for a fresh epoch to commit before the Welcome.
    AwaitEpoch {
        device: DeviceKey,
        commit: CommitId,
        may_resync: bool,
        /// For the Welcome and the Offer after it.
        terms: Terms,
    },
    Active(ActiveSession),
    /// Proved, and speaks no version still served: no epoch, no data, only the control lane.
    UpdateOnly(Lane),
}

impl Phase {
    fn waits(&self) -> bool {
        matches!(
            self,
            Phase::Loading { .. } | Phase::Quiescing { .. } | Phase::AwaitEpoch { .. }
        )
    }

    /// The control lane, in the two phases that have one.
    fn lane(&mut self) -> Option<&mut Lane> {
        match self {
            Phase::Active(active) => Some(&mut active.lane),
            Phase::UpdateOnly(lane) => Some(lane),
            _ => None,
        }
    }

    /// A `Resync` answers the Welcome and nothing else: the device has said something else.
    fn end_resync_window(&mut self) {
        if let Phase::Active(active) = self {
            active.may_resync = false;
        }
    }
}

enum Incoming {
    Message(Envelope),
    Frame(Verdict),
}

struct Session {
    phase: Phase,
    /// The device this session proved itself as.
    device: Option<DeviceKey>,
    held: VecDeque<Incoming>,
    /// The connection's channel binding, which the device's Auth must sign.
    binding: [u8; 32],
}

pub struct Core {
    config: Config,
    entropy: Box<dyn Entropy>,
    admission: Box<dyn Admission>,
    now_ms: u64,
    sessions: BTreeMap<SessionId, Session>,
    devices: BTreeMap<DeviceKey, Device>,
    /// Ids the store did not know, each with the time its entry expires.
    unknown: BTreeMap<DeviceKey, u64>,
    /// Sessions waiting on each device being loaded.
    loading: BTreeMap<DeviceKey, Vec<SessionId>>,
    /// State changes for devices being loaded, applied over the record when it arrives: the
    /// load may have read the store before the change reached it.
    loading_states: BTreeMap<DeviceKey, DeviceState>,
    /// Pin and configuration changes for devices being loaded, applied over the record as
    /// `loading_states` are.
    loading_artifacts: BTreeMap<DeviceKey, ArtifactSet>,
    /// Quarantined bytes still kept, for devices being loaded, applied over the record as
    /// `loading_states` are.
    loading_kept: BTreeMap<DeviceKey, [u64; 3]>,
    /// Devices registered again while a load was in flight: the record that load returns may
    /// predate the new key, so it is never cached; the waiters get a fresh load.
    loading_reregistered: BTreeSet<DeviceKey>,
    /// Devices with a `Load` asked for and not yet answered. A load is asked for whenever a
    /// device has a live waiter, no cached record and no load in flight.
    loads_in_flight: BTreeSet<DeviceKey>,
    in_flight: BTreeMap<CommitId, DeviceKey>,
    next_commit: CommitId,
    out: Vec<Output>,
    /// When the sweep for quiet devices last ran.
    last_sweep_ms: Option<u64>,
    /// Messages and reports from a later protocol that were skipped.
    skipped: u64,
}

impl Core {
    pub fn new(config: Config, entropy: Box<dyn Entropy>) -> Self {
        assert!(config.commit_ids.1 > 0, "a commit-id step of 0 reuses ids");
        let next_commit = config.commit_ids.0;
        Self {
            config,
            entropy,
            admission: Box::new(AdmitAll),
            now_ms: 0,
            sessions: BTreeMap::new(),
            devices: BTreeMap::new(),
            unknown: BTreeMap::new(),
            loading: BTreeMap::new(),
            loading_states: BTreeMap::new(),
            loading_artifacts: BTreeMap::new(),
            loading_kept: BTreeMap::new(),
            loading_reregistered: BTreeSet::new(),
            loads_in_flight: BTreeSet::new(),
            in_flight: BTreeMap::new(),
            next_commit,
            out: Vec::new(),
            last_sweep_ms: None,
            skipped: 0,
        }
    }

    /// Use `admission` to decide, after each valid Auth, whether the device may go on.
    pub fn with_admission(mut self, admission: Box<dyn Admission>) -> Self {
        self.admission = admission;
        self
    }

    /// How many messages and reports from a later protocol were skipped, over every session
    /// since the core was made (spec 5.2).
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The state the core holds for a device it has loaded; `None` for one it has not. The
    /// caller passes a registry change to `on_state_changed` only when it differs, so the
    /// core's own state change, announced back to it, does not end a session twice.
    pub fn cached_state(&self, device: &DeviceKey) -> Option<DeviceState> {
        self.devices.get(device).map(|dev| dev.state)
    }

    /// Forget everything a process holds in memory, as after a crash: sessions, devices,
    /// commits in flight. Configuration, entropy, the clock and the commit counter stay, so
    /// no commit id is used twice.
    pub fn restart(&mut self) {
        self.sessions.clear();
        self.devices.clear();
        self.unknown.clear();
        self.loading.clear();
        self.loading_states.clear();
        self.loading_artifacts.clear();
        self.loading_kept.clear();
        self.loading_reregistered.clear();
        self.loads_in_flight.clear();
        self.in_flight.clear();
        self.out.clear();
        self.last_sweep_ms = None;
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.out)
    }

    pub fn on_tick(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
        self.sweep();
    }

    /// A connection is up. `binding` is its RFC 9266 tls-exporter channel binding.
    pub fn on_connect(&mut self, sid: SessionId, binding: [u8; 32]) {
        self.sessions.insert(
            sid,
            Session {
                phase: Phase::AwaitHello,
                device: None,
                held: VecDeque::new(),
                binding,
            },
        );
    }

    pub fn on_disconnect(&mut self, sid: SessionId) {
        self.forget(sid);
    }

    /// The device `sid` proved itself as and its public key: what a shell needs to call
    /// `check_frame`. `None` until the session's Auth has passed.
    pub fn session_key(&self, sid: SessionId) -> Option<(DeviceKey, [u8; 32])> {
        let device = self.sessions.get(&sid)?.device?;
        let dev = self.devices.get(&device)?;
        Some((device, dev.public_key))
    }

    /// A message from the device. A `Frame` is checked here, inline; a shell checks frames off
    /// this thread and hands them in with `on_checked_frame`.
    pub fn on_message(&mut self, sid: SessionId, msg: Envelope) {
        self.incoming(sid, Incoming::Message(msg));
    }

    pub fn on_checked_frame(&mut self, sid: SessionId, verdict: Verdict) {
        self.incoming(sid, Incoming::Frame(verdict));
    }

    pub fn on_loaded(
        &mut self,
        device: DeviceKey,
        record: Result<Option<DeviceRecord>, StoreError>,
    ) {
        // An answer the core never asked for (one arriving after `restart`, say) is ignored.
        if !self.loads_in_flight.remove(&device) {
            return;
        }
        // Registered again while this load was under way: it may have read the old record, or
        // found no record before the registration, so neither is cached (the id is not
        // remembered as unknown). Live waiters get a fresh load (their state changes are kept);
        // with none, everything held for the load goes. A failed load closes its waiters as
        // any failed load does.
        let reregistered = self.loading_reregistered.remove(&device);
        let kept = self.loading_kept.remove(&device);
        if reregistered && record.is_ok() {
            if self.has_live_waiter(&device) {
                return self.ensure_load(device);
            }
            self.loading.remove(&device);
            self.loading_states.remove(&device);
            self.loading_artifacts.remove(&device);
            return;
        }
        let changed = self.loading_states.remove(&device);
        let artifacts = self.loading_artifacts.remove(&device);
        let unknown = matches!(record, Ok(None));
        if let Ok(Some(mut rec)) = record {
            if let Some(state) = changed {
                rec.state = state;
            }
            if let Some(artifacts) = artifacts {
                rec.artifacts = artifacts;
            }
            if let Some(kept) = kept {
                rec.quarantined_bytes = kept;
            }
            let (now_ms, witnessed) = (self.now_ms, self.config.backups_witnessed);
            self.devices
                .entry(device)
                .or_insert_with(|| Device::from_record(rec, now_ms, witnessed));
        }
        if unknown {
            self.remember_unknown(device);
        }
        // A device the store does not know is challenged like any other, and refused on its
        // Auth with no alert (ids cannot be probed). Only a failed load closes the waiters.
        let challenge_waiters = self.devices.contains_key(&device) || unknown;
        for sid in self.loading.remove(&device).unwrap_or_default() {
            let Some(session) = self.sessions.get_mut(&sid) else {
                continue;
            };
            if !matches!(&session.phase, Phase::Loading { device: d, .. } if *d == device) {
                continue;
            }
            let Phase::Loading { hello, .. } =
                std::mem::replace(&mut session.phase, Phase::AwaitHello)
            else {
                continue;
            };
            if challenge_waiters {
                self.challenge(sid, device, hello);
                self.resume(sid);
            } else {
                self.close(sid);
            }
        }
        // Every waiter may have gone while the load was under way: then nothing holds the record.
        self.evict_if_quiet(device);
    }

    pub fn on_committed(&mut self, result: CommitResult) {
        let Some(device) = self.in_flight.remove(&result.id) else {
            return;
        };
        let Some(dev) = self.devices.get_mut(&device) else {
            return;
        };
        let Some(flight) = dev.in_flight.remove(&result.id) else {
            return;
        };
        // Stale follows routinely after a Failed frame: frames pipelined behind it fail their
        // `from_next` check. It also means the store changed underneath (a restore, a second
        // instance). Either way the cached record may not hold.
        if result.outcome == Outcome::Stale {
            dev.reload = true;
        }
        dev.last_active_ms = self.now_ms;
        let session = dev.session;
        match (flight, result.outcome) {
            (
                InFlight::Frame {
                    class,
                    end_seq,
                    chain,
                    ..
                },
                Outcome::Committed { lsn },
            ) => {
                let st = &mut dev.classes[class.index()];
                // Answers come in commit order; an answer out of it never moves a mark back.
                if end_seq >= st.committed_next {
                    st.committed_next = end_seq;
                    st.chain = Some(chain);
                }
                if self.config.backups_witnessed {
                    st.queue_unbacked(end_seq, lsn, self.config.limits.unbacked_max);
                }
                self.flush_acks(device, class);
            }
            (
                InFlight::Frame {
                    class, kept_bytes, ..
                },
                _,
            ) => {
                let kept = &mut dev.quarantined_bytes[class.index()];
                *kept = kept.saturating_sub(kept_bytes);
                // The device's current session is closed, whatever its phase: also a newer one
                // only waiting (`Quiescing`) for this answer, which could have been Welcomed
                // from the committed marks. Closing it is safe (the device connects again)
                // and keeps one rule for every failed frame.
                if let Some(sid) = session {
                    self.close(sid);
                }
            }
            (
                InFlight::NewEpoch {
                    epoch,
                    issued_at_ms,
                },
                Outcome::Committed { .. },
            ) => {
                dev.epoch = Some(epoch);
                dev.retired = false;
                dev.classes = Default::default();
                // Only an epoch that took counts toward a fight.
                dev.epochs.issue(&self.config.limits, issued_at_ms);
                let reload = dev.reload;
                if let Some((sid, may_resync, terms)) =
                    self.awaiting_epoch(device, session, result.id)
                {
                    if reload {
                        // A request of the device was answered Stale: no Welcome from a record
                        // that may no longer hold.
                        self.close(sid);
                    } else {
                        self.activate(sid, device, may_resync, terms);
                        self.resume(sid);
                    }
                }
            }
            (InFlight::NewEpoch { .. }, _) => {
                if let Some((sid, ..)) = self.awaiting_epoch(device, session, result.id) {
                    self.close(sid);
                }
            }
            (InFlight::Retire { epoch }, Outcome::Committed { .. }) => {
                if dev.epoch == Some(epoch) {
                    dev.epoch = None;
                    dev.retired = true;
                }
            }
            (InFlight::SetState { from, to }, Outcome::Committed { .. }) => {
                if dev.state == from {
                    dev.state = to;
                }
            }
            // The store still holds what memory holds; a stale answer reloads the device.
            (InFlight::Retire { .. } | InFlight::SetState { .. }, _) => {}
        }
        self.quiesced(device);
        self.drop_if_stale(device);
        self.evict_if_quiet(device);
    }

    /// The archive holds everything up to `lsn`.
    pub fn on_archived(&mut self, lsn: Lsn) {
        let mut emptied = Vec::new();
        for (device, dev) in &mut self.devices {
            // A retired epoch takes no backup mark; its marks wait, unarchived, until the
            // next epoch replaces them.
            let Some(epoch) = dev.epoch else {
                continue;
            };
            let (mut moved, mut popped) = (false, false);
            for st in &mut dev.classes {
                while let Some(&(end_seq, at)) = st.unbacked.front() {
                    if at > lsn {
                        break;
                    }
                    st.unbacked.pop_front();
                    popped = true;
                    if end_seq > st.backed_up_next {
                        st.backed_up_next = end_seq;
                        moved = true;
                    }
                }
            }
            if moved {
                self.out.push(Output::RecordBackup {
                    device: *device,
                    epoch,
                    backed_up_next: dev.classes.each_ref().map(|st| st.backed_up_next),
                });
            }
            // Its last unarchived mark went: it may be quiet now.
            if popped && dev.classes.iter().all(|st| st.unbacked.is_empty()) {
                emptied.push(*device);
            }
        }
        // Every active session hears every class, as from the reference server.
        let active: Vec<(SessionId, DeviceKey)> = self
            .sessions
            .iter()
            .filter_map(|(sid, s)| match &s.phase {
                Phase::Active(a) => Some((*sid, a.lane.device)),
                _ => None,
            })
            .collect();
        for (sid, device) in active {
            let Some(dev) = self.devices.get(&device) else {
                continue;
            };
            for class in Class::ALL {
                let st = &dev.classes[class.index()];
                let ack = Ack {
                    class: class as u32,
                    committed_next: st.committed_next,
                    backed_up_next: st.backed_up_next,
                    check: Vec::new(),
                }
                .with_check();
                self.out
                    .push(Output::Send(sid, Envelope::of(Body::Ack(ack))));
            }
        }
        for device in emptied {
            self.evict_if_quiet(device);
        }
    }

    /// The registry changed a device's state. Its session ends: the device learns its state
    /// and allowance from the next Welcome.
    pub fn on_state_changed(&mut self, device: &DeviceKey, state: DeviceState) {
        let Some(dev) = self.devices.get_mut(device) else {
            if self.loads_in_flight.contains(device) {
                self.loading_states.insert(*device, state);
            }
            return;
        };
        dev.state = state;
        if let Some(sid) = dev.session.take() {
            // The idle clock starts at the session's end, as after a disconnect.
            dev.last_active_ms = self.now_ms;
            self.evict(sid);
        }
        self.drop_if_stale(*device);
        // Its session was the last thing holding the record.
        self.evict_if_quiet(*device);
    }

    /// The registry replaced the device's record: its key, its epochs, perhaps its state. End
    /// its session and forget the cached record (or reload it once nothing of it is in
    /// flight, as after `Stale`), so the next Hello loads the new one. A load already under
    /// way may have read the old record: it is reloaded too.
    pub fn on_reregistered(&mut self, device: &DeviceKey) {
        self.unknown.remove(device);
        let Some(dev) = self.devices.get_mut(device) else {
            if self.loads_in_flight.contains(device) {
                self.loading_reregistered.insert(*device);
            }
            return;
        };
        dev.reload = true;
        dev.reregistered = true;
        if let Some(sid) = dev.session.take() {
            self.evict(sid);
        }
        self.drop_if_stale(*device);
    }

    /// The store read the chunk a session's Fetch asked for (`Output::ReadChunk`). An answer
    /// for a session that is gone, or no longer waits for one, is dropped.
    pub fn on_chunk_read(&mut self, sid: SessionId, result: Result<Vec<u8>, StoreError>) {
        let asked = self
            .sessions
            .get_mut(&sid)
            .and_then(|session| session.phase.lane()?.fetching.take());
        let Some((kind, version, offset)) = asked else {
            return;
        };
        match result {
            Ok(bytes) => {
                let chunk = Chunk {
                    kind: kind as u32,
                    version,
                    offset,
                    bytes,
                };
                self.out
                    .push(Output::Send(sid, Envelope::of(Body::Chunk(chunk))));
            }
            Err(_) => self.close(sid),
        }
    }

    /// The fleet default of `kind` for `hardware_id` changed (`None`: it has none now). Every
    /// session with a control lane whose offer this changes is offered again.
    pub fn on_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        published: Option<Published>,
    ) {
        let key = (kind, hardware_id.to_string());
        match published {
            Some(p) => self.config.fleet.insert(key, p),
            None => self.config.fleet.remove(&key),
        };
        let sids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in sids {
            self.reoffer(sid);
        }
    }

    /// The device's pins changed: `artifacts` is the whole set as the store
    /// now holds it. A device being loaded takes it over the record the load returns (the
    /// load may have read the store before the change); one not cached reads it at its load.
    pub fn on_device_artifacts(&mut self, device: &DeviceKey, artifacts: ArtifactSet) {
        let Some(dev) = self.devices.get_mut(device) else {
            if self.loads_in_flight.contains(device) {
                self.loading_artifacts.insert(*device, artifacts);
            }
            return;
        };
        dev.artifacts = artifacts;
        if let Some(sid) = dev.session {
            self.reoffer(sid);
        }
    }

    /// Send the session, if its control lane is open, what it is now offered, if that is not
    /// what it was last sent; an empty Offer included, which tells the device to stop.
    fn reoffer(&mut self, sid: SessionId) {
        let Some(lane) = self
            .sessions
            .get_mut(&sid)
            .and_then(|session| session.phase.lane())
        else {
            return;
        };
        let Some(dev) = self.devices.get(&lane.device) else {
            return;
        };
        let now = wanted(
            &dev.artifacts,
            &self.config.fleet,
            &dev.hardware_id,
            &lane.versions,
        );
        if now == lane.offered {
            return;
        }
        // A chunk being read still answers the Fetch that asked for it.
        self.out.push(Output::Send(sid, offer(&now)));
        lane.offered = now;
    }

    /// Quarantined frames of the device were released: `kept` bytes per class are what the store
    /// still keeps. Every class that has room again is sent, in class order, the credit its
    /// session was not given. A device being loaded takes `kept` over the record the load
    /// returns; one not cached reads it at its load.
    ///
    /// The shell keeps the order. When it reads `kept`, the core has been told the outcome of
    /// every commit the store has counted, and no other outcome reaches the core before this
    /// call. Frames still in flight in the core are added to `kept` here: one the store counts
    /// already would count twice, and its class would wait for credit it has room for until the
    /// next release or load. One committed and answered after the read would not count at all.
    /// A shell that commits and reads in turn, as `SyncGateway` does, keeps this order anyway;
    /// one whose commits run on their own has to hold the device's back meanwhile.
    pub fn on_quarantine_released(&mut self, device: &DeviceKey, kept: [u64; 3]) {
        let Some(dev) = self.devices.get_mut(device) else {
            if self.loads_in_flight.contains(device) {
                self.loading_kept.insert(*device, kept);
            }
            return;
        };
        // The store does not know of a frame whose commit it has not answered.
        dev.quarantined_bytes = kept;
        for flight in dev.in_flight.values() {
            if let InFlight::Frame {
                class, kept_bytes, ..
            } = flight
            {
                let bytes = &mut dev.quarantined_bytes[class.index()];
                *bytes = bytes.saturating_add(*kept_bytes);
            }
        }
        let quota = self.config.limits.quarantine_quota;
        let Some(sid) = dev.session else {
            return;
        };
        let Some(Session {
            phase: Phase::Active(active),
            ..
        }) = self.sessions.get_mut(&sid)
        else {
            return;
        };
        for class in Class::ALL {
            if active.withheld[class.index()] > 0 && dev.has_room(class, quota) {
                let bytes = std::mem::take(&mut active.withheld[class.index()]);
                self.out.push(active.give(sid, class, bytes));
            }
        }
    }

    fn incoming(&mut self, sid: SessionId, incoming: Incoming) {
        let Some(session) = self.sessions.get_mut(&sid) else {
            self.out.push(Output::Close(sid));
            return;
        };
        if !session.phase.waits() {
            self.dispatch(sid, incoming);
        } else if session.held.len() < MAX_HELD {
            session.held.push_back(incoming);
        } else {
            self.close(sid);
        }
    }

    /// Handle what a session held while it waited, until it waits again.
    fn resume(&mut self, sid: SessionId) {
        loop {
            let Some(session) = self.sessions.get_mut(&sid) else {
                return;
            };
            if session.phase.waits() {
                return;
            }
            let Some(next) = session.held.pop_front() else {
                return;
            };
            self.dispatch(sid, next);
        }
    }

    fn dispatch(&mut self, sid: SessionId, incoming: Incoming) {
        let Some(session) = self.sessions.get_mut(&sid) else {
            return;
        };
        let phase = std::mem::replace(&mut session.phase, Phase::AwaitHello);
        // The phase is gone from the session by the time its answer closes it, so `forget`
        // cannot see that it was challenged: a closed or refused Auth is evicted here.
        let challenged = match &phase {
            Phase::AwaitAuth { device, .. } => Some(*device),
            _ => None,
        };
        match (phase, incoming) {
            (Phase::Active(active), Incoming::Frame(verdict)) => {
                self.on_frame(sid, active, verdict)
            }
            (
                Phase::Active(active),
                Incoming::Message(Envelope {
                    body: Some(Body::Frame(frame)),
                }),
            ) => match self.devices.get(&active.lane.device) {
                Some(dev) => {
                    let verdict = check_frame(frame, &active.lane.device, &dev.public_key);
                    self.on_frame(sid, active, verdict)
                }
                None => self.close(sid),
            },
            (phase, Incoming::Message(msg)) => self.on_body(sid, phase, msg.body),
            (_, Incoming::Frame(_)) => self.close(sid),
        }
        if let Some(device) = challenged {
            self.evict_if_quiet(device);
        }
    }

    fn on_body(&mut self, sid: SessionId, mut phase: Phase, body: Option<Body>) {
        let Some(body) = body else {
            // A message only a later protocol has: skipped once the session is open. Before
            // that, only the message expected goes on.
            if phase.lane().is_some() {
                return self.skip(sid, phase);
            }
            return self.close(sid);
        };
        match (phase, body) {
            (Phase::AwaitHello, Body::Hello(hello)) => self.on_hello(sid, hello),
            (
                Phase::AwaitAuth {
                    device,
                    nonce,
                    hello,
                },
                Body::Auth(auth),
            ) => self.on_auth(sid, device, nonce, hello, &auth.signature),
            (Phase::Active(active), Body::Resync(_)) if active.may_resync => {
                self.on_resync(sid, active)
            }
            (phase @ (Phase::Active(_) | Phase::UpdateOnly(_)), Body::Fetch(fetch)) => {
                self.on_fetch(sid, phase, fetch)
            }
            (phase @ (Phase::Active(_) | Phase::UpdateOnly(_)), Body::Report(report)) => {
                self.on_report(sid, phase, report)
            }
            _ => self.close(sid),
        }
    }

    /// Count what only a later protocol knows, and go on as if it had not come.
    fn skip(&mut self, sid: SessionId, phase: Phase) {
        self.skipped += 1;
        self.set_phase(sid, phase);
    }

    fn on_hello(&mut self, sid: SessionId, hello: Hello) {
        let Ok(device) = DeviceKey::try_from(hello.device_id.as_slice()) else {
            return self.close(sid);
        };
        // Nothing is kept for a peer that has not proved who it is beyond one bounded Hello.
        if hello.cursors.len() > MAX_CURSORS
            || hello.protocol_versions.len() > MAX_VERSIONS
            || !(1..=MAX_HARDWARE_ID).contains(&hello.hardware_id.len())
        {
            return self.close(sid);
        }
        let stale_key = match self.devices.get(&device) {
            Some(dev) => dev.reregistered,
            None => false,
        };
        if self.devices.contains_key(&device) && !stale_key {
            return self.challenge(sid, device, hello);
        }
        if !self.devices.contains_key(&device) && self.is_known_unknown(&device) {
            // Unknown a moment ago: challenged at once, refused at its Auth, no load.
            return self.challenge(sid, device, hello);
        }
        self.set_phase(sid, Phase::Loading { device, hello });
        self.loading.entry(device).or_default().push(sid);
        // A record that was replaced in the registry is dropped once its commits land, and
        // that issues the load (`drop_if_stale`); there is no record to wait for otherwise.
        if !stale_key {
            self.ensure_load(device);
        }
    }

    fn remember_unknown(&mut self, device: DeviceKey) {
        if self.config.unknown_max == 0 {
            return;
        }
        if !self.unknown.contains_key(&device) && self.unknown.len() >= self.config.unknown_max {
            let first = self
                .unknown
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(d, _)| *d);
            if let Some(first) = first {
                self.unknown.remove(&first);
            }
        }
        self.unknown.insert(
            device,
            self.now_ms.saturating_add(self.config.unknown_ttl_ms),
        );
    }

    /// The registry registered `device`: it is no longer unknown.
    pub fn forget_unknown(&mut self, device: &DeviceKey) {
        self.unknown.remove(device);
    }

    #[doc(hidden)]
    pub fn is_known_unknown(&self, device: &DeviceKey) -> bool {
        self.unknown.get(device).is_some_and(|at| *at > self.now_ms)
    }

    /// Ask for the device's record if someone waits for it and nothing is on its way.
    fn ensure_load(&mut self, device: DeviceKey) {
        if self.devices.contains_key(&device)
            || self.loads_in_flight.contains(&device)
            || !self.has_live_waiter(&device)
        {
            return;
        }
        self.loads_in_flight.insert(device);
        let epochs_since_ms = self
            .now_ms
            .saturating_sub(self.config.limits.epoch_window_ms);
        self.out.push(Output::Load {
            device,
            epochs_since_ms,
        });
    }

    fn has_live_waiter(&self, device: &DeviceKey) -> bool {
        self.loading.get(device).is_some_and(|sids| {
            sids.iter().any(|sid| {
                self.sessions.get(sid).is_some_and(
                    |s| matches!(&s.phase, Phase::Loading { device: d, .. } if d == device),
                )
            })
        })
    }

    fn challenge(&mut self, sid: SessionId, device: DeviceKey, hello: Hello) {
        let mut nonce = [0u8; 32];
        self.entropy.fill(&mut nonce);
        if let Some(dev) = self.devices.get_mut(&device) {
            dev.last_active_ms = self.now_ms;
        }
        self.set_phase(
            sid,
            Phase::AwaitAuth {
                device,
                nonce,
                hello,
            },
        );
        // A session with no binding cannot pass its Auth (`on_auth` closes it), so the proof
        // signed here over zeros proves nothing to anyone.
        let binding = self
            .sessions
            .get(&sid)
            .map(|s| s.binding)
            .unwrap_or_default();
        let sig =
            self.config
                .identity
                .sign_challenge(&binding, &nonce, &device, &self.config.hostname);
        let challenge = Challenge {
            nonce: nonce.to_vec(),
            identity_cert: self.config.identity.cert().to_vec(),
            identity_sig: sig.to_vec(),
        };
        self.out
            .push(Output::Send(sid, Envelope::of(Body::Challenge(challenge))));
    }

    fn on_auth(
        &mut self,
        sid: SessionId,
        device: DeviceKey,
        nonce: [u8; 32],
        hello: Hello,
        signature: &[u8],
    ) {
        let Some(dev) = self.devices.get(&device) else {
            // No such device: refused as a bad signature is, with nothing to alert about.
            return self.close(sid);
        };
        if dev.reregistered {
            // Challenged from a record the registry has since replaced: not the device's fault.
            return self.close(sid);
        }
        let Some(binding) = self.sessions.get(&sid).map(|s| s.binding) else {
            return self.close(sid);
        };
        let message = auth_message(&nonce, &device, &self.config.hostname, &binding);
        if !verify(&dev.public_key, &message, signature) {
            self.out.push(Output::Alert(Alert::BadSignature(device)));
            return self.close(sid);
        }
        // Only a device that proved itself is told apart from an unknown one.
        if dev.state == DeviceState::Revoked {
            self.out.push(Output::Alert(Alert::RevokedDevice(device)));
            return self.close(sid);
        }
        if dev.certified_hardware.as_ref() != Some(&hello.hardware_id) {
            self.out.push(Output::Alert(Alert::WrongHardware(device)));
            return self.close(sid);
        }
        if !self.admission.admit(&device, self.now_ms) {
            self.forget(sid);
            self.out.push(Output::Refuse(sid));
            return;
        }
        if let Some(session) = self.sessions.get_mut(&sid) {
            session.device = Some(device);
        }
        let now_ms = self.now_ms;
        let previous = self.devices.get_mut(&device).and_then(|d| {
            d.last_active_ms = now_ms;
            d.session.replace(sid)
        });
        if let Some(old) = previous
            && old != sid
        {
            self.evict(old);
        }
        let Some(dev) = self.devices.get(&device) else {
            return self.close(sid);
        };
        let protocol = self.shared_version(&hello);
        match protocol {
            Some(protocol) if !dev.in_flight.is_empty() => self.set_phase(
                sid,
                Phase::Quiescing {
                    device,
                    hello,
                    protocol,
                },
            ),
            // The cached record no longer holds: close, which drops it once nothing of it is
            // in flight, and the next Hello loads it again.
            _ if dev.reload => self.close(sid),
            Some(protocol) => self.open(sid, device, hello, protocol),
            // It settles no epoch and takes no data, so it waits for no commit.
            None => self.update_only(sid, device, &hello),
        }
    }

    /// The highest protocol version the device and this server both speak, unless it is one
    /// the server no longer gives a full session.
    fn shared_version(&self, hello: &Hello) -> Option<u32> {
        let ours = &self.config.protocol_versions;
        ours.iter()
            .copied()
            .filter(|v| hello.protocol_versions.contains(v))
            .max()
            .filter(|v| *v >= self.config.min_full_version)
    }

    /// Tell the device which versions are served, and offer it what it does not run yet; an
    /// empty Offer included, which says there is nothing to update to.
    fn update_only(&mut self, sid: SessionId, device: DeviceKey, hello: &Hello) {
        let Some(dev) = self.devices.get(&device) else {
            return self.close(sid);
        };
        let versions = hello_versions(hello);
        let offered = wanted(
            &dev.artifacts,
            &self.config.fleet,
            &dev.hardware_id,
            &versions,
        );
        let required = UpdateRequired {
            protocol_versions: self.config.protocol_versions.clone(),
        };
        self.out.push(Output::Send(
            sid,
            Envelope::of(Body::UpdateRequired(required)),
        ));
        self.out.push(Output::Send(sid, offer(&offered)));
        let lane = Lane {
            device,
            versions,
            offered,
            fetching: None,
        };
        self.set_phase(sid, Phase::UpdateOnly(lane));
    }

    /// Decide the session's epoch, as the reference server does after a valid signature.
    fn open(&mut self, sid: SessionId, device: DeviceKey, hello: Hello, protocol: u32) {
        // Drawn whether it is needed or not, as the reference server draws it.
        let mut epoch = [0u8; 16];
        self.entropy.fill(&mut epoch);
        let hello_epoch = <[u8; 16]>::try_from(hello.epoch.as_slice()).ok();
        let Some(dev) = self.devices.get(&device) else {
            return self.close(sid);
        };
        let reason = if dev.epoch.is_none() || hello_epoch != dev.epoch {
            if dev.epoch.is_some() && hello_epoch.is_some() {
                self.out.push(Output::Alert(Alert::StaleEpoch(device)));
            }
            Some(match (dev.epoch, dev.retired) {
                (Some(_), _) => EpochReason::Stale,
                (None, true) => EpochReason::Conflict,
                (None, false) => EpochReason::First,
            })
        } else {
            let behind = hello.cursors.iter().any(|cursor| {
                Class::from_u32(cursor.class).is_some_and(|class| {
                    cursor.next_seq < dev.classes[class.index()].committed_next
                })
            });
            if behind {
                self.out.push(Output::Alert(Alert::CursorBelowMark(device)));
                Some(EpochReason::BelowMark)
            } else {
                None
            }
        };
        let terms = Terms {
            protocol,
            versions: hello_versions(&hello),
        };
        match reason {
            Some(reason) => self.fresh_epoch(sid, device, reason, true, epoch, terms),
            None => self.activate(sid, device, true, terms),
        }
    }

    /// Commit a fresh epoch; the Welcome follows its commit.
    fn fresh_epoch(
        &mut self,
        sid: SessionId,
        device: DeviceKey,
        reason: EpochReason,
        may_resync: bool,
        epoch: Epoch,
        terms: Terms,
    ) {
        let now_ms = self.now_ms;
        let Some(dev) = self.devices.get_mut(&device) else {
            return self.close(sid);
        };
        // Would this epoch, once it takes, be one too many? It is counted when it commits.
        let fight = dev.state == DeviceState::Active
            && dev.epochs.clone().issue(&self.config.limits, now_ms);
        let replaces = dev.epoch;
        if fight {
            self.out.push(Output::Alert(Alert::EpochFight(device)));
            // Answered before the epoch's own commit, so the Welcome carries `Hold`.
            self.commit(
                device,
                CommitKind::SetState {
                    from: DeviceState::Active,
                    state: DeviceState::Hold,
                },
                InFlight::SetState {
                    from: DeviceState::Active,
                    to: DeviceState::Hold,
                },
            );
        }
        let commit = self.commit(
            device,
            CommitKind::NewEpoch {
                replaces,
                epoch,
                reason,
                issued_at_ms: now_ms,
            },
            InFlight::NewEpoch {
                epoch,
                issued_at_ms: now_ms,
            },
        );
        self.set_phase(
            sid,
            Phase::AwaitEpoch {
                device,
                commit,
                may_resync,
                terms,
            },
        );
    }

    /// Send the Welcome for the device's current epoch and marks, then its credit, then what
    /// it is offered, if anything.
    fn activate(&mut self, sid: SessionId, device: DeviceKey, may_resync: bool, terms: Terms) {
        let (grant, quota) = (self.config.grant, self.config.limits.quarantine_quota);
        let Some(dev) = self.devices.get_mut(&device) else {
            return self.close(sid);
        };
        // Nothing is in flight here, so what was accepted is what committed.
        for st in &mut dev.classes {
            st.rewind();
        }
        let state = dev.state;
        let marks = dev
            .classes
            .iter()
            .zip(Class::ALL)
            .map(|(st, class)| Mark {
                class: class as u32,
                committed_next: st.committed_next,
                backed_up_next: st.backed_up_next,
                chain: st.chain.map(|c| c.to_vec()).unwrap_or_default(),
            })
            .collect();
        let welcome = Welcome {
            protocol_version: terms.protocol,
            state: state as i32,
            server_time_ms: self.now_ms,
            epoch: dev.epoch.unwrap_or_default().to_vec(),
            marks,
            check: Vec::new(),
            protocol_versions: self.config.protocol_versions.clone(),
        }
        .with_check();
        self.out
            .push(Output::Send(sid, Envelope::of(Body::Welcome(welcome))));
        let mut active = ActiveSession {
            lane: Lane {
                device,
                versions: terms.versions,
                offered: ArtifactSet::new(),
                fetching: None,
            },
            protocol: terms.protocol,
            credit: [0; 3],
            withheld: [0; 3],
            may_resync,
            pending: Default::default(),
        };
        if takes_data(state) {
            for class in Class::ALL {
                let bytes = grant[class.index()];
                if dev.has_room(class, quota) {
                    self.out.push(active.give(sid, class, bytes));
                } else {
                    active.withheld[class.index()] = bytes;
                }
            }
        }
        // The first Offer only if there is something in it.
        active.lane.offered = wanted(
            &dev.artifacts,
            &self.config.fleet,
            &dev.hardware_id,
            &terms.versions,
        );
        if !active.lane.offered.is_empty() {
            self.out
                .push(Output::Send(sid, offer(&active.lane.offered)));
        }
        self.set_phase(sid, Phase::Active(active));
    }

    fn on_resync(&mut self, sid: SessionId, active: ActiveSession) {
        // The device says our marks are not its history. Believe it: start over.
        let device = active.lane.device;
        self.out.push(Output::Alert(Alert::Diverged(device)));
        let mut epoch = [0u8; 16];
        self.entropy.fill(&mut epoch);
        let terms = Terms {
            protocol: active.protocol,
            versions: active.lane.versions,
        };
        self.fresh_epoch(sid, device, EpochReason::Resync, false, epoch, terms);
    }

    /// One chunk at a time, of what the session was last offered.
    fn on_fetch(&mut self, sid: SessionId, mut phase: Phase, fetch: Fetch) {
        phase.end_resync_window();
        let Some(lane) = phase.lane() else {
            return self.close(sid);
        };
        if lane.fetching.is_some() {
            return self.close(sid);
        }
        let offered = ArtifactKind::from_u32(fetch.kind)
            .and_then(|kind| lane.offered.get(&kind).map(|p| (kind, &p.manifest)))
            .filter(|(_, m)| m.version == fetch.version);
        let Some((kind, m)) = offered else {
            // Not offered, or no longer: an empty chunk says so.
            let chunk = Chunk {
                kind: fetch.kind,
                version: fetch.version,
                offset: fetch.offset,
                bytes: Vec::new(),
            };
            self.out
                .push(Output::Send(sid, Envelope::of(Body::Chunk(chunk))));
            return self.set_phase(sid, phase);
        };
        if fetch.offset >= m.size {
            return self.close(sid);
        }
        let sha256 = m.sha256;
        let len = (m.size - fetch.offset).min(MAX_CHUNK as u64) as u32;
        lane.fetching = Some((kind, fetch.version, fetch.offset));
        self.out.push(Output::ReadChunk {
            sid,
            device: lane.device,
            sha256,
            offset: fetch.offset,
            len,
        });
        self.set_phase(sid, phase);
    }

    /// Kept, advisory; a refusal or failure is alerted.
    fn on_report(&mut self, sid: SessionId, mut phase: Phase, report: Report) {
        let (Some(kind), Some(outcome)) = (
            ArtifactKind::from_u32(report.kind),
            artifact::Outcome::from_u32(report.outcome),
        ) else {
            // Of a kind or an outcome only a later protocol has.
            return self.skip(sid, phase);
        };
        phase.end_resync_window();
        let Some(lane) = phase.lane() else {
            return self.close(sid);
        };
        let device = lane.device;
        // What the device says it applied it runs: later Offers this session are filtered by
        // it, so a pin cleared back to an older fleet default offers nothing older. It sends no
        // Offer of its own; the next re-offer uses it.
        if outcome == artifact::Outcome::Applied {
            let v = &mut lane.versions[kind.index()];
            *v = (*v).max(report.version);
        }
        self.out.push(Output::RecordReport(ArtifactReport {
            device,
            kind,
            version: report.version,
            outcome,
            reason: report.reason,
            at_ms: self.now_ms,
        }));
        if matches!(
            outcome,
            artifact::Outcome::Refused | artifact::Outcome::Failed
        ) {
            self.out.push(Output::Alert(Alert::Artifact {
                device,
                kind,
                version: report.version,
                outcome,
                reason: report.reason,
            }));
        }
        self.set_phase(sid, phase);
    }

    fn on_frame(&mut self, sid: SessionId, mut active: ActiveSession, verdict: Verdict) {
        let device = active.lane.device;
        active.may_resync = false;
        let (outer, opened, frame) = match verdict {
            Verdict::Malformed => return self.close(sid),
            Verdict::Damaged { class, first_seq } => {
                return self.damaged(sid, device, class, first_seq);
            }
            Verdict::Intact {
                outer,
                opened,
                frame,
            } => (outer, opened, frame),
        };
        let (class, i) = (outer.class, outer.class.index());
        let now_ms = self.now_ms;
        let Some(dev) = self.devices.get_mut(&device) else {
            return self.close(sid);
        };
        dev.last_active_ms = now_ms;
        // A frame is never dropped without an answer: the device has already moved its
        // cursor past it. One the protocol does not allow closes the session.
        let outstanding = active.credit[i];
        if outstanding <= 0 || !takes_data(dev.state) {
            return self.close(sid);
        }
        let Some(epoch) = dev.epoch else {
            return self.close(sid);
        };
        let st = &mut dev.classes[i];
        let from_next = st.accepted_next;
        let place = place(from_next, st.accepted_chain.as_ref(), &outer);
        // A new frame that opened, under the epoch it is sent in, has to go on from the chain at
        // the mark. One that starts above it says it jumped: there is nothing to chain from.
        let opened = opened.and_then(|header| {
            if header.epoch == epoch {
                Ok(header)
            } else {
                Err(QuarantineReason::WrongEpoch)
            }
        });
        let breaks = outer.first_seq == from_next
            && opened.as_ref().is_ok_and(|header| {
                st.accepted_chain
                    .is_some_and(|chain| chain != header.chain_before)
            });
        match place {
            Place::OutOfOrder => {
                self.out.push(Output::Alert(Alert::OutOfOrder(
                    device,
                    class,
                    outer.first_seq,
                )));
                return self.close(sid);
            }
            Place::New if !breaks => {}
            Place::Resend => {}
            Place::Conflict | Place::New => {
                // Memory gives the epoch up when the retirement commits; until then the next
                // session of the device waits for it (`Quiescing`).
                self.out.push(Output::Alert(Alert::HashConflict(
                    device,
                    class,
                    outer.first_seq,
                )));
                self.commit(
                    device,
                    CommitKind::RetireEpoch { epoch },
                    InFlight::Retire { epoch },
                );
                return self.close(sid);
            }
        }
        // All of the charge is handed back when the frame commits, so the allowance never grows,
        // and never shrinks but by what a full quarantine withholds.
        let charge = frame_charge(frame.len());
        active.credit[i] = outstanding.saturating_sub(i64::try_from(charge).unwrap_or(i64::MAX));
        dev.damage.clear(class, outer.first_seq);
        if place == Place::New {
            st.accepted_next = outer.end_seq;
            st.accepted_chain = Some(outer.chain_after);
            let (status, boot_ids, kept_bytes) = match opened {
                Ok(header) => (FrameStatus::Stored, header.boot_ids, 0),
                Err(reason) => {
                    self.out.push(Output::Alert(Alert::Quarantined(
                        device,
                        class,
                        outer.first_seq,
                        reason,
                    )));
                    (
                        FrameStatus::Quarantined(reason),
                        Vec::new(),
                        frame.len() as u64,
                    )
                }
            };
            dev.quarantined_bytes[i] = dev.quarantined_bytes[i].saturating_add(kept_bytes);
            let row = FrameRow {
                class,
                first_seq: outer.first_seq,
                end_seq: outer.end_seq,
                cursor_seq: outer.cursor_seq,
                chain_after: outer.chain_after,
                boot_ids,
                status,
                frame,
                received_at_ms: now_ms,
            };
            let flight = InFlight::Frame {
                class,
                end_seq: outer.end_seq,
                chain: outer.chain_after,
                kept_bytes,
            };
            self.commit(
                device,
                CommitKind::Frame {
                    epoch,
                    from_next,
                    row,
                },
                flight,
            );
        }
        active.pending[i].push_back(PendingAck {
            end_seq: outer.end_seq,
            credit: charge,
        });
        self.set_phase(sid, Phase::Active(active));
        self.flush_acks(device, class);
    }

    /// The device still holds what it sealed: close, and count the damage.
    fn damaged(&mut self, sid: SessionId, device: DeviceKey, class: Class, first_seq: u64) {
        self.out
            .push(Output::Alert(Alert::Damaged(device, class, first_seq)));
        let now_ms = self.now_ms;
        if let Some(dev) = self.devices.get_mut(&device) {
            let verdict = dev.damage.record(&self.config.limits, class, first_seq);
            if verdict.alert {
                self.out.push(Output::Alert(Alert::RepeatedDamage(
                    device, class, first_seq,
                )));
            }
            if let Some(wait_ms) = verdict.wait_ms {
                self.out.push(Output::Backoff {
                    device,
                    until_ms: now_ms.saturating_add(wait_ms),
                });
            }
        }
        self.close(sid);
    }

    /// Send the Acks owed to the device's session whose range has committed, in order, each with
    /// its frame's credit, which is withheld while the class has no room for another
    /// quarantined frame.
    fn flush_acks(&mut self, device: DeviceKey, class: Class) {
        let i = class.index();
        let Some(dev) = self.devices.get(&device) else {
            return;
        };
        let Some(sid) = dev.session else {
            return;
        };
        let st = &dev.classes[i];
        let room = dev.has_room(class, self.config.limits.quarantine_quota);
        let Some(Session {
            phase: Phase::Active(active),
            ..
        }) = self.sessions.get_mut(&sid)
        else {
            return;
        };
        while let Some(front) = active.pending[i].front() {
            if front.end_seq > st.committed_next {
                break;
            }
            let bytes = front.credit;
            active.pending[i].pop_front();
            let ack = Ack {
                class: class as u32,
                committed_next: st.committed_next,
                backed_up_next: st.backed_up_next,
                check: Vec::new(),
            }
            .with_check();
            self.out
                .push(Output::Send(sid, Envelope::of(Body::Ack(ack))));
            if room {
                self.out.push(active.give(sid, class, bytes));
            } else {
                active.withheld[i] = active.withheld[i].saturating_add(bytes);
            }
        }
    }

    /// The device has nothing in flight: a session that proved itself meanwhile goes on.
    fn quiesced(&mut self, device: DeviceKey) {
        let Some(dev) = self.devices.get(&device) else {
            return;
        };
        let (Some(sid), true) = (dev.session, dev.in_flight.is_empty()) else {
            return;
        };
        let reload = dev.reload;
        let Some(session) = self.sessions.get_mut(&sid) else {
            return;
        };
        if !matches!(&session.phase, Phase::Quiescing { device: d, .. } if *d == device) {
            return;
        }
        let Phase::Quiescing {
            hello, protocol, ..
        } = std::mem::replace(&mut session.phase, Phase::AwaitHello)
        else {
            return;
        };
        if reload {
            return self.close(sid);
        }
        self.open(sid, device, hello, protocol);
        self.resume(sid);
    }

    fn drop_if_stale(&mut self, device: DeviceKey) {
        if self
            .devices
            .get(&device)
            .is_some_and(|d| d.reload && d.in_flight.is_empty() && d.session.is_none())
        {
            let replaced = self.devices.remove(&device).is_some_and(|d| d.reregistered);
            if replaced {
                self.ensure_load(device);
            }
        }
    }

    fn awaiting_epoch(
        &self,
        device: DeviceKey,
        session: Option<SessionId>,
        commit: CommitId,
    ) -> Option<(SessionId, bool, Terms)> {
        let sid = session?;
        match &self.sessions.get(&sid)?.phase {
            Phase::AwaitEpoch {
                device: d,
                commit: c,
                may_resync,
                terms,
            } if *d == device && *c == commit => Some((sid, *may_resync, *terms)),
            _ => None,
        }
    }

    fn commit(&mut self, device: DeviceKey, kind: CommitKind, flight: InFlight) -> CommitId {
        let id = self.next_commit;
        self.next_commit += self.config.commit_ids.1;
        if let Some(dev) = self.devices.get_mut(&device) {
            dev.in_flight.insert(id, flight);
        }
        self.in_flight.insert(id, device);
        self.out
            .push(Output::Commit(CommitRequest { id, device, kind }));
        id
    }

    fn set_phase(&mut self, sid: SessionId, phase: Phase) {
        if let Some(session) = self.sessions.get_mut(&sid) {
            session.phase = phase;
        }
    }

    fn evict(&mut self, sid: SessionId) {
        if self.sessions.remove(&sid).is_some() {
            self.out.push(Output::Evict(sid));
        }
    }

    /// A session no longer waits for the device's record. An emptied list goes, and what was
    /// held for a load that is not in flight goes with it.
    fn stop_waiting(&mut self, sid: SessionId, device: DeviceKey) {
        let Some(waiters) = self.loading.get_mut(&device) else {
            return;
        };
        waiters.retain(|w| *w != sid);
        if waiters.is_empty() {
            self.loading.remove(&device);
            if !self.loads_in_flight.contains(&device) {
                self.loading_states.remove(&device);
                self.loading_artifacts.remove(&device);
                self.loading_kept.remove(&device);
                self.loading_reregistered.remove(&device);
            }
        }
    }

    /// For tests: what the core holds for loads is consistent. Every device with waiters has
    /// a live one, and either a load on its way or a record that commits in flight keep.
    #[doc(hidden)]
    pub fn assert_load_invariants(&self) {
        for device in self.loading.keys() {
            assert!(
                self.has_live_waiter(device),
                "waiters of {device:?} are all gone"
            );
            let held = self
                .devices
                .get(device)
                .is_some_and(|d| !d.in_flight.is_empty());
            assert!(
                self.loads_in_flight.contains(device) || held,
                "{device:?} has waiters and nothing to wait for"
            );
        }
        for device in &self.loads_in_flight {
            assert!(
                !self.devices.contains_key(device),
                "{device:?} loads while cached"
            );
        }
    }

    fn close(&mut self, sid: SessionId) {
        self.forget(sid);
        self.out.push(Output::Close(sid));
    }

    fn forget(&mut self, sid: SessionId) {
        let Some(session) = self.sessions.remove(&sid) else {
            return;
        };
        match &session.phase {
            Phase::Loading { device, .. } => self.stop_waiting(sid, *device),
            // Challenged and disconnected before its Auth was handled (an answered Auth is
            // evicted in `dispatch`): nothing more holds the record for it.
            Phase::AwaitAuth { device, .. } => self.evict_if_quiet(*device),
            _ => {}
        }
        let Some(device) = session.device else {
            return;
        };
        let now_ms = self.now_ms;
        if let Some(dev) = self.devices.get_mut(&device) {
            dev.last_active_ms = now_ms;
            if dev.session == Some(sid) {
                dev.session = None;
            }
        }
        self.drop_if_stale(device);
        self.evict_if_quiet(device);
    }

    /// Whether the device's record can be dropped now: nothing of it would be lost
    /// that the store does not hold, and no session holds it. The callers also check that no
    /// session waits to authenticate as it: its Auth would find no record.
    fn quiet(&self, device: &DeviceKey, dev: &Device, idle_ms: u64) -> bool {
        dev.session.is_none()
            && dev.in_flight.is_empty()
            && !self.loads_in_flight.contains(device)
            // With no epoch the queue is dead: `on_archived` takes no backup mark for it, and
            // the next epoch's commit replaces the classes before any mark is sent again.
            // Without a witness nothing is queued (`Config::backups_witnessed`).
            && (dev.epoch.is_none() || dev.classes.iter().all(|st| st.unbacked.is_empty()))
            && dev.damage.is_empty()
            && !dev.reload
            && !dev.reregistered
            && self.now_ms.saturating_sub(dev.last_active_ms) >= idle_ms
    }

    fn challenged(&self) -> BTreeSet<DeviceKey> {
        self.sessions
            .values()
            .filter_map(|s| match &s.phase {
                Phase::AwaitAuth { device, .. } => Some(*device),
                _ => None,
            })
            .collect()
    }

    /// Drop `device`'s record if it is quiet. Only with eviction at zero: otherwise the sweep
    /// finds it, at most once per interval.
    fn evict_if_quiet(&mut self, device: DeviceKey) {
        if self.config.idle_evict_ms != Some(0) {
            return;
        }
        let Some(dev) = self.devices.get(&device) else {
            return;
        };
        let challenged = self
            .sessions
            .values()
            .any(|s| matches!(&s.phase, Phase::AwaitAuth { device: d, .. } if *d == device));
        if !challenged && self.quiet(&device, dev, 0) {
            self.devices.remove(&device);
        }
    }

    /// Drop every quiet record and every expired unknown id, at most once per interval (a
    /// quarter of the idle time, at least a second; every tick with eviction at zero).
    fn sweep(&mut self) {
        let now = self.now_ms;
        let Some(idle) = self.config.idle_evict_ms else {
            self.unknown.retain(|_, at| *at > now);
            return;
        };
        let every = (idle / 4).max(1_000);
        if idle > 0
            && self
                .last_sweep_ms
                .is_some_and(|t| now.saturating_sub(t) < every)
        {
            return;
        }
        self.last_sweep_ms = Some(now);
        self.unknown.retain(|_, at| *at > now);
        let challenged = self.challenged();
        let quiet: Vec<DeviceKey> = self
            .devices
            .iter()
            .filter(|(d, dev)| !challenged.contains(*d) && self.quiet(d, dev, idle))
            .map(|(d, _)| *d)
            .collect();
        for d in quiet {
            self.devices.remove(&d);
        }
    }

    /// Whether the core holds a record for `device`.
    #[doc(hidden)]
    pub fn is_cached(&self, device: &DeviceKey) -> bool {
        self.devices.contains_key(device)
    }

    /// Committed ends of `device` queued for a backup mark, over every class.
    #[doc(hidden)]
    pub fn unbacked_len(&self, device: &DeviceKey) -> Option<usize> {
        self.devices
            .get(device)
            .map(|dev| dev.classes.iter().map(|st| st.unbacked.len()).sum())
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

/// What a device is offered of each kind: its pin, else the fleet's default for its hardware;
/// only if newer than what it runs.
fn wanted(
    pins: &ArtifactSet,
    fleet: &Fleet,
    hardware_id: &str,
    versions: &[u32; 4],
) -> ArtifactSet {
    ArtifactKind::ALL
        .into_iter()
        .filter_map(|kind| {
            let p = pins
                .get(&kind)
                .or_else(|| fleet.get(&(kind, hardware_id.to_string())))?;
            (p.manifest.version > versions[kind.index()]).then(|| (kind, p.clone()))
        })
        .collect()
}

/// An Offer of `set`, in kind order.
fn offer(set: &ArtifactSet) -> Envelope {
    Envelope::of(Body::Offer(Offer {
        signed: set.values().map(|p| p.signed.clone()).collect(),
    }))
}

/// Whether the device's state lets it upload. A `Hold` pauses every class alike (spec 5.4).
fn takes_data(state: DeviceState) -> bool {
    matches!(state, DeviceState::Active | DeviceState::Stolen)
}

/// The hardware id in a device certificate. The certificate is the registry's own, so its signature
/// is not checked.
fn certified_hardware(certificate: &[u8]) -> Option<String> {
    DeviceCert::read_unverified(certificate)
        .ok()
        .map(|cert| cert.hardware_id)
}
