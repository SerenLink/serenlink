//! The invariants. The oracle sees only snapshots and events, never the engine, so it can
//! be tested on hand-built bad snapshots.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use sl_core::session::Phase;
use sl_proto::artifact::{ArtifactKind, Outcome, Reason};
use sl_proto::frame::{ChainHash, MAX_FRAME_BYTES};
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::trust::TrustStore;
use sl_proto::wire::DeviceState;
use sl_sim::refserver::Alert;

use crate::device::{BlockKey, SealRec, read_manifest, verify_manifest};

pub type DevKey = [u8; 16];

/// A frame the server holds as `Stored`: the blocks its bytes hold when opened under its
/// device's key, or why they do not open there.
pub type OpenedFrame = Result<Vec<BlockKey>, String>;

/// From one moment to a later one, each as `(boot, ms)`. A device numbers its boots upwards, so
/// the pairs compare in the order of time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub from: (u32, u64),
    pub to: (u32, u64),
}

impl Span {
    pub fn covers(&self, other: &Span) -> bool {
        self.from <= other.from && other.to <= self.to
    }
}

/// A restart a device made after it had sealed something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restart {
    /// From its newest durable record to the moment it started again.
    pub off: Span,
    /// Per class, the oldest value it was given that was in its memory still when it stopped, as
    /// `(boot, ms)`.
    pub lost: [Option<(u32, u64)>; 3],
}

/// Time a gap on the server says is missing: an outage, or a loss of P0 records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Missing {
    /// The P0 block that holds the gap.
    pub block: BlockKey,
    pub span: Span,
}

/// What the world looked like after one op.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Server's stored blocks per device id and class, in arrival order.
    pub stored: BTreeMap<DevKey, [Vec<BlockKey>; 3]>,
    /// Sequence ranges `[first, end)` per device id and class that stored gap records
    /// declare lost.
    pub declared: BTreeMap<DevKey, [Vec<(u64, u64)>; 3]>,
    /// Server's `committed_next` per device id and class.
    pub committed: BTreeMap<DevKey, [u64; 3]>,
    /// Server's current epoch per device id. A device's marks belong to its epoch, and a
    /// server with a commit pipeline can commit an epoch whose Welcome never went out (the
    /// session waiting for it was cut or evicted while the commit was on its way). See the
    /// mark check in `Oracle::observe` for what that relies on.
    pub epochs: BTreeMap<DevKey, Option<[u8; 16]>>,
    /// Blocks the server has that are not `stored`: those of the frames in its quarantine that
    /// open under their device's key and are not of its current epoch (a whole frame of an
    /// earlier epoch, played again into a new one, ends here), those of the frames the driver
    /// itself damaged (`DamageFrame`), and those of either kind since released.
    /// Looked at only after the heal: until then they are not `stored`.
    pub quarantined: BTreeMap<DevKey, [Vec<BlockKey>; 3]>,
    /// Of `quarantined`, the blocks of frames the driver itself damaged in an epoch that has
    /// since been retired. They arrived in their turn, and the mark moved past them (spec 5.3).
    /// The device uploads what it still holds again in the new epoch, so the copy in `stored`
    /// may come after blocks sealed later, whose own records have since rotted.
    pub damaged_before: BTreeMap<DevKey, [HashSet<BlockKey>; 3]>,
    /// The blocks that `Misread` hit on their device. It declares one lost and uploads what
    /// follows; after a restart the block reads right again, and if the server then asks for that
    /// part once more, in a new epoch say, it comes after blocks sealed later.
    pub misread: BTreeMap<DevKey, [HashSet<BlockKey>; 3]>,
    /// Every frame the server holds as `Stored`, per device id and class, in arrival order.
    pub frames: BTreeMap<DevKey, [Vec<OpenedFrame>; 3]>,
    /// The time the gaps on the server say is missing, per device id.
    pub missing: BTreeMap<DevKey, Vec<Missing>>,
    /// Per device (as `devices`), each restart it made after it had sealed something.
    pub restarts: Vec<Vec<Restart>>,
    pub alerts: usize,
    /// The server's alerts, in order: what the differential compares.
    pub alert_log: Vec<Alert>,
    pub devices: Vec<DeviceView>,
}

#[derive(Clone, Debug)]
pub struct DeviceView {
    pub device_id: DevKey,
    /// Every block the device made durable, in the order it learned of them.
    pub ledger: Vec<SealRec>,
    /// Records its log holds per class, or `None` if the log could not be read.
    pub held: Option<[Vec<SealRec>; 3]>,
    /// The phase of its session.
    pub phase: Phase,
    /// Its current connection is an impostor's (`Relay`, `ForgedServer`).
    pub impostor: bool,
    /// Server time anchors it took on impostors' connections, over the run.
    pub impostor_anchors: u64,
    /// Everything its sink applied, oldest first, with each body's sha256.
    pub applied: Vec<(Manifest, [u8; 32])>,
    /// Every artifact it installed, trust stores included, oldest first.
    pub installs: Vec<Install>,
    /// The trust store its anchor holds.
    pub trust: TrustStore,
}

/// A device handed an artifact to its sink to apply, made a deferred one active, or took a new
/// trust store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Install {
    pub kind: ArtifactKind,
    pub version: u32,
    /// UTC at that moment by the latest valid GNSS anchor of the boot; `None` before the first.
    pub utc_ms: Option<u64>,
}

/// What of a device's messages an `Answer` is to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// Nothing: a commit that landed late, a release from quarantine, a backup.
    Nothing,
    Auth,
    Frame,
    Resync,
    Other,
}

/// What the server told a device, as far as the device's state decides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Challenge,
    /// A Welcome naming this state.
    Welcome(i32),
    UpdateRequired,
    /// Credit for this class, of so many bytes.
    Credit(u32, u64),
    Other,
}

/// What the server did at once on one session, as it did it: before any link loses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The id the session's Hello named, as the server got it.
    pub device_id: DevKey,
    pub sid: u64,
    pub heard: Heard,
    pub said: Vec<Said>,
    pub closed: bool,
    /// The server raised an alert that says why it refuses an Auth.
    pub alerted: bool,
    /// The bytes the server keeps in quarantine per class: a full one holds the class's credit
    /// back (spec 5.3).
    pub kept: [u64; 3],
    /// Of a frame: its class, and what it costs that class's credit.
    pub cost: Option<(Class, u64)>,
    /// The server holds no commit back: every frame it took has been dealt with.
    pub settled: bool,
}

/// What a server is configured to give out, per device and class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowance {
    /// The credit a session starts with.
    pub grant: [u64; 3],
    /// The bytes that may be kept in quarantine.
    pub quota: u64,
}

impl Allowance {
    /// Whether a class that keeps `kept` bytes may be given credit: one more whole frame fits in
    /// its quota (spec 5.3).
    fn has_room(&self, kept: u64) -> bool {
        kept.saturating_add(MAX_FRAME_BYTES as u64) <= self.quota
    }
}

/// Values of one class and boot that a device was given and no block holds, between two blocks
/// that were read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsealed {
    pub class: usize,
    pub boot: u32,
    /// When the first and the last were recorded.
    pub from_ms: u64,
    pub to_ms: u64,
    pub samples: u64,
    /// The sequence numbers between those blocks that no block read holds. A block that is dropped
    /// uses its numbers up (spec 4.2), so fewer than `samples` means some went without a trace.
    pub numbers: u64,
}

/// What a device was given, against what it sealed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub unsealed: Vec<Unsealed>,
    /// The sequence numbers it has used up per class, `[first, end)`.
    pub used: [(u64, u64); 3],
}

/// Things that happened during an op that the snapshot cannot show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The server took a backup.
    Backup,
    /// The server was restored from its last backup.
    Restore,
    /// The server sent a Welcome naming this epoch to this device id.
    Welcome { device_id: DevKey, epoch: Vec<u8> },
    /// The server closed device `device`'s session in answer to a frame.
    ClosedOnFrame { device: usize },
    /// The server published an artifact, under the manifest `signed`. A trust store's
    /// `store` is its payload, which its signatures cover.
    Published {
        kind: ArtifactKind,
        version: u32,
        signed: Vec<u8>,
        sha256: [u8; 32],
        store: Option<Vec<u8>>,
    },
    /// Something happened that may make this device id report a refusal or failure, which
    /// the server alerts.
    Expect { device_id: DevKey, why: Expected },
    /// The registry changed this device's state. While it is revoked, each proof of itself is
    /// refused with an alert.
    State {
        device_id: DevKey,
        state: DeviceState,
    },
    /// The server saw two copies of this device fight over its epoch, and moves it to `Hold` by
    /// itself if it is `Active` then.
    Fight { device_id: DevKey },
    /// A commit was made to fail, or the server to crash: from here on it may close a session at
    /// its Auth to load the device again, and say nothing.
    CommitFault,
    /// The server answered on a session, or sent something of its own accord.
    Answer(Answer),
    /// An operator released what was quarantined of this device id and class; what that sent has
    /// had its `Answer`. `open` holds the device's sessions whose links are up, `kept` what is
    /// quarantined still.
    Released {
        device_id: DevKey,
        class: Class,
        open: Vec<u64>,
        kept: u64,
        settled: bool,
    },
}

/// What may explain an `Alert::Artifact` (control profile).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Expected {
    /// A refusal of this kind and version for this reason, a `Refusal`'s code: a forged
    /// manifest offered, or a genuine one the device could not verify (signed by a key its
    /// store lacks, with no newer store in the same offer that may carry it).
    Refused(ArtifactKind, u32, u32),
    /// A forged chunk of this kind and version was sent: a failed hash.
    Hash(ArtifactKind, u32),
    /// A deferred apply of this kind and version failed when the gates opened.
    Apply(ArtifactKind, u32),
}

impl Expected {
    /// What would explain an alert of this outcome and reason; `None` if nothing may. Nothing
    /// explains a failed write (`Storage`): in the hunt only a power cut fails one, and the reboot
    /// that follows discards the report with the rest of the RAM.
    pub fn of(kind: ArtifactKind, version: u32, outcome: Outcome, reason: u32) -> Option<Expected> {
        match (outcome, Reason::from_u32(reason)) {
            (Outcome::Refused, _) => Some(Expected::Refused(kind, version, reason)),
            (Outcome::Failed, Some(Reason::Hash)) => Some(Expected::Hash(kind, version)),
            (Outcome::Failed, Some(Reason::Apply)) => Some(Expected::Apply(kind, version)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invariant {
    /// I1: the server stores a block no device made.
    Phantom,
    /// I1: the server stores a device's blocks out of the order it made them (identities
    /// without clones only).
    OutOfOrder,
    /// I2: the server stores a block twice.
    Duplicate,
    /// I4: the server's stored blocks shrank without a restore.
    StoreShrank,
    /// I4: `committed_next` went down within one epoch, without a restore.
    MarkRegressed,
    /// I3: a block left a device's log before it was in a server backup, and was never
    /// declared lost.
    PrematureTrim,
    /// L2: a block is gone from the server and every device, and was never declared lost.
    SilentLoss,
    /// E1: a frame the server holds as `Stored` does not open under its device's key, or holds a
    /// block that device never sealed.
    UnopenedFrame,
    /// L5: after the heal no gap on the server spans the time a device was off in, or the gaps
    /// leave out some of the time from the oldest value that a class of it lost.
    HiddenOutage,
    /// L1: after the heal a block is still on a device and not on the server.
    Undelivered,
    /// L3: alerts in a scenario with nothing that should cause one.
    UnexpectedAlert,
    /// I5: something panicked.
    Panic,
    /// A pump that never went quiet.
    Livelock,
    /// S1: a device whose current connection is an impostor's (a relay, or a server whose
    /// identity no trusted release key certifies) got past `AwaitChallenge`, or took a Server time
    /// anchor on one: it signed for, or believed, a server that never proved its identity on
    /// that channel.
    ImpostorAccepted,
    /// L4: in a scenario where every frame an honest device sends must be taken
    /// (`driver::honest`), the server closed a session in answer to one: it lost count of the
    /// device's credit.
    CreditClose,
    /// C1: a device applied something (or its trust anchor holds a store) that is not validly
    /// signed under the trust store it held for its hardware, is not newer than what it ran
    /// before, or whose manifest or body is not the one published; or it installed what it knew to
    /// be past its `fresh_until`.
    BadApply,
    /// C2: after the heal, a connected device does not run, of some kind, the version its
    /// server's last Offer holds, and has not deferred it.
    OfferStuck,
    /// D1: the server did not treat a device as its state in the registry asks (spec 5.4): it told
    /// a revoked one more than its Challenge, refused another that proved itself, named another
    /// state in its Welcome, gave credit to or took a frame from one whose state or session takes
    /// no data, or withheld a class's credit from one whose state does.
    WrongState,
    /// Q1: the server gave a class credit while its quarantine had no room for another frame, did
    /// not give back what a frame cost or what it had withheld once there was room, or gave back
    /// more than it took (spec 5.3).
    WrongCredit,
    /// L6: a device dropped something it was given before it reached the log, and used up no
    /// sequence numbers for it, or used some up that no gap declares (spec 4.2).
    SilentDrop,
}

impl fmt::Display for Invariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub invariant: Invariant,
    /// Index of the op after which it was detected; the op count for the heal.
    pub op_index: usize,
    /// Kind of that op (`Heal` for the heal), or of the op where a trimmed block vanished.
    pub op_kind: &'static str,
    pub detail: String,
}

impl Failure {
    /// What `hunt run --skip` matches.
    pub fn signature(&self) -> String {
        format!("{}:{}", self.invariant, self.op_kind)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} after op {} ({}): {}",
            self.invariant, self.op_index, self.op_kind, self.detail
        )
    }
}

pub fn hex(h: &ChainHash) -> String {
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// What a session was opened as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opened {
    /// By a Welcome naming a state that takes data, or one that does not.
    Welcomed { takes_data: bool },
    /// By an UpdateRequired.
    UpdateOnly,
}

/// Spec 5.4's column of credit.
fn takes_data(state: DeviceState) -> bool {
    match state {
        DeviceState::Active | DeviceState::Stolen => true,
        DeviceState::Unclaimed | DeviceState::Hold | DeviceState::Revoked => false,
    }
}

/// A block that left a device's log while not in the last backup.
#[derive(Clone, Debug)]
struct Vanished {
    device: usize,
    rec: SealRec,
    op_index: usize,
    op_kind: &'static str,
}

#[derive(Default)]
pub struct Oracle {
    prev_stored: Option<BTreeMap<DevKey, [Vec<BlockKey>; 3]>>,
    /// `committed_next` a device id may not go below, until its epoch changes or a restore.
    mark_floor: BTreeMap<DevKey, [u64; 3]>,
    epoch: BTreeMap<DevKey, Vec<u8>>,
    /// The server's epoch per device id at the last snapshot.
    server_epoch: BTreeMap<DevKey, Option<[u8; 16]>>,
    backed_up: BTreeMap<DevKey, [HashSet<BlockKey>; 3]>,
    prev_held: Vec<Option<[HashSet<BlockKey>; 3]>>,
    vanished: Vec<Vanished>,
    /// Every frame must be taken: a session closed in answer to one is `CreditClose`.
    pub frames_taken: bool,
    /// Every artifact published, by kind and version: its signed manifest and its sha256.
    published: BTreeMap<(ArtifactKind, u32), (Vec<u8>, [u8; 32])>,
    /// The payloads of every trust store published, and of the baseline.
    trust_stores: HashSet<Vec<u8>>,
    baseline_known: bool,
    /// Check each `Alert::Artifact` against `expected`, and leave those alerts out of the
    /// quiet count: the control profile.
    pub artifact_alerts: bool,
    /// What may explain an artifact alert, per device id.
    expected: BTreeSet<(DevKey, Expected)>,
    /// The device ids that are revoked now, each of which may be refused with an alert.
    revoked: BTreeSet<DevKey>,
    /// The state the registry holds per device id: `Active` until an `Event::State`.
    states: BTreeMap<DevKey, DeviceState>,
    /// The device ids the server may have moved from `Active` to `Hold` itself.
    fought: BTreeSet<DevKey>,
    /// What each session was opened as, once it is.
    sessions: BTreeMap<u64, Opened>,
    /// The sessions that have had their Auth.
    proved: BTreeSet<u64>,
    /// An `Event::CommitFault` has happened.
    commit_fault: bool,
    /// What the server is configured to give out; `None` leaves `WrongCredit` unjudged.
    pub allowance: Option<Allowance>,
    /// Per session, the credit of each class that the server has yet to give: the grant from its
    /// Welcome on, and what each frame cost.
    owed: BTreeMap<u64, [u64; 3]>,
    /// Per device id, the session that last proved itself: the one a release gives credit to.
    current: BTreeMap<DevKey, u64>,
    /// How much of the alert log has been checked against `revoked`.
    alerts_seen: usize,
    /// Per device, how many of its applies have been checked, and the trust store it held at
    /// the last snapshot.
    control: Vec<(usize, Option<TrustStore>)>,
    /// Per device, how many of its installs have been checked.
    installs: Vec<usize>,
}

impl Oracle {
    pub fn new() -> Self {
        Self::default()
    }

    /// The first alert since the last look that says a device was refused as revoked while it
    /// was not.
    fn refused_unrevoked(&mut self, snap: &Snapshot) -> Option<String> {
        let new = snap.alert_log.get(self.alerts_seen..).unwrap_or_default();
        self.alerts_seen = snap.alert_log.len();
        new.iter().find_map(|alert| match alert {
            Alert::RevokedDevice(device) if !self.revoked.contains(device) => Some(format!(
                "device {:02x?} was refused as revoked, and it was not",
                &device[..4]
            )),
            _ => None,
        })
    }

    /// D1, on what the server did on one session, in the order it did it.
    fn check_state(&mut self, a: &Answer) -> Result<(), String> {
        let state = self
            .states
            .get(&a.device_id)
            .copied()
            .unwrap_or(DeviceState::Active);
        let what = format!("device {:02x?}, which is {state:?},", &a.device_id[..4]);
        // The session's first Auth: any other is out of its turn, and closes it.
        let proves = a.heard == Heard::Auth && self.proved.insert(a.sid);
        if state == DeviceState::Revoked {
            return match a.said.iter().find(|s| **s != Said::Challenge) {
                Some(said) => Err(format!("{what} was sent {said:?}")),
                None => Ok(()),
            };
        }
        if proves && a.closed && a.said.is_empty() && !a.alerted && !self.commit_fault {
            return Err(format!("{what} was refused at its Auth"));
        }
        // The Welcome that follows a Resync opens the session anew.
        if a.heard == Heard::Resync {
            self.sessions.remove(&a.sid);
        }
        for said in &a.said {
            match said {
                Said::Welcome(named) => {
                    let named = DeviceState::try_from(*named)
                        .map_err(|_| format!("{what} was welcomed as state {named}"))?;
                    let held = state == DeviceState::Active
                        && named == DeviceState::Hold
                        && self.fought.contains(&a.device_id);
                    if named != state && !held {
                        return Err(format!("{what} was welcomed as {named:?}"));
                    }
                    let takes_data = takes_data(named);
                    self.sessions.insert(a.sid, Opened::Welcomed { takes_data });
                    let credited = |class: Class| {
                        let of = |s: &Said| matches!(s, Said::Credit(c, _) if *c == class as u32);
                        a.said.iter().any(of)
                    };
                    let withheld = Class::ALL
                        .into_iter()
                        .find(|c| takes_data && a.kept[c.index()] == 0 && !credited(*c));
                    if let Some(class) = withheld {
                        return Err(format!("{what} was welcomed without credit for {class:?}"));
                    }
                }
                Said::UpdateRequired => {
                    self.sessions.insert(a.sid, Opened::UpdateOnly);
                }
                Said::Credit(class, _) => {
                    let full = Opened::Welcomed { takes_data: true };
                    if !takes_data(state) || self.sessions.get(&a.sid) != Some(&full) {
                        return Err(format!("{what} was given credit for class {class}"));
                    }
                }
                Said::Challenge | Said::Other => {}
            }
        }
        if a.heard == Heard::Frame
            && !a.closed
            && self
                .sessions
                .get(&a.sid)
                .is_some_and(|s| !takes_data(state) || *s != Opened::Welcomed { takes_data: true })
        {
            return Err(format!(
                "{what} sent a frame, and its session was not closed"
            ));
        }
        Ok(())
    }

    /// Q1, on what the server did on one session, in the order it did it.
    fn check_credit(&mut self, a: &Answer) -> Result<(), String> {
        let Some(allowance) = self.allowance else {
            return Ok(());
        };
        let what = format!("device {:02x?} (session {})", &a.device_id[..4], a.sid);
        // The Welcome that follows a Resync opens the session anew.
        if a.heard == Heard::Resync {
            self.owed.remove(&a.sid);
        }
        if a.heard == Heard::Auth && !a.closed {
            self.current.insert(a.device_id, a.sid);
        }
        let owed = self.owed.entry(a.sid).or_default();
        if let Some((class, cost)) = a.cost {
            owed[class.index()] += cost;
        }
        for said in &a.said {
            match said {
                Said::Welcome(state) if DeviceState::try_from(*state).is_ok_and(takes_data) => {
                    for (owed, grant) in owed.iter_mut().zip(allowance.grant) {
                        *owed += grant;
                    }
                }
                Said::Credit(class, bytes) => {
                    let class = Class::from_u32(*class)
                        .ok_or_else(|| format!("{what} was given credit for class {class}"))?;
                    let (kept, owed) = (a.kept[class.index()], &mut owed[class.index()]);
                    if !allowance.has_room(kept) {
                        return Err(format!(
                            "{what} was given credit for {class:?} while {kept} bytes of it are \
                             quarantined, of {} allowed",
                            allowance.quota
                        ));
                    }
                    *owed = owed.checked_sub(*bytes).ok_or_else(|| {
                        format!("{what} was given {bytes} bytes of credit for {class:?}, and owed {owed}")
                    })?;
                }
                _ => {}
            }
        }
        if a.closed {
            self.owed.remove(&a.sid);
            return Ok(());
        }
        let withheld = Class::ALL
            .into_iter()
            .find(|c| owed[c.index()] > 0 && allowance.has_room(a.kept[c.index()]));
        match withheld {
            Some(class) if a.settled => Err(format!(
                "{what} is owed {} bytes of credit for {class:?}, whose quarantine has room",
                owed[class.index()]
            )),
            _ => Ok(()),
        }
    }

    /// Q1, on a release: the device's session has been given all that was withheld.
    fn check_release(
        &self,
        device_id: &DevKey,
        class: Class,
        open: &[u64],
        kept: u64,
    ) -> Result<(), String> {
        let session = self.current.get(device_id).filter(|sid| open.contains(sid));
        let owed = session
            .and_then(|sid| self.owed.get(sid))
            .map_or(0, |owed| owed[class.index()]);
        if owed > 0 && self.allowance.is_some_and(|a| a.has_room(kept)) {
            return Err(format!(
                "device {:02x?} is still owed {owed} bytes of credit for {class:?} after its \
                 quarantine was released",
                &device_id[..4]
            ));
        }
        Ok(())
    }

    /// C1 on each device: nothing was installed that the device knew to be stale (spec 4.5).
    fn check_fresh(&mut self, snap: &Snapshot) -> Result<(), String> {
        if self.installs.len() < snap.devices.len() {
            self.installs.resize(snap.devices.len(), 0);
        }
        for (i, (d, checked)) in snap.devices.iter().zip(&mut self.installs).enumerate() {
            for install in &d.installs[*checked..] {
                let (kind, version) = (install.kind, install.version);
                let fresh_until = self
                    .published
                    .get(&(kind, version))
                    .and_then(|(signed, _)| read_manifest(signed)?.fresh_until_ms);
                if let (Some(now), Some(fresh)) = (install.utc_ms, fresh_until)
                    && now > fresh
                {
                    return Err(format!(
                        "device {i} installed {kind:?} version {version} at {now}, stale since {fresh}"
                    ));
                }
            }
            *checked = d.installs.len();
        }
        Ok(())
    }

    /// Check the invariants that must hold after every op.
    pub fn observe(
        &mut self,
        op_index: usize,
        op_kind: &'static str,
        snap: &Snapshot,
        events: &[Event],
    ) -> Result<(), Failure> {
        let fail = |invariant, detail: String| Failure {
            invariant,
            op_index,
            op_kind,
            detail,
        };
        let mut reinstated = Vec::new();
        for event in events {
            match event {
                Event::Backup => {
                    self.backed_up = snap
                        .stored
                        .iter()
                        .map(|(k, classes)| (*k, classes.clone().map(|c| c.into_iter().collect())))
                        .collect();
                }
                Event::Restore => {
                    self.prev_stored = None;
                    self.mark_floor.clear();
                    self.epoch.clear();
                    self.server_epoch.clear();
                }
                Event::Welcome { device_id, epoch } => {
                    if self.epoch.get(device_id) != Some(epoch) {
                        self.epoch.insert(*device_id, epoch.clone());
                        self.mark_floor.remove(device_id);
                    }
                }
                Event::ClosedOnFrame { device } => {
                    if self.frames_taken {
                        return Err(fail(
                            Invariant::CreditClose,
                            format!(
                                "the server closed device {device}'s session in answer to a frame it had to take"
                            ),
                        ));
                    }
                }
                Event::Published {
                    kind,
                    version,
                    signed,
                    sha256,
                    store,
                } => {
                    self.published
                        .insert((*kind, *version), (signed.clone(), *sha256));
                    if let Some(store) = store {
                        self.trust_stores.insert(store.clone());
                    }
                }
                Event::State { device_id, state } => {
                    self.states.insert(*device_id, *state);
                    // Its session ends.
                    self.current.remove(device_id);
                    if *state == DeviceState::Revoked {
                        self.revoked.insert(*device_id);
                    } else {
                        reinstated.push(*device_id);
                    }
                }
                Event::Fight { device_id } => {
                    self.fought.insert(*device_id);
                }
                Event::CommitFault => self.commit_fault = true,
                Event::Answer(answer) => {
                    self.check_state(answer)
                        .map_err(|detail| fail(Invariant::WrongState, detail))?;
                    self.check_credit(answer)
                        .map_err(|detail| fail(Invariant::WrongCredit, detail))?;
                }
                Event::Released {
                    device_id,
                    class,
                    open,
                    kept,
                    settled,
                } => {
                    if *settled {
                        self.check_release(device_id, *class, open, *kept)
                            .map_err(|detail| fail(Invariant::WrongCredit, detail))?;
                    }
                }
                Event::Expect { device_id, why } => {
                    self.expected.insert((*device_id, *why));
                }
            }
        }

        // A device reinstated in this step may have been refused earlier in it.
        if let Some(detail) = self.refused_unrevoked(snap) {
            return Err(fail(Invariant::UnexpectedAlert, detail));
        }
        for device_id in reinstated {
            self.revoked.remove(&device_id);
        }

        // C1.
        self.check_fresh(snap)
            .and_then(|()| self.check_applied(snap))
            .map_err(|detail| fail(Invariant::BadApply, detail))?;

        // S1.
        for (i, d) in snap.devices.iter().enumerate() {
            if d.impostor && !matches!(d.phase, Phase::Disconnected | Phase::AwaitChallenge) {
                return Err(fail(
                    Invariant::ImpostorAccepted,
                    format!("device {i} is {:?} on an impostor's connection", d.phase),
                ));
            }
            if d.impostor_anchors > 0 {
                return Err(fail(
                    Invariant::ImpostorAccepted,
                    format!(
                        "device {i} took {} Server time anchor(s) on an impostor's connection",
                        d.impostor_anchors
                    ),
                ));
            }
        }

        // I1 and I2.
        for (key, classes) in &snap.stored {
            let owners: Vec<&DeviceView> = snap
                .devices
                .iter()
                .filter(|d| &d.device_id == key)
                .collect();
            let again = [snap.damaged_before.get(key), snap.misread.get(key)];
            for (c, stored) in classes.iter().enumerate() {
                let mut seen = HashSet::new();
                for h in stored {
                    if !seen.insert(*h) {
                        return Err(fail(
                            Invariant::Duplicate,
                            format!("class {c}: block {} twice", hex(&h.1)),
                        ));
                    }
                    if !owners
                        .iter()
                        .any(|d| d.ledger.iter().any(|r| r.class == c && r.key() == *h))
                    {
                        return Err(fail(
                            Invariant::Phantom,
                            format!("class {c}: block {} made by no device", hex(&h.1)),
                        ));
                    }
                }
                // Order is only meaningful for an identity with one device: with clones,
                // one copy may deliver a block the other could not. Nor does the place of a
                // block say when it first arrived, if that was in a frame the driver damaged, or
                // when it was sealed, if the device could not read it for a while.
                for d in owners.iter().filter(|_| owners.len() == 1) {
                    let order: Vec<usize> = stored
                        .iter()
                        .filter(|h| !again.iter().flatten().any(|a| a[c].contains(*h)))
                        .filter_map(|h| d.ledger.iter().position(|r| r.class == c && r.key() == *h))
                        .collect();
                    if let Some(w) = order.windows(2).find(|w| w[0] > w[1]) {
                        return Err(fail(
                            Invariant::OutOfOrder,
                            format!(
                                "class {c}: block {} stored before {}",
                                hex(&d.ledger[w[0]].hash),
                                hex(&d.ledger[w[1]].hash)
                            ),
                        ));
                    }
                }
            }
        }

        // E1.
        for (key, classes) in &snap.frames {
            for (c, frames) in classes.iter().enumerate() {
                if frames.is_empty() {
                    continue;
                }
                let sealed: HashSet<BlockKey> = snap
                    .devices
                    .iter()
                    .filter(|d| &d.device_id == key)
                    .flat_map(|d| &d.ledger)
                    .filter(|r| r.class == c)
                    .map(SealRec::key)
                    .collect();
                for (n, frame) in frames.iter().enumerate() {
                    let wrong = match frame {
                        Err(why) => format!("does not open: {why}"),
                        Ok(blocks) => match blocks.iter().find(|b| !sealed.contains(*b)) {
                            Some(b) => format!("holds block {} its device never sealed", hex(&b.1)),
                            None => continue,
                        },
                    };
                    return Err(fail(
                        Invariant::UnopenedFrame,
                        format!("class {c}: stored frame {n} {wrong}"),
                    ));
                }
            }
        }

        // I4.
        if let Some(prev) = &self.prev_stored {
            for (key, classes) in prev {
                let now = snap.stored.get(key);
                for (c, before) in classes.iter().enumerate() {
                    let after = now.map(|n| n[c].as_slice()).unwrap_or(&[]);
                    if !after.starts_with(before) {
                        return Err(fail(
                            Invariant::StoreShrank,
                            format!(
                                "class {c}: {} stored blocks became {}",
                                before.len(),
                                after.len()
                            ),
                        ));
                    }
                }
            }
        }
        self.prev_stored = Some(snap.stored.clone());
        // A new epoch starts its marks at zero, whether or not a Welcome named it. The gateway
        // can commit one that no Welcome names: the session that asked for it is gone (cut,
        // or evicted when a newer session of the same id authenticates) before it lands.
        // Accepting the fall rests on the gateway's own guarantees that no session goes on
        // under the replaced epoch's marks: it evicts the older session at the newer one's
        // auth, and holds a session in `Quiescing`, unwelcomed, while any commit of its device
        // is in flight. A change to either one changes what this rule may let through.
        for (key, epoch) in &snap.epochs {
            if self
                .server_epoch
                .insert(*key, *epoch)
                .is_some_and(|before| before != *epoch)
            {
                self.mark_floor.remove(key);
            }
        }
        for (key, committed) in &snap.committed {
            let floor = self.mark_floor.entry(*key).or_insert(*committed);
            for c in 0..3 {
                if committed[c] < floor[c] {
                    return Err(fail(
                        Invariant::MarkRegressed,
                        format!(
                            "class {c}: committed_next {} fell to {}",
                            floor[c], committed[c]
                        ),
                    ));
                }
                floor[c] = committed[c];
            }
        }

        // I3, recorded now and judged after the heal: a declaration may still be on its way.
        if self.prev_held.len() < snap.devices.len() {
            self.prev_held.resize(snap.devices.len(), None);
        }
        for (i, d) in snap.devices.iter().enumerate() {
            let Some(held) = &d.held else { continue };
            let now: [HashSet<BlockKey>; 3] =
                held.clone().map(|c| c.iter().map(|r| r.key()).collect());
            if let Some(prev) = &self.prev_held[i] {
                for c in 0..3 {
                    for h in prev[c].difference(&now[c]) {
                        let backed = self
                            .backed_up
                            .get(&d.device_id)
                            .is_some_and(|b| b[c].contains(h));
                        if !backed
                            && let Some(rec) =
                                d.ledger.iter().find(|r| r.class == c && r.key() == *h)
                        {
                            self.vanished.push(Vanished {
                                device: i,
                                rec: *rec,
                                op_index,
                                op_kind,
                            });
                        }
                    }
                }
            }
            self.prev_held[i] = Some(now);
        }
        Ok(())
    }

    /// C1 on each device: its trust store is the baseline or one published, and never older
    /// than the last; each apply since the last snapshot verifies under the store held before
    /// or after it, for this hardware, is newer than the last of its kind, and has the body
    /// published under its manifest.
    fn check_applied(&mut self, snap: &Snapshot) -> Result<(), String> {
        if !self.baseline_known {
            self.trust_stores
                .insert(sl_server_core::test_identity::trust().to_payload());
            self.baseline_known = true;
        }
        if self.control.len() < snap.devices.len() {
            self.control.resize(snap.devices.len(), (0, None));
        }
        for (i, d) in snap.devices.iter().enumerate() {
            let (checked, before) = &mut self.control[i];
            if !self.trust_stores.contains(&d.trust.to_payload()) {
                return Err(format!(
                    "device {i} holds trust store version {} that was never published",
                    d.trust.version
                ));
            }
            if let Some(b) = before.as_ref()
                && d.trust.version < b.version
            {
                return Err(format!(
                    "device {i}'s trust store went from version {} to {}",
                    b.version, d.trust.version
                ));
            }
            for at in *checked..d.applied.len() {
                let (m, sha) = &d.applied[at];
                let what = format!(
                    "device {i}'s apply {at} ({:?} version {})",
                    m.kind, m.version
                );
                let Some((signed, published)) = self.published.get(&(m.kind, m.version)) else {
                    return Err(format!("{what} was never published"));
                };
                let verifies = |store: &TrustStore| verify_manifest(signed, store);
                let opened = match before.as_ref().map(verifies) {
                    Some(Ok(opened)) => opened,
                    _ => {
                        verifies(&d.trust).map_err(|e| format!("{what} does not verify: {e:?}"))?
                    }
                };
                if opened != *m {
                    return Err(format!("{what} is not what the manifest published says"));
                }
                if let Some((prev, _)) =
                    d.applied[..at].iter().rev().find(|(p, _)| p.kind == m.kind)
                    && prev.version >= m.version
                {
                    return Err(format!(
                        "{what} is not newer than version {} before it",
                        prev.version
                    ));
                }
                if published != sha {
                    return Err(format!("{what} has a body other than the one published"));
                }
            }
            *checked = d.applied.len();
            *before = Some(d.trust.clone());
        }
        Ok(())
    }

    /// Check what must hold once the world has healed. `quiet` says nothing in the scenario
    /// should have raised an alert.
    pub fn finish(&mut self, op_index: usize, snap: &Snapshot, quiet: bool) -> Result<(), Failure> {
        let heal = |invariant, detail: String| Failure {
            invariant,
            op_index,
            op_kind: "Heal",
            detail,
        };
        let mut keys: Vec<DevKey> = snap.devices.iter().map(|d| d.device_id).collect();
        keys.sort_unstable();
        keys.dedup();
        for key in keys {
            let owners: Vec<(usize, &DeviceView)> = snap
                .devices
                .iter()
                .enumerate()
                .filter(|(_, d)| d.device_id == key)
                .collect();
            for c in 0..3 {
                let kept: HashSet<BlockKey> = [&snap.stored, &snap.quarantined]
                    .into_iter()
                    .filter_map(|blocks| blocks.get(&key))
                    .flat_map(|classes| classes[c].iter().copied())
                    .collect();
                let declared = merged(
                    snap.declared
                        .get(&key)
                        .map(|d| d[c].as_slice())
                        .unwrap_or(&[]),
                );
                let mut checked = HashSet::new();
                for (i, d) in &owners {
                    for rec in d.ledger.iter().filter(|r| r.class == c) {
                        if kept.contains(&rec.key()) || !checked.insert(rec.key()) {
                            continue;
                        }
                        if covers(&declared, rec.first_seq, rec.end_seq()) {
                            continue;
                        }
                        let what = format!(
                            "class {c}: block {} (seq {}..{}) made by device {i}",
                            hex(&rec.hash),
                            rec.first_seq,
                            rec.end_seq()
                        );
                        let held = owners.iter().any(|(_, o)| {
                            o.held
                                .as_ref()
                                .is_some_and(|h| h[c].iter().any(|r| r.key() == rec.key()))
                        });
                        if held {
                            return Err(heal(
                                Invariant::Undelivered,
                                format!("{what} is held but never stored"),
                            ));
                        }
                        if let Some(v) = self
                            .vanished
                            .iter()
                            .find(|v| v.rec.key() == rec.key() && v.rec.class == c)
                        {
                            return Err(Failure {
                                invariant: Invariant::PrematureTrim,
                                op_index: v.op_index,
                                op_kind: v.op_kind,
                                detail: format!(
                                    "{what} left device {}'s readable log before any backup held it, and \
                                     no gap declares it",
                                    v.device
                                ),
                            });
                        }
                        return Err(heal(
                            Invariant::SilentLoss,
                            format!(
                                "{what} is on neither the server nor any device, and no gap declares it"
                            ),
                        ));
                    }
                }
            }
        }
        for (i, (d, restarts)) in snap.devices.iter().zip(&snap.restarts).enumerate() {
            // Only what this device sealed: a clone's gaps say nothing of when it was off.
            let own: HashSet<BlockKey> = d
                .ledger
                .iter()
                .filter(|r| r.class == 0)
                .map(SealRec::key)
                .collect();
            let mut missing: Vec<Span> = snap
                .missing
                .get(&d.device_id)
                .into_iter()
                .flatten()
                .filter(|m| own.contains(&m.block))
                .map(|m| m.span)
                .collect();
            missing.sort_unstable_by_key(|m| m.from);
            for Restart { off, lost } in restarts {
                // The newest record says nothing of what the other classes held in memory (#206).
                for (c, from) in lost.iter().enumerate() {
                    let Some(from) = *from else { continue };
                    let gone = Span { from, to: off.to };
                    if !span_together(&missing, &gone) {
                        return Err(heal(
                            Invariant::HiddenOutage,
                            format!(
                                "device {i} lost what class {c} was given from {:?} on, was back \
                                 at {:?} (boot, ms), and the gaps on the server do not say so",
                                gone.from, gone.to
                            ),
                        ));
                    }
                }
            }
            if let Some(off) = restarts
                .iter()
                .map(|restart| restart.off)
                .find(|off| !missing.iter().any(|m| m.covers(off)))
            {
                return Err(heal(
                    Invariant::HiddenOutage,
                    format!(
                        "device {i} was off from {:?} to {:?} (boot, ms), and no gap on the server says so",
                        off.from, off.to
                    ),
                ));
            }
        }
        if let Some(detail) = self.refused_unrevoked(snap) {
            return Err(heal(Invariant::UnexpectedAlert, detail));
        }
        let refused = snap
            .alert_log
            .iter()
            .filter(|a| matches!(a, Alert::RevokedDevice(_)))
            .count();
        let mut alerts = snap.alerts - refused;
        if self.artifact_alerts {
            for alert in &snap.alert_log {
                let Alert::Artifact {
                    device,
                    kind,
                    version,
                    outcome,
                    reason,
                } = alert
                else {
                    continue;
                };
                alerts -= 1;
                let explained = Expected::of(*kind, *version, *outcome, *reason)
                    .is_some_and(|why| self.expected.contains(&(*device, why)));
                if !explained {
                    return Err(heal(
                        Invariant::UnexpectedAlert,
                        format!(
                            "device {:02x?} reported {kind:?} version {version} {outcome:?} (reason {reason}), \
                             which no forged op, unverifiable offer or failed deferred apply explains",
                            &device[..4]
                        ),
                    ));
                }
            }
        }
        if quiet && alerts > 0 {
            return Err(heal(
                Invariant::UnexpectedAlert,
                format!("{alerts} alerts with no clone, corruption, restore or byzantine op"),
            ));
        }
        Ok(())
    }
}

/// L6, once the world has healed: every value a device was given is in a block, was in memory
/// when it stopped, or went with sequence numbers that a gap declares. `accounts` is per device,
/// as `snap.devices`.
pub fn check_accounts(
    op_index: usize,
    snap: &Snapshot,
    accounts: &[Account],
) -> Result<(), Failure> {
    let fail = |detail: String| Failure {
        invariant: Invariant::SilentDrop,
        op_index,
        op_kind: "Heal",
        detail,
    };
    for (i, (d, account)) in snap.devices.iter().zip(accounts).enumerate() {
        if let Some(u) = account.unsealed.iter().find(|u| u.samples > u.numbers) {
            return Err(fail(format!(
                "device {i} was given {} values of class {} at {}..={} ms of boot {} that no block \
                 holds, and used up {} sequence numbers there",
                u.samples, u.class, u.from_ms, u.to_ms, u.boot, u.numbers
            )));
        }
        for (c, (first, end)) in account.used.into_iter().enumerate() {
            let sealed = d.ledger.iter().filter(|r| r.class == c);
            let mut known: Vec<(u64, u64)> = sealed.map(|r| (r.first_seq, r.end_seq())).collect();
            if let Some(declared) = snap.declared.get(&d.device_id) {
                known.extend(&declared[c]);
            }
            if first < end && !covers(&merged(&known), first, end) {
                return Err(fail(format!(
                    "device {i} used up numbers {first}..{end} of class {c}, and some are in no \
                     block and no gap"
                )));
            }
        }
    }
    Ok(())
}

/// Whether `spans`, sorted by their start, cover `whole` without a hole. Two may share the work:
/// where a declaration waited, one ends when it was written and the next starts before that.
fn span_together(spans: &[Span], whole: &Span) -> bool {
    let mut told = whole.from;
    for span in spans.iter().take_while(|span| span.from <= whole.to) {
        if span.from <= told {
            told = told.max(span.to);
        }
    }
    told >= whole.to
        && spans
            .iter()
            .any(|s| s.from <= whole.from && whole.from <= s.to)
}

/// Sort and merge `[first, end)` ranges.
fn merged(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = ranges.iter().copied().filter(|(a, b)| a < b).collect();
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn covers(merged: &[(u64, u64)], first: u64, end: u64) -> bool {
    merged.iter().any(|(a, b)| *a <= first && end <= *b)
}
