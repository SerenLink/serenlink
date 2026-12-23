//! What the gateway keeps, and the contract every store keeps to. The core never calls a
//! store: it emits `Load` and `Commit`, and an executor carries them out against one. This
//! trait is synchronous, for `SyncGateway` and the contract checks; an
//! asynchronous executor may use a store's own async methods, which keep the same contract.
use std::borrow::Cow;
use std::collections::BTreeMap;

use sl_proto::artifact::{self, ArtifactKind};
use sl_proto::ids::Class;
use sl_proto::v2::frame::ChainHash;
use sl_proto::v2::manifest::Manifest;
use sl_proto::wire::DeviceState;

use crate::check::QuarantineReason;
use crate::types::{DeviceKey, Epoch, Lsn, StoredBlock};

pub type CommitId = u64;

/// A published artifact's manifest: what it says, and the signed bytes an Offer carries as they
/// were published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub manifest: Manifest,
    pub signed: Vec<u8>,
}

/// Artifacts by kind: a device's pins, or what it is offered.
pub type ArtifactSet = BTreeMap<ArtifactKind, Published>;

/// The fleet defaults, by kind and hardware id.
pub type Fleet = BTreeMap<(ArtifactKind, String), Published>;

/// What the registry says of a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub public_key: [u8; 32],
    /// What every manifest it is offered must name.
    pub hardware_id: String,
    /// Its device certificate, as issued at pairing.
    pub certificate: Vec<u8>,
    pub state: DeviceState,
}

/// What a device last reported of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactReport {
    pub device: DeviceKey,
    pub kind: ArtifactKind,
    pub version: u32,
    pub outcome: artifact::Outcome,
    /// The code as the device sent it: a `Refusal`'s after `Refused`, a `Reason` after `Failed`.
    pub reason: u32,
    pub at_ms: u64,
}

/// Why a device was given a fresh epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochReason {
    /// It had none.
    First,
    /// It presented another epoch than the current one.
    Stale,
    /// A cursor in its Hello was below the server's mark.
    BelowMark,
    /// Its last epoch was retired after a hash conflict.
    Conflict,
    /// It answered a Welcome with `Resync`.
    Resync,
}

impl EpochReason {
    /// The name a store keeps it under.
    pub fn as_str(self) -> &'static str {
        match self {
            EpochReason::First => "first",
            EpochReason::Stale => "stale",
            EpochReason::BelowMark => "below_mark",
            EpochReason::Conflict => "conflict",
            EpochReason::Resync => "resync",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameStatus {
    /// Opened under the device's key, and its header is what it was sent as.
    Stored,
    /// Kept as it arrived, for the reason given.
    Quarantined(QuarantineReason),
}

impl FrameStatus {
    /// The name a store keeps it under when the frame commits.
    pub fn as_str(self) -> &'static str {
        match self {
            FrameStatus::Stored => "stored",
            FrameStatus::Quarantined(_) => "quarantined",
        }
    }
}

/// One frame as a store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRow {
    pub class: Class,
    pub first_seq: u64,
    pub end_seq: u64,
    pub cursor_seq: u64,
    pub chain_after: ChainHash,
    /// The boots its records come from; empty for a quarantined frame.
    pub boot_ids: Vec<u32>,
    pub status: FrameStatus,
    /// The signed bytes exactly as they arrived.
    pub frame: Vec<u8>,
    pub received_at_ms: u64,
}

/// A frame as the archive holds it, numbered in the order frames committed. A decoder
/// reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archived {
    pub frame_no: u64,
    pub device: DeviceKey,
    pub epoch: Epoch,
    pub row: FrameRow,
}

/// What a commit changes, with what it was checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitKind {
    /// Store a frame and move the class's marks to its end. Applies only while `epoch` is
    /// current and the class's `committed_next` is `from_next`.
    Frame {
        epoch: Epoch,
        from_next: u64,
        row: FrameRow,
    },
    /// Make `epoch` current, with every mark at zero. Applies only while `replaces` is the
    /// current epoch (`None`: there is none, or it was retired), and `epoch` is not one the device
    /// has ever held.
    NewEpoch {
        replaces: Option<Epoch>,
        epoch: Epoch,
        reason: EpochReason,
        issued_at_ms: u64,
    },
    /// Leave the device without a current epoch after a conflict; its marks stay until the
    /// next. Applies only while `epoch` is current.
    RetireEpoch { epoch: Epoch },
    /// Change the device's state from `from` to `state`. Applies only while the device's state
    /// is `from`, so a change made meanwhile (a revocation in the registry) is never overwritten,
    /// and, like every request, it falls with its device's group.
    SetState {
        from: DeviceState,
        state: DeviceState,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRequest {
    pub id: CommitId,
    pub device: DeviceKey,
    pub kind: CommitKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Applied, in the commit at `lsn`: at or after the commit record, never earlier. Too late
    /// only delays a backup; too early loses data.
    Committed { lsn: Lsn },
    /// Not applied: what it was checked against no longer holds, or another request of the
    /// same device in the group did not hold.
    Stale,
    /// Not applied: the transaction or the device's savepoint failed.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitResult {
    pub id: CommitId,
    pub outcome: Outcome,
}

/// One class's marks under the device's newest epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassRecord {
    pub committed_next: u64,
    pub backed_up_next: u64,
    /// `chain_after` of the last committed frame.
    pub chain: Option<ChainHash>,
    /// Commit position of the frame that moved `committed_next` here: at or after that frame's
    /// commit record, never earlier. Too late only delays a backup; too early loses data,
    /// because `on_archived` would announce the frame backed up before its commit is archived.
    pub commit_lsn: Lsn,
}

/// What `Load` reads: the device row, its newest epoch and that epoch's cursors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub public_key: [u8; 32],
    pub hardware_id: String,
    pub certificate: Vec<u8>,
    pub state: DeviceState,
    pub epoch: Option<Epoch>,
    /// The newest epoch was retired after a conflict and nothing has replaced it yet.
    pub retired: bool,
    pub classes: [ClassRecord; 3],
    /// Signed bytes of the quarantined frames kept now, per class, over every epoch.
    pub quarantined_bytes: [u64; 3],
    /// Issue times of the epochs issued at or after the load's `epochs_since_ms`.
    pub epochs_issued_ms: Vec<u64>,
    /// Its pins. A kind not here follows the fleet's default for its hardware.
    pub artifacts: ArtifactSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

pub trait Store {
    /// Add a device, or replace one, with no epoch and no history.
    fn register(&mut self, device: DeviceKey, reg: Registration) -> Result<(), StoreError>;
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError>;
    /// `None` for a device that was never registered.
    fn load_device(
        &mut self,
        device: &DeviceKey,
        epochs_since_ms: u64,
    ) -> Result<Option<DeviceRecord>, StoreError>;
    /// Apply a group in one transaction, a savepoint per device. One result per request, in
    /// request order. `Err` means nothing was applied.
    fn commit(&mut self, group: &[CommitRequest]) -> Result<Vec<CommitResult>, StoreError>;
    /// Write the backup marks the witness has established for `epoch`.
    fn record_backup(
        &mut self,
        device: &DeviceKey,
        epoch: &Epoch,
        backed_up_next: [u64; 3],
    ) -> Result<(), StoreError>;
    /// Up to `len` bytes of the published body `sha256` from `offset`: fewer only at its end.
    /// `Err` for a body not published, an offset at or past its end, or `len` 0 (the core
    /// never asks for these).
    fn read_chunk(
        &mut self,
        sha256: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, StoreError>;
    /// Keep a device's report as the latest of its kind, replacing the one before. `Err` for a
    /// device never registered.
    fn record_report(&mut self, report: &ArtifactReport) -> Result<(), StoreError>;
    /// Every fleet default there is.
    fn fleet(&mut self) -> Result<Fleet, StoreError>;
}

/// What tests and the hunt read back, and the backup and restore they drive. Not used in
/// production.
pub trait TestStore: Store {
    /// A backup that holds everything committed so far.
    fn snapshot(&mut self);
    /// Return to the last snapshot. Registry changes since it are kept.
    fn restore(&mut self);
    /// The position of the newest commit.
    fn current_lsn(&self) -> Lsn;
    /// Each block of the class's stored frames once, decoded, in the order it first committed. A
    /// block is its first sequence and its hash: a declaration made again holds the same bytes.
    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]>;
    /// Quarantined frames kept now.
    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize;
    /// The class's mark under the device's newest epoch, retired or not.
    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64;
    /// The device's current epoch: `None` before its first, while its newest is retired, and
    /// for a device never registered.
    fn epoch(&self, device: &DeviceKey) -> Option<Epoch>;
    /// Frame rows of a class, one per frame per epoch, in the order they committed.
    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow>;
    /// Drop every quarantined frame of the class that is kept, as an operator does once they
    /// have been looked at. The marks stay.
    fn release_quarantined(&mut self, device: &DeviceKey, class: Class);
    /// Every committed frame numbered above `after`, in commit order: what a decoder reads.
    /// Numbers only grow within a store's life, a restore included (on PostgreSQL the sequence
    /// keeps going after a test snapshot and restore too), so a cursor never needs to rewind.
    fn archive_since(&self, after: u64) -> Vec<Archived>;
    /// Keep `body` under the manifest `signed` holds. Refuses: a manifest that cannot be read;
    /// sha256 or size not the body's; version 0; a (kind, hardware id, version) already
    /// published. The signature is not checked: a device must refuse a forged one, and tests
    /// publish some. One body may be published more than once, so a rollback can re-publish old
    /// content.
    fn publish(&mut self, signed: &[u8], body: &[u8]) -> Result<(), StoreError>;
    /// The default of `kind` for the devices of `hardware_id`: a version published for it, or
    /// none.
    fn set_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: Option<u32>,
    ) -> Result<(), StoreError>;
    /// A device's pin: a version published for its hardware, or none. `Err` for a device never
    /// registered.
    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) -> Result<(), StoreError>;
    /// The latest report per kind for the device, by kind.
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport>;
}
