//! Types the gateway shares with the reference server and the simulator. Only data lives
//! here: the reference server keeps its own logic and constants, so the two stay independent
//! statements of the protocol.
use sl_proto::artifact::{ArtifactKind, Outcome};
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::ChainHash;
use sl_proto::wire::Envelope;

use crate::check::QuarantineReason;

pub type SessionId = u64;
pub type DeviceKey = [u8; 16];
pub type Epoch = [u8; 16];

/// A position in the server's write-ahead log. A commit is backed up once the
/// archive has passed the position of its commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// A device presented an epoch the server does not hold for it.
    StaleEpoch(DeviceKey),
    /// A device claims to have written less than the server has already committed.
    CursorBelowMark(DeviceKey),
    /// A device found that the server's marks describe a history other than its own.
    Diverged(DeviceKey),
    /// A frame contradicts what is already accepted: it ends where the last one ended with
    /// another chain, lies across the mark, or does not chain from it.
    HashConflict(DeviceKey, Class, u64),
    /// A frame could not be opened, or its signed header is not what it was sent as. It was
    /// kept as it came.
    Quarantined(DeviceKey, Class, u64, QuarantineReason),
    /// A frame that is not a resend did not start from the server's mark, by the device's own
    /// account of where its cursor stood: it overtook another frame, or one before it never
    /// arrived. Nothing was kept or acknowledged, and the session was closed.
    OutOfOrder(DeviceKey, Class, u64),
    /// A frame did not arrive as the device sent it: it does not match its check. Nothing was
    /// kept or acknowledged, and the session was closed: the device still holds what it sealed.
    Damaged(DeviceKey, Class, u64),
    BadSignature(DeviceKey),
    /// A revoked device proved itself: it is refused.
    RevokedDevice(DeviceKey),
    /// A device proved itself and named other hardware than its certificate does.
    WrongHardware(DeviceKey),
    /// The same frame arrived damaged for the third time. The device is
    /// asked to wait before its next session.
    RepeatedDamage(DeviceKey, Class, u64),
    /// More fresh epochs than the limit within the window: two copies of the device are
    /// taking the epoch from each other. The device was moved to `Hold`.
    EpochFight(DeviceKey),
    /// A device reported an artifact refused or failed.
    Artifact {
        device: DeviceKey,
        kind: ArtifactKind,
        version: u32,
        outcome: Outcome,
        /// As the device sent it: see `store::ArtifactReport`.
        reason: u32,
    },
}

impl Alert {
    /// Raised by the gateway's own limits, which the reference server does not have.
    pub fn gateway_only(&self) -> bool {
        matches!(self, Alert::RepeatedDamage(..) | Alert::EpochFight(..))
    }
}

/// A block the server holds, decoded.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredBlock {
    pub epoch: Epoch,
    pub first_seq: u64,
    pub hash: ChainHash,
    pub block: Block,
}

/// What a server answers on one session, and whether it closes it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reply {
    pub out: Vec<Envelope>,
    pub close: bool,
}

impl Reply {
    pub fn send(out: Vec<Envelope>) -> Self {
        Self { out, close: false }
    }

    pub fn close() -> Self {
        Self {
            out: Vec::new(),
            close: true,
        }
    }
}

/// Messages for a session that became due outside its own exchange: a commit that completed
/// late, or a session closed because another device's commit failed with its own.
#[derive(Clone, Debug, PartialEq)]
pub struct Deferred {
    pub sid: SessionId,
    pub out: Vec<Envelope>,
    pub close: bool,
}
