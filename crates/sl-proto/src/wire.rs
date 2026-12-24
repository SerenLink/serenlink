//! Protobuf messages. Field tags are the contract: never reuse or renumber one.
//!
//! "spec" in this file is the device engine spec,
//! `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`.
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Clone, PartialEq, prost::Message)]
pub struct Envelope {
    #[prost(
        oneof = "Body",
        tags = "1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"
    )]
    pub body: Option<Body>,
}

impl Envelope {
    pub fn of(body: Body) -> Self {
        Self { body: Some(body) }
    }
}

/// Tag 5 (`Batch`, protocol 1's unsigned blocks) is retired and must not be reused.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Body {
    #[prost(message, tag = "1")]
    Hello(Hello),
    #[prost(message, tag = "2")]
    Challenge(Challenge),
    #[prost(message, tag = "3")]
    Auth(Auth),
    #[prost(message, tag = "4")]
    Welcome(Welcome),
    #[prost(message, tag = "6")]
    Ack(Ack),
    #[prost(message, tag = "7")]
    Rewind(Rewind),
    #[prost(message, tag = "8")]
    Credit(Credit),
    #[prost(message, tag = "9")]
    Resync(Resync),
    #[prost(message, tag = "10")]
    Offer(Offer),
    #[prost(message, tag = "11")]
    Fetch(Fetch),
    #[prost(message, tag = "12")]
    Chunk(Chunk),
    #[prost(message, tag = "13")]
    Report(Report),
    #[prost(message, tag = "14")]
    Frame(Frame),
    #[prost(message, tag = "15")]
    UpdateRequired(UpdateRequired),
}

/// Server → device: the artifacts the device should have, each newer than what its Hello
/// said it runs. A later `Offer` replaces this one; an empty one means stop.
///
/// Tag 1 is retired and must not be reused: it held format 1 manifests.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Offer {
    /// Signed release manifests (`crate::manifest`), as their COSE bytes.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub signed: Vec<Vec<u8>>,
}

/// Device → server: the next chunk of an offered artifact, from `offset`.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Fetch {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(uint32, tag = "2")]
    pub version: u32,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
}

/// Server → device: up to `MAX_CHUNK` bytes of the body at `offset`. Empty `bytes` means the
/// artifact asked for is no longer offered.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Chunk {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(uint32, tag = "2")]
    pub version: u32,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub bytes: Vec<u8>,
}

/// Device → server: what became of an artifact: an `Outcome`, and why unless applied. `reason`
/// is a `crate::refusal::Refusal` code when refused, and an `artifact::Reason` when failed.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Report {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(uint32, tag = "2")]
    pub version: u32,
    #[prost(uint32, tag = "3")]
    pub outcome: u32,
    #[prost(uint32, tag = "4")]
    pub reason: u32,
}

/// Device → server, first message of a session.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Hello {
    #[prost(uint32, repeated, tag = "1")]
    pub protocol_versions: Vec<u32>,
    #[prost(bytes = "vec", tag = "2")]
    pub device_id: Vec<u8>,
    /// Empty when the device has no epoch yet.
    #[prost(bytes = "vec", tag = "3")]
    pub epoch: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    pub cursors: Vec<Cursor>,
    #[prost(uint32, tag = "5")]
    pub firmware_version: u32,
    #[prost(uint32, tag = "6")]
    pub config_version: u32,
    #[prost(uint32, tag = "7")]
    pub table_version: u32,
    #[prost(uint32, tag = "8")]
    pub trust_version: u32,
    /// 1 to 64 bytes; what the device certificate and every manifest name.
    #[prost(string, tag = "9")]
    pub hardware_id: String,
    #[prost(message, optional, tag = "10")]
    pub capabilities: Option<Capabilities>,
}

/// What a device can read. The server sends nothing a device did not declare.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Capabilities {
    #[prost(uint32, repeated, tag = "1")]
    pub compressions: Vec<u32>,
    #[prost(uint32, repeated, tag = "2")]
    pub block_versions: Vec<u32>,
}

/// What the device still holds for one class.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Cursor {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub first_retained_seq: u64,
    #[prost(uint64, tag = "3")]
    pub next_seq: u64,
}

/// Carries no check: the signature covers everything the device acts on (spec 5.1).
/// Tag 2 (`server_identity_proof`, never filled) is retired and must not be reused.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Challenge {
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
    /// A `SignedIdentityCert`.
    #[prost(bytes = "vec", tag = "3")]
    pub identity_cert: Vec<u8>,
    /// The identity key's signature over `identity::server_message`.
    #[prost(bytes = "vec", tag = "4")]
    pub identity_sig: Vec<u8>,
}

/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Auth {
    #[prost(bytes = "vec", tag = "1")]
    pub signature: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum DeviceState {
    /// May connect; nothing it sends is stored.
    Unclaimed = 0,
    Active = 1,
    /// Every upload pauses, whatever its class: the device records on and keeps what it seals,
    /// and only the control lane works (spec 5.4).
    Hold = 2,
    Revoked = 3,
    /// Keeps reporting to its owner; cannot be reclaimed.
    Stolen = 4,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Welcome {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(enumeration = "DeviceState", tag = "2")]
    pub state: i32,
    #[prost(uint64, tag = "3")]
    pub server_time_ms: u64,
    /// The epoch the device must use from now on. Always 16 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub epoch: Vec<u8>,
    #[prost(message, repeated, tag = "5")]
    pub marks: Vec<Mark>,
    /// `fields_check` of this Welcome, taken by the server when it sends. The device believes
    /// the marks and the epoch only when it matches: one flipped bit in a mark's
    /// `backed_up_next` would otherwise stay inside the bounds the device checks and trim a
    /// record no backup holds. A Welcome without it is malformed.
    #[prost(bytes = "vec", tag = "6")]
    pub check: Vec<u8>,
    /// Every protocol version the server speaks.
    #[prost(uint32, repeated, tag = "7")]
    pub protocol_versions: Vec<u32>,
}

impl Welcome {
    /// First 8 bytes of SHA-256 over tags 1 to 5, the marks included, then 7, under a context
    /// of its own. Like every check on a message, it guards against damage on the way and not
    /// against the sender, who can take it over whatever it likes to claim.
    pub fn fields_check(&self) -> [u8; 8] {
        checked(b"serenlink-p2-welcome", |h| {
            h.update(self.protocol_version.to_le_bytes());
            h.update(self.state.to_le_bytes());
            h.update(self.server_time_ms.to_le_bytes());
            update_bytes(h, &self.epoch);
            h.update((self.marks.len() as u32).to_le_bytes());
            for mark in &self.marks {
                h.update(mark.class.to_le_bytes());
                h.update(mark.committed_next.to_le_bytes());
                h.update(mark.backed_up_next.to_le_bytes());
                update_bytes(h, &mark.chain);
            }
            h.update((self.protocol_versions.len() as u32).to_le_bytes());
            for v in &self.protocol_versions {
                h.update(v.to_le_bytes());
            }
        })
    }

    /// This Welcome with its check taken over it as it stands.
    pub fn with_check(mut self) -> Self {
        self.check = self.fields_check().to_vec();
        self
    }

    /// Whether the check is present and matches the other fields.
    pub fn is_intact(&self) -> bool {
        self.check == self.fields_check()
    }
}

/// Server's position for one class. Both values are exclusive. A mark travels only inside a
/// Welcome, and the Welcome's check covers it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Mark {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub committed_next: u64,
    #[prost(uint64, tag = "3")]
    pub backed_up_next: u64,
    /// 32-byte chain at `committed_next`: what the last frame committed for this class in this
    /// epoch said its records end in. Empty when nothing has been committed. The device
    /// compares it with its own log.
    #[prost(bytes = "vec", tag = "4")]
    pub chain: Vec<u8>,
}

/// The construction every message check shares: the first 8 bytes of SHA-256 over a context
/// naming the message kind, then the message's fields. Each kind has its own context and none
/// is a prefix of another, so a check taken over one kind of message never validates
/// another's fields, even when a flipped bit turns one kind into another on the way.
fn checked(context: &[u8], fields: impl FnOnce(&mut Sha256)) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(context);
    fields(&mut hasher);
    let mut check = [0u8; 8];
    check.copy_from_slice(&hasher.finalize()[..8]);
    check
}

/// A variable-length field, after its length, so that no byte can move between two fields.
fn update_bytes(hasher: &mut Sha256, field: &[u8]) {
    hasher.update((field.len() as u32).to_le_bytes());
    hasher.update(field);
}

/// Sequences below `committed_next` are in the database; below `backed_up_next` they are
/// also archived off the node, and only those may be trimmed by the device.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Ack {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub committed_next: u64,
    #[prost(uint64, tag = "3")]
    pub backed_up_next: u64,
    /// `fields_check` of this Ack, taken by the server when it sends. The device trims on
    /// `backed_up_next`, and one flipped bit there can stay inside the bounds it checks, so
    /// it acts on an Ack only when this matches. An Ack without it is malformed.
    #[prost(bytes = "vec", tag = "4")]
    pub check: Vec<u8>,
}

impl Ack {
    /// First 8 bytes of SHA-256 over tags 1 to 3, under a context of its own. Tags 5 and 6
    /// (M5) are outside it. Integrity against damage on the way, not authentication.
    pub fn fields_check(&self) -> [u8; 8] {
        checked(b"serenlink-p2-ack", |h| {
            h.update(self.class.to_le_bytes());
            h.update(self.committed_next.to_le_bytes());
            h.update(self.backed_up_next.to_le_bytes());
        })
    }

    /// This Ack with its check taken over it as it stands.
    pub fn with_check(mut self) -> Self {
        self.check = self.fields_check().to_vec();
        self
    }

    /// Whether the check is present and matches the other fields.
    pub fn is_intact(&self) -> bool {
        self.check == self.fields_check()
    }
}

/// Server asks for everything from `from_seq` again.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Rewind {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub from_seq: u64,
    /// `fields_check` of this Rewind, taken by the server when it sends. The device moves
    /// its upload cursor only when it matches. A Rewind without it is malformed.
    #[prost(bytes = "vec", tag = "3")]
    pub check: Vec<u8>,
}

impl Rewind {
    /// First 8 bytes of SHA-256 over tags 1 and 2, under a context of its own. Integrity
    /// against damage on the way, not authentication.
    pub fn fields_check(&self) -> [u8; 8] {
        checked(b"serenlink-p2-rewind", |h| {
            h.update(self.class.to_le_bytes());
            h.update(self.from_seq.to_le_bytes());
        })
    }

    /// This Rewind with its check taken over it as it stands.
    pub fn with_check(mut self) -> Self {
        self.check = self.fields_check().to_vec();
        self
    }

    /// Whether the check is present and matches the other fields.
    pub fn is_intact(&self) -> bool {
        self.check == self.fields_check()
    }
}

/// Adds `bytes` of upload allowance for one class. It carries no check because it only
/// paces: a damaged one lets the device send more or less than the server meant, and every
/// frame sent is still checked and acknowledged on its own. Nothing is trimmed or skipped on
/// its word. What a frame takes of it is [`frame_charge`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct Credit {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub bytes: u64,
}

/// The least credit a frame costs its class.
pub const MIN_FRAME_CHARGE: u64 = 4_096;

/// What a frame of `signed_len` bytes costs its class's credit: its length, and no less than
/// `MIN_FRAME_CHARGE`, since each frame has a fixed cost to handle however short it is. The
/// device spends it, the server takes it, and the server gives it back or withholds it once the
/// frame is committed. All of them must use the same amount, or credit is lost.
pub fn frame_charge(signed_len: usize) -> u64 {
    (signed_len as u64).max(MIN_FRAME_CHARGE)
}

/// Device → server, in reply to a Welcome whose marks contradict the device's log: the
/// server holds something under this epoch that this device did not send. The server starts
/// a fresh epoch and sends a new Welcome.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Resync {}

/// Device → server: one signed frame (`crate::frame`). Fields 1 to 3 and 5 repeat its signed
/// header, so that the server can place a frame it cannot open.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Frame {
    #[prost(uint32, tag = "1")]
    pub class: u32,
    #[prost(uint64, tag = "2")]
    pub first_seq: u64,
    /// Exclusive.
    #[prost(uint64, tag = "3")]
    pub end_seq: u64,
    /// Where the upload cursor of the class stood just before this frame. Required.
    #[prost(uint64, optional, tag = "4")]
    pub cursor_seq: Option<u64>,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub chain_after: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub frame: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    pub check: Vec<u8>,
}

impl Frame {
    /// The check over tags 1 to 6. A frame without a cursor is malformed whatever its check;
    /// it is hashed here as 0.
    pub fn fields_check(&self) -> [u8; 8] {
        checked(b"serenlink-p2-frame", |h| {
            h.update(self.class.to_le_bytes());
            h.update(self.first_seq.to_le_bytes());
            h.update(self.end_seq.to_le_bytes());
            h.update(self.cursor_seq.unwrap_or(0).to_le_bytes());
            update_bytes(h, &self.chain_after);
            update_bytes(h, &self.frame);
        })
    }

    pub fn with_check(mut self) -> Self {
        self.check = self.fields_check().to_vec();
        self
    }

    pub fn is_intact(&self) -> bool {
        self.check == self.fields_check()
    }
}

/// Server → device: no protocol version in common, or only ones the trust store has retired
/// (`min_full_version`). An `Offer` follows.
///
/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct UpdateRequired {
    #[prost(uint32, repeated, tag = "1")]
    pub protocol_versions: Vec<u32>,
}
