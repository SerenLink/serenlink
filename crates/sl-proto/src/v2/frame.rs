//! Frames (spec 3.3, ADR 0004–0005): the unit of upload, acknowledgement and signature. A
//! frame carries one class's contiguous sealed blocks (up to 60 s of them, plus backlog) as
//! a COSE_Sign1 signed by the device key. Its header names the device, epoch, class,
//! sequence range and the chain hash before the first block and after the last; a verifier
//! recomputes the chain from the blocks, so one signature covers content, order and
//! continuity, and the blocks' time anchors carry the timeline.
//!
//! Compressed blocks are exactly one zstd frame: a second or a skippable frame, or any trailing
//! byte, is `Malformed`, and one whose window is over 8 MiB is `TooLarge`.
//!
//! v2 hashes are full SHA-256 with a domain prefix: the device owner chooses what is hashed,
//! so continuity across frames must not rest on a truncated hash.
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::block::{Block, Entry, get_varint};
use super::cbor::{self, bytes, map, uint};
use super::device_cert::DeviceCert;
use super::identity::IdentityCert;
use super::refusal::Refusal;
use super::signed::{self, Kind};
use super::trust::TrustStore;
use crate::auth::Signer;
use crate::compress::{Compression, compress, decompress_one};
use crate::error::DecodeError;
use crate::ids::Class;
use crate::record::Gap;
use crate::varint::put_u64;

/// The blocks of one frame, before compression.
pub const MAX_FRAME_BLOCKS_BYTES: usize = 256 * 1024;
/// A whole signed frame: the blocks, their framing, the header and the signature.
pub const MAX_FRAME_BYTES: usize = MAX_FRAME_BLOCKS_BYTES + 8 * 1024;
/// The records of one frame, summed over its blocks (spec 3.3). Bytes alone cannot bound a
/// frame: a packed run of equal values takes about a byte for any number of samples, so the
/// record allowance is what bounds the decoder's allocation.
pub const MAX_FRAME_RECORDS: u32 = 65_536;
const MAX_BOOT_IDS: usize = 16;

pub type ChainHash = [u8; 32];

/// SHA-256 over a domain prefix and the encoded, uncompressed block.
pub fn block_hash(encoded: &[u8]) -> ChainHash {
    let mut h = Sha256::new();
    h.update(b"serenlink/v2/block\0");
    h.update(encoded);
    h.finalize().into()
}

/// Extend a class's running hash by one block; the first block chains from all zeros.
pub fn chain_hash(prev: &ChainHash, first_seq: u64, count: u32, block: &ChainHash) -> ChainHash {
    let mut h = Sha256::new();
    h.update(b"serenlink/v2/chain\0");
    h.update(prev);
    h.update(first_seq.to_le_bytes());
    h.update(count.to_le_bytes());
    h.update(block);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlock {
    pub first_seq: u64,
    pub count: u32,
    /// The block as sealed into the log, uncompressed.
    pub encoded: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub device_id: [u8; 16],
    pub epoch: [u8; 16],
    pub class: Class,
    pub first_seq: u64,
    pub end_seq: u64,
    pub chain_before: ChainHash,
    pub chain_after: ChainHash,
    pub compression: Compression,
    /// The boots the blocks come from: strictly ascending, each used by at least one block.
    pub boot_ids: Vec<u32>,
}

/// What a frame's blocks say, for a verifier's report (spec 3.5): the data's UTC span, from
/// the blocks' valid time anchors; the gaps; and the logbook entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The first and last sample time in UTC ms, if any block of a boot carries a valid anchor.
    pub data_utc_ms: Option<(u64, u64)>,
    /// Samples whose boot has no valid anchor in this frame, so no UTC time.
    pub unanchored_samples: u64,
    pub gaps: Vec<Gap>,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub blocks: Vec<SealedBlock>,
    pub summary: Summary,
}

/// Sign `blocks` as one frame. `header.end_seq` and `header.chain_after` are computed from
/// the blocks; the values passed in are ignored. It refuses what `open` would refuse. Of the
/// boot ids: as `NonCanonical`, ids not strictly ascending (it does not sort them); as
/// `Malformed`, none listed, more than 16, a block whose boot is not listed, a listed boot no
/// block uses. Each block is decoded, within the frame's record cap: one that does not decode is
/// refused as `open` refuses it (another version byte is `Unsupported`, a second encoding
/// `NonCanonical`, anything else `Malformed`), and one whose count is not its records is
/// `Malformed`.
pub fn seal(
    header: &FrameHeader,
    blocks: &[SealedBlock],
    device: &dyn Signer,
) -> Result<Vec<u8>, Refusal> {
    if blocks.is_empty() || header.boot_ids.is_empty() || header.boot_ids.len() > MAX_BOOT_IDS {
        return Err(Refusal::Malformed);
    }
    if !cbor::ascending(header.boot_ids.iter()) {
        return Err(Refusal::NonCanonical);
    }
    let mut seq = header.first_seq;
    let mut chain = header.chain_before;
    let mut body = Vec::new();
    let mut records: u32 = 0;
    for b in blocks {
        if b.first_seq != seq || b.count == 0 {
            return Err(Refusal::Malformed);
        }
        records = records
            .checked_add(b.count)
            .filter(|r| *r <= MAX_FRAME_RECORDS)
            .ok_or(Refusal::TooLarge)?;
        chain = chain_hash(&chain, seq, b.count, &block_hash(&b.encoded));
        put_u64(&mut body, u64::from(b.count));
        put_u64(&mut body, b.encoded.len() as u64);
        body.extend_from_slice(&b.encoded);
        seq = seq
            .checked_add(u64::from(b.count))
            .ok_or(Refusal::Malformed)?;
    }
    if body.len() > MAX_FRAME_BLOCKS_BYTES {
        return Err(Refusal::TooLarge);
    }
    let mut boots = Vec::with_capacity(blocks.len());
    for b in blocks {
        boots.push(checked_block(&b.encoded, b.count, &header.boot_ids)?.boot_id);
    }
    if !all_used(&header.boot_ids, &boots) {
        return Err(Refusal::Malformed);
    }
    let packed = compress(header.compression, &body).map_err(|_| Refusal::Unsupported)?;
    let payload = cbor::encode(&map(vec![
        (1, bytes(&header.device_id)),
        (2, bytes(&header.epoch)),
        (3, uint(u64::from(header.class as u8))),
        (4, uint(header.first_seq)),
        (5, uint(seq)),
        (6, bytes(&header.chain_before)),
        (7, bytes(&chain)),
        (8, uint(u64::from(header.compression as u8))),
        (
            9,
            Value::Array(
                header
                    .boot_ids
                    .iter()
                    .map(|b| uint(u64::from(*b)))
                    .collect(),
            ),
        ),
        (10, bytes(&packed)),
    ]));
    signed::capped(
        signed::seal_one(Kind::Frame, payload, device),
        MAX_FRAME_BYTES,
    )
}

/// Decode a block against what its frame says of it: it holds exactly `count` records and
/// belongs to a boot the header lists. `count` is the decoder's allowance, so a caller caps it
/// first.
fn checked_block(encoded: &[u8], count: u32, boot_ids: &[u32]) -> Result<Block, Refusal> {
    let block = Block::decode_bounded(encoded, count).map_err(block_refusal)?;
    if block.record_count() != count || !boot_ids.contains(&block.boot_id) {
        return Err(Refusal::Malformed);
    }
    Ok(block)
}

/// Whether every boot id a header lists is the boot of at least one block: `used` holds the
/// blocks' boots. The other way round, a block's boot being listed, is checked block by block.
fn all_used(listed: &[u32], used: &[u32]) -> bool {
    listed.iter().all(|b| used.contains(b))
}

/// Why a frame is refused for an error in one of its blocks or their framing (spec 7): a block
/// version this build does not read is a codec it does not carry, a second encoding of what
/// could be read is `NonCanonical`, and anything else is `Malformed`.
fn block_refusal(e: DecodeError) -> Refusal {
    match e {
        DecodeError::UnsupportedVersion(_) => Refusal::Unsupported,
        DecodeError::NonCanonical => Refusal::NonCanonical,
        _ => Refusal::Malformed,
    }
}

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, Refusal> {
    get_varint(buf, pos).map_err(block_refusal)
}

/// A frame's valid anchors as (boot, mono, UTC), sorted by boot then mono. The sort is
/// stable, so anchors equal on both keep their order in the frame.
struct Anchors(Vec<(u32, u64, u64)>);

impl Anchors {
    fn of(decoded: &[Block]) -> Self {
        let mut anchors: Vec<(u32, u64, u64)> = decoded
            .iter()
            .flat_map(|b| {
                b.anchors
                    .iter()
                    .filter(|a| a.valid)
                    .map(move |a| (b.boot_id, a.mono_ms, a.utc_ms))
            })
            .collect();
        anchors.sort_by_key(|(b, m, _)| (*b, *m));
        Self(anchors)
    }

    /// Map `mono` to UTC by the latest valid anchor of `boot` at or before it, else the
    /// earliest; of anchors tied on mono, the last in the frame, else the first. A time that
    /// would fall outside `u64` has no UTC time: the sample counts as unanchored. One binary
    /// search: the anchor at or before is the last one up to (boot, mono), the earliest the
    /// first one after it.
    fn to_utc(&self, boot: u32, mono: u64) -> Option<u64> {
        let after = self.0.partition_point(|(b, m, _)| (*b, *m) <= (boot, mono));
        let at_or_before = after.checked_sub(1).and_then(|i| self.0.get(i));
        let &(_, anchor_mono, anchor_utc) = at_or_before
            .filter(|(b, _, _)| *b == boot)
            .or_else(|| self.0.get(after).filter(|(b, _, _)| *b == boot))?;
        if mono >= anchor_mono {
            anchor_utc.checked_add(mono - anchor_mono)
        } else {
            anchor_utc.checked_sub(anchor_mono - mono)
        }
    }
}

/// O((anchors + samples) · log anchors): the anchors are sorted once, then each sample takes
/// one binary search.
fn summarise(decoded: &[Block]) -> Summary {
    let anchors = Anchors::of(decoded);
    let mut summary = Summary::default();
    for b in decoded {
        for (mono, _) in b.columns.iter().flat_map(|c| c.samples.iter()) {
            match anchors.to_utc(b.boot_id, *mono) {
                Some(utc) => {
                    let (lo, hi) = summary.data_utc_ms.unwrap_or((utc, utc));
                    summary.data_utc_ms = Some((lo.min(utc), hi.max(utc)));
                }
                None => summary.unanchored_samples += 1,
            }
        }
        summary.gaps.extend(b.gaps.iter().copied());
        summary.entries.extend(b.entries.iter().cloned());
    }
    summary
}

pub fn open(signed_frame: &[u8], device_public: &[u8; 32]) -> Result<Frame, Refusal> {
    let payload = signed::open_one(signed_frame, Kind::Frame, MAX_FRAME_BYTES, device_public)?;
    let m = cbor::decode(&payload, MAX_FRAME_BYTES, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10])?;
    let class = u8::try_from(m.u64(3)?)
        .ok()
        .and_then(Class::from_u8)
        .ok_or(Refusal::Malformed)?;
    let compression = u8::try_from(m.u64(8)?)
        .ok()
        .and_then(Compression::from_u8)
        .ok_or(Refusal::Unsupported)?;
    let boot_ids = m.array(9)?;
    if boot_ids.len() > MAX_BOOT_IDS {
        return Err(Refusal::Malformed);
    }
    let header = FrameHeader {
        device_id: cbor::fixed(m.bytes(1)?)?,
        epoch: cbor::fixed(m.bytes(2)?)?,
        class,
        first_seq: m.u64(4)?,
        end_seq: m.u64(5)?,
        chain_before: cbor::fixed(m.bytes(6)?)?,
        chain_after: cbor::fixed(m.bytes(7)?)?,
        compression,
        boot_ids: boot_ids
            .iter()
            .map(|b| u32::try_from(cbor::as_u64(b)?).map_err(|_| Refusal::Malformed))
            .collect::<Result<Vec<_>, _>>()?,
    };
    if !cbor::ascending(header.boot_ids.iter()) {
        return Err(Refusal::NonCanonical);
    }
    let body =
        decompress_one(compression, m.bytes(10)?, MAX_FRAME_BLOCKS_BYTES).map_err(|e| match e {
            DecodeError::Unsupported => Refusal::Unsupported,
            DecodeError::BadLength => Refusal::TooLarge,
            _ => Refusal::Malformed,
        })?;
    let mut pos = 0;
    let mut seq = header.first_seq;
    let mut chain = header.chain_before;
    let mut blocks = Vec::new();
    let mut decoded = Vec::new();
    let mut records: u32 = 0;
    while pos < body.len() {
        let count = u32::try_from(varint(&body, &mut pos)?)
            .ok()
            .filter(|c| *c > 0)
            .ok_or(Refusal::Malformed)?;
        // The frame's record cap, before any block is decoded: the counts are the decoder's
        // allowance, so they bound what decoding allocates.
        records = records
            .checked_add(count)
            .filter(|r| *r <= MAX_FRAME_RECORDS)
            .ok_or(Refusal::TooLarge)?;
        let len = usize::try_from(varint(&body, &mut pos)?).map_err(|_| Refusal::Malformed)?;
        let end = pos
            .checked_add(len)
            .filter(|e| *e <= body.len())
            .ok_or(Refusal::Malformed)?;
        let encoded = body[pos..end].to_vec();
        pos = end;
        // The header's claims are checked against the blocks themselves.
        decoded.push(checked_block(&encoded, count, &header.boot_ids)?);
        chain = chain_hash(&chain, seq, count, &block_hash(&encoded));
        blocks.push(SealedBlock {
            first_seq: seq,
            count,
            encoded,
        });
        seq = seq
            .checked_add(u64::from(count))
            .ok_or(Refusal::Malformed)?;
    }
    if blocks.is_empty() || seq != header.end_seq {
        return Err(Refusal::Malformed);
    }
    let boots: Vec<u32> = decoded.iter().map(|b| b.boot_id).collect();
    if !all_used(&header.boot_ids, &boots) {
        return Err(Refusal::Malformed);
    }
    if chain != header.chain_after {
        return Err(Refusal::BrokenChain);
    }
    Ok(Frame {
        header,
        blocks,
        summary: summarise(&decoded),
    })
}

/// Frame ← device certificate ← identity certificate ← trust store, with no trust in
/// SerenLink's server. `registered_ms` is the frame's proven registration time and
/// `cert_registered_ms` the device certificate's, if any (evidence, Task 12): device
/// revocations take effect from their stated time for the frame, identity revocations for the
/// certificate the identity signed, and only when the time is proven.
pub fn verify_chain_at(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    store: &TrustStore,
    registered_ms: Option<u64>,
    cert_registered_ms: Option<u64>,
) -> Result<(Frame, DeviceCert), Refusal> {
    let identity = IdentityCert::open_at(identity_cert, store, None, None, cert_registered_ms)?;
    let device = DeviceCert::open(device_cert, &identity.public_key)?;
    if !identity.hardware_ids.is_empty() && !identity.hardware_ids.contains(&device.hardware_id) {
        return Err(Refusal::WrongHardware);
    }
    if !store.device_ok(device.serial, registered_ms) {
        return Err(Refusal::Revoked);
    }
    let f = open(frame, &device.public_key)?;
    if f.header.device_id != device.device_id {
        return Err(Refusal::WrongDevice);
    }
    Ok((f, device))
}

pub fn verify_chain(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    store: &TrustStore,
) -> Result<(Frame, DeviceCert), Refusal> {
    verify_chain_at(frame, device_cert, identity_cert, store, None, None)
}
