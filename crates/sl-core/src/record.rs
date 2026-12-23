//! One log record: header, block, trailer (spec 4.1). The header places and describes the
//! block; the trailer repeats what is needed to go on after a record whose header rotted.
use alloc::vec::Vec;

use sl_proto::v2::frame::{ChainHash, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS, chain_hash};

/// Not v1's 0xA5, so a v1 log is told apart from a rotted one.
pub const MAGIC: u8 = 0xA6;
pub const TRAILER_MAGIC: u8 = 0x6A;
pub const VERSION: u8 = 2;
pub const HEADER_LEN: usize = 102;
pub const TRAILER_LEN: usize = 53;
pub const OVERHEAD: usize = HEADER_LEN + TRAILER_LEN;
/// A frame writes each block's count and length before it, as varints of at most 3 bytes here.
/// So one record always fits in a frame.
pub const MAX_RECORD_BLOCK: usize = MAX_FRAME_BLOCKS_BYTES - 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub boot_id: u32,
    /// Monotonic ms of that boot.
    pub sealed_at_ms: u64,
    pub first_seq: u64,
    pub count: u32,
    pub len: u32,
    pub chain_before: ChainHash,
    pub hash: ChainHash,
    pub block_crc: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer {
    pub first_seq: u64,
    pub count: u32,
    pub len: u32,
    pub chain_after: ChainHash,
}

fn array<const N: usize>(raw: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&raw[at..at + N]);
    out
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(raw, at))
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(raw, at))
}

/// Whether a record may state these: what `append` accepts, so what a sound one holds.
fn plausible(first_seq: u64, count: u32, len: u32) -> bool {
    (1..=MAX_FRAME_RECORDS).contains(&count)
        && len as usize <= MAX_RECORD_BLOCK
        && first_seq.checked_add(u64::from(count)).is_some()
}

impl Header {
    pub fn end_seq(&self) -> u64 {
        self.first_seq.saturating_add(u64::from(self.count))
    }

    pub fn chain_after(&self) -> ChainHash {
        chain_hash(&self.chain_before, self.first_seq, self.count, &self.hash)
    }

    /// Bytes of the whole record.
    pub fn record_len(&self) -> u64 {
        OVERHEAD as u64 + u64::from(self.len)
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut raw = [0u8; HEADER_LEN];
        raw[0] = MAGIC;
        raw[1] = self.version;
        raw[2..6].copy_from_slice(&self.boot_id.to_le_bytes());
        raw[6..14].copy_from_slice(&self.sealed_at_ms.to_le_bytes());
        raw[14..22].copy_from_slice(&self.first_seq.to_le_bytes());
        raw[22..26].copy_from_slice(&self.count.to_le_bytes());
        raw[26..30].copy_from_slice(&self.len.to_le_bytes());
        raw[30..62].copy_from_slice(&self.chain_before);
        raw[62..94].copy_from_slice(&self.hash);
        raw[94..98].copy_from_slice(&self.block_crc.to_le_bytes());
        let crc = crc32fast::hash(&raw[..98]);
        raw[98..].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    /// `None` unless the bytes are a sound header. One of another version is returned as it
    /// reads here, whatever it states, for its version alone: the caller must refuse it, never
    /// take it for damage. Another version's limits and fields may differ.
    pub fn parse(raw: &[u8; HEADER_LEN]) -> Option<Header> {
        if raw[0] != MAGIC || crc32fast::hash(&raw[..98]) != u32_at(raw, 98) {
            return None;
        }
        let h = Header {
            version: raw[1],
            boot_id: u32_at(raw, 2),
            sealed_at_ms: u64_at(raw, 6),
            first_seq: u64_at(raw, 14),
            count: u32_at(raw, 22),
            len: u32_at(raw, 26),
            chain_before: array(raw, 30),
            hash: array(raw, 62),
            block_crc: u32_at(raw, 94),
        };
        (h.version != VERSION || plausible(h.first_seq, h.count, h.len)).then_some(h)
    }
}

impl Trailer {
    pub fn of(h: &Header) -> Trailer {
        Trailer {
            first_seq: h.first_seq,
            count: h.count,
            len: h.len,
            chain_after: h.chain_after(),
        }
    }

    pub fn end_seq(&self) -> u64 {
        self.first_seq + u64::from(self.count)
    }

    pub fn encode(&self) -> [u8; TRAILER_LEN] {
        let mut raw = [0u8; TRAILER_LEN];
        raw[0] = TRAILER_MAGIC;
        raw[1..9].copy_from_slice(&self.first_seq.to_le_bytes());
        raw[9..13].copy_from_slice(&self.count.to_le_bytes());
        raw[13..17].copy_from_slice(&self.len.to_le_bytes());
        raw[17..49].copy_from_slice(&self.chain_after);
        let crc = crc32fast::hash(&raw[..49]);
        raw[49..].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn parse(raw: &[u8]) -> Option<Trailer> {
        if raw.len() != TRAILER_LEN
            || raw[0] != TRAILER_MAGIC
            || crc32fast::hash(&raw[..49]) != u32_at(raw, 49)
        {
            return None;
        }
        let t = Trailer {
            first_seq: u64_at(raw, 1),
            count: u32_at(raw, 9),
            len: u32_at(raw, 13),
            chain_after: array(raw, 17),
        };
        plausible(t.first_seq, t.count, t.len).then_some(t)
    }
}

/// The last sound trailer in `tail`, the bytes after the last readable record, whose sequence
/// does not go back below `floor` and whose record fits in `tail`; and where it ends.
pub fn last_trailer(tail: &[u8], floor: u64) -> Option<(Trailer, usize)> {
    (TRAILER_LEN..=tail.len()).rev().find_map(|end| {
        let t = Trailer::parse(&tail[end - TRAILER_LEN..end])?;
        (t.first_seq >= floor && OVERHEAD + t.len as usize <= end).then_some((t, end))
    })
}

/// The whole record, and its header.
pub fn build(
    boot_id: u32,
    sealed_at_ms: u64,
    first_seq: u64,
    count: u32,
    chain_before: ChainHash,
    hash: ChainHash,
    block: &[u8],
) -> (Header, Vec<u8>) {
    let header = Header {
        version: VERSION,
        boot_id,
        sealed_at_ms,
        first_seq,
        count,
        len: block.len() as u32,
        chain_before,
        hash,
        block_crc: crc32fast::hash(block),
    };
    let mut out = Vec::with_capacity(OVERHEAD + block.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(block);
    out.extend_from_slice(&Trailer::of(&header).encode());
    (header, out)
}
