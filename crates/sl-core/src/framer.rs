//! Which records go in the next frame, when it goes, and building it (engine spec 4.3, 4.4).
//! What goes and when is decided from record headers alone, so asking costs no block reads.
//!
//! Whatever rots in the log, and whatever the limits, a class with an unsent record gets a frame
//! that opens: a framer that failed here would block the class for ever. Only an intact record
//! that `seal` refuses makes it wait, until the recorder has declared that record in a gap.
use alloc::vec;
use alloc::vec::Vec;
use core::slice;

use sl_proto::auth::Signer;
use sl_proto::compress::Compression;
use sl_proto::frame::{
    ChainHash, FrameHeader, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS, SealedBlock, seal,
};
use sl_proto::ids::Class;

use crate::log::DurableLog;
use crate::record::Header;
use crate::storage::{Storage, StorageError};

/// The boots one frame may list.
pub const MAX_BOOTS: usize = 16;
/// A record waits at most this long for company.
pub const FRAME_AFTER_MS: u64 = 60_000;

/// What a device puts in one frame at most. Above the format's own limits, those hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Blocks with their counts and lengths, before compression.
    pub max_body: usize,
    pub max_records: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body: MAX_FRAME_BLOCKS_BYTES,
            max_records: MAX_FRAME_RECORDS,
        }
    }
}

/// The records of the next frame, by header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Never empty.
    pub records: Vec<Header>,
    /// The frame ends at a limit or a hole and not at the end of the log: waiting adds nothing.
    pub full: bool,
}

fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// The longest run of `headers`, a class's records in log order, that makes one frame. The
/// first always goes, whatever `limits` says: a record that could not be sent would block its
/// class for ever, and the log takes none that a frame cannot hold. `None`: no records.
pub fn plan(headers: impl IntoIterator<Item = Header>, limits: &Limits) -> Option<Plan> {
    let max_body = limits.max_body.min(MAX_FRAME_BLOCKS_BYTES);
    let max_records = limits.max_records.min(MAX_FRAME_RECORDS);
    let (mut records, mut boots): (Vec<Header>, Vec<u32>) = (Vec::new(), Vec::new());
    let (mut body, mut count, mut full) = (0usize, 0u32, false);
    for h in headers {
        body += varint_len(h.count.into()) + varint_len(h.len.into()) + h.len as usize;
        count = count.saturating_add(h.count);
        let new_boot = !boots.contains(&h.boot_id);
        if let Some(last) = records.last()
            && (h.first_seq != last.end_seq()
                || body > max_body
                || count > max_records
                || (new_boot && boots.len() == MAX_BOOTS))
        {
            full = true;
            break;
        }
        if new_boot {
            boots.push(h.boot_id);
        }
        records.push(h);
    }
    (!records.is_empty()).then_some(Plan { records, full })
}

impl Plan {
    /// Whether the frame goes now. `catching_up`: the class has unsent records from before the
    /// session became active, or has sent nothing in it yet.
    pub fn is_due(&self, boot_id: u32, now_ms: u64, catching_up: bool) -> bool {
        let oldest = &self.records[0];
        catching_up
            || self.full
            || oldest.boot_id != boot_id
            || now_ms.saturating_sub(oldest.sealed_at_ms) >= FRAME_AFTER_MS
    }

    /// The boots of the records, ascending, as a frame header lists them. The log need not hold
    /// them in that order: an outage declared again is written under the boot it ended in.
    pub fn boot_ids(&self) -> Vec<u32> {
        let mut boots: Vec<u32> = self.records.iter().map(|h| h.boot_id).collect();
        boots.sort_unstable();
        boots.dedup();
        boots
    }
}

/// Who signs a class's frames, and as what.
pub struct Signing<'a> {
    pub device_id: [u8; 16],
    pub epoch: [u8; 16],
    /// Used when this build has it and it makes the frame smaller.
    pub compression: Compression,
    pub signer: &'a dyn Signer,
}

/// A signed frame, and what the message that carries it says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub class: Class,
    pub first_seq: u64,
    pub end_seq: u64,
    pub chain_after: ChainHash,
    pub signed: Vec<u8>,
}

/// The records of `plan` that `seal` refuses in a frame of their own, with `frame` for the rest of
/// the header. It seals each, as only `seal` knows all that it refuses.
fn refused_alone<'a>(
    plan: &'a Plan,
    blocks: &[SealedBlock],
    frame: &FrameHeader,
    signer: &dyn Signer,
) -> Vec<&'a Header> {
    let alone = |record: &Header| FrameHeader {
        first_seq: record.first_seq,
        end_seq: record.end_seq(),
        chain_before: record.chain_before,
        chain_after: record.chain_after(),
        boot_ids: vec![record.boot_id],
        ..frame.clone()
    };
    let records = plan.records.iter().zip(blocks);
    records
        .filter(|(record, block)| seal(&alone(record), slice::from_ref(block), signer).is_err())
        .map(|(record, _)| record)
        .collect()
}

/// The next frame of a class from the log's cursor, which it does not move. `None`: nothing to
/// send now, as nothing is unsent or the class is held (`DurableLog::is_held`). After an error,
/// asking again gives the frame it would have given: until the last read has succeeded nothing
/// changes but the losses noted, and those are true whatever comes after.
///
/// Rot found on the way is noted in the log as an undeclared loss, and the frame ends before it:
/// a record missing between two others shows as a jump in sequence from one frame to the next.
///
/// An intact record that `seal` refuses, which the recorder never writes, is noted too, but the
/// frames stop before it until a durable gap declares it (`DurableLog::lose` says why). The
/// recorder's next `tick` or `flush` writes that gap, and asking again then gives what follows. All
/// such records of one frame are noted together, so that one gap can release them.
///
/// `Io` when the storage cannot be read, or when `seal` refuses the frame but none of its records
/// alone: then nothing says which of them is lost.
pub fn next<S: Storage>(
    log: &mut DurableLog<S>,
    class: Class,
    limits: &Limits,
    s: &Signing,
) -> Result<Option<Built>, StorageError> {
    loop {
        let Some(mut plan) = plan(log.unsent(class)?, limits) else {
            return Ok(None);
        };
        let blocks = log.read_blocks(class, &plan.records)?;
        plan.records.truncate(blocks.len());
        // The first record rotted: the log has noted it, and its next answer starts after it.
        let (Some(first), Some(last)) = (plan.records.first(), plan.records.last()) else {
            continue;
        };
        let mut header = FrameHeader {
            device_id: s.device_id,
            epoch: s.epoch,
            class,
            first_seq: first.first_seq,
            end_seq: last.end_seq(),
            chain_before: first.chain_before,
            chain_after: last.chain_after(),
            compression: Compression::None,
            boot_ids: plan.boot_ids(),
        };
        let Ok(mut signed) = seal(&header, &blocks, s.signer) else {
            let refused = refused_alone(&plan, &blocks, &header, s.signer);
            if refused.is_empty() {
                return Err(StorageError::Io);
            }
            // Noted now and not before, so this ends: `read_blocks` stops at what is noted, and
            // `unsent` gives nothing when that comes first.
            for record in refused {
                log.lose(class, record);
            }
            continue;
        };
        // Compressed only if that is smaller, and never at the cost of the frame: a build
        // without zstd, or a body it makes larger, goes as it is.
        if s.compression != Compression::None {
            header.compression = s.compression;
            if let Ok(packed) = seal(&header, &blocks, s.signer)
                && packed.len() < signed.len()
            {
                signed = packed;
            }
        }
        return Ok(Some(Built {
            class,
            first_seq: header.first_seq,
            end_seq: header.end_seq,
            chain_after: header.chain_after,
            signed,
        }));
    }
}
