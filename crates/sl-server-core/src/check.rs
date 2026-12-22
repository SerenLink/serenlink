//! The checks a batch passes before it reaches the core. They need no state, so
//! the shell runs them in the connection task, off the core's thread, and `SyncGateway` runs
//! the same function inline. A block is decoded only as far as the record count its batch
//! claims, so the work a batch buys is bounded by `MAX_RECORDS`.
use sl_proto::block::{Block, MAX_BLOCK_BYTES, block_hash};
use sl_proto::compress::{Compression, decompress};
use sl_proto::ids::Class;
use sl_proto::wire::Batch;

/// Most records one batch may claim.
pub const MAX_RECORDS: u32 = 1 << 16;
/// The frame format whose payload is a block this server reads.
pub const FRAME_FORMAT: u32 = 1;

/// A batch's header, once its check has matched and every field has the size it must.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub class: Class,
    pub first_seq: u64,
    pub count: u32,
    /// `first_seq + count`.
    pub end_seq: u64,
    pub cursor_seq: u64,
    pub format_version: u32,
    pub compression: u32,
    pub hash: [u8; 16],
    pub chain: [u8; 16],
}

/// What the server makes of the block inside a batch.
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    /// Decoded to exactly the records its batch claims.
    Block(Box<Block>),
    /// Nothing says the bytes are other than what the device sealed, and this server still
    /// cannot read them: more records than a batch may claim, or a block that matches its
    /// hash and does not decode to the records claimed. Set aside; the mark moves.
    Unreadable,
    /// A frame format this server does not read, set aside without its hash checked: a later
    /// format may hash differently.
    UnknownFormat,
    /// The bytes are not the ones the hash was taken over: they do not decompress, they
    /// decompress to something else, or the compression is one this server cannot undo and
    /// so cannot check. Sending again can bring the right ones.
    Damaged,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Closes the session without an alert: a class this server does not know, no check, a
    /// hash or chain of the wrong size, an end that overflows, no stated cursor, no records,
    /// or a block over `MAX_BLOCK_BYTES`.
    Malformed,
    /// The header does not match its check: damaged on the way. Nothing in it is believed
    /// but the class and first sequence it names, for the alert.
    Damaged { class: Class, first_seq: u64 },
    /// The header is as the device sent it. The core looks at `body` only if the batch is
    /// new. `block` holds the bytes as they arrived, which are what is stored.
    Intact {
        header: Header,
        body: Body,
        block: Vec<u8>,
    },
}

/// Check one batch, in this order: a class this build knows, a header check present and
/// matching, hash and chain of 16 bytes and sequence numbers that do not overflow, at least one
/// record and a block within `MAX_BLOCK_BYTES`; then the block is read against its claim.
///
/// It decompresses and hashes every batch in a format it reads, resends included, though the core ignores the body
/// of one that ends at or below the class's accepted mark. Without state it cannot tell a
/// resend, so a shell that limits decompression has to count resends as well.
pub fn check_batch(batch: Batch) -> Verdict {
    let Some(class) = Class::from_u32(batch.class) else {
        return Verdict::Malformed;
    };
    if batch.check.is_empty() {
        return Verdict::Malformed;
    }
    if batch.check != batch.header_check() {
        return Verdict::Damaged {
            class,
            first_seq: batch.first_seq,
        };
    }
    let (Ok(hash), Ok(chain), Some(end_seq), Some(cursor_seq)) = (
        <[u8; 16]>::try_from(batch.hash.as_slice()),
        <[u8; 16]>::try_from(batch.chain.as_slice()),
        batch.first_seq.checked_add(u64::from(batch.count)),
        batch.cursor_seq,
    ) else {
        return Verdict::Malformed;
    };
    // A batch of no records covers no sequence numbers, and would read as a resend of
    // whatever ends where it starts.
    if batch.count == 0 || batch.block.len() > MAX_BLOCK_BYTES {
        return Verdict::Malformed;
    }
    let header = Header {
        class,
        first_seq: batch.first_seq,
        count: batch.count,
        end_seq,
        cursor_seq,
        format_version: batch.format_version,
        compression: batch.compression,
        hash,
        chain,
    };
    let body = read_body(
        header.format_version,
        header.compression,
        &batch.block,
        &hash,
        header.count,
    );
    Verdict::Intact {
        header,
        body,
        block: batch.block,
    }
}

/// Read the block inside a batch. The claim is the limit the block is decoded against: a
/// block holding more is given up on at the count that says so, before anything is allocated
/// for it. Stores use this to decode the bytes they kept.
pub fn read_body(
    format_version: u32,
    compression: u32,
    block: &[u8],
    hash: &[u8; 16],
    count: u32,
) -> Body {
    if format_version != FRAME_FORMAT {
        return Body::UnknownFormat;
    }
    if count > MAX_RECORDS {
        return Body::Unreadable;
    }
    let compression = u8::try_from(compression)
        .ok()
        .and_then(Compression::from_u8);
    let Some(Ok(raw)) = compression.map(|c| decompress(c, block, MAX_BLOCK_BYTES)) else {
        return Body::Damaged;
    };
    if &block_hash(&raw) != hash {
        return Body::Damaged;
    }
    match Block::decode_bounded(&raw, count) {
        Ok(decoded) if decoded.record_count() == count => Body::Block(Box::new(decoded)),
        _ => Body::Unreadable,
    }
}
