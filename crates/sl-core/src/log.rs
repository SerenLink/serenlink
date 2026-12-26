//! The device's durable log on format 2 (spec 4.1): the queue of sealed blocks, one record each.
//!
//! What it promises across a power cut or rot: a block whose append returned is held until the
//! server has it backed up or a durable gap declares it lost, and its sequence numbers are never
//! used again. The one exception is the newest record of a class rotted in its header and its
//! trailer both, which reads as a write the power cut tore.
use alloc::vec;
use alloc::vec::Vec;

use sl_proto::frame::{
    ChainHash, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS, SealedBlock, block_hash,
};
use sl_proto::ids::Class;

use crate::meta::Meta;
use crate::record::{
    HEADER_LEN, Header, MAGIC, MAX_RECORD_BLOCK, OVERHEAD, VERSION, build, last_trailer,
};
use crate::storage::{Storage, StorageError};

/// While records remain in a class, its metadata is rewritten once per this many trims.
const PERSIST_EVERY: u32 = 64;

/// Bytes of capacity that only `append_declaration` may use, so that a loss can always be
/// declared before anything is destroyed, even when the store is full.
pub const DECLARATION_RESERVE: u64 = 1536;

/// Why a log could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Storage(StorageError),
    /// A log or metadata another version wrote. Nothing has been changed.
    Version(u8),
}

impl From<StorageError> for OpenError {
    fn from(e: StorageError) -> Self {
        OpenError::Storage(e)
    }
}

/// Sequence numbers that were in the log and no longer are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LostRange {
    pub class: Class,
    pub first_seq: u64,
    pub count: u64,
}

impl LostRange {
    /// One past the last lost sequence number.
    pub fn end_seq(&self) -> u64 {
        self.first_seq.saturating_add(self.count)
    }

    /// Whether every sequence number of `other` lies in this range.
    fn contains(&self, other: &LostRange) -> bool {
        self.class == other.class
            && self.first_seq <= other.first_seq
            && other.end_seq() <= self.end_seq()
    }
}

/// What `DurableLog::open` had to repair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Bytes of torn write removed from the end of each class.
    pub truncated_bytes: [u64; 3],
    /// Sequence ranges lost to corruption: records that rotted, wherever they are, and
    /// stretches of bytes that are no longer a record. Rotted records stay on disk until the
    /// loss is declared and the normal trim removes them.
    pub corrupt: Vec<LostRange>,
}

/// How the server's record of a class compares with this log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lineage {
    /// The log holds the record ending at the server's mark and the chains agree.
    Matches,
    /// Nothing at or below the server's mark is held any more, so nothing can be said.
    Unknown,
    /// The server holds something this log did not send.
    Diverged,
}

/// Where a record sits, and its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRef {
    pub offset: u64,
    pub next_offset: u64,
    pub header: Header,
}

impl RecordRef {
    fn lost(&self, class: Class) -> LostRange {
        LostRange {
            class,
            first_seq: self.header.first_seq,
            count: u64::from(self.header.count),
        }
    }
}

/// One record read from the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub class: Class,
    pub offset: u64,
    pub header: Header,
    pub block: Vec<u8>,
    pub next_offset: u64,
}

impl Outgoing {
    /// One past the last sequence number the record covers.
    pub fn end_seq(&self) -> u64 {
        self.header.end_seq()
    }
}

/// The boot and seal time of a record. Boot ids only go up, so the greatest is the newest.
fn sealed(header: &Header) -> (u32, u64) {
    (header.boot_id, header.sealed_at_ms)
}

/// The `HEADER_LEN` bytes at `offset`, or `None` if the log ends before them.
fn header_bytes<S: Storage>(
    storage: &S,
    class: Class,
    offset: u64,
) -> Result<Option<[u8; HEADER_LEN]>, StorageError> {
    if offset + HEADER_LEN as u64 > storage.end(class) {
        return Ok(None);
    }
    let mut raw = [0u8; HEADER_LEN];
    storage.read(class, offset, &mut raw)?;
    Ok(Some(raw))
}

/// The record whose header starts exactly at `offset`, if those bytes are a sound header of
/// this version and the record it describes lies inside the log. The block is not read.
fn record_at<S: Storage>(
    storage: &S,
    class: Class,
    offset: u64,
) -> Result<Option<RecordRef>, StorageError> {
    let raw = header_bytes(storage, class, offset)?;
    Ok(raw
        .and_then(|raw| Header::parse(&raw))
        .and_then(|header| placed(header, offset, storage.end(class))))
}

/// A parsed header at `offset`, if this version wrote it and its record lies inside the log.
fn placed(header: Header, offset: u64, end: u64) -> Option<RecordRef> {
    let next_offset = offset + header.record_len();
    (header.version == VERSION && next_offset <= end).then_some(RecordRef {
        offset,
        next_offset,
        header,
    })
}

/// The header in `raw`, read at `offset`, with one bit of rot undone, if exactly that makes it a
/// header whose record lies inside the log and continues the sequence from `floor`.
///
/// A torn append cannot look like this: it writes a prefix of its record, and any prefix
/// holding the whole header holds it intact. So a header that one flipped bit away from
/// sound is a record that was written whole and then rotted.
fn repaired(mut raw: [u8; HEADER_LEN], offset: u64, end: u64, floor: u64) -> Option<RecordRef> {
    (0..HEADER_LEN * 8).find_map(|bit| {
        raw[bit / 8] ^= 1 << (bit % 8);
        let found = Header::parse(&raw).and_then(|header| placed(header, offset, end));
        raw[bit / 8] ^= 1 << (bit % 8);
        found.filter(|found| found.header.first_seq >= floor)
    })
}

/// Damage after the last readable record, and where the log goes on after it.
struct Damage {
    lost: LostRange,
    next_offset: u64,
    chain: ChainHash,
    /// The repaired header, when one bit was all that rotted.
    header: Option<Header>,
}

/// What lies at `from`, after the last readable record: a record whose header rotted in one bit,
/// or else damage the last sound trailer accounts for, up to where that trailer ends. `None` for
/// a torn write, which was never sealed. Ask again from `next_offset` until it is `None`.
fn damage_at<S: Storage>(
    storage: &S,
    class: Class,
    from: u64,
    floor: u64,
) -> Result<Option<Damage>, StorageError> {
    let end = storage.end(class);
    if let Some(raw) = header_bytes(storage, class, from)? {
        // A sound header over less than its record: the write was torn here, and nothing can
        // have been sealed after it. The part of a block it left is data, not a place to look
        // for trailers.
        if let Some(header) = Header::parse(&raw)
            && header.first_seq >= floor
            && placed(header, from, end).is_none()
        {
            return Ok(None);
        }
        if let Some(found) = repaired(raw, from, end, floor) {
            return Ok(Some(Damage {
                lost: found.lost(class),
                next_offset: found.next_offset,
                chain: found.header.chain_after(),
                header: Some(found.header),
            }));
        }
    }
    let mut tail = vec![0u8; (end - from) as usize];
    storage.read(class, from, &mut tail)?;
    Ok(last_trailer(&tail, floor).map(|(trailer, at)| Damage {
        lost: LostRange {
            class,
            first_seq: floor,
            count: trailer.end_seq() - floor,
        },
        next_offset: from + at as u64,
        chain: trailer.chain_after,
        header: None,
    }))
}

/// The records at the front of a class, up to some point.
struct Front {
    /// The first sequence number of the oldest, and one past the last of the newest.
    first_seq: Option<u64>,
    floor: u64,
    /// Where the newest ends. Bytes between it and the next record are not counted in: they are
    /// a record that rotted, and the upload scan has to pass them to declare it.
    end: u64,
    /// The boot and seal time of the newest record by those, not by place.
    newest: Option<(u32, u64)>,
    /// Whether no readable record follows. Bytes may: a record that rotted, or what a failed
    /// append left.
    all: bool,
}

/// The version of a v1 log: it starts with v1's frame magic and a sound v1 header.
fn v1_log<S: Storage>(storage: &S, class: Class) -> Result<Option<u8>, StorageError> {
    let start = storage.start(class);
    let mut raw = [0u8; 60];
    if start + raw.len() as u64 > storage.end(class) {
        return Ok(None);
    }
    storage.read(class, start, &mut raw)?;
    let sound = raw[0] == 0xA5 && crc32fast::hash(&raw[..56]).to_le_bytes() == raw[56..];
    Ok(sound.then_some(1))
}

/// The block of a record, or `None` when it is not the one the header describes. The checksum
/// lets rot pass once in 2^32; the hash does not, and it is what a frame's chain is made of.
fn block_of<S: Storage>(
    storage: &S,
    class: Class,
    found: &RecordRef,
) -> Result<Option<Vec<u8>>, StorageError> {
    let mut block = vec![0u8; found.header.len as usize];
    storage.read(class, found.offset + HEADER_LEN as u64, &mut block)?;
    let intact = crc32fast::hash(&block) == found.header.block_crc
        && block_hash(&block) == found.header.hash;
    Ok(intact.then_some(block))
}

/// Walks the records of one class from an offset. Bytes that are not a record are skipped,
/// and so is any record whose sequence numbers lie below those already passed: sequences
/// only ever grow along the log, so such a record is a leftover, not data.
///
/// What it steps past is recorded in `lost`: a record whose block is not intact, and the
/// sequence numbers hidden by bytes that are no longer a record. A jump in sequence with
/// nothing skipped is not recorded: only `DurableLog::skip` makes one, and it is declared.
struct Scan<'a, S: Storage> {
    storage: &'a S,
    class: Class,
    offset: u64,
    /// One past the highest sequence passed so far.
    floor: u64,
    /// Where a loss before the first record found is taken to start: below it, the server
    /// holds the data already.
    reference: u64,
    /// Whether any record has been found yet.
    passed: bool,
    /// Whether bytes were skipped since the last record found, and from where.
    skipped: bool,
    skipped_from: u64,
    /// Another version's header, if one was met. `open` refuses such a log.
    foreign: Option<u8>,
    lost: Vec<LostRange>,
}

impl<'a, S: Storage> Scan<'a, S> {
    fn new(storage: &'a S, class: Class, from: u64, floor: u64) -> Self {
        Self {
            storage,
            class,
            offset: from.max(storage.start(class)),
            floor,
            reference: floor,
            passed: false,
            skipped: false,
            skipped_from: 0,
            foreign: None,
            lost: Vec::new(),
        }
    }

    /// Losses before the first record found are reported from `reference` at the earliest.
    fn reporting_from(mut self, reference: u64) -> Self {
        self.reference = self.reference.max(reference);
        self
    }

    /// The first sequence number not accounted for by what the scan has passed.
    fn loss_from(&self) -> u64 {
        if self.passed {
            self.floor
        } else {
            self.reference
        }
    }

    /// The next record by header alone. Cheap: the block is neither read nor checked.
    fn next_header(&mut self) -> Result<Option<RecordRef>, StorageError> {
        let end = self.storage.end(self.class);
        let mut chunk = [0u8; 256];
        while self.offset < end {
            let header = header_bytes(self.storage, self.class, self.offset)?
                .and_then(|raw| Header::parse(&raw));
            if let Some(header) = header
                && header.version != VERSION
            {
                self.foreign.get_or_insert(header.version);
            }
            if let Some(found) = header.and_then(|header| placed(header, self.offset, end))
                && found.header.first_seq >= self.floor
            {
                let from = self.loss_from();
                if self.skipped && found.header.first_seq > from {
                    self.lost.push(LostRange {
                        class: self.class,
                        first_seq: from,
                        count: found.header.first_seq - from,
                    });
                }
                self.passed = true;
                self.skipped = false;
                self.offset = found.next_offset;
                self.floor = found.header.end_seq();
                return Ok(Some(found));
            }
            if !self.skipped {
                self.skipped = true;
                self.skipped_from = self.offset;
            }
            self.offset += 1;
            while self.offset < end {
                let n = ((end - self.offset) as usize).min(chunk.len());
                self.storage
                    .read(self.class, self.offset, &mut chunk[..n])?;
                match chunk[..n].iter().position(|b| *b == MAGIC) {
                    Some(i) => {
                        self.offset += i as u64;
                        break;
                    }
                    None => self.offset += n as u64,
                }
            }
        }
        Ok(None)
    }

    /// The next record whose block is intact.
    fn next_record(&mut self) -> Result<Option<Outgoing>, StorageError> {
        loop {
            let Some(found) = self.next_header()? else {
                return Ok(None);
            };
            if let Some(block) = block_of(self.storage, self.class, &found)? {
                return Ok(Some(Outgoing {
                    class: self.class,
                    offset: found.offset,
                    header: found.header,
                    block,
                    next_offset: found.next_offset,
                }));
            }
            // A sound header over a damaged block. The header has its own checksum, so its
            // lengths hold: the record is lost, and the next one starts where it ends.
            self.lost.push(found.lost(self.class));
        }
    }
}

/// A loss found by reading.
struct Loss {
    range: LostRange,
    /// Whether a durable gap declares it yet.
    declared: bool,
}

/// The device's queue of sealed blocks: append at the back, upload from a cursor, trim the
/// front once the server says the data is backed up.
pub struct DurableLog<S: Storage> {
    storage: S,
    meta: Meta,
    next_seq: [u64; 3],
    /// Chain value of the newest record of each class.
    chain: [ChainHash; 3],
    send_offset: [u64; 3],
    /// One past the highest sequence before `send_offset`, per class.
    send_floor: [u64; 3],
    /// Trims since the metadata was last written.
    unsaved_trims: u32,
    /// Losses found by reading, kept in RAM. After a restart `open` may not find them again: a
    /// read that went wrong once can go right the next time, and `open` does not decode blocks,
    /// so it takes a record noted by `lose` for a sound one. So the upload never goes past a loss
    /// before a durable gap declares it. A loss that a restart forgets then lies at or above the
    /// server's mark, and the next upload meets it again, or sends the record if it now reads.
    rot: Vec<Loss>,
    /// One past the highest sequence trimmed from the front of each class, as far as this
    /// boot knows: the backup mark the metadata held at open, then each trim.
    front_seq: [u64; 3],
    /// The newest record of any class when the log was opened.
    last_boot: Option<(u32, u64)>,
    /// The newest record of any class ever written.
    newest: Option<(u32, u64)>,
    /// Where each class ends once what a failed append left is cut, if one did.
    torn: [Option<u64>; 3],
}

impl<S: Storage> DurableLog<S> {
    /// Scan the storage, remove a torn tail, and report anything lost to corruption.
    pub fn open(mut storage: S) -> Result<(Self, Recovery), OpenError> {
        let meta = Meta::load(&storage)?;
        let mut recovery = Recovery::default();
        let mut next_seq = meta.next_seq;
        let mut chain = meta.chain;
        let mut valid_end = [0; 3];
        let mut last_boot = meta.newest;

        for class in Class::ALL {
            let i = class.index();
            if let Some(version) = v1_log(&storage, class)? {
                return Err(OpenError::Version(version));
            }
            let start = storage.start(class);
            valid_end[i] = start;
            let mut newest: Option<(u64, ChainHash)> = None;
            // Before the first record the only reference is the backup mark: records wholly
            // below it are trimmed, so bytes skipped at the very start were above it.
            let mut scan =
                Scan::new(&storage, class, start, 0).reporting_from(meta.backed_up_next[i]);
            while let Some(found) = scan.next_header()? {
                // A whole record whose block rotted is kept, and declared lost.
                if block_of(&storage, class, &found)?.is_none() {
                    scan.lost.push(found.lost(class));
                }
                last_boot = last_boot.max(Some(sealed(&found.header)));
                newest = Some((found.header.end_seq(), found.header.chain_after()));
                valid_end[i] = found.next_offset;
            }
            if let Some(version) = scan.foreign {
                return Err(OpenError::Version(version));
            }
            recovery.corrupt.append(&mut scan.lost);
            // After the last readable record: records whose headers rotted, or a torn write.
            let mut floor = newest.map_or(meta.backed_up_next[i], |(seq, _)| seq);
            while let Some(damage) = damage_at(&storage, class, valid_end[i], floor)? {
                floor = damage.lost.end_seq();
                recovery.corrupt.push(damage.lost);
                last_boot = last_boot.max(damage.header.as_ref().map(sealed));
                newest = Some((floor, damage.chain));
                valid_end[i] = damage.next_offset;
            }
            // The metadata's sequence and chain were written together. When it is ahead of
            // the newest record still readable, that record is not the newest ever written,
            // and its chain value is not the one the next record continues from.
            if let Some((seq, record_chain)) = newest
                && seq >= next_seq[i]
            {
                next_seq[i] = seq;
                chain[i] = record_chain;
            }
        }
        // Nothing is cut before every class is known to be this version's.
        for class in Class::ALL {
            let i = class.index();
            let end = storage.end(class);
            if valid_end[i] < end {
                recovery.truncated_bytes[i] = end - valid_end[i];
                storage.truncate(class, valid_end[i])?;
            }
        }

        let send_offset = Class::ALL.map(|class| storage.start(class));
        let front_seq = meta.backed_up_next;
        Ok((
            Self {
                storage,
                meta,
                next_seq,
                chain,
                send_offset,
                send_floor: [0; 3],
                unsaved_trims: 0,
                rot: recovery
                    .corrupt
                    .iter()
                    .map(|&range| Loss {
                        range,
                        declared: false,
                    })
                    .collect(),
                front_seq,
                last_boot,
                newest: last_boot,
                torn: [None; 3],
            },
            recovery,
        ))
    }

    /// Append one sealed block and return its header. Returns `Full` when the record would cut
    /// into the declaration reserve, and `TooLarge` for a block no record could hold.
    pub fn append(
        &mut self,
        class: Class,
        boot_id: u32,
        sealed_at_ms: u64,
        count: u32,
        block: &[u8],
    ) -> Result<Header, StorageError> {
        self.cut_torn()?;
        let record_len = (OVERHEAD + block.len()) as u64;
        if block.len() <= MAX_RECORD_BLOCK
            && self.used() + record_len + DECLARATION_RESERVE > self.storage.capacity()
        {
            return Err(StorageError::Full);
        }
        self.append_record(class, boot_id, sealed_at_ms, count, block)
    }

    /// Append a block that declares losses, into P0. It may use the declaration reserve.
    pub fn append_declaration(
        &mut self,
        boot_id: u32,
        sealed_at_ms: u64,
        count: u32,
        block: &[u8],
    ) -> Result<Header, StorageError> {
        self.cut_torn()?;
        self.append_record(Class::P0, boot_id, sealed_at_ms, count, block)
    }

    /// The boot and seal time of the newest record ever written, read at `open` and kept so. A
    /// record of which only the trailer is left does not count, as the trailer names neither: an
    /// outage measured from here then starts too early, never too late. So `None` does not mean
    /// that nothing was ever written: `next_seq` tells that.
    pub fn last_boot(&self) -> Option<(u32, u64)> {
        self.last_boot
    }

    /// Bytes held across the three classes.
    pub fn used(&self) -> u64 {
        Class::ALL
            .iter()
            .map(|&class| self.storage.end(class) - self.storage.start(class))
            .sum()
    }

    fn append_record(
        &mut self,
        class: Class,
        boot_id: u32,
        sealed_at_ms: u64,
        count: u32,
        block: &[u8],
    ) -> Result<Header, StorageError> {
        if !(1..=MAX_FRAME_RECORDS).contains(&count) || block.len() > MAX_RECORD_BLOCK {
            return Err(StorageError::TooLarge);
        }
        let i = class.index();
        let first_seq = self.next_seq[i];
        let end_seq = first_seq
            .checked_add(u64::from(count))
            .ok_or(StorageError::Io)?;
        let (header, record) = build(
            boot_id,
            sealed_at_ms,
            first_seq,
            count,
            self.chain[i],
            block_hash(block),
            block,
        );
        let end = self.storage.end(class);
        if let Err(e) = self.storage.append(class, &record) {
            // Cut at once if the storage still answers, else before the next append.
            self.torn[i] = Some(end);
            let _ = self.cut_torn();
            return Err(e);
        }
        self.next_seq[i] = end_seq;
        self.chain[i] = header.chain_after();
        self.newest = self.newest.max(Some(sealed(&header)));
        Ok(header)
    }

    /// Remove what a failed append left behind. A record appended after it would take the same
    /// sequence number, and could be hidden inside the length a torn header states.
    fn cut_torn(&mut self) -> Result<(), StorageError> {
        for class in Class::ALL {
            if let Some(end) = self.torn[class.index()] {
                if self.storage.end(class) > end {
                    self.storage.truncate(class, end)?;
                }
                self.torn[class.index()] = None;
            }
        }
        Ok(())
    }

    /// Use up `count` sequence numbers without storing anything, for a block that had to
    /// be dropped. Returns the first skipped number. They are never handed out again, even
    /// when writing the metadata fails.
    pub fn skip(&mut self, class: Class, count: u32) -> Result<u64, StorageError> {
        let i = class.index();
        let first_seq = self.next_seq[i];
        self.next_seq[i] = first_seq.saturating_add(u64::from(count));
        self.persist()?;
        Ok(first_seq)
    }

    /// Compare the server's position and chain for a class with what this log holds.
    pub fn lineage(
        &self,
        class: Class,
        committed_next: u64,
        chain: &ChainHash,
    ) -> Result<Lineage, StorageError> {
        let i = class.index();
        if committed_next > self.next_seq[i] {
            return Ok(Lineage::Diverged);
        }
        let verdict = |ours: &ChainHash| {
            if ours == chain {
                Lineage::Matches
            } else {
                Lineage::Diverged
            }
        };
        let mut scan = Scan::new(&self.storage, class, self.storage.start(class), 0);
        let mut holds_older = false;
        while let Some(record) = scan.next_header()? {
            if record.header.end_seq() == committed_next {
                return Ok(verdict(&record.header.chain_after()));
            }
            if record.header.end_seq() > committed_next {
                // The mark falls inside a held record, or in a hole between held records. A
                // server only ever commits whole records this log sent, in order, so neither
                // can be this log's history unless nothing older is held to say otherwise.
                let inside = record.header.first_seq < committed_next;
                return Ok(if inside || holds_older {
                    Lineage::Diverged
                } else {
                    Lineage::Unknown
                });
            }
            holds_older = true;
        }
        // Past every held record. A mark at the very end of the log points at the newest
        // record ever written, whose chain value is still known.
        if committed_next == self.next_seq[i] {
            return Ok(verdict(&self.chain[i]));
        }
        Ok(if holds_older {
            Lineage::Diverged
        } else {
            Lineage::Unknown
        })
    }

    /// The headers from the upload cursor on, until together they are more than one frame can
    /// hold, or the class runs out: so whoever plans a frame sees that it is full. Empty when
    /// nothing is unsent, or when the class is held (`is_held`) and what may go has gone.
    ///
    /// They end before the first loss that no durable gap declares yet, and leave out those that
    /// one declares; the cursor moves past the declared ones it stands at. Records whose header
    /// rotted are noted here as undeclared losses, those within a frame's length behind a loss
    /// too, so that one gap can declare them all. The blocks are not read, so not checked:
    /// `read_blocks` notes those that rotted, and asking again then ends before them.
    pub fn unsent(&mut self, class: Class) -> Result<Vec<Header>, StorageError> {
        let i = class.index();
        let mut scan = Scan::new(
            &self.storage,
            class,
            self.send_offset[i],
            self.send_floor[i],
        )
        .reporting_from(self.lost_from(class));
        let mut headers: Vec<Header> = Vec::new();
        let (mut bytes, mut records) = (0u64, 0u64);
        let (mut passed, mut held) = (None, false);
        while let Some(found) = scan.next_header()? {
            // Whole, but its append failed and it could not be cut yet: it was never sealed.
            if found.header.first_seq >= self.next_seq[i] {
                break;
            }
            let own = found.lost(class);
            let declared = self.is_declared(&own);
            // What was stepped over to get here, if anything was, and the record itself.
            held |= scan.lost.last().is_some_and(|lost| !self.is_declared(lost))
                || (self.is_noted(&own) && !declared);
            if !held {
                if declared {
                    if headers.is_empty() {
                        passed = Some((found.next_offset, found.header.end_seq()));
                    }
                    continue;
                }
                headers.push(found.header);
            }
            bytes += u64::from(found.header.len);
            records += u64::from(found.header.count);
            if bytes > MAX_FRAME_BLOCKS_BYTES as u64 || records > u64::from(MAX_FRAME_RECORDS) {
                break;
            }
        }
        // Bytes after the last record are, at run time, records whose headers rotted, or what a
        // failed append left, which is not damage: the next append removes it.
        if scan.skipped {
            let (mut offset, mut floor) = (scan.skipped_from, scan.loss_from());
            while let Some(damage) = damage_at(&self.storage, class, offset, floor)? {
                (offset, floor) = (damage.next_offset, damage.lost.end_seq());
                held |= !self.is_declared(&damage.lost);
                scan.lost.push(damage.lost);
                if headers.is_empty() && !held {
                    passed = Some((offset, floor));
                }
            }
        }
        let lost = scan.lost;
        self.note(lost);
        if let Some((offset, floor)) = passed {
            (self.send_offset[i], self.send_floor[i]) = (offset, floor);
        }
        Ok(headers)
    }

    /// The blocks of `records`, headers `unsent` returned, from the upload cursor on. It stops
    /// at the first that is no longer intact, which is noted as an undeclared loss, or that is
    /// already noted as one. The records after that one are checked all the same, so that one gap
    /// can declare every loss among them; a read that fails there is left for the next time.
    pub fn read_blocks(
        &mut self,
        class: Class,
        records: &[Header],
    ) -> Result<Vec<SealedBlock>, StorageError> {
        let i = class.index();
        let mut scan = Scan::new(
            &self.storage,
            class,
            self.send_offset[i],
            self.send_floor[i],
        )
        .reporting_from(self.lost_from(class));
        let mut blocks = Vec::with_capacity(records.len());
        let mut stopped = false;
        for wanted in records {
            let read = scan.next_header().and_then(|found| {
                let found = found.filter(|f| f.header == *wanted);
                found
                    .map(|f| Ok((f.lost(class), block_of(&self.storage, class, &f)?)))
                    .transpose()
            });
            let (own, block) = match read {
                Ok(Some(read)) => read,
                Ok(None) => break,
                Err(_) if stopped => break,
                Err(e) => return Err(e),
            };
            match block {
                Some(encoded) if !stopped && !self.is_noted(&own) => blocks.push(SealedBlock {
                    first_seq: wanted.first_seq,
                    count: wanted.count,
                    encoded,
                }),
                Some(_) => stopped = true,
                None => {
                    scan.lost.push(own);
                    stopped = true;
                }
            }
        }
        let lost = scan.lost;
        self.note(lost);
        Ok(blocks)
    }

    /// Note a record as an undeclared loss although it is intact: no frame can carry it. Like
    /// every loss it holds the class until a durable gap declares it.
    pub(crate) fn lose(&mut self, class: Class, record: &Header) {
        self.note(vec![LostRange {
            class,
            first_seq: record.first_seq,
            count: u64::from(record.count),
        }]);
    }

    /// Whether a loss of the class ahead of the upload cursor still waits for a durable gap, which
    /// the recorder's next `tick` or `flush` writes. The upload stops before it, so the class can
    /// have unsent records though `unsent` is empty.
    pub fn is_held(&self, class: Class) -> bool {
        let floor = self.send_floor[class.index()];
        let mut waiting = self.rot.iter().filter(|loss| !loss.declared);
        waiting.any(|loss| loss.range.class == class && loss.range.end_seq() > floor)
    }

    /// Where a loss before the first record can begin. All below the backup mark is safe, and all
    /// below `front_seq` was removed: it is safe or a gap declared it. A new epoch takes the mark
    /// back to 0, but not that.
    fn lost_from(&self, class: Class) -> u64 {
        self.backed_up_next(class).max(self.front_seq(class))
    }

    /// Whether a loss already noted holds all of `lost`.
    fn is_noted(&self, lost: &LostRange) -> bool {
        self.rot.iter().any(|known| known.range.contains(lost))
    }

    /// Whether a durable gap declares all of `lost`.
    fn is_declared(&self, lost: &LostRange) -> bool {
        let mut declared = self.rot.iter().filter(|known| known.declared);
        declared.any(|known| known.range.contains(lost))
    }

    /// Note losses found by reading. A range is new unless one already noted holds all of it:
    /// one scan can report rot that is already declared together with rot next to it that is
    /// not, as one range.
    fn note(&mut self, lost: Vec<LostRange>) {
        for range in lost {
            if !self.is_noted(&range) {
                self.rot.push(Loss {
                    range,
                    declared: false,
                });
            }
        }
    }

    /// Losses found by reading that no durable gap declares yet, oldest first per class.
    pub fn undeclared(&self) -> Vec<LostRange> {
        self.rot
            .iter()
            .filter(|loss| !loss.declared)
            .map(|loss| loss.range)
            .collect()
    }

    /// Say that a durable gap now declares `lost`: the upload may go past it, and `ack` trim it.
    pub fn release(&mut self, lost: LostRange) {
        for known in &mut self.rot {
            if known.range == lost {
                known.declared = true;
            }
        }
    }

    /// Move the upload cursor to `end_seq`, the end of a record `unsent` returned. It moves even
    /// when a read fails, which is only reported: the error leaves the cursor's place in the
    /// bytes further back, but its sequence is what counts, and a scan from there passes over
    /// the records below it.
    pub fn mark_sent(&mut self, class: Class, end_seq: u64) -> Result<(), StorageError> {
        let i = class.index();
        let mut scan = Scan::new(
            &self.storage,
            class,
            self.send_offset[i],
            self.send_floor[i],
        );
        let mut offset = self.send_offset[i];
        let read = loop {
            match scan.next_header() {
                Ok(Some(found)) if found.header.end_seq() <= end_seq => offset = found.next_offset,
                Ok(_) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        self.send_offset[i] = offset;
        self.send_floor[i] = self.send_floor[i].max(end_seq);
        read
    }

    /// Record the server's marks and trim every record wholly below `backed_up_next`.
    ///
    /// The marks are bounded by what this log has written (`backed_up_next` ≤
    /// `committed_next` ≤ next sequence), so no claim by a server can reach records that
    /// do not exist yet. The caller checks them against what was actually sent. The backup
    /// mark is also held at the first loss of the class that no durable gap declares yet.
    pub fn ack(
        &mut self,
        class: Class,
        committed_next: u64,
        backed_up_next: u64,
    ) -> Result<(), StorageError> {
        let i = class.index();
        let committed_next = committed_next.min(self.next_seq[i]);
        let backed_up_next = backed_up_next.min(committed_next);
        self.meta.committed_next[i] = committed_next;
        // Nothing from an undeclared loss onwards goes until a durable gap declares it.
        let undeclared = self
            .rot
            .iter()
            .filter(|loss| loss.range.class == class && !loss.declared)
            .map(|loss| loss.range.first_seq)
            .min();
        // Nor does the backup mark kept here pass it. The server's mark can lie above it, when a
        // record it took is found damaged here afterwards. After a restart `open` and
        // `front_seq` take the stored mark as the point below which nothing is left to declare,
        // and the list of losses, kept in RAM, is gone by then. The mark catches up with the
        // first ack after the loss is declared.
        let reference = undeclared.map_or(backed_up_next, |seq| seq.min(backed_up_next));
        self.meta.backed_up_next[i] = self.meta.backed_up_next[i].max(reference);
        // A loss found below a mark already kept still holds the trim.
        let limit = undeclared.map_or(self.meta.backed_up_next[i], |seq| {
            seq.min(self.meta.backed_up_next[i])
        });

        // Bytes after the last record are kept: at run time they are a record whose header
        // rotted, and nothing may declare it yet, or what the next append removes.
        let front = self.front(class, |record| record.header.end_seq() <= limit)?;
        self.trim(class, front.end, &front)
    }

    /// The records at the front of a class for which `takes` holds, up to the first for which
    /// it does not.
    fn front(
        &self,
        class: Class,
        takes: impl Fn(&RecordRef) -> bool,
    ) -> Result<Front, StorageError> {
        let start = self.storage.start(class);
        let mut scan = Scan::new(&self.storage, class, start, 0);
        let mut front = Front {
            first_seq: None,
            floor: 0,
            end: start,
            newest: None,
            all: true,
        };
        while let Some(record) = scan.next_header()? {
            if !takes(&record) {
                front.all = false;
                break;
            }
            front.first_seq.get_or_insert(record.header.first_seq);
            front.floor = record.header.end_seq();
            front.end = record.next_offset;
            front.newest = front.newest.max(Some(sealed(&record.header)));
        }
        Ok(front)
    }

    /// Point the upload cursor at the record that contains `from_seq`, or the first one after.
    pub fn rewind(&mut self, class: Class, from_seq: u64) -> Result<(), StorageError> {
        let i = class.index();
        // The cursor stops at the end of the last record passed, not at the next header, so
        // that the upload scan still steps over, and reports, whatever rotted in between.
        let front = self.front(class, |record| record.header.end_seq() <= from_seq)?;
        self.send_offset[i] = front.end;
        self.send_floor[i] = front.floor;
        Ok(())
    }

    /// Adopt an epoch issued by the server: forget the old marks and upload everything
    /// still held again.
    pub fn set_epoch(&mut self, epoch: [u8; 16]) -> Result<(), StorageError> {
        self.meta.epoch = Some(epoch);
        self.meta.committed_next = [0; 3];
        self.meta.backed_up_next = [0; 3];
        self.send_offset = Class::ALL.map(|class| self.storage.start(class));
        self.send_floor = [0; 3];
        self.persist()
    }

    /// The oldest records of a class, by header, until together with the bytes before them
    /// they span at least `bytes`, or the class runs out. Nothing is removed.
    pub fn front_records(&self, class: Class, bytes: u64) -> Result<Vec<RecordRef>, StorageError> {
        let start = self.storage.start(class);
        let mut scan = Scan::new(&self.storage, class, start, 0);
        let mut records = Vec::new();
        while let Some(found) = scan.next_header()? {
            records.push(found);
            if found.next_offset - start >= bytes {
                break;
            }
        }
        Ok(records)
    }

    /// Where the records of a class begin, as far as is known: at most the first sequence of
    /// its oldest record. A record before that one whose header rotted lies in between.
    pub fn front_seq(&self, class: Class) -> u64 {
        self.front_seq[class.index()]
    }

    /// The block of a record found by `front_records`, or `None` if it is not intact.
    pub fn read_block(
        &self,
        class: Class,
        record: &RecordRef,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        match record_at(&self.storage, class, record.offset)? {
            Some(found) if found == *record => block_of(&self.storage, class, &found),
            _ => Ok(None),
        }
    }

    /// Remove every byte of a class before `next_offset`, the end of a record returned by
    /// `front_records` or, when all of it goes, of the class, and say which sequence numbers
    /// went, from the first readable record on. The caller has declared them, and what rotted
    /// before that record: from `front_seq` on, and with all of the class up to `next_seq`.
    pub fn evict_through(
        &mut self,
        class: Class,
        next_offset: u64,
    ) -> Result<LostRange, StorageError> {
        let front = self.front(class, |record| record.next_offset <= next_offset)?;
        let (first_seq, floor) = (front.first_seq.unwrap_or(front.floor), front.floor);
        self.trim(class, next_offset, &front)?;
        Ok(LostRange {
            class,
            first_seq,
            count: floor - first_seq,
        })
    }

    /// Every intact record held for a class, oldest first. For tests and diagnostics.
    pub fn read_all(&self, class: Class) -> Result<Vec<Outgoing>, StorageError> {
        let mut records = Vec::new();
        let mut scan = Scan::new(&self.storage, class, self.storage.start(class), 0);
        while let Some(record) = scan.next_record()? {
            records.push(record);
        }
        Ok(records)
    }

    /// Sequence of the oldest record held, or the next sequence when the class is empty.
    pub fn first_retained_seq(&self, class: Class) -> Result<u64, StorageError> {
        let first = Scan::new(&self.storage, class, self.storage.start(class), 0).next_header()?;
        Ok(first.map_or(self.next_seq[class.index()], |record| {
            record.header.first_seq
        }))
    }

    pub fn epoch(&self) -> Option<[u8; 16]> {
        self.meta.epoch
    }

    pub fn next_seq(&self, class: Class) -> u64 {
        self.next_seq[class.index()]
    }

    pub fn committed_next(&self, class: Class) -> u64 {
        self.meta.committed_next[class.index()]
    }

    /// The backup mark this log keeps: the server's, held at the first undeclared loss.
    pub fn backed_up_next(&self, class: Class) -> u64 {
        self.meta.backed_up_next[class.index()]
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Called before `front` is trimmed. While a record remains, the sequence and chain to
    /// continue from can be read back from it, and the marks come again with the next Welcome,
    /// so the metadata is written only now and then: storage wears with every write. Once no
    /// readable record is left only the metadata remembers them, and it is written at once.
    /// So it is when the newest record of all goes: an outage declared again is written under
    /// an earlier boot, so what stays in the class need not say which boot was the last.
    fn persist_for_trim(&mut self, front: &Front) -> Result<(), StorageError> {
        let forgets = front.newest >= self.newest && self.meta.newest != self.newest;
        if front.all || forgets || self.unsaved_trims >= PERSIST_EVERY {
            return self.persist();
        }
        self.unsaved_trims += 1;
        Ok(())
    }

    /// Remove every byte of a class before `keep_from`, which holds the records of `front`.
    fn trim(&mut self, class: Class, keep_from: u64, front: &Front) -> Result<(), StorageError> {
        let i = class.index();
        if keep_from <= self.storage.start(class) {
            return Ok(());
        }
        self.persist_for_trim(front)?;
        self.storage.trim_front(class, keep_from)?;
        if self.send_offset[i] < keep_from {
            self.send_offset[i] = keep_from;
            self.send_floor[i] = self.send_floor[i].max(front.floor);
        }
        self.front_seq[i] = self.front_seq[i].max(front.floor);
        // A loss wholly removed is no longer anything to declare or to wait for.
        self.rot
            .retain(|loss| loss.range.class != class || loss.range.end_seq() > front.floor);
        Ok(())
    }

    fn persist(&mut self) -> Result<(), StorageError> {
        self.unsaved_trims = 0;
        self.meta.next_seq = self.next_seq;
        self.meta.chain = self.chain;
        self.meta.newest = self.newest;
        self.meta.store(&mut self.storage)
    }
}
