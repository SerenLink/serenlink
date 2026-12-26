//! The format 2 log: what survives a power cut, rot, trimming and eviction, and what is declared.
//! The first part is ported from the v1 log's tests; what format 2 adds follows.
use core::cell::Cell;

use sl_core::log::{DECLARATION_RESERVE, DurableLog, Lineage, LostRange, OpenError, Recovery};
use sl_core::mem_storage::MemStorage;
use sl_core::meta::Meta;
use sl_core::record::{
    HEADER_LEN, Header, MAX_RECORD_BLOCK, OVERHEAD, TRAILER_LEN, Trailer, VERSION, build,
};
use sl_core::storage::{Storage, StorageError};
use sl_proto::frame::{ChainHash, MAX_FRAME_BLOCKS_BYTES, block_hash, chain_hash};
use sl_proto::ids::Class;

fn open(storage: MemStorage) -> DurableLog<MemStorage> {
    DurableLog::open(storage).unwrap().0
}

/// Append a block sealed by boot 1, a second per record in, and return its first sequence.
fn put<S: Storage>(
    log: &mut DurableLog<S>,
    class: Class,
    count: u32,
    block: &[u8],
) -> Result<u64, StorageError> {
    let at = 1_000 * (log.next_seq(class) + 1);
    log.append(class, 1, at, count, block).map(|h| h.first_seq)
}

/// Append `n` one-record blocks of 100 bytes to `class`.
fn fill(log: &mut DurableLog<MemStorage>, class: Class, n: u8) {
    for k in 0..n {
        put(log, class, 1, &[k; 100]).unwrap();
    }
}

fn restart(log: DurableLog<MemStorage>) -> (DurableLog<MemStorage>, Recovery) {
    let mut storage = log.into_storage();
    storage.power_on();
    DurableLog::open(storage).unwrap()
}

/// Remove the oldest record of a class, as the recorder's eviction does once it has declared it.
fn evict_oldest(log: &mut DurableLog<MemStorage>, class: Class) -> Option<LostRange> {
    let oldest = *log.front_records(class, 1).unwrap().first()?;
    Some(log.evict_through(class, oldest.next_offset).unwrap())
}

fn first_seqs(log: &DurableLog<MemStorage>, class: Class) -> Vec<u64> {
    let records = log.read_all(class).unwrap();
    records.iter().map(|r| r.header.first_seq).collect()
}

fn unsent(log: &mut DurableLog<MemStorage>, class: Class) -> Vec<u64> {
    let headers = log.unsent(class).unwrap();
    headers.iter().map(|h| h.first_seq).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `MemStorage` that counts what is done to it.
#[derive(Default)]
struct Counts {
    reads: Cell<u64>,
    truncates: Cell<u64>,
    meta_writes: Cell<u64>,
}

struct Counting<'a> {
    inner: MemStorage,
    counts: &'a Counts,
}

impl Storage for Counting<'_> {
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn start(&self, class: Class) -> u64 {
        self.inner.start(class)
    }
    fn end(&self, class: Class) -> u64 {
        self.inner.end(class)
    }
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        self.inner.append(class, data)
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.counts.reads.set(self.counts.reads.get() + 1);
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.counts.truncates.set(self.counts.truncates.get() + 1);
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.counts
            .meta_writes
            .set(self.counts.meta_writes.get() + 1);
        self.inner.write_meta(slot, data)
    }
}

#[test]
fn appended_records_read_back_in_order_with_sequences() {
    let mut log = open(MemStorage::new(10_000));
    assert_eq!(put(&mut log, Class::P0, 3, b"first").unwrap(), 0);
    assert_eq!(put(&mut log, Class::P0, 2, b"second").unwrap(), 3);
    assert_eq!(put(&mut log, Class::P1, 1, b"other").unwrap(), 0);
    assert_eq!(log.next_seq(Class::P0), 5);

    let records = log.read_all(Class::P0).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].block, b"first");
    assert_eq!(records[0].header.hash, block_hash(b"first"));
    assert_eq!((records[1].header.first_seq, records[1].end_seq()), (3, 5));
}

#[test]
fn sequences_continue_after_reopening() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3);
    let (mut log, recovery) = restart(log);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(put(&mut log, Class::P1, 1, b"x").unwrap(), 3);
}

#[test]
fn a_torn_tail_is_truncated_and_its_sequences_are_reused() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 2);
    log.storage_mut().cut_power_after(120);
    assert_eq!(
        put(&mut log, Class::P0, 1, &[2; 100]),
        Err(StorageError::Io)
    );

    let (mut log, recovery) = restart(log);
    assert_eq!(recovery.truncated_bytes, [120, 0, 0]);
    assert!(recovery.corrupt.is_empty());
    assert_eq!(first_seqs(&log, Class::P0), [0, 1]);
    assert_eq!(put(&mut log, Class::P0, 1, b"again").unwrap(), 2);
}

#[test]
fn a_leftover_record_with_older_sequences_is_not_data() {
    // A valid copy of an old record after the newest one, as an interrupted erase or a reused
    // file can leave behind. Sequences only grow along the log.
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 5);
    let stale = build(1, 0, 1, 1, [0xee; 32], block_hash(&[1; 100]), &[1; 100]).1;
    log.storage_mut().append(Class::P0, &[0x5a; 17]).unwrap();
    log.storage_mut().append(Class::P0, &stale).unwrap();
    assert_eq!(first_seqs(&log, Class::P0), [0, 1, 2, 3, 4]);

    let (mut log, recovery) = restart(log);
    assert_eq!(recovery.truncated_bytes, [17 + stale.len() as u64, 0, 0]);
    assert!(recovery.corrupt.is_empty());
    assert_eq!(first_seqs(&log, Class::P0), [0, 1, 2, 3, 4]);
    assert_eq!(put(&mut log, Class::P0, 1, b"x").unwrap(), 5);
}

#[test]
fn corruption_in_the_middle_is_skipped_and_reported() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3);
    let second_block_at = (OVERHEAD + 100 + HEADER_LEN + 10) as u64;
    log.storage_mut().corrupt(Class::P1, second_block_at);

    let (log, recovery) = restart(log);
    assert_eq!(
        recovery.corrupt,
        [LostRange {
            class: Class::P1,
            first_seq: 1,
            count: 1
        }]
    );
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(first_seqs(&log, Class::P1), [0, 2]);
    assert_eq!(log.next_seq(Class::P1), 3);
}

#[test]
fn a_commit_alone_trims_nothing() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 4);
    log.ack(Class::P0, 4, 0).unwrap();
    assert_eq!(first_seqs(&log, Class::P0), [0, 1, 2, 3]);
    assert_eq!(log.committed_next(Class::P0), 4);
}

#[test]
fn only_records_wholly_below_the_backup_mark_are_trimmed() {
    let mut log = open(MemStorage::new(10_000));
    put(&mut log, Class::P0, 3, b"a").unwrap(); // sequences 0..3
    put(&mut log, Class::P0, 3, b"b").unwrap(); // sequences 3..6
    log.ack(Class::P0, 6, 4).unwrap();
    assert_eq!(first_seqs(&log, Class::P0), [3]);
    assert_eq!(log.first_retained_seq(Class::P0).unwrap(), 3);

    // The marks themselves are not written for every trim; the server sends them again.
    let (log, _) = restart(log);
    assert_eq!(first_seqs(&log, Class::P0), [3]);
    assert_eq!(log.next_seq(Class::P0), 6);
}

#[test]
fn marks_never_reach_past_what_was_written() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 3);
    log.ack(Class::P0, u64::MAX, u64::MAX).unwrap();
    assert_eq!(
        (log.committed_next(Class::P0), log.backed_up_next(Class::P0)),
        (3, 3)
    );

    // What is written afterwards is not covered by the earlier claim.
    fill(&mut log, Class::P0, 2);
    log.ack(Class::P0, 3, 0).unwrap();
    assert_eq!(first_seqs(&log, Class::P0), [3, 4]);

    log.ack(Class::P0, 4, 5).unwrap();
    assert_eq!(
        log.backed_up_next(Class::P0),
        4,
        "never more backed up than committed"
    );
}

#[test]
fn the_metadata_is_not_rewritten_for_every_trim() {
    let generation = |log: &DurableLog<MemStorage>| Meta::load(log.storage()).unwrap().generation;
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 10);
    for mark in 1..10 {
        log.ack(Class::P0, mark, mark).unwrap();
    }
    assert_eq!(first_seqs(&log, Class::P0), [9]);
    assert_eq!(generation(&log), 0);

    // Emptying the class is different: now only the metadata knows where to continue.
    log.ack(Class::P0, 10, 10).unwrap();
    assert_eq!(generation(&log), 1);
    evict_oldest(&mut log, Class::P0);
    assert_eq!(generation(&log), 1);

    fill(&mut log, Class::P1, 2);
    evict_oldest(&mut log, Class::P1);
    assert_eq!(generation(&log), 1);
    evict_oldest(&mut log, Class::P1);
    assert_eq!(generation(&log), 2);
}

#[test]
fn an_emptied_log_remembers_its_next_sequence() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P2, 5);
    log.ack(Class::P2, 5, 5).unwrap();
    assert_eq!(log.storage().used(), 0);

    let (mut log, _) = restart(log);
    assert_eq!(log.first_retained_seq(Class::P2).unwrap(), 5);
    assert_eq!(put(&mut log, Class::P2, 1, b"x").unwrap(), 5);
}

#[test]
fn a_new_epoch_clears_the_marks_and_resends_from_the_start() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 3);
    log.ack(Class::P0, 3, 1).unwrap();
    log.mark_sent(Class::P0, 2).unwrap();
    assert_eq!(unsent(&mut log, Class::P0), [2]);

    log.set_epoch([4; 16]).unwrap();
    assert_eq!(log.epoch(), Some([4; 16]));
    assert_eq!(
        (log.committed_next(Class::P0), log.backed_up_next(Class::P0)),
        (0, 0)
    );
    assert_eq!(unsent(&mut log, Class::P0), [1, 2]);

    let (log, _) = restart(log);
    assert_eq!(log.epoch(), Some([4; 16]));
}

#[test]
fn the_front_is_measured_from_where_the_class_starts() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P2, 6);
    let record = (OVERHEAD + 100) as u64;
    let lost = |first_seq| LostRange {
        class: Class::P2,
        first_seq,
        count: 1,
    };
    for k in 0..3 {
        assert_eq!(log.front_records(Class::P2, record).unwrap().len(), 1);
        assert_eq!(log.front_records(Class::P2, 2 * record).unwrap().len(), 2);
        assert_eq!(evict_oldest(&mut log, Class::P2), Some(lost(k)));
    }
}

#[test]
fn evicting_removes_the_oldest_record_and_says_what_was_lost() {
    let mut log = open(MemStorage::new(10_000));
    put(&mut log, Class::P2, 4, b"old").unwrap();
    put(&mut log, Class::P2, 2, b"new").unwrap();

    assert_eq!(
        evict_oldest(&mut log, Class::P2),
        Some(LostRange {
            class: Class::P2,
            first_seq: 0,
            count: 4
        })
    );
    assert_eq!(first_seqs(&log, Class::P2), [4]);
    assert_eq!(unsent(&mut log, Class::P2), [4]);
    evict_oldest(&mut log, Class::P2);
    assert_eq!(evict_oldest(&mut log, Class::P2), None);
    assert_eq!(log.next_seq(Class::P2), 6);
}

#[test]
fn each_record_chains_from_the_one_before_even_across_an_emptied_log() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3);
    let records = log.read_all(Class::P1).unwrap();
    assert_eq!(
        records[0].header.chain_after(),
        chain_hash(&[0; 32], 0, 1, &records[0].header.hash)
    );
    assert_eq!(
        records[2].header.chain_after(),
        chain_hash(
            &records[1].header.chain_after(),
            2,
            1,
            &records[2].header.hash
        )
    );

    let tail = records[2].header.chain_after();
    log.ack(Class::P1, 3, 3).unwrap();
    let (mut log, _) = restart(log);
    put(&mut log, Class::P1, 1, b"next").unwrap();
    assert_eq!(
        log.read_all(Class::P1).unwrap()[0].header.chain_after(),
        chain_hash(&tail, 3, 1, &block_hash(b"next"))
    );
}

#[test]
fn lineage_compares_the_chain_at_the_servers_mark() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3); // sequences 0, 1, 2
    put(&mut log, Class::P1, 3, b"three records").unwrap(); // sequences 3..6
    let records = log.read_all(Class::P1).unwrap();
    let chain_at = |end: usize| records[end - 1].header.chain_after();
    let lineage = |log: &DurableLog<MemStorage>, mark, chain: ChainHash| {
        log.lineage(Class::P1, mark, &chain).unwrap()
    };

    assert_eq!(lineage(&log, 2, chain_at(2)), Lineage::Matches);
    assert_eq!(lineage(&log, 2, [0xaa; 32]), Lineage::Diverged);
    assert_eq!(
        lineage(&log, 6, records[3].header.chain_after()),
        Lineage::Matches
    );
    assert_eq!(
        lineage(&log, 4, [0xaa; 32]),
        Lineage::Diverged,
        "a mark inside one of our records"
    );
    assert_eq!(
        lineage(&log, 7, [0xaa; 32]),
        Lineage::Diverged,
        "a mark beyond anything we wrote"
    );

    log.ack(Class::P1, 2, 2).unwrap();
    assert_eq!(
        lineage(&log, 1, [0xaa; 32]),
        Lineage::Unknown,
        "that record is trimmed"
    );
    assert_eq!(lineage(&log, 2, [0xaa; 32]), Lineage::Unknown);

    log.ack(Class::P1, 6, 6).unwrap();
    assert_eq!(
        lineage(&log, 6, records[3].header.chain_after()),
        Lineage::Matches,
        "the tail is remembered"
    );
    assert_eq!(lineage(&log, 6, [0xaa; 32]), Lineage::Diverged);
}

#[test]
fn a_mark_in_a_hole_of_the_log_is_not_this_logs_history() {
    // Three records never sent, then a dropped block. A server mark in the hole, or at its
    // far end, can only describe another device: this log sent nothing that ends there.
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 3);
    log.skip(Class::P0, 5).unwrap();
    assert_eq!(
        log.lineage(Class::P0, 8, &[0x99; 32]).unwrap(),
        Lineage::Diverged
    );
    assert_eq!(
        log.lineage(Class::P0, 5, &[0x99; 32]).unwrap(),
        Lineage::Diverged
    );

    fill(&mut log, Class::P0, 1); // sequence 8
    assert_eq!(
        log.lineage(Class::P0, 8, &[0x99; 32]).unwrap(),
        Lineage::Diverged
    );
    assert_eq!(
        log.lineage(Class::P0, 5, &[0x99; 32]).unwrap(),
        Lineage::Diverged
    );
}

#[test]
fn losing_the_newest_record_does_not_break_the_chain() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 3);
    let records = log.read_all(Class::P0).unwrap();
    let tail = records[2].header.chain_after();
    log.set_epoch([4; 16]).unwrap(); // writes the metadata: next sequence 3, chain `tail`
    log.storage_mut()
        .corrupt(Class::P0, records[2].next_offset - TRAILER_LEN as u64 - 1);

    // The record rotted but it was written, and perhaps uploaded. It is kept and declared lost,
    // not taken for a torn write. Its sequence number is not handed out again, and the next
    // record continues from it, not from the one before.
    let (mut log, recovery) = restart(log);
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(
        recovery.corrupt,
        [LostRange {
            class: Class::P0,
            first_seq: 2,
            count: 1
        }]
    );
    assert_eq!(log.lineage(Class::P0, 3, &tail).unwrap(), Lineage::Matches);
    assert_eq!(put(&mut log, Class::P0, 1, b"next").unwrap(), 3);
    assert_eq!(
        log.read_all(Class::P0).unwrap()[2].header.chain_after(),
        chain_hash(&tail, 3, 1, &block_hash(b"next"))
    );
}

#[test]
fn skipped_sequences_are_never_reused() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P2, 2);
    assert_eq!(log.skip(Class::P2, 5).unwrap(), 2);
    assert_eq!(log.next_seq(Class::P2), 7);

    log.ack(Class::P2, 2, 2).unwrap();
    let (mut log, _) = restart(log);
    assert_eq!(put(&mut log, Class::P2, 1, b"x").unwrap(), 7);
}

#[test]
fn corruption_of_the_oldest_record_is_reported_too() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3);
    log.ack(Class::P1, 1, 1).unwrap();
    let oldest_block = log.storage().start(Class::P1) + HEADER_LEN as u64 + 10;
    log.storage_mut().corrupt(Class::P1, oldest_block);

    let (log, recovery) = restart(log);
    // The record's header is sound, so the report names exactly its records.
    assert_eq!(
        recovery.corrupt,
        [LostRange {
            class: Class::P1,
            first_seq: 1,
            count: 1
        }]
    );
    assert_eq!(first_seqs(&log, Class::P1), [2]);
}

#[test]
fn a_block_of_exactly_the_maximum_is_stored_and_read_back() {
    let mut log = open(MemStorage::new(4 << 20));
    let block = vec![0x5a; MAX_RECORD_BLOCK];
    assert_eq!(put(&mut log, Class::P1, 1, &block).unwrap(), 0);
    assert_eq!(
        put(&mut log, Class::P1, 1, &vec![0; MAX_RECORD_BLOCK + 1]),
        Err(StorageError::TooLarge)
    );
    let records = log.read_all(Class::P1).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].block.len(), MAX_RECORD_BLOCK);

    // And it survives a reopen, where the header's length is checked against the limit.
    let (log, recovery) = DurableLog::open(log.into_storage()).unwrap();
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(log.read_all(Class::P1).unwrap().len(), 1);
}

#[test]
fn a_stored_record_over_the_maximum_is_not_a_record() {
    // Well-formed in every other respect: both checksums hold.
    let mut storage = MemStorage::new(4 << 20);
    let record = build(1, 0, 0, 1, [0; 32], [2; 32], &vec![7; MAX_RECORD_BLOCK + 1]).1;
    storage.append(Class::P2, &record).unwrap();
    let (log, recovery) = DurableLog::open(storage).unwrap();
    assert!(log.read_all(Class::P2).unwrap().is_empty());
    assert_eq!(
        recovery.truncated_bytes[Class::P2.index()],
        record.len() as u64
    );
}

#[test]
fn garbage_is_skipped_in_chunks_not_byte_by_byte() {
    let counts = Counts::default();
    let mut inner = MemStorage::new(1 << 20);
    // 64 KiB with no magic byte in it, then a real record.
    inner.append(Class::P0, &vec![0u8; 64 * 1024]).unwrap();
    let record = build(1, 0, 0, 1, [0; 32], block_hash(b"block"), b"block").1;
    inner.append(Class::P0, &record).unwrap();
    let storage = Counting {
        inner,
        counts: &counts,
    };
    let (log, _) = DurableLog::open(storage).unwrap();
    counts.reads.set(0);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 1);
    // 256-byte chunks need about 256 reads for 64 KiB; a byte-wise walk needs 65 536.
    assert!(counts.reads.get() < 1_000, "{} reads", counts.reads.get());
}

#[test]
fn opening_an_intact_log_writes_nothing() {
    let mut log = open(MemStorage::new(1 << 20));
    for k in 0..3 {
        put(&mut log, Class::P0, 1, &[k; 50]).unwrap();
    }
    let counts = Counts::default();
    let storage = Counting {
        inner: log.into_storage(),
        counts: &counts,
    };
    let (_, recovery) = DurableLog::open(storage).unwrap();
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(counts.truncates.get(), 0);
    assert_eq!(counts.meta_writes.get(), 0);
}

#[test]
fn an_ack_that_trims_nothing_writes_no_metadata() {
    let counts = Counts::default();
    let storage = Counting {
        inner: MemStorage::new(1 << 20),
        counts: &counts,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    // An empty class, and a held record that the marks do not reach.
    log.ack(Class::P1, 0, 0).unwrap();
    put(&mut log, Class::P0, 2, b"x").unwrap();
    log.ack(Class::P0, 1, 1).unwrap();
    assert_eq!(counts.meta_writes.get(), 0);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 1);
}

#[test]
fn trims_that_leave_records_write_the_metadata_every_sixty_fifth_time() {
    let counts = Counts::default();
    let storage = Counting {
        inner: MemStorage::new(1 << 20),
        counts: &counts,
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    for k in 0..100u8 {
        put(&mut log, Class::P1, 1, &[k; 10]).unwrap();
    }
    for n in 1..=64u64 {
        log.ack(Class::P1, n, n).unwrap();
        assert_eq!(counts.meta_writes.get(), 0, "trim {n}");
    }
    log.ack(Class::P1, 65, 65).unwrap();
    assert_eq!(counts.meta_writes.get(), 1);
    // The count starts again after a write.
    for n in 66..=99u64 {
        log.ack(Class::P1, n, n).unwrap();
    }
    assert_eq!(counts.meta_writes.get(), 1);
}

#[test]
fn meta_round_trips_and_rejects_damage() {
    let meta = Meta {
        generation: 9,
        epoch: Some([3; 16]),
        next_seq: [10, 20, 30],
        committed_next: [9, 19, 29],
        backed_up_next: [8, 18, 28],
        chain: [[4; 32], [5; 32], [6; 32]],
        newest: Some((7, 70)),
    };
    let bytes = meta.encode();
    assert_eq!(Meta::decode(&bytes), Some(meta));

    let mut damaged = bytes.clone();
    damaged[20] ^= 0x40;
    assert_eq!(Meta::decode(&damaged), None);
    assert_eq!(Meta::decode(&bytes[..bytes.len() - 1]), None);
}

/// As for records: the stored layout, byte for byte.
#[test]
fn the_meta_layout_is_frozen() {
    let meta = Meta {
        generation: 9,
        epoch: Some([3; 16]),
        next_seq: [10, 20, 30],
        committed_next: [9, 19, 29],
        backed_up_next: [8, 18, 28],
        chain: [[4; 32], [5; 32], [6; 32]],
        newest: Some((7, 70)),
    };
    assert_eq!(
        hex(&meta.encode()),
        "534c4d32090000000000000001030303030303030303030303030303030a0000000000000014000000000000001e00000000000000090000000000000013000000000000001d00000000000000080000000000000012000000000000001c0000000000000004040404040404040404040404040404040404040404040404040404040404040505050505050505050505050505050505050505050505050505050505050505060606060606060606060606060606060606060606060606060606060606060601070000004600000000000000ccf8c8c5"
    );
}

#[test]
fn a_copy_with_the_last_possible_generation_is_not_trusted() {
    // No copy could ever replace it, so every later write would be ignored on load.
    let meta = Meta {
        generation: u64::MAX,
        ..Meta::default()
    };
    assert_eq!(Meta::decode(&meta.encode()), None);
}

#[test]
fn meta_survives_a_torn_write_by_keeping_the_previous_copy() {
    let mut s = MemStorage::new(1_000);
    let mut meta = Meta {
        next_seq: [1, 2, 3],
        ..Meta::default()
    };
    meta.store(&mut s).unwrap();
    meta.next_seq = [4, 5, 6];
    meta.store(&mut s).unwrap();
    assert_eq!(Meta::load(&s).unwrap().next_seq, [4, 5, 6]);

    meta.next_seq = [7, 8, 9];
    s.cut_power_after(10);
    assert_eq!(meta.store(&mut s), Err(StorageError::Io));
    s.power_on();
    assert_eq!(Meta::load(&s).unwrap().next_seq, [4, 5, 6]);
}

#[test]
fn missing_meta_loads_as_default() {
    assert_eq!(Meta::load(&MemStorage::new(10)), Ok(Meta::default()));
}

const BLOCK: &[u8] = b"a sealed block";
const LEN: u64 = (OVERHEAD + BLOCK.len()) as u64;

/// Records of three each in P1, sealed 5 s apart by boot 4.
fn log_of(n: u64) -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for i in 0..n {
        log.append(Class::P1, 4, 5_000 * (i + 1), 3, BLOCK).unwrap();
    }
    log
}

fn reopen(storage: MemStorage) -> (DurableLog<MemStorage>, Vec<LostRange>) {
    let (log, recovery) = DurableLog::open(storage).unwrap();
    (log, recovery.corrupt)
}

fn lost(first_seq: u64, count: u64) -> LostRange {
    LostRange {
        class: Class::P1,
        first_seq,
        count,
    }
}

#[test]
fn a_newest_record_with_a_rotted_header_is_declared_and_the_chain_goes_on() {
    let mut whole = log_of(3);
    let next = whole.append(Class::P1, 4, 20_000, 1, b"next").unwrap();

    let mut storage = log_of(3).into_storage();
    for at in [1, 9, 40] {
        storage.corrupt(Class::P1, 2 * LEN + at); // three bits of the third header
    }
    let (mut log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(6, 3)]);
    assert_eq!(log.next_seq(Class::P1), 9);
    assert_eq!(
        log.append(Class::P1, 4, 20_000, 1, b"next").unwrap(),
        next,
        "same sequence, same chain"
    );
}

#[test]
fn a_rotted_record_before_a_torn_one_is_declared_and_the_torn_one_is_cut() {
    let mut log = log_of(2);
    log.storage_mut().cut_power_after(60);
    log.append(Class::P1, 4, 15_000, 3, BLOCK).unwrap_err();
    let mut storage = log.into_storage();
    storage.power_on();
    for at in [1, 9] {
        storage.corrupt(Class::P1, LEN + at);
    }
    let (log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(3, 3)]);
    assert_eq!(log.next_seq(Class::P1), 6);
    assert_eq!(log.storage().end(Class::P1), 2 * LEN);
}

#[test]
fn a_record_whose_trailer_rotted_is_still_whole() {
    let mut storage = log_of(2).into_storage();
    storage.corrupt(Class::P1, 2 * LEN - TRAILER_LEN as u64 + 3);
    let (log, corrupt) = reopen(storage);
    assert!(corrupt.is_empty());
    assert_eq!(log.read_all(Class::P1).unwrap().len(), 2);
}

#[test]
fn a_torn_write_is_cut_wherever_it_tears() {
    for bytes in 0..LEN {
        let mut log = log_of(1);
        log.storage_mut().cut_power_after(bytes);
        log.append(Class::P1, 4, 10_000, 3, BLOCK).unwrap_err();
        let mut storage = log.into_storage();
        storage.power_on();
        let (log, corrupt) = reopen(storage);
        assert!(corrupt.is_empty(), "torn after {bytes}");
        assert_eq!(
            (log.next_seq(Class::P1), log.storage().end(Class::P1)),
            (3, LEN),
            "torn after {bytes}"
        );
    }
}

#[test]
fn the_last_boot_is_known_from_records_and_from_metadata_when_none_are_left() {
    let mut log = log_of(2);
    assert_eq!(
        log.last_boot(),
        None,
        "what this boot wrote is not the last boot's"
    );
    log.ack(Class::P1, 6, 6).unwrap();
    assert_eq!(log.used(), 0);
    let (log, _) = reopen(log.into_storage());
    assert_eq!(log.last_boot(), Some((4, 10_000)));
}

/// A frame and a metadata copy as a device wrote them on format 1, which no code here can.
const V1_FRAME: &str = "a5010100070000000807060504030201030000001111111111111111111111111111111122222222222222222222222222222222156a2c4283cc0d027061796c6f6164";
const V1_META: &str = "534c4d31090000000000000001030303030303030303030303030303030a0000000000000014000000000000001e00000000000000090000000000000013000000000000001d00000000000000080000000000000012000000000000001c000000000000000404040404040404040404040404040405050505050505050505050505050505060606060606060606060606060606066d37ffae";

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_log_of_another_version_is_an_error_and_never_an_empty_log() {
    let mut storage = MemStorage::new(1 << 20);
    storage.append(Class::P0, &unhex(V1_FRAME)).unwrap();
    assert!(matches!(
        DurableLog::open(storage),
        Err(OpenError::Version(1))
    ));

    // Its 60-byte header is enough, whatever became of the block.
    let mut storage = MemStorage::new(1 << 20);
    storage.append(Class::P0, &unhex(V1_FRAME)[..60]).unwrap();
    assert!(matches!(
        DurableLog::open(storage),
        Err(OpenError::Version(1))
    ));

    let mut storage = MemStorage::new(1 << 20);
    storage.write_meta(0, &unhex(V1_META)).unwrap();
    assert!(matches!(
        DurableLog::open(storage),
        Err(OpenError::Version(1))
    ));
}

#[test]
fn bytes_that_only_start_like_a_v1_log_are_a_torn_write() {
    let raw = [0xA5; 100];
    let mut storage = MemStorage::new(1 << 20);
    storage.append(Class::P0, &raw).unwrap();
    let (log, recovery) = DurableLog::open(storage).unwrap();
    assert_eq!(recovery.truncated_bytes, [raw.len() as u64, 0, 0]);
    assert_eq!(log.next_seq(Class::P0), 0);
}

#[test]
fn a_block_is_read_only_from_the_record_asked_for() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P0, 1);
    let held = log.front_records(Class::P0, 1).unwrap()[0];
    let block = log.read_block(Class::P0, &held).unwrap();
    assert_eq!(block, Some(vec![0; 100]));
    let mut other = held;
    other.header.first_seq += 1;
    assert_eq!(log.read_block(Class::P0, &other).unwrap(), None);
}

#[test]
fn a_block_no_frame_could_hold_is_refused() {
    let mut log = log_of(0);
    let big = vec![0; MAX_RECORD_BLOCK + 1];
    assert_eq!(
        log.append(Class::P1, 4, 0, 1, &big),
        Err(StorageError::TooLarge)
    );
    for count in [0, 65_537] {
        assert_eq!(
            log.append(Class::P1, 4, 0, count, b"x"),
            Err(StorageError::TooLarge)
        );
    }
}

#[test]
fn blocks_are_read_up_to_the_first_rotted_one_which_is_then_undeclared() {
    let mut log = log_of(3);
    log.storage_mut()
        .corrupt(Class::P1, LEN + HEADER_LEN as u64 + 2);
    let headers = log.unsent(Class::P1).unwrap();
    assert_eq!(headers.len(), 3);
    assert_eq!(log.read_blocks(Class::P1, &headers).unwrap().len(), 1);
    assert_eq!(log.undeclared(), [lost(3, 3)]);
}

#[test]
fn a_block_that_is_not_the_one_its_header_hashes_is_lost_though_its_checksum_fits() {
    // What rot that the CRC-32 lets pass looks like.
    let mut storage = log_of(3).into_storage();
    let mut tail = vec![0; LEN as usize];
    storage.read(Class::P1, 2 * LEN, &mut tail).unwrap();
    let mut head = [0; HEADER_LEN];
    storage.read(Class::P1, LEN, &mut head).unwrap();
    let h = Header::parse(&head).unwrap();
    let other = vec![b'x'; BLOCK.len()];
    let (_, record) = build(4, h.sealed_at_ms, 3, 3, h.chain_before, h.hash, &other);
    storage.truncate(Class::P1, LEN).unwrap();
    storage.append(Class::P1, &record).unwrap();
    storage.append(Class::P1, &tail).unwrap();

    // A restart finds it, so the loss is not forgotten before a gap declares it.
    let (mut log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(3, 3)]);
    assert_eq!(first_seqs(&log, Class::P1), [0, 6]);
    let headers = log.unsent(Class::P1).unwrap();
    assert_eq!(log.read_blocks(Class::P1, &headers).unwrap().len(), 1);
    let second = log.front_records(Class::P1, u64::MAX).unwrap()[1];
    assert_eq!(log.read_block(Class::P1, &second).unwrap(), None);
    assert_eq!(log.undeclared(), [lost(3, 3)]);
}

/// Rot more than one bit of the header of the record at `offset`.
fn rot_header(storage: &mut MemStorage, offset: u64) {
    for at in [1, 9, 40] {
        storage.corrupt(Class::P1, offset + at);
    }
}

#[test]
fn the_send_cursor_walks_forward_and_rewinds() {
    let mut log = open(MemStorage::new(10_000));
    fill(&mut log, Class::P1, 3);
    assert_eq!(unsent(&mut log, Class::P1), [0, 1, 2]);
    assert_eq!(
        unsent(&mut log, Class::P1),
        [0, 1, 2],
        "asking moves nothing"
    );
    log.mark_sent(Class::P1, 2).unwrap();
    assert_eq!(unsent(&mut log, Class::P1), [2]);
    log.mark_sent(Class::P1, 2).unwrap();
    assert_eq!(
        unsent(&mut log, Class::P1),
        [2],
        "nor does marking it again"
    );
    log.rewind(Class::P1, 1).unwrap();
    assert_eq!(unsent(&mut log, Class::P1), [1, 2]);
    log.rewind(Class::P1, 99).unwrap();
    assert!(unsent(&mut log, Class::P1).is_empty());
}

#[test]
fn what_was_sent_is_not_read_again() {
    let mut log = open(MemStorage::new(100_000));
    fill(&mut log, Class::P1, 50);
    let (inner, counts) = (log.into_storage(), &Counts::default());
    let mut log = DurableLog::open(Counting { inner, counts }).unwrap().0;
    log.mark_sent(Class::P1, 49).unwrap();
    counts.reads.set(0);
    assert_eq!(log.unsent(Class::P1).unwrap().len(), 1);
    let reads = counts.reads.get();
    assert!(
        reads < 10,
        "{reads} reads for one record after 49 sent ones"
    );
}

#[test]
fn unsent_shows_that_more_follows_a_full_frame() {
    // Exactly a frame's records, and one more: whoever plans the frame must see the second.
    let mut log = log_of(0);
    log.append(Class::P1, 4, 0, 65_536, BLOCK).unwrap();
    for _ in 0..3 {
        log.append(Class::P1, 4, 0, 1, BLOCK).unwrap();
    }
    assert_eq!(unsent(&mut log, Class::P1), [0, 65_536]);

    let block = vec![7; MAX_FRAME_BLOCKS_BYTES / 4];
    let mut log = log_of(0);
    for _ in 0..8 {
        log.append(Class::P1, 4, 0, 1, &block)
            .unwrap_or_else(|_| panic!("room"));
    }
    assert_eq!(unsent(&mut log, Class::P1), [0, 1, 2, 3, 4]);
}

#[test]
fn asking_again_after_rot_ends_and_gives_what_follows_the_declared_part() {
    let mut log = log_of(4);
    for i in 0..3 {
        log.storage_mut()
            .corrupt(Class::P1, i * LEN + HEADER_LEN as u64 + 2);
    }
    // One look at the four finds all three, so that one gap can declare them.
    let headers = log.unsent(Class::P1).unwrap();
    assert_eq!(headers.len(), 4);
    assert!(log.read_blocks(Class::P1, &headers).unwrap().is_empty());
    let noted = [lost(0, 3), lost(3, 3), lost(6, 3)];
    assert_eq!(log.undeclared(), noted);
    // Nothing passes the first that no gap declares.
    for loss in noted {
        assert!(log.is_held(Class::P1));
        assert!(log.unsent(Class::P1).unwrap().is_empty());
        log.release(loss);
    }
    assert!(!log.is_held(Class::P1));
    assert_eq!(unsent(&mut log, Class::P1), [9]);
}

#[test]
fn headers_that_rot_within_a_frame_are_noted_together_and_hold_the_upload() {
    // Two in the middle, apart from each other, and the newest.
    let mut log = log_of(6);
    for n in [1, 3, 5] {
        rot_header(log.storage_mut(), n * LEN);
    }
    assert_eq!(unsent(&mut log, Class::P1), [0]);
    let noted = [lost(3, 3), lost(9, 3), lost(15, 3)];
    assert_eq!(log.undeclared(), noted);
    log.mark_sent(Class::P1, 3).unwrap();
    assert!(unsent(&mut log, Class::P1).is_empty());
    assert!(log.is_held(Class::P1));

    // Declared out of order, the first undeclared one still holds.
    log.release(noted[1]);
    assert!(unsent(&mut log, Class::P1).is_empty());
    log.release(noted[0]);
    assert_eq!(unsent(&mut log, Class::P1), [6, 12]);
    // The newest holds what is sealed after it, and only that.
    log.append(Class::P1, 4, 20_000, 1, BLOCK).unwrap();
    assert_eq!(unsent(&mut log, Class::P1), [6, 12]);
    log.release(noted[2]);
    assert_eq!(unsent(&mut log, Class::P1), [6, 12, 18]);
    log.mark_sent(Class::P1, 19).unwrap();
    assert!(!log.is_held(Class::P1));
}

#[test]
fn a_header_that_rots_at_run_time_is_noted_and_holds_the_trim() {
    // In the middle, and at the very end, where only the trailer still says what was there.
    for (n, before) in [(1, vec![0]), (2, vec![0, 3])] {
        let mut log = log_of(3);
        rot_header(log.storage_mut(), n * LEN);
        assert_eq!(unsent(&mut log, Class::P1), before);
        assert_eq!(log.undeclared(), [lost(3 * n, 3)]);

        log.mark_sent(Class::P1, 9).unwrap();
        log.ack(Class::P1, 9, 9).unwrap();
        assert_eq!(log.backed_up_next(Class::P1), 3 * n, "held at the loss");
        let (mut log, corrupt) = reopen(log.into_storage());
        // The first trim leaves a record, so its mark is not written: more is declared then.
        let from = if n == 1 { 0 } else { 6 };
        assert_eq!(
            corrupt,
            [lost(from, 3 * n + 3 - from)],
            "a restart finds it"
        );

        log.release(corrupt[0]);
        log.append(Class::P1, 5, 0, 1, BLOCK).unwrap();
        log.ack(Class::P1, 10, 10).unwrap();
        assert_eq!(log.used(), 0);
    }
}

/// What lay before a rotted header and was removed is not part of the loss, in a new epoch either:
/// the loss would grow past what the gap declares, and hold the class once more.
#[test]
fn a_declared_loss_at_the_front_does_not_grow_when_the_epoch_changes() {
    let trim: fn(&mut DurableLog<MemStorage>) = |log| log.ack(Class::P1, 3, 3).unwrap();
    let evict: fn(&mut DurableLog<MemStorage>) = |log| {
        evict_oldest(log, Class::P1).unwrap();
    };
    for remove in [trim, evict] {
        let mut log = log_of(3);
        rot_header(log.storage_mut(), LEN);
        assert_eq!(unsent(&mut log, Class::P1), [0]);
        assert_eq!(log.undeclared(), [lost(3, 3)]);
        log.release(lost(3, 3));
        remove(&mut log);

        log.set_epoch([4; 16]).unwrap();
        assert_eq!(unsent(&mut log, Class::P1), [6]);
        assert!(log.undeclared().is_empty());
    }
}

#[test]
fn a_rotted_tail_is_passed_once_declared_and_what_comes_after_it_is_sent() {
    let mut log = log_of(1);
    rot_header(log.storage_mut(), 0);
    assert!(unsent(&mut log, Class::P1).is_empty());
    log.append(Class::P1, 4, 9_000, 1, BLOCK).unwrap();
    assert!(unsent(&mut log, Class::P1).is_empty());
    assert_eq!(log.undeclared(), [lost(0, 3)]);
    log.release(lost(0, 3));
    let headers = log.unsent(Class::P1).unwrap();
    assert_eq!(headers.iter().map(|h| h.first_seq).collect::<Vec<_>>(), [3]);
    assert_eq!(log.read_blocks(Class::P1, &headers).unwrap().len(), 1);
    assert!(log.undeclared().is_empty());
}

#[test]
fn an_append_that_failed_leaves_nothing_that_could_hide_the_next_record() {
    // The storage goes on after the error, as a file does after a full disk or a failed sync.
    for bytes in 0..LEN {
        let mut log = log_of(1);
        log.storage_mut().cut_power_after(bytes);
        log.append(Class::P1, 4, 10_000, 3, BLOCK).unwrap_err();
        log.storage_mut().power_on();
        let next = log.append(Class::P1, 4, 11_000, 5, b"sealed").unwrap();
        assert_eq!(next.first_seq, 3);
        assert_eq!(unsent(&mut log, Class::P1), [0, 3]);
        let (log, corrupt) = reopen(log.into_storage());
        assert!(corrupt.is_empty(), "failed after {bytes}");
        assert_eq!(first_seqs(&log, Class::P1), [0, 3], "failed after {bytes}");
        assert_eq!(log.next_seq(Class::P1), 8);
    }
}

#[test]
fn a_class_trimmed_down_to_what_a_failed_append_left_remembers_its_sequence() {
    let mut log = log_of(2);
    log.storage_mut().cut_power_after(20);
    log.append(Class::P1, 4, 15_000, 3, BLOCK).unwrap_err();
    log.storage_mut().power_on();
    log.ack(Class::P1, 6, 6).unwrap();
    let (log, corrupt) = reopen(log.into_storage());
    assert!(corrupt.is_empty());
    assert_eq!((log.next_seq(Class::P1), log.used()), (6, 0));
}

#[test]
fn damage_after_the_last_sound_trailer_is_still_repaired() {
    let mut storage = log_of(3).into_storage();
    rot_header(&mut storage, LEN);
    storage.corrupt(Class::P1, 2 * LEN + 40); // one bit of the newest header, and its trailer
    storage.corrupt(Class::P1, 3 * LEN - 3);
    let (log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(3, 3), lost(6, 3)]);
    assert_eq!(log.next_seq(Class::P1), 9);
}

#[test]
fn a_trailer_inside_a_torn_block_is_data() {
    let (h, _) = build(4, 0, 500, 1, [0; 32], [0; 32], b"");
    let mut block = vec![0; OVERHEAD];
    block.extend_from_slice(&Trailer::of(&h).encode());
    block.extend_from_slice(&[0; 50]);
    let mut log = log_of(1);
    log.storage_mut()
        .cut_power_after((HEADER_LEN + block.len()) as u64);
    log.append(Class::P1, 4, 10_000, 1, &block).unwrap_err();
    let (log, recovery) = restart(log);
    assert_eq!(recovery.corrupt, []);
    assert_eq!((log.next_seq(Class::P1), log.used()), (3, LEN));
}

#[test]
fn the_last_boot_outlives_its_records_when_an_older_boots_record_stays() {
    // An outage declared again is written under the boot it ended in, after newer records.
    let mut log = log_of(0);
    log.append(Class::P0, 4, 9_000, 1, BLOCK).unwrap();
    log.append_declaration(2, 40, 1, BLOCK).unwrap();
    log.ack(Class::P0, 1, 1).unwrap();
    assert_eq!(first_seqs(&log, Class::P0), [1]);
    let (log, _) = reopen(log.into_storage());
    assert_eq!(log.last_boot(), Some((4, 9_000)));
}

#[test]
fn another_versions_record_is_refused_wherever_it_is_and_nothing_is_cut() {
    let mut log = log_of(2);
    log.append(Class::P0, 4, 0, 1, BLOCK).unwrap();
    let mut storage = log.into_storage();
    storage.append(Class::P0, b"torn").unwrap();
    // A later version may hold larger blocks, and its last write may be torn as well.
    let (mut h, _) = build(5, 0, 6, 1, [0; 32], [0; 32], b"");
    (h.version, h.len) = (VERSION + 1, u32::MAX);
    storage.append(Class::P1, &h.encode()).unwrap();
    let used = storage.used();
    let kept = storage.clone();
    assert_eq!(DurableLog::open(storage).err(), Some(OpenError::Version(3)));
    let kept = {
        let mut counts = Counts::default();
        let refused = DurableLog::open(Counting {
            inner: kept,
            counts: &counts,
        })
        .is_err();
        assert!(refused);
        *counts.truncates.get_mut()
    };
    assert_eq!((kept, used), (0, 3 * LEN + 4 + HEADER_LEN as u64));
}

#[test]
fn a_rotted_version_digit_does_not_refuse_a_log_whose_other_copy_is_good() {
    let mut storage = MemStorage::new(1_000);
    let mut meta = Meta {
        next_seq: [1, 2, 3],
        ..Meta::default()
    };
    meta.store(&mut storage).unwrap();
    let mut other = meta.encode();
    other[3] = b'3';
    storage.write_meta(0, &other).unwrap();
    assert_eq!(Meta::load(&storage), Ok(meta));
    storage.write_meta(1, b"SLM").unwrap();
    assert_eq!(Meta::load(&storage), Err(OpenError::Version(3)));
}

#[test]
fn a_metadata_write_that_failed_is_tried_again_over_the_same_copy() {
    let mut storage = MemStorage::new(1_000);
    let mut meta = Meta {
        next_seq: [1, 2, 3],
        ..Meta::default()
    };
    meta.store(&mut storage).unwrap();
    meta.next_seq = [4, 5, 6];
    for _ in 0..2 {
        storage.cut_power_after(10);
        meta.store(&mut storage).unwrap_err();
        storage.power_on();
        assert_eq!(Meta::load(&storage).unwrap().next_seq, [1, 2, 3]);
    }
    meta.store(&mut storage).unwrap();
    assert_eq!(Meta::load(&storage).unwrap().next_seq, [4, 5, 6]);
}

#[test]
fn only_a_declaration_may_use_the_reserve() {
    let room = LEN + DECLARATION_RESERVE;
    let (mut log, _) = DurableLog::open(MemStorage::new(room)).unwrap();
    log.append(Class::P1, 4, 0, 3, BLOCK).unwrap();
    assert_eq!(log.append(Class::P1, 4, 0, 3, b""), Err(StorageError::Full));
    let gaps = vec![0; DECLARATION_RESERVE as usize - OVERHEAD];
    assert_eq!(log.append_declaration(4, 0, 1, &gaps).unwrap().first_seq, 0);
    assert_eq!(log.used(), room);
}

#[test]
fn every_rotted_record_at_the_end_is_noted_at_run_time() {
    let mut log = log_of(3);
    rot_header(log.storage_mut(), LEN);
    log.storage_mut().corrupt(Class::P1, 2 * LEN + 40); // one bit of the newest header, and
    log.storage_mut().corrupt(Class::P1, 3 * LEN - 3); // its trailer
    assert_eq!(unsent(&mut log, Class::P1), [0]);
    assert_eq!(log.undeclared(), [lost(3, 3), lost(6, 3)]);
}

/// `MemStorage` that, while `failing`, writes what it is given and says that it did not, as a
/// failed sync does, and removes nothing.
struct Unsynced {
    inner: MemStorage,
    failing: bool,
}

impl Unsynced {
    fn answer(&self) -> Result<(), StorageError> {
        if self.failing {
            Err(StorageError::Io)
        } else {
            Ok(())
        }
    }
}

impl Storage for Unsynced {
    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }
    fn start(&self, class: Class) -> u64 {
        self.inner.start(class)
    }
    fn end(&self, class: Class) -> u64 {
        self.inner.end(class)
    }
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        self.inner.append(class, data)?;
        self.answer()
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.answer()?;
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.answer()?;
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_meta(slot, data)
    }
}

fn unsynced(log: DurableLog<MemStorage>) -> DurableLog<Unsynced> {
    let inner = log.into_storage();
    let failing = false;
    DurableLog::open(Unsynced { inner, failing }).unwrap().0
}

#[test]
fn a_whole_record_whose_append_failed_is_not_sent_and_the_next_replaces_it() {
    let mut log = unsynced(log_of(1));
    log.storage_mut().failing = true;
    log.append(Class::P1, 4, 9_000, 3, b"never sealed")
        .unwrap_err();
    assert_eq!(log.unsent(Class::P1).unwrap().len(), 1);
    assert!(
        log.append(Class::P1, 4, 9_000, 3, BLOCK).is_err(),
        "it cannot be cut yet"
    );
    log.storage_mut().failing = false;
    let next = log.append(Class::P1, 4, 9_500, 2, BLOCK).unwrap();
    assert_eq!(next.first_seq, 3);
    assert_eq!(log.unsent(Class::P1).unwrap()[1..], [next]);
    assert!(log.undeclared().is_empty());
}

#[test]
fn a_loss_below_the_mark_already_kept_still_holds_the_trim() {
    // The mark was written, the trim failed, and then the record rotted.
    let mut log = unsynced(log_of(2));
    log.storage_mut().failing = true;
    log.ack(Class::P1, 6, 6).unwrap_err();
    let mut storage = log.into_storage().inner;
    storage.corrupt(Class::P1, HEADER_LEN as u64 + 2);
    let (mut log, corrupt) = reopen(storage);
    assert_eq!(
        (corrupt, log.backed_up_next(Class::P1)),
        (vec![lost(0, 3)], 6)
    );
    log.ack(Class::P1, 6, 6).unwrap();
    assert_eq!(log.used(), 2 * LEN);
    log.release(lost(0, 3));
    log.ack(Class::P1, 6, 6).unwrap();
    assert_eq!(log.used(), 0);
}
