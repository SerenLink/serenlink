//! The recorder on format 2 (spec 4.2): samples in, sealed blocks in the log.
//!
//! It records on change, and it accounts for everything that does not reach the server: each loss
//! and each time the device was off is declared in a durable P0 block before anything is
//! destroyed or, for an outage, before anything else is sealed. A declaration may say that more
//! was lost than was, never less.
//!
//! What an outage loses from memory is declared by time only: its gap starts 10 s before the newest
//! record (`HELD_MS`). For that to hold everything lost:
//! - no block is kept open past the first tick after 5 s: `Recorder::new` refuses a longer
//!   `RecorderConfig::seal_ms`;
//! - the shell ticks at least every 5 s while it gives samples;
//! - when more than 5 s pass in which the recorder sees nothing, as when the device is suspended,
//!   what is open is sealed as of the last time it saw (`Recorder::see`), and written before
//!   anything that is dated later;
//! - the caller's stamps are right. They are trusted, never checked (`Recorder::sample`);
//! - what a tick leaves unwritten is dated with that tick, and blocks are written in the order of
//!   their dates over all classes. The newest record is then never dated later than anything that
//!   still waits, however long the storage refused.
//!
//! While the storage refuses, finished blocks wait in memory. Each class holds a limited number
//! (`MAX_WAITING_BLOCKS`, `MAX_WAITING_BYTES`) of its own, so that a busy class pushes out nothing
//! but itself. Past it the class's oldest block is dropped, and its numbers are owed a gap like
//! those of any other lost block: stored before anything else is written, and declared before
//! anything else is sealed. Should the power go before that, no record names the numbers, and the
//! outage's gap holds the time. What later blocks need of a dropped one goes on to them: its
//! definitions, and its newest time anchor. Once the storage works again, each tick writes a few of
//! the blocks that wait (`MAX_BACKLOG_PER_TICK`), so that none takes long.
use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use sl_proto::block::{
    Block, Define, Entry, MAX_ATTACHMENTS, MAX_BLOB, MAX_ENTRY_TEXT, MAX_SCALE, TimeAnchor,
};
use sl_proto::frame::{ChainHash, MAX_FRAME_RECORDS};
use sl_proto::ids::Class;
use sl_proto::record::{Gap, GapReason};
use sl_proto::value::{Value, ValueType};

use crate::changes::{Changes, UNSEALED};
use crate::gaps::{Dated, MAX_LOSS_GAPS, MAX_OUTAGES, by_block, merge};
use crate::log::{DECLARATION_RESERVE, DurableLog, LostRange, RecordRef, Recovery};
use crate::record::{MAX_RECORD_BLOCK, OVERHEAD};
use crate::storage::{Storage, StorageError};
use crate::summary::Summary;

/// Most bytes of a declaration block's fixed fields, and of one gap in it.
const DECLARATION_HEAD: usize = 30;
const GAP_BYTES: usize = 47;

/// Largest a declaration can be, over all its records: this boot's, with every loss, and one for
/// each earlier boot that an outage ended in.
pub const DECLARATION_MAX: u64 = ((OVERHEAD + DECLARATION_HEAD + MAX_LOSS_GAPS * GAP_BYTES)
    + MAX_OUTAGES * (OVERHEAD + DECLARATION_HEAD + GAP_BYTES))
    as u64;

// Collapsing leaves at most one loss per class, so `MAX_LOSS_GAPS` bounds every declaration, and
// the reserve holds the largest.
const _: () = assert!(MAX_LOSS_GAPS >= 3 && DECLARATION_MAX <= DECLARATION_RESERVE);

/// How long before the newest record was sealed an outage is said to start, for what the other
/// classes still held in memory (spec 4.2). A block is sealed at the first tick after it has been
/// open for `MAX_SEAL_MS`, and that tick comes within `MAX_QUIET_MS`, or what is open is sealed as
/// of the time before the silence.
const HELD_MS: u64 = MAX_SEAL_MS + MAX_QUIET_MS;

/// The longest `RecorderConfig::seal_ms`.
pub const MAX_SEAL_MS: u64 = 5_000;

/// The longest the recorder may see nothing before it takes the clock to have jumped.
const MAX_QUIET_MS: u64 = 5_000;

/// Most finished blocks of a class that wait in memory while the storage refuses. At one every 5 s
/// that is half an hour: longer than a disk is remounted or a full one is cleared in, and a small
/// part of what a disk that has failed for good would take. The issue's measurement (#264) gives
/// 1.2 MiB an hour for a small boat, and so 0.6 MiB here.
pub const MAX_WAITING_BLOCKS: usize = 360;

/// Most bytes that the finished blocks of a class that wait may encode to, by the running estimate:
/// 32 blocks of the default `RecorderConfig::max_block_bytes`. It is for classes so busy, or with
/// blobs so large, that `MAX_WAITING_BLOCKS` would not hold their memory down. A block takes at
/// most a few times its estimate, so three classes stay within some MiB.
pub const MAX_WAITING_BYTES: usize = 1024 * 1024;

/// Most blocks from before the last tick that one tick writes, besides those finished since. Each
/// block is an append and its sync, some 5 ms on the flash card of a small computer, and the plugin
/// means to keep a poll under 50 ms (its design, section 4): four old blocks, one new one of each
/// class and a declaration with its metadata come to about that. At a tick a second, three full
/// classes are written in under 5 minutes.
pub const MAX_BACKLOG_PER_TICK: usize = 4;

// What a block's parts encode to at most, for the running estimate of its size.
const BLOCK_BYTES: usize = 48;
const ANCHOR_BYTES: usize = 25;
/// Two times, the kind and two lengths.
const ENTRY_BYTES: usize = 26;
/// Every field of a define but its two strings.
const DEFINE_BYTES: usize = 48;
/// A column's fields and its first time and value, which are not packed.
const COLUMN_BYTES: usize = 36;
/// One more sample of a column: its time, and its value or a blob's length.
const SAMPLE_BYTES: usize = 20;

/// Records to evict, oldest first, per victim class.
type EvictionPlan = Vec<Eviction>;

/// What goes from the front of one class.
struct Eviction {
    class: Class,
    /// The records of it that have a sound header. What rotted before and between them goes too.
    records: Vec<RecordRef>,
    /// Where it ends, in bytes and in sequence: at the last of `records`, or with the class.
    through: u64,
    end_seq: u64,
}

/// The records of one declaration, in the order they are written.
type Declaration = Vec<DeclarationRecord>;

#[derive(Clone, Debug)]
pub struct RecorderConfig {
    /// Longest a block stays open, up to the next tick. At most `MAX_SEAL_MS`, as an outage's gap
    /// allows for no more: `Recorder::new` refuses a longer one.
    pub seal_ms: u64,
    /// A block is sealed early rather than grow past this.
    pub max_block_bytes: usize,
    pub table_version: u32,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            seal_ms: 5_000,
            max_block_bytes: 32 * 1024,
            table_version: 0,
        }
    }
}

/// Why `Recorder::new` refused a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `seal_ms` is above `MAX_SEAL_MS`: a power cut could lose more than an outage's gap says.
    SealTooLong { seal_ms: u64 },
}

/// Why the device was off before this boot, as the shell knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    PowerCut,
    Update,
}

/// A block that is now durable in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub class: Class,
    pub first_seq: u64,
    pub count: u32,
    pub hash: ChainHash,
}

/// Why a logbook entry was refused. The format has no room for it, so it never reaches a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    TextTooLong,
    TooManyAttachments,
}

/// The block a class is filling.
struct Open {
    block: Block,
    /// When its first record came, and at most how large it encodes. `None` while empty.
    since: Option<u64>,
    bytes: usize,
    records: u32,
}

/// A block that waits to be written.
struct Finished {
    block: Block,
    /// At most how large it encodes.
    bytes: usize,
    /// When to say it was sealed: the last time seen before the clock jumped, or the first tick
    /// that did not write it. `None` for the time it is written.
    sealed_at_ms: Option<u64>,
}

/// The definition in force for one signal of a class.
struct InForce {
    define: Define,
    /// First sequence of the block that carries it, or `UNSEALED`. `None` once that block is
    /// lost: the definition has to be written again.
    block: Option<u64>,
}

/// The time from the last boot's end to this one's first durable block.
enum Outage {
    /// `start` has not measured it yet.
    Unmeasured,
    /// Measured, and not yet in a durable block. Nothing may be sealed before it is, so it lasts
    /// until it is written: `outstanding` moves its end.
    Undeclared(Dated),
    Declared,
}

/// What became of the definition in a lost block.
enum HandedOn {
    /// It is in a later block in memory.
    Kept,
    /// A later block in memory defines the signal anew, and none before that needs this one.
    Replaced,
    /// No block in memory uses the signal: the next sample has to define it.
    Unused,
}

/// What `make_room` came to.
enum Room {
    /// There is none, whatever is evicted. Nothing was declared.
    None,
    /// What was declared lost already is evicted. It may be enough: try again.
    Again,
    /// Everything outstanding is declared, and what had to go is evicted.
    Made,
}

struct DeclarationRecord {
    boot_id: u32,
    sealed_at_ms: u64,
    count: u32,
    encoded: Vec<u8>,
    gaps: Vec<Dated>,
}

/// Collects records into one open block per class and seals them into the log.
///
/// The store must hold at least twice `DECLARATION_RESERVE`. In a smaller one, evicting everything
/// may not make room for a declaration, and what waits for that then waits for good.
pub struct Recorder {
    cfg: RecorderConfig,
    boot_id: u32,
    open: [Open; 3],
    /// Blocks closed before their time, by a changed definition, their size or a jump of the
    /// clock, which wait for the next `tick`, as it has the log; and those that a tick could not
    /// write, or left for the next.
    finished: [VecDeque<Finished>; 3],
    /// How many blocks the last `tick` or `flush` left in `finished`.
    left: usize,
    /// The latest time any call gave.
    seen_ms: Option<u64>,
    defined: [BTreeMap<u32, InForce>; 3],
    changes: [Changes; 3],
    outage: Outage,
    /// Every gap declared and not yet known to be backed up, with the record that carries it,
    /// and the gaps still owed. In the metadata too, so that it outlives a restart: the gaps of
    /// a P0 record that rots cannot be read from it, and are declared again from here.
    summary: Summary,
    /// Whether `summary` has been read back from the metadata since this boot.
    recalled: bool,
    /// Whether the metadata does not yet hold every gap in `summary.owed`, or that the numbers
    /// they name are used up. Nothing may be appended before it holds both.
    unsaved: bool,
}

impl Recorder {
    pub fn new(cfg: RecorderConfig, boot_id: u32) -> Result<Self, ConfigError> {
        if cfg.seal_ms > MAX_SEAL_MS {
            return Err(ConfigError::SealTooLong {
                seal_ms: cfg.seal_ms,
            });
        }
        let open = || Open {
            block: Block::new(boot_id, cfg.table_version, 0),
            since: None,
            bytes: 0,
            records: 0,
        };
        Ok(Self {
            open: [open(), open(), open()],
            finished: Default::default(),
            left: 0,
            seen_ms: None,
            defined: Default::default(),
            changes: Default::default(),
            outage: Outage::Unmeasured,
            summary: Summary::default(),
            recalled: false,
            unsaved: false,
            boot_id,
            cfg,
        })
    }

    /// Declare, in one block, the time since the last boot and what `DurableLog::open` found
    /// missing. Call once after opening the log, before the first `tick`. If it fails, or there
    /// is no room for it, each `tick` tries again and seals nothing until it is durable.
    pub fn start<S: Storage>(
        &mut self,
        recovery: &Recovery,
        restart: Restart,
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        self.see(now_ms);
        self.recall(log);
        self.measure_outage(restart, now_ms, log);
        self.save_owed(log)?;
        self.settle(&recovery.corrupt, now_ms, log, sealed)
    }

    /// Read back what earlier boots declared or still owed, once, before anything here can need
    /// it.
    fn recall<S: Storage>(&mut self, log: &mut DurableLog<S>) {
        if self.recalled {
            return;
        }
        self.recalled = true;
        self.summary = Summary::load(log.storage());
        self.unsaved = self.use_up_owed(log).is_err();
    }

    /// Skip the numbers that owed gaps name and the log has not used up: the gaps are stored
    /// first, and the power may go in between. A skip that could not be written counts in RAM all the
    /// same, so the next try only writes.
    fn use_up_owed<S: Storage>(&self, log: &mut DurableLog<S>) -> Result<(), StorageError> {
        let mut written = Ok(());
        for gap in self.summary.owed.iter().filter(|gap| !gap.is_outage()) {
            let Some(class) = Class::from_u8(gap.gap.lost_class) else {
                continue;
            };
            let unused = gap.lost_end().saturating_sub(log.next_seq(class));
            if unused > 0 || self.unsaved {
                let count = u32::try_from(unused).unwrap_or(u32::MAX);
                written = written.and(log.skip(class, count).map(|_| ()));
            }
        }
        written
    }

    /// Store the owed gaps, then use up the numbers they name. The other way round, the log could
    /// write down that the numbers are used, and a power cut then lose the reason.
    fn save_owed<S: Storage>(&mut self, log: &mut DurableLog<S>) -> Result<(), StorageError> {
        if self.unsaved {
            self.summary.store(log.storage_mut())?;
            self.use_up_owed(log)?;
            self.unsaved = false;
        }
        Ok(())
    }

    fn measure_outage<S: Storage>(&mut self, restart: Restart, now_ms: u64, log: &DurableLog<S>) {
        if !matches!(self.outage, Outage::Unmeasured) {
            return;
        }
        // Records whose headers all rotted before the metadata named one, or that were all dropped,
        // leave no boot to measure from, but used up numbers. The start of time is then too
        // early, never too late. This boot has used none yet: it appends nothing before this.
        let used = Class::ALL.iter().any(|&class| log.next_seq(class) > 0);
        self.outage = match log.last_boot().or(used.then_some((0, 0))) {
            None => Outage::Declared, // Nothing was ever recorded, so nothing was missed.
            Some((from_boot, sealed_at_ms)) => {
                // Two boots' clocks do not compare. A boot id used twice shares one, which may
                // seem to have gone back.
                let to_mono_ms = if from_boot == self.boot_id {
                    now_ms.max(sealed_at_ms)
                } else {
                    now_ms
                };
                Outage::Undeclared(Dated {
                    end_boot: self.boot_id,
                    gap: Gap {
                        reason: match restart {
                            Restart::PowerCut => GapReason::PowerOff,
                            Restart::Update => GapReason::UpdateReboot,
                        },
                        lost_class: Class::P0 as u8,
                        from_boot,
                        from_mono_ms: sealed_at_ms.saturating_sub(HELD_MS),
                        to_mono_ms,
                        lost_first_seq: 0,
                        lost_records: 0,
                    },
                })
            }
        };
    }

    /// Note the time of a call, before anything else is done with it. After more than
    /// `MAX_QUIET_MS` in which nothing came, the device was suspended or its clock jumped, and what
    /// is in memory is older than the gap of an outage would allow for once a block is dated with
    /// the new time. So everything recorded until now is finished, to be sealed as of the last time
    /// seen.
    fn see(&mut self, ms: u64) {
        if let Some(seen) = self.seen_ms
            && ms.saturating_sub(seen) > MAX_QUIET_MS
        {
            for class in Class::ALL {
                self.finish(class);
                for waiting in &mut self.finished[class.index()] {
                    waiting.sealed_at_ms.get_or_insert(seen);
                }
            }
        }
        self.seen_ms = self.seen_ms.max(Some(ms));
    }

    /// Take one value, and record it if it says something new (spec 4.2) or `position` says the
    /// signal is a position. Its definition goes with it the first time a class uses the signal,
    /// when it changes, and when the block that carried it is lost before upload.
    ///
    /// `mono_ms` is trusted: stamp a sample from the monotonic clock that `tick` is given, when it
    /// arrives, and give samples in that order. Nothing checks it, and what a power cut loses is
    /// declared only as far as the stamps are right. A stamp in the future keeps the block it opens
    /// open for longer, and may date blocks later than they were sealed; one more than 10 s older
    /// than the newest record may be lost with no gap that says so. The same holds for the times
    /// of `anchor` and `entry`.
    pub fn sample(
        &mut self,
        class: Class,
        def: &Define,
        position: bool,
        mono_ms: u64,
        value: Value,
    ) {
        self.see(mono_ms);
        let i = class.index();
        let id = def.local_id;
        let def = writable(def, value.value_type());
        let in_force = self.defined[i].get(&id);
        let changed = in_force.is_some_and(|held| held.define != *def);
        let define = changed || in_force.is_none_or(|held| held.block.is_none());
        if !define && !position && !self.changes[i].wants(id, &value, mono_ms, def.heartbeat_ms) {
            return;
        }

        let blob = match &value {
            Value::Blob(bytes) => bytes.len(),
            _ => 0,
        };
        // The format has no blob that long, so the block that holds it is refused and declared
        // lost. No other record may go with it.
        let alone = blob > MAX_BLOB;
        if changed || alone {
            self.finish(class);
        }
        let define_bytes = if define { define_bytes(&def) } else { 0 };
        let bytes = SAMPLE_BYTES + blob + define_bytes;
        let records = 1 + u32::from(define);
        let columns = &self.open[i].block.columns;
        let mut column = if columns.iter().any(|column| column.local_id == id) {
            0
        } else {
            COLUMN_BYTES
        };
        if !self.fits(class, column + bytes, records) {
            self.finish(class);
            column = COLUMN_BYTES;
        }
        let block = self.room_in(class, mono_ms, column + bytes, records);
        // The open block can hold the definition already, when an older block that did was lost.
        if define && !defines(block, id) {
            block.defines.push(def.clone().into_owned());
        }
        block.push_sample(id, def.scale, mono_ms, value.clone());
        self.changes[i].recorded(id, value, mono_ms, UNSEALED);
        if define {
            let held = InForce {
                define: def.into_owned(),
                block: Some(UNSEALED),
            };
            self.defined[i].insert(id, held);
        }
        if alone {
            self.finish(class);
        }
    }

    /// Record a time anchor. Anchors describe the device, not a class, and go out first.
    pub fn anchor(&mut self, anchor: TimeAnchor) {
        self.see(anchor.mono_ms);
        self.room_in(Class::P0, anchor.mono_ms, ANCHOR_BYTES, 1)
            .anchors
            .push(anchor);
    }

    /// Record a logbook entry, unless it breaks the format's limits.
    pub fn entry(&mut self, entry: Entry) -> Result<(), EntryError> {
        if entry.text.len() > MAX_ENTRY_TEXT {
            return Err(EntryError::TextTooLong);
        }
        if entry.attachments.len() > MAX_ATTACHMENTS {
            return Err(EntryError::TooManyAttachments);
        }
        self.see(entry.mono_ms);
        let bytes = ENTRY_BYTES + entry.text.len() + 32 * entry.attachments.len();
        self.room_in(Class::P0, entry.mono_ms, bytes, 1)
            .entries
            .push(entry);
        Ok(())
    }

    /// The open block of a class, with room for `records` more of at most `bytes` together: the
    /// one that is open, or a new one when that would take it past a limit.
    fn room_in(&mut self, class: Class, mono_ms: u64, bytes: usize, records: u32) -> &mut Block {
        let i = class.index();
        if !self.fits(class, bytes, records) {
            self.finish(class);
        }
        let open = &mut self.open[i];
        if open.since.is_none() {
            open.since = Some(mono_ms);
            open.bytes = BLOCK_BYTES;
            open.block.base_mono_ms = mono_ms;
        }
        open.bytes += bytes;
        open.records += records;
        &mut open.block
    }

    fn fits(&self, class: Class, bytes: usize, records: u32) -> bool {
        let open = &self.open[class.index()];
        open.bytes + bytes <= self.cfg.max_block_bytes
            && open.records + records <= MAX_FRAME_RECORDS
    }

    /// Close the open block of a class, if it holds anything.
    fn finish(&mut self, class: Class) {
        let i = class.index();
        let open = &mut self.open[i];
        if open.since.take().is_some() {
            let bytes = core::mem::take(&mut open.bytes);
            open.records = 0;
            let empty = Block::new(self.boot_id, self.cfg.table_version, 0);
            self.finished[i].push_back(Finished {
                block: core::mem::replace(&mut open.block, empty),
                bytes,
                sealed_at_ms: None,
            });
        }
    }

    /// How many finished blocks of a class wait to be written. More than none after a `tick` means
    /// that the storage refuses, or did until a short time ago.
    pub fn waiting(&self, class: Class) -> usize {
        self.finished[class.index()].len()
    }

    /// Seal every block that is finished, has been open for its interval or has grown large. Of
    /// those that an earlier tick left, as when the storage refused, it seals the oldest
    /// `MAX_BACKLOG_PER_TICK`. The shell calls it at least every 5 s while it gives samples, or an
    /// outage's gap may leave out some of what a power cut loses.
    pub fn tick<S: Storage>(
        &mut self,
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        self.see(now_ms);
        for class in Class::ALL {
            let open = &self.open[class.index()];
            let due = open
                .since
                .is_some_and(|since| now_ms.saturating_sub(since) >= self.cfg.seal_ms);
            if due || open.bytes >= self.cfg.max_block_bytes {
                self.finish(class);
            }
        }
        // As many as came since the last call, or a busy device would never catch up.
        let new = self.waiting_in_all().saturating_sub(self.left);
        self.write_out(now_ms, new + MAX_BACKLOG_PER_TICK, log, sealed)
    }

    /// Seal every open block now, and every one that waits, however many: call it before a clean
    /// stop, as nothing is written after that.
    pub fn flush<S: Storage>(
        &mut self,
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        self.see(now_ms);
        for class in Class::ALL {
            self.finish(class);
        }
        self.write_out(now_ms, usize::MAX, log, sealed)
    }

    fn waiting_in_all(&self) -> usize {
        self.finished.iter().map(VecDeque::len).sum()
    }

    /// Seal at most `limit` finished blocks. Those that stay, by the limit or because the storage
    /// refuses, are dated now, so that nothing dated later is durable before them, and each class
    /// is held to its limits.
    fn write_out<S: Storage>(
        &mut self,
        now_ms: u64,
        limit: usize,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        let written = self.seal_finished(now_ms, limit, log, sealed);
        for class in Class::ALL {
            let waiting = &mut self.finished[class.index()];
            for block in waiting.iter_mut() {
                block.sealed_at_ms.get_or_insert(now_ms);
            }
            self.drop_oldest(class, now_ms, log);
        }
        self.left = self.waiting_in_all();
        written
    }

    /// Drop the oldest finished blocks of a class that is past its limits. Nothing is written here:
    /// the storage refuses. The next call stores what they are owed before anything else.
    fn drop_oldest<S: Storage>(&mut self, class: Class, now_ms: u64, log: &DurableLog<S>) {
        let i = class.index();
        loop {
            // Counted anew each time: what a dropped block hands on makes later ones larger.
            let bytes: usize = self.finished[i].iter().map(|waiting| waiting.bytes).sum();
            if self.finished[i].len() <= MAX_WAITING_BLOCKS && bytes <= MAX_WAITING_BYTES {
                return;
            }
            let Some(oldest) = self.finished[i].pop_front() else {
                return;
            };
            let at = oldest.sealed_at_ms.unwrap_or(now_ms);
            self.owe(class, oldest.block, at, log);
        }
    }

    /// Declare what is still to be declared, then write out finished blocks, at most `limit`,
    /// unless the time before this boot could not be declared: nothing may be sealed before that.
    /// What is dated goes first, oldest first over all classes, and the declaration is dated like
    /// the first of it: nothing dated later is durable before.
    fn seal_finished<S: Storage>(
        &mut self,
        now_ms: u64,
        limit: usize,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        let first_ms = self
            .next_finished()
            .and_then(|(_, at)| at)
            .unwrap_or(now_ms);
        self.recall(log);
        self.measure_outage(Restart::PowerCut, first_ms, log);
        self.save_owed(log)?;
        self.settle(&[], first_ms, log, sealed)?;
        if !matches!(self.outage, Outage::Declared) {
            return Ok(());
        }
        for _ in 0..limit {
            let Some((class, at)) = self.next_finished() else {
                break;
            };
            let Some(Finished { block, .. }) = self.finished[class.index()].pop_front() else {
                break;
            };
            self.seal(class, block, at.unwrap_or(now_ms), log, sealed)?;
        }
        Ok(())
    }

    /// The class of the finished block to write next, and the time that one is dated with, if it
    /// is: the oldest such first, then the rest class by class.
    fn next_finished(&self) -> Option<(Class, Option<u64>)> {
        let fronts = Class::ALL.into_iter().filter_map(|class| {
            let front = self.finished[class.index()].front()?;
            Some((class, front.sealed_at_ms))
        });
        fronts.min_by_key(|(_, at)| at.unwrap_or(u64::MAX))
    }

    fn seal<S: Storage>(
        &mut self,
        class: Class,
        block: Block,
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        let count = block.record_count();
        let mut encoded = Vec::new();
        let writable = block.encode(&mut encoded).is_ok();
        debug_assert!(writable || holds_a_long_blob(&block));

        // A block that could never fit must not empty the log on its way to being dropped.
        let usable = log.storage().capacity().saturating_sub(DECLARATION_RESERVE);
        let record_len = (OVERHEAD + encoded.len()) as u64;
        if writable && encoded.len() <= MAX_RECORD_BLOCK && record_len <= usable {
            loop {
                let failed = match log.append(class, self.boot_id, now_ms, count, &encoded) {
                    Ok(header) => {
                        self.sealed_at(class, &block, header.first_seq);
                        sealed.push(Sealed {
                            class,
                            first_seq: header.first_seq,
                            count,
                            hash: header.hash,
                        });
                        return Ok(());
                    }
                    Err(StorageError::Full) => {
                        match self.make_room(class, record_len, &[], now_ms, log, sealed) {
                            Ok(Room::Made | Room::Again) => continue,
                            Ok(Room::None) => break,
                            Err(e) => e,
                        }
                    }
                    Err(StorageError::TooLarge) => break,
                    // The write failed part-way.
                    Err(e) => e,
                };
                // The block is lost, and accounted for like any other that is dropped.
                let _ = self.drop_block(class, block, now_ms, log, sealed);
                return Err(failed);
            }
        }
        self.drop_block(class, block, now_ms, log, sealed)
    }

    /// Note where the definitions and values of a block now are.
    fn sealed_at(&mut self, class: Class, block: &Block, first_seq: u64) {
        let i = class.index();
        for def in &block.defines {
            if let Some(held) = self.defined[i].get_mut(&def.local_id) {
                held.block = Some(first_seq);
            }
        }
        self.changes[i].sealed(block.columns.iter().map(|c| c.local_id), first_seq);
    }

    /// Account for a block that will never be in the log. Its sequence numbers are skipped,
    /// never reused, so the gap names a range that nothing else occupies. The gap is stored as
    /// owed first, so that a power cut at any point after leaves either no trace of the block,
    /// or its gap. If that cannot be stored, nothing is written until it can.
    fn drop_block<S: Storage>(
        &mut self,
        class: Class,
        block: Block,
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        self.owe(class, block, now_ms, log);
        self.save_owed(log)?;
        self.settle(&[], now_ms, log, sealed)
    }

    /// Note, in memory only, that a block dated `at_ms` is lost and its gap is owed. It is the
    /// class's oldest: what the next ones need of it goes on to them.
    fn owe<S: Storage>(&mut self, class: Class, mut block: Block, at_ms: u64, log: &DurableLog<S>) {
        let i = class.index();
        self.hand_on_anchor(class, &mut block);
        block.defines.retain(|def| {
            let went = self.hand_on_define(class, def);
            if matches!(went, HandedOn::Unused)
                && let Some(held) = self.defined[i].get_mut(&def.local_id)
            {
                held.block = None;
            }
            // What is kept is not lost with the block.
            !matches!(went, HandedOn::Kept)
        });
        let newest = block.columns.iter().filter_map(|column| {
            let newest = column.samples.iter().map(|(ms, _)| *ms).max()?;
            Some((column.local_id, newest))
        });
        self.changes[i].dropped(newest);
        // The open block may have been handed some.
        self.open[i].records = self.open[i].block.record_count();

        let count = block.record_count();
        // All it held is kept. A gap that names no record would read as an outage.
        if count == 0 {
            return;
        }
        let owed = core::mem::take(&mut self.summary.owed);
        // Past what is owed already and could not be stored.
        let first_seq = owed
            .iter()
            .filter(|gap| !gap.is_outage() && gap.gap.lost_class == class as u8)
            .map(Dated::lost_end)
            .fold(log.next_seq(class), u64::max);
        let mut gap = self.loss(
            GapReason::BufferEvicted,
            class,
            at_ms,
            first_seq..first_seq.saturating_add(u64::from(count)),
        );
        // What waited may be long past: say when it was recorded.
        gap.gap.from_mono_ms = at_ms.min(block.base_mono_ms);
        self.summary.owed = merge(owed.into_iter().chain([gap]));
        self.unsaved = true;
    }

    /// The blocks of a class in memory, oldest first, each with at most how large it encodes.
    fn in_memory(&mut self, class: Class) -> impl Iterator<Item = (&mut Block, &mut usize)> {
        let i = class.index();
        let open = Some(&mut self.open[i]).filter(|open| open.since.is_some());
        self.finished[i]
            .iter_mut()
            .map(|waiting| (&mut waiting.block, &mut waiting.bytes))
            .chain(open.map(|open| (&mut open.block, &mut open.bytes)))
    }

    /// The block that defined a signal is lost. Put the definition in the next block in memory
    /// that uses it, unless one before that has its own.
    fn hand_on_define(&mut self, class: Class, def: &Define) -> HandedOn {
        let more = define_bytes(def);
        for (block, bytes) in self.in_memory(class) {
            if defines(block, def.local_id) {
                return HandedOn::Replaced;
            }
            let uses = block.columns.iter().any(|c| c.local_id == def.local_id);
            if uses && has_room(block, *bytes, more) {
                block.defines.push(def.clone());
                *bytes += more;
                return HandedOn::Kept;
            }
        }
        HandedOn::Unused
    }

    /// Without an anchor, the times of a boot cannot be told in UTC. So the newest of a lost block
    /// goes to the next block in memory with room for it, or to a new one, if no block there has one.
    fn hand_on_anchor(&mut self, class: Class, lost: &mut Block) {
        let anchors = lost.anchors.iter().enumerate();
        let newest = anchors.max_by_key(|(_, anchor)| (anchor.valid, anchor.mono_ms));
        let Some((at, newest)) = newest else {
            return;
        };
        let as_good = |held: &TimeAnchor| held.valid || !newest.valid;
        if self
            .in_memory(class)
            .any(|(b, _)| b.anchors.iter().any(as_good))
        {
            return;
        }
        let newest = *newest;
        let mut in_memory = self.in_memory(class);
        if let Some((block, bytes)) = in_memory.find(|(b, at)| has_room(b, **at, ANCHOR_BYTES)) {
            block.anchors.push(newest);
            *bytes += ANCHOR_BYTES;
        } else {
            drop(in_memory);
            let block = self.room_in(class, newest.mono_ms, ANCHOR_BYTES, 1);
            block.anchors.push(newest);
        }
        lost.anchors.remove(at);
    }

    /// Declare whatever is not yet declared: the outage before this boot, `found` and the other
    /// losses the log found by reading, and what is owed. When there is no room, that is not an
    /// error: it all stays as it is, for the next try.
    ///
    /// Such a declaration frees nothing, so it may use the reserve only down to its last
    /// `DECLARATION_MAX` bytes, which an eviction's declaration can then always use. Past that,
    /// it goes out with an eviction, of the classes it names and those below them. An outage is
    /// of every class.
    fn settle<S: Storage>(
        &mut self,
        found: &[LostRange],
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        loop {
            let (pending, gaps) = self.outstanding(found, now_ms, log);
            let declaration = self.declaration(gaps.iter().copied(), now_ms);
            if declaration.is_empty() {
                return Ok(());
            }
            let room = log.storage().capacity().saturating_sub(DECLARATION_MAX);
            if log.used() + size(&declaration) > room {
                let class = Class::ALL
                    .into_iter()
                    .find(|class| gaps.iter().any(|gap| gap.gap.lost_class == *class as u8))
                    .unwrap_or(Class::P2);
                match self.make_room(class, 0, found, now_ms, log, sealed)? {
                    Room::Again => continue,
                    Room::Made | Room::None => return Ok(()),
                }
            }
            return match self.write_declaration(&declaration, log, sealed) {
                Ok(()) => {
                    self.settled(&pending, log);
                    Ok(())
                }
                Err(StorageError::Full) => Ok(()),
                Err(e) => Err(e),
            };
        }
    }

    /// Everything to declare now but an eviction: the losses found by reading, and those
    /// together with what they carried, the outage before this boot and what is owed.
    fn outstanding<S: Storage>(
        &self,
        found: &[LostRange],
        now_ms: u64,
        log: &DurableLog<S>,
    ) -> (Vec<LostRange>, Vec<Dated>) {
        let mut pending = log.undeclared();
        pending.extend(found);
        let mut gaps = self.corrupt_gaps(&pending, now_ms);
        gaps.extend(self.summary.owed.iter().copied());
        if let Outage::Undeclared(mut outage) = self.outage {
            // What was sampled since it was measured is in memory still, and the next boot
            // measures from this declaration.
            outage.gap.to_mono_ms = outage.gap.to_mono_ms.max(now_ms);
            gaps.push(outage);
        }
        (pending, gaps)
    }

    /// What `outstanding` gave is durable: the log may trim past it.
    fn settled<S: Storage>(&mut self, pending: &[LostRange], log: &mut DurableLog<S>) {
        for lost in pending {
            log.release(*lost);
            self.forget(lost.class, lost.first_seq..lost.end_seq());
        }
        self.outage = Outage::Declared;
        if !self.summary.owed.is_empty() {
            self.summary.owed.clear();
            // Should this fail, the next boot declares it once more.
            let _ = self.summary.store(log.storage_mut());
        }
    }

    /// The gaps that declare `lost` as corrupt. A rotted P0 record may have been a declaration,
    /// so what it carried is declared again.
    fn corrupt_gaps(&self, lost: &[LostRange], now_ms: u64) -> Vec<Dated> {
        let mut gaps = Vec::new();
        // A gap that names no record would read as an outage.
        for lost in lost.iter().filter(|lost| lost.count > 0) {
            let range = lost.first_seq..lost.end_seq();
            gaps.push(self.loss(GapReason::Corrupt, lost.class, now_ms, range));
            if lost.class == Class::P0 {
                gaps.extend(self.summary.carried_in(lost.first_seq, lost.end_seq()));
            }
        }
        gaps
    }

    /// Make room for a record of `record_len` bytes in `class` by evicting whole records, lowest
    /// priority first, never from a class above `class`. The loss is declared in durable
    /// blocks before anything is removed, and so is everything else not yet declared. Evicting
    /// everything eligible may still not be enough. With a `record_len` of 0 it only makes the
    /// reserve whole again, for a declaration that frees nothing.
    fn make_room<S: Storage>(
        &mut self,
        class: Class,
        record_len: u64,
        found: &[LostRange],
        now_ms: u64,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<Room, StorageError> {
        // The gaps held P0 records carry, once they have been read.
        let mut held: Option<Vec<(u64, Dated)>> = None;
        loop {
            // Room for the record once the declaration, too, is written.
            let capacity = log.storage().capacity();
            let shortfall =
                (log.used() + record_len + DECLARATION_RESERVE).saturating_sub(capacity);
            let (pending, outstanding) = self.outstanding(found, now_ms, log);
            let mut target = shortfall.max(1);
            let (plan, declaration) = loop {
                let (plan, freed) = plan_eviction(class, target, log)?;
                if freed < target {
                    return Ok(Room::None);
                }
                let mut gaps = self.eviction_gaps(&plan, now_ms, log)?;
                gaps.extend(outstanding.iter().copied());
                if let Some(held) = &held {
                    // A record that stays and can be read says it already.
                    let kept_from = plan
                        .iter()
                        .find(|eviction| eviction.class == Class::P0)
                        .map_or(0, |eviction| eviction.end_seq);
                    gaps.retain(|gap| !says(held, kept_from, gap));
                }
                let declaration = self.declaration(gaps, now_ms);
                let need = shortfall + size(&declaration);
                if freed >= need {
                    break (plan, declaration);
                }
                // The declaration grew with the records it names: plan for it and try again.
                target = need;
            };
            let wrote = if log.used() + size(&declaration) > capacity {
                Err(StorageError::Full)
            } else {
                self.write_declaration(&declaration, log, sealed)
            };
            match wrote {
                Ok(()) => {}
                Err(StorageError::Full) if held.is_none() => {
                    // Earlier tries used the reserve up: they wrote their declaration, and
                    // failed or lost power before they evicted. Evict what those name, and say
                    // nothing again that they said.
                    let gaps = held_gaps(log)?;
                    if self.evict_declared(class, &gaps, log)? {
                        return Ok(Room::Again);
                    }
                    held = Some(gaps);
                    continue;
                }
                // Nothing may be evicted undeclared.
                Err(StorageError::Full) => return Ok(Room::None),
                Err(e) => return Err(e),
            }
            self.settled(&pending, log);
            // Rot at the end of P0 has the declaration right behind it, and the append may have
            // cut the remains of a failed one: never evict into it.
            let declared_at = log.storage().end(Class::P0) - size(&declaration);
            for eviction in &plan {
                let limit = match eviction.class {
                    Class::P0 => declared_at,
                    class => log.storage().end(class),
                };
                let through = eviction.through.min(limit);
                self.evict(eviction.class, through, eviction.end_seq, log)?;
            }
            return Ok(Room::Made);
        }
    }

    /// Remove the front of a class through an offset, up to a sequence. Its loss is declared.
    fn evict<S: Storage>(
        &mut self,
        class: Class,
        through: u64,
        end_seq: u64,
        log: &mut DurableLog<S>,
    ) -> Result<(), StorageError> {
        // Before the removal, which can fail after the records are gone. What rotted in front of
        // the first record goes too.
        self.forget(class, log.front_seq(class)..end_seq);
        log.evict_through(class, through)?;
        Ok(())
    }

    /// Evict the oldest records of `class` and the classes below it that `held` declares lost
    /// already, as long as everything a P0 record among them carries is said by a later one.
    /// Returns whether there were any.
    fn evict_declared<S: Storage>(
        &mut self,
        class: Class,
        held: &[(u64, Dated)],
        log: &mut DurableLog<S>,
    ) -> Result<bool, StorageError> {
        let mut evicted = false;
        for victim in victims(class) {
            let mut declared = false;
            let mut offset = log.storage().start(victim);
            let mut seq = log.front_seq(victim);
            for record in &log.front_records(victim, u64::MAX)? {
                // Bytes stepped over are a record that rotted, which has to be declared too.
                let whole = record.offset == offset;
                let from = if whole { record.header.first_seq } else { seq };
                let from = from.min(record.header.first_seq);
                let end = record.header.end_seq();
                let mut gaps = Vec::new();
                gaps.push(self.loss(GapReason::BufferEvicted, victim, 0, from..end));
                if victim == Class::P0 {
                    match carried_gaps(log, record)? {
                        Some(carried) if whole => gaps.extend(carried),
                        _ => gaps.extend(self.summary.carried_in(from, end)),
                    }
                }
                let later = if victim == Class::P0 { end } else { 0 };
                if !gaps.iter().all(|gap| says(held, later, gap)) {
                    break;
                }
                declared = true;
                (offset, seq) = (record.next_offset, end);
            }
            if declared {
                self.evict(victim, offset, seq, log)?;
                evicted = true;
            }
        }
        Ok(evicted)
    }

    /// What evicting `plan` loses: each class's range, and the gaps that evicted P0 records
    /// carry, which would otherwise go with them.
    fn eviction_gaps<S: Storage>(
        &self,
        plan: &[Eviction],
        now_ms: u64,
        log: &DurableLog<S>,
    ) -> Result<Vec<Dated>, StorageError> {
        let mut gaps = Vec::new();
        for eviction in plan {
            // From the front of the class, so a rotted record before the first one found is
            // declared too.
            let class = eviction.class;
            let first = eviction.records.first();
            let first_seq = first.map_or(eviction.end_seq, |first| first.header.first_seq);
            let mut seq = log.front_seq(class).min(first_seq);
            // A gap that names no record would read as an outage.
            if seq == eviction.end_seq {
                continue;
            }
            let range = seq..eviction.end_seq;
            gaps.push(self.loss(GapReason::BufferEvicted, class, now_ms, range));
            if class != Class::P0 {
                continue;
            }
            // A P0 record that cannot be read may have been a declaration: what it carried is
            // lost with it, so it is declared again from the summary.
            for record in &eviction.records {
                let header = &record.header;
                if header.first_seq > seq {
                    gaps.extend(self.summary.carried_in(seq, header.first_seq));
                }
                seq = header.end_seq();
                match carried_gaps(log, record)? {
                    Some(carried) => gaps.extend(carried),
                    None => {
                        let range = header.first_seq..header.end_seq();
                        gaps.push(self.loss(GapReason::Corrupt, Class::P0, now_ms, range));
                        gaps.extend(self.summary.carried_in(header.first_seq, header.end_seq()));
                    }
                }
            }
            gaps.extend(self.summary.carried_in(seq, eviction.end_seq));
        }
        Ok(gaps)
    }

    /// The records that declare `gaps`, merged and bounded: this boot's first, which holds every
    /// loss and the outage before this boot, then one for each other boot an outage ended in, as
    /// its end is on that boot's clock.
    fn declaration(&self, gaps: impl IntoIterator<Item = Dated>, now_ms: u64) -> Declaration {
        let mut by_boot = by_block(&merge(gaps), self.boot_id, now_ms);
        let ours = by_boot
            .remove(&self.boot_id)
            .map(|gaps| (self.boot_id, gaps));
        ours.into_iter()
            .chain(by_boot)
            .filter_map(|(boot_id, gaps)| {
                let sealed_at_ms = if boot_id == self.boot_id {
                    now_ms
                } else {
                    gaps.iter().map(|gap| gap.to_mono_ms).max()?
                };
                let dated = |gap: &Gap| Dated {
                    end_boot: boot_id,
                    gap: *gap,
                };
                let dated = gaps.iter().map(dated).collect();
                let mut block = Block::new(boot_id, self.cfg.table_version, sealed_at_ms);
                block.gaps = gaps;
                let mut encoded = Vec::new();
                let writable = block.encode(&mut encoded).is_ok();
                debug_assert!(writable, "a gap ends before it starts, or names no class");
                writable.then(|| DeclarationRecord {
                    boot_id,
                    sealed_at_ms,
                    count: block.record_count(),
                    encoded,
                    gaps: dated,
                })
            })
            .collect()
    }

    /// Append the records of a declaration to P0. When this fails, those before the one that
    /// failed are durable, and `sealed` has them, but nothing may be destroyed yet.
    fn write_declaration<S: Storage>(
        &mut self,
        declaration: &Declaration,
        log: &mut DurableLog<S>,
        sealed: &mut Vec<Sealed>,
    ) -> Result<(), StorageError> {
        if declaration.is_empty() {
            return Ok(());
        }
        // The summary goes first: a declaration it does not cover could rot unrecoverably. If an
        // append then fails, the summary names gaps that no record carries, which only
        // over-reports.
        let mut summary = self.summary.clone();
        // The server has what is backed up, and what is evicted was declared again before.
        summary.trim(log.backed_up_next(Class::P0).max(log.front_seq(Class::P0)));
        let mut carrier_seq = log.next_seq(Class::P0);
        for record in declaration {
            summary.add(carrier_seq, &record.gaps);
            carrier_seq = carrier_seq.saturating_add(u64::from(record.count));
        }
        // Trying the same declaration again covers nothing new: no second write.
        if summary != self.summary {
            summary.store(log.storage_mut())?;
            self.summary = summary;
        }
        for record in declaration {
            let header = log.append_declaration(
                record.boot_id,
                record.sealed_at_ms,
                record.count,
                &record.encoded,
            )?;
            // This boot's record holds the outage before it. Should a later record fail, the next
            // try would declare a longer one, which no held record says.
            if record.boot_id == self.boot_id {
                self.outage = Outage::Declared;
            }
            sealed.push(Sealed {
                class: Class::P0,
                first_seq: header.first_seq,
                count: record.count,
                hash: header.hash,
            });
        }
        Ok(())
    }

    /// A gap that names the records of `class` in `range`, lost now.
    fn loss(
        &self,
        reason: GapReason,
        class: Class,
        now_ms: u64,
        range: core::ops::Range<u64>,
    ) -> Dated {
        Dated {
            end_boot: self.boot_id,
            gap: Gap {
                reason,
                lost_class: class as u8,
                from_boot: self.boot_id,
                from_mono_ms: now_ms,
                to_mono_ms: now_ms,
                lost_first_seq: range.start,
                lost_records: range.end - range.start,
            },
        }
    }

    /// Records in `lost` will not reach the server. The definitions they held are written again,
    /// in the next block in memory that uses them or with the next sample, and the next sample of
    /// each signal in them is recorded whatever its value.
    fn forget(&mut self, class: Class, lost: core::ops::Range<u64>) {
        let i = class.index();
        let mut undefined = Vec::new();
        for held in self.defined[i].values_mut() {
            if held.block.is_some_and(|seq| lost.contains(&seq)) {
                held.block = None;
                undefined.push(held.define.clone());
            }
        }
        for def in undefined {
            let id = def.local_id;
            // The definition in force is not the one that was lost if a block in memory has it.
            let newer = (self.in_memory(class)).any(|(b, _)| defines(b, id));
            if !newer
                && matches!(self.hand_on_define(class, &def), HandedOn::Kept)
                && let Some(held) = self.defined[i].get_mut(&id)
            {
                held.block = Some(UNSEALED);
            } else {
                self.changes[i].dropped([(id, u64::MAX)]);
            }
        }
        self.open[i].records = self.open[i].block.record_count();
        self.changes[i].forget(lost);
    }
}

/// The definition as a block can hold it with a value of `value_type`: a column and its
/// definition agree on the type, and only a float has a scale, within the format's bounds.
fn writable(def: &Define, value_type: ValueType) -> Cow<'_, Define> {
    let float = matches!(value_type, ValueType::F32 | ValueType::F64);
    let scale = def
        .scale
        .filter(|scale| float && (-MAX_SCALE..=MAX_SCALE).contains(scale));
    if def.value_type == value_type && def.scale == scale {
        return Cow::Borrowed(def);
    }
    Cow::Owned(Define {
        value_type,
        scale,
        ..def.clone()
    })
}

/// Most bytes a definition encodes to.
fn define_bytes(def: &Define) -> usize {
    DEFINE_BYTES + def.path.len() + def.unit.len()
}

fn defines(block: &Block, local_id: u32) -> bool {
    block.defines.iter().any(|def| def.local_id == local_id)
}

/// Whether a block of at most `bytes` can take one more record of at most `more`: one that is
/// handed on may pass `RecorderConfig::max_block_bytes`, but not what the log and a frame take.
fn has_room(block: &Block, bytes: usize, more: usize) -> bool {
    bytes + more <= MAX_RECORD_BLOCK && block.record_count() < MAX_FRAME_RECORDS
}

fn holds_a_long_blob(block: &Block) -> bool {
    let mut samples = block.columns.iter().flat_map(|column| &column.samples);
    samples.any(|(_, value)| matches!(value, Value::Blob(bytes) if bytes.len() > MAX_BLOB))
}

/// Bytes a declaration takes in the log.
fn size(declaration: &Declaration) -> u64 {
    let record = |record: &DeclarationRecord| (OVERHEAD + record.encoded.len()) as u64;
    declaration.iter().map(record).sum()
}

/// The classes that may give way to a record of `class`, the first to go first.
fn victims(class: Class) -> impl Iterator<Item = Class> {
    let from = class.index();
    Class::ALL
        .into_iter()
        .rev()
        .filter(move |victim| victim.index() >= from)
}

/// The oldest records to evict, per class, until together they free `target` bytes or nothing
/// eligible is left; and how many bytes they free.
fn plan_eviction<S: Storage>(
    class: Class,
    target: u64,
    log: &DurableLog<S>,
) -> Result<(EvictionPlan, u64), StorageError> {
    let mut plan = Vec::new();
    let mut freed = 0;
    for victim in victims(class) {
        if freed >= target {
            break;
        }
        let start = log.storage().start(victim);
        let records = log.front_records(victim, target - freed)?;
        let (mut through, mut end_seq) = records
            .last()
            .map_or((start, 0), |last| (last.next_offset, last.header.end_seq()));
        // Every record that reads is not enough: what rotted after them goes too. The class is
        // then empty, up to its next number.
        let end = log.storage().end(victim);
        if freed + (through - start) < target && through < end {
            (through, end_seq) = (end, log.next_seq(victim));
        }
        if through > start {
            freed += through - start;
            plan.push(Eviction {
                class: victim,
                records,
                through,
                end_seq,
            });
        }
    }
    Ok((plan, freed))
}

/// The gaps a P0 record carries, or `None` if it cannot be read.
fn carried_gaps<S: Storage>(
    log: &DurableLog<S>,
    record: &RecordRef,
) -> Result<Option<Vec<Dated>>, StorageError> {
    let Some(encoded) = log.read_block(Class::P0, record)? else {
        return Ok(None);
    };
    let Ok(block) = Block::decode_bounded(&encoded, MAX_FRAME_RECORDS) else {
        return Ok(None);
    };
    let end_boot = block.boot_id;
    let dated = |gap| Dated { end_boot, gap };
    Ok(Some(block.gaps.into_iter().map(dated).collect()))
}

/// Every gap the readable P0 records carry, with the first sequence of its record.
fn held_gaps<S: Storage>(log: &DurableLog<S>) -> Result<Vec<(u64, Dated)>, StorageError> {
    let mut held = Vec::new();
    for record in log.front_records(Class::P0, u64::MAX)? {
        let carried = carried_gaps(log, &record)?.unwrap_or_default();
        held.extend(
            carried
                .into_iter()
                .map(|gap| (record.header.first_seq, gap)),
        );
    }
    Ok(held)
}

/// Whether one of `held` in a record from `from_seq` on says at least what `gap` does.
fn says(held: &[(u64, Dated)], from_seq: u64, gap: &Dated) -> bool {
    held.iter()
        .any(|(seq, held)| *seq >= from_seq && held.covers(gap))
}
