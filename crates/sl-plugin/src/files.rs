//! The engine's `Storage` on files. Each class is a run of segment files, named by the logical
//! offset they start at; where what is held starts is in a small `start` file per class. A
//! metadata slot is a whole file.
//!
//! **What is on the disk when.** A kill or a power cut may come between any two steps, so their
//! order is what makes this hold. A sync that is missing is seen by no test:
//!
//! - An append is synced before it returns. A new segment is made only when the one before it is
//!   whole on the disk, and its folder is synced before anything is written to it.
//! - A trim writes the new start first, and then deletes, in any order. `open` finishes the deletes.
//! - A truncate deletes the newest segment first and syncs the folder after each, so no hole can
//!   come between two segments, and shortens the last one at the end.
//! - `start` and a slot are replaced: a temporary file, synced, renamed, and the folder synced. On a
//!   full disk a block that was held back takes the temporary file's place (`spare`), so that a trim
//!   can free room when there is none.
//! - After a kill, though not after a power cut, a file can hold more than the disk does. `open`
//!   syncs what it finds before anyone relies on it, or a later power cut could take back what
//!   the server was already sent.
//!
//! A hole, an overlap or a start that does not fit is therefore damage: `open` fails, and changes
//! nothing.
//!
//! One owner, one thread: reading moves the file's position.
use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sl_core::storage::{META_SLOTS, Storage, StorageError};
use sl_proto::ids::Class;

use crate::spare::Spares;

pub const SEGMENT_BYTES: u64 = 8 * 1024 * 1024;
/// Segment files held open for reading, per lane. Reads walk the log in order, so a few are
/// enough, and the process stays far from its file limit.
const READ_HANDLES: usize = 4;

struct Lane {
    dir: PathBuf,
    start: u64,
    end: u64,
    /// Start offsets of the segment files, ascending; each runs to the next, the last to `end`.
    segments: Vec<u64>,
    /// The last segment, open for appending.
    tail: Option<File>,
    /// Open read handles by segment offset, most recently used first. An entry goes when its
    /// segment is deleted: a later segment at the same offset is a new file.
    readers: RefCell<Vec<(u64, File)>>,
    /// The disk may not hold the last segment or the folder as they are here, because a step
    /// failed or is not finished. Nothing is written before `settle` has put it right.
    unsettled: bool,
}

pub struct FileStore {
    dir: PathBuf,
    capacity: u64,
    segment_bytes: u64,
    lanes: [Lane; 3],
    spares: Spares,
}

fn seg_name(offset: u64) -> String {
    format!("{offset:020}.seg")
}

fn damaged(path: &Path, what: &str) -> io::Error {
    io::Error::other(format!("{}: {what}", path.display()))
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub(crate) fn make_dir(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists || !dir.is_dir() => Err(e),
        _ => Ok(()),
    }
}

/// Make `dir` and what is missing above it, each synced into its parent, so that a power cut cannot
/// lose a folder that files were then written into. One that is there may have been made just
/// before a kill, so it is synced too.
pub(crate) fn create_dir_durable(dir: &Path) -> io::Result<()> {
    let parent = dir.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new("."));
    if !dir.is_dir() {
        if !parent.is_dir() && parent != dir {
            create_dir_durable(parent)?;
        }
        make_dir(dir)?;
    }
    sync_dir(parent)
}

/// Write `data` to `name` in `dir` by a synced temporary file and a rename, then sync the folder.
pub(crate) fn replace(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir)
}

/// The file's bytes, or `None` if it is not there. One that cannot be read is an error.
pub(crate) fn read_if_there(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// The start, and again with each bit turned over. `open` deletes every segment below it, so a
/// single bit that rotted could otherwise cost the whole log.
fn encode_start(start: u64) -> [u8; 16] {
    let mut raw = [0; 16];
    raw[..8].copy_from_slice(&start.to_le_bytes());
    raw[8..].copy_from_slice(&(!start).to_le_bytes());
    raw
}

fn decode_start(raw: &[u8]) -> Option<u64> {
    let raw: &[u8; 16] = raw.try_into().ok()?;
    let start = u64::from_le_bytes(*raw.first_chunk()?);
    (encode_start(start) == *raw).then_some(start)
}

fn io_err(_: io::Error) -> StorageError {
    StorageError::Io
}

impl Lane {
    /// `dir` is there.
    fn open(dir: PathBuf) -> io::Result<Self> {
        // The offsets each segment starts and ends at.
        let mut found = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|x| x != "seg") {
                continue;
            }
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let offset = stem.parse::<u64>().ok();
            let offset = offset
                .filter(|o| path.ends_with(seg_name(*o)))
                .ok_or_else(|| damaged(&path, "not a segment's name"))?;
            let end = offset
                .checked_add(fs::metadata(&path)?.len())
                .ok_or_else(|| damaged(&path, "too long"))?;
            found.push((offset, end));
        }
        found.sort_unstable();
        let at = dir.join("start");
        let start = match read_if_there(&at)? {
            Some(raw) => decode_start(&raw).ok_or_else(|| damaged(&at, "damaged"))?,
            // Written by the first trim, so before it nothing is missing at the front.
            None => 0,
        };
        // A trim writes `start` and then deletes; a power cut can leave any of the segments
        // wholly below it.
        let (below, held): (Vec<_>, Vec<_>) = found.into_iter().partition(|&(_, end)| end <= start);
        // Anything else that does not fit is damage. Nothing is deleted before this is known.
        for w in held.windows(2) {
            if w[0].1 != w[1].0 {
                let what = format!("segments not contiguous at {}", w[0].0);
                return Err(damaged(&dir, &what));
            }
        }
        if let Some(&(first, _)) = held.first()
            && first > start
        {
            let what = format!("the log starts at {start}, and its first segment at {first}");
            return Err(damaged(&dir, &what));
        }
        // The process before this one may have been killed between a write and its sync. The start
        // too must be on the disk before anything is deleted because of it.
        if let Some(&(last, _)) = held.last() {
            File::open(dir.join(seg_name(last)))?.sync_all()?;
        }
        sync_dir(&dir)?;
        for &(offset, _) in &below {
            fs::remove_file(dir.join(seg_name(offset)))?;
        }
        if !below.is_empty() {
            sync_dir(&dir)?;
        }
        Ok(Lane {
            dir,
            start,
            end: held.last().map_or(start, |&(_, end)| end),
            segments: held.into_iter().map(|(offset, _)| offset).collect(),
            tail: None,
            readers: RefCell::new(Vec::new()),
            unsettled: false,
        })
    }

    fn path(&self, segment: u64) -> PathBuf {
        self.dir.join(seg_name(segment))
    }

    /// Delete the file of a segment. The caller takes it off the list, once it is gone.
    fn delete(&mut self, segment: u64) -> io::Result<()> {
        self.tail = None;
        self.readers.get_mut().retain(|(o, _)| *o != segment);
        match fs::remove_file(self.path(segment)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Bring the disk to what is held here: cut whatever the last segment has beyond `end`, and
    /// sync it and the folder.
    fn settle(&mut self) -> io::Result<()> {
        self.tail = None;
        if let Some(&last) = self.segments.last() {
            let path = self.path(last);
            let file = OpenOptions::new().write(true).open(&path)?;
            let (held, want) = (file.metadata()?.len(), self.end - last);
            if held < want {
                return Err(damaged(&path, "shorter than what was written to it"));
            }
            if held > want {
                file.set_len(want)?;
            }
            file.sync_all()?;
        }
        sync_dir(&self.dir)?;
        self.unsettled = false;
        Ok(())
    }

    /// Start a segment at `end`. What came before is on the disk: each append syncs its part.
    fn add_segment(&mut self) -> io::Result<u64> {
        let offset = self.end;
        let path = self.path(offset);
        OpenOptions::new().create(true).append(true).open(path)?;
        // On the list before it is synced, so that a truncate after a failure deletes it.
        self.segments.push(offset);
        self.unsettled = true;
        self.settle()?;
        Ok(offset)
    }

    /// Write to the last segment, and wait until it is on the disk.
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if self.tail.is_none()
            && let Some(&last) = self.segments.last()
        {
            let path = self.path(last);
            self.tail = Some(OpenOptions::new().append(true).open(path)?);
        }
        let tail = self.tail.as_mut();
        let tail = tail.ok_or_else(|| io::Error::other("no segment to write to"))?;
        tail.write_all(data)?;
        tail.sync_data()
    }

    fn append(&mut self, data: &[u8], segment_bytes: u64) -> io::Result<()> {
        if self.unsettled {
            self.settle()?;
        }
        let mut rest = data;
        while !rest.is_empty() {
            let last = match self.segments.last() {
                Some(&last) if self.end - last < segment_bytes => last,
                _ => self.add_segment()?,
            };
            let room = segment_bytes - (self.end - last);
            let n = rest.len().min(usize::try_from(room).unwrap_or(usize::MAX));
            if let Err(e) = self.write(&rest[..n]) {
                // Part of it may be in the file, or all of it and not on the disk. It goes at once
                // if the disk still answers, and else before the next append.
                self.unsettled = true;
                let _ = self.settle();
                return Err(e);
            }
            self.end += n as u64;
            rest = &rest[n..];
        }
        Ok(())
    }

    fn trim(&mut self, start: u64, spares: &Spares) -> io::Result<()> {
        spares.replace(&self.dir, "start", &encode_start(start))?;
        self.start = start;
        let mut deleted = false;
        while let Some(&first) = self.segments.first() {
            let end = self.segments.get(1).copied().unwrap_or(self.end);
            // An empty one is the last, and the next append goes there.
            if end > start || end == first {
                break;
            }
            self.delete(first)?;
            self.segments.remove(0);
            deleted = true;
        }
        if deleted {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn truncate(&mut self, end: u64) -> io::Result<()> {
        self.unsettled = true;
        // The first stays, if only as an empty file. `end` goes along, so that what is left after
        // a step that fails is what this lane says it holds.
        while let &[.., _, last] = self.segments.as_slice()
            && last >= end
        {
            self.delete(last)?;
            self.segments.pop();
            self.end = last;
            sync_dir(&self.dir)?;
        }
        self.end = end;
        self.settle()
    }

    /// Read `buf.len()` bytes at `at` in the segment that starts at `seg`, through a cached
    /// handle.
    fn read_in(&self, seg: u64, at: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut readers = self.readers.borrow_mut();
        let used = match readers.iter().position(|(o, _)| *o == seg) {
            Some(i) => readers.remove(i),
            None => (seg, File::open(self.path(seg))?),
        };
        readers.truncate(READ_HANDLES - 1);
        readers.insert(0, used);
        let mut file = &readers[0].1;
        file.seek(SeekFrom::Start(at))?;
        file.read_exact(buf)
    }

    /// `offset..offset + buf.len()` is between `start` and `end`.
    fn read(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let i = self.segments.partition_point(|&s| s <= at);
            let end = self.segments.get(i).copied().unwrap_or(self.end);
            let seg = self.segments[i - 1];
            let room = usize::try_from(end - at).unwrap_or(usize::MAX);
            let n = room.min(buf.len() - done);
            self.read_in(seg, at - seg, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }
}

impl FileStore {
    pub fn open(dir: &Path, capacity: u64) -> io::Result<Self> {
        Self::open_with_segment(dir, capacity, SEGMENT_BYTES)
    }

    pub fn open_with_segment(dir: &Path, capacity: u64, segment_bytes: u64) -> io::Result<Self> {
        create_dir_durable(dir)?;
        let meta = dir.join("meta");
        make_dir(&meta)?;
        let lane = |name: &str| {
            let dir = dir.join(name);
            make_dir(&dir)?;
            Lane::open(dir)
        };
        let lanes = [lane("p0")?, lane("p1")?, lane("p2")?];
        // As in a lane: a slot may have been renamed just before a kill.
        sync_dir(&meta)?;
        sync_dir(dir)?;
        let spares = Spares::of(dir);
        spares.fill();
        Ok(Self {
            dir: dir.to_path_buf(),
            capacity,
            segment_bytes: segment_bytes.max(1),
            lanes,
            spares,
        })
    }

    fn used(&self) -> u64 {
        self.lanes.iter().map(|l| l.end - l.start).sum()
    }

    fn slot(&self, slot: usize) -> Result<PathBuf, StorageError> {
        let path = self.dir.join("meta").join(slot.to_string());
        (slot < META_SLOTS).then_some(path).ok_or(StorageError::Io)
    }
}

impl Storage for FileStore {
    fn capacity(&self) -> u64 {
        self.capacity
    }

    fn start(&self, class: Class) -> u64 {
        self.lanes[class.index()].start
    }

    fn end(&self, class: Class) -> u64 {
        self.lanes[class.index()].end
    }

    /// `Full` only when the capacity is reached. A disk that is full is an `Io`: the engine makes
    /// room after a `Full`, and would delete all it holds while another program fills the disk.
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        if self.used().saturating_add(data.len() as u64) > self.capacity {
            return Err(StorageError::Full);
        }
        let lane = &mut self.lanes[class.index()];
        lane.append(data, self.segment_bytes).map_err(io_err)
    }

    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let lane = &self.lanes[class.index()];
        let end = offset.checked_add(buf.len() as u64);
        if offset < lane.start || end.is_none_or(|end| end > lane.end) {
            return Err(StorageError::Io);
        }
        lane.read(offset, buf).map_err(io_err)
    }

    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        let lane = &mut self.lanes[class.index()];
        let new_start = new_start.clamp(lane.start, lane.end);
        if new_start == lane.start {
            return Ok(());
        }
        let trimmed = lane.trim(new_start, &self.spares);
        // At once, before an append takes the room that there is now.
        self.spares.fill();
        trimmed.map_err(io_err)
    }

    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        let lane = &mut self.lanes[class.index()];
        let new_end = new_end.clamp(lane.start, lane.end);
        if new_end == lane.end && !lane.unsettled {
            return Ok(());
        }
        lane.truncate(new_end).map_err(io_err)
    }

    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        read_if_there(&self.slot(slot)?).map_err(io_err)
    }

    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.slot(slot)?;
        let meta = self.dir.join("meta");
        let written = self.spares.replace(&meta, &slot.to_string(), data);
        self.spares.fill();
        written.map_err(io_err)
    }
}
