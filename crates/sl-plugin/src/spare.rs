//! Room held back for a disk that is full.
//!
//! A small file is replaced by writing the new one beside it, which takes room. So does the start
//! that a trim writes before it deletes anything: without room it could free none. Some blocks are
//! therefore held back, each as a file of its own in the folder `spare` of the log. When the disk is
//! full, the new file is written over one of them, in place, and that one is renamed to where it
//! belongs. The room is never given back to the disk in between, so no other program can take it,
//! and the order is that of any replacement: whole on the disk, then renamed.
//!
//! The block of the file that was replaced is free after that, and `fill` holds it back again. A
//! file that is new leaves one block less, until there is room.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::files::{make_dir, replace, sync_dir};

/// Up to eight files may have to be made while the disk is full, and each takes one for good: the
/// start of each class, four metadata slots and the device id. The other four are for replacing
/// them, as another program may take the block that a replacement gives back.
const COUNT: usize = 12;
/// One block of the usual file systems. The engine's slots fit, but for the trust store's: no trim
/// needs that.
const BYTES: usize = 4096;

pub(crate) struct Spares(PathBuf);

/// WASI has no quotas, and reports only the first.
pub(crate) fn is_full(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

impl Spares {
    /// Those of the log in `log`, which need not be there.
    pub fn of(log: &Path) -> Self {
        Self(log.join("spare"))
    }

    fn paths(&self) -> impl Iterator<Item = PathBuf> {
        (0..COUNT).map(|i| self.0.join(i.to_string()))
    }

    /// Hold back what is missing, or as much of it as there is room for. That it is not all there
    /// is no error: it is tried again after each write that may need it.
    pub fn fill(&self) {
        let _ = self.try_fill();
    }

    fn try_fill(&self) -> io::Result<()> {
        // A kill can leave one that is not whole.
        let whole = |path: &PathBuf| fs::metadata(path).is_ok_and(|m| m.len() >= BYTES as u64);
        let missing: Vec<_> = self.paths().filter(|path| !whole(path)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        make_dir(&self.0)?;
        // Written, as a length alone takes no room, and with noise, as zeros take none on a file
        // system that compresses.
        let mut noise = [0; BYTES];
        getrandom::fill(&mut noise).map_err(io::Error::other)?;
        for path in missing {
            let made = File::create(&path).and_then(|mut f| {
                f.write_all(&noise)?;
                f.sync_all()
            });
            if made.is_err() {
                let _ = fs::remove_file(&path);
                return made;
            }
        }
        sync_dir(&self.0)
    }

    /// As `files::replace`, and on a full disk with a block that was held back.
    pub fn replace(&self, dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
        let full = match replace(dir, name, data) {
            Err(e) if is_full(&e) && data.len() <= BYTES => e,
            done => return done,
        };
        // It may hold what room there was.
        let _ = fs::remove_file(dir.join(format!("{name}.tmp")));
        for spare in self.paths() {
            // One that is missing, or that a kill left with no room in it.
            if write_over(&spare, data).is_err() {
                continue;
            }
            fs::rename(&spare, dir.join(name))?;
            sync_dir(dir)?;
            return sync_dir(&self.0);
        }
        Err(full)
    }
}

/// Make `data` the content of a file that is there, in the room it has.
pub(crate) fn write_over(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.write_all(data)?;
    f.set_len(data.len() as u64)?;
    f.sync_all()
}
