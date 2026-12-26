//! The plugin's files: what every `Storage` must do, on a real file system, and what makes the
//! device this device. A kill or a power cut may come between any two steps, so each state that
//! one can leave is made here by hand and opened again.
//!
//! No test on a running system sees a missing sync: the order of those is checked by reading.
use std::fs;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::storage::{Storage, StorageError};
use sl_plugin::files::FileStore;
use sl_plugin::identity::{Home, IdentityError, hex};
use sl_proto::ids::Class;

#[path = "../../sl-core/tests/storage_contract.rs"]
mod contract;

#[test]
fn the_storage_contract_holds_on_files() {
    let dir = tempfile::tempdir().unwrap();
    let n = std::cell::Cell::new(0);
    for segment in [3, 64, 1 << 20] {
        contract::check_all(&|capacity| {
            n.set(n.get() + 1);
            let at = dir.path().join(n.get().to_string());
            FileStore::open_with_segment(&at, capacity, segment).unwrap()
        });
    }
}

#[test]
fn what_was_written_is_there_after_opening_again() {
    let dir = tempfile::tempdir().unwrap();
    let open = || FileStore::open_with_segment(dir.path(), 1_000, 4).unwrap();
    let mut s = open();
    s.append(Class::P1, b"0123456789").unwrap();
    s.trim_front(Class::P1, 5).unwrap();
    s.write_meta(1, b"meta").unwrap();
    drop(s);
    let mut s = open();
    assert_eq!((s.start(Class::P1), s.end(Class::P1)), (5, 10));
    s.append(Class::P1, b"ab").unwrap();
    let mut buf = [0; 7];
    s.read(Class::P1, 5, &mut buf).unwrap();
    assert_eq!(&buf, b"56789ab");
    assert_eq!(s.read_meta(1).unwrap().as_deref(), Some(&b"meta"[..]));
}

/// A power cut leaves any part of what was not synced. Whatever is left of the last record, every
/// record before it is there, and the log goes on.
#[test]
fn a_write_cut_short_costs_only_itself() {
    let dir = tempfile::tempdir().unwrap();
    let open = |at: &Path| {
        let store = FileStore::open_with_segment(at, 1 << 20, 100).unwrap();
        DurableLog::open(store).unwrap().0
    };
    let seqs = |log: &DurableLog<FileStore>| -> Vec<u64> {
        let records = log.read_all(Class::P1).unwrap();
        records.iter().map(|r| r.header.first_seq).collect()
    };
    let first = dir.path().join("first");
    let mut log = open(&first);
    let mut before = 0;
    for i in 0..6u64 {
        before = log.storage().end(Class::P1);
        log.append(Class::P1, 1, i, 1, &[i as u8; 60]).unwrap();
    }
    let end = log.storage().end(Class::P1);
    drop(log);
    // At a segment's edge its file is there and empty, or not there yet.
    let not_made = (before..end).filter(|cut| cut % 100 == 0);
    let cuts = (before..end).map(|cut| (cut, true));
    for (cut, made) in cuts.chain(not_made.map(|cut| (cut, false))) {
        let at = dir.path().join(format!("{cut}-{made}"));
        copy(&first, &at);
        // A segment is made only once the one before it is whole on the disk.
        for entry in fs::read_dir(at.join("p1")).unwrap() {
            let path = entry.unwrap().path();
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            let Ok(offset) = stem.parse::<u64>() else {
                continue;
            };
            let len = fs::metadata(&path).unwrap().len();
            if offset > cut || (offset == cut && !made) {
                fs::remove_file(&path).unwrap();
            } else if offset + len > cut {
                let file = fs::File::options().write(true).open(&path).unwrap();
                file.set_len(cut - offset).unwrap();
            }
        }
        let mut log = open(&at);
        assert_eq!(seqs(&log), [0, 1, 2, 3, 4], "cut at {cut}");
        log.append(Class::P1, 1, 9, 1, &[9; 60]).unwrap();
        drop(log);
        assert_eq!(seqs(&open(&at)).len(), 6, "cut at {cut}");
        fs::remove_dir_all(at).unwrap();
    }
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

fn segment(dir: &Path, class: &str, offset: u64) -> PathBuf {
    dir.join(class).join(format!("{offset:020}.seg"))
}

/// Every file below `dir` and what it holds.
fn all(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(all(&path));
        } else {
            found.push((path.clone(), fs::read(&path).unwrap()));
        }
    }
    found.sort();
    found
}

fn held(store: &FileStore, class: Class) -> Vec<u8> {
    let mut buf = vec![0; (store.end(class) - store.start(class)) as usize];
    store.read(class, store.start(class), &mut buf).unwrap();
    buf
}

/// What no kill leaves is damage. Opening fails, and changes nothing that could still be saved.
#[test]
fn a_damaged_log_is_refused_and_left_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let whole = dir.path().join("whole");
    let open = |at: &Path| FileStore::open_with_segment(at, 1 << 20, 8);
    let mut store = open(&whole).unwrap();
    store.append(Class::P1, &[7; 36]).unwrap();
    store.trim_front(Class::P1, 12).unwrap();
    drop(store);
    // Segments 8, 16, 24 and 32, and the start 12.
    type Harm = dyn Fn(&Path);
    let damage: [(&str, &Harm); 9] = [
        ("a hole", &|at| {
            fs::remove_file(segment(at, "p1", 16)).unwrap()
        }),
        ("no first segment", &|at| {
            fs::remove_file(segment(at, "p1", 8)).unwrap()
        }),
        ("a short segment", &|at| {
            fs::write(segment(at, "p1", 16), [7; 7]).unwrap()
        }),
        ("an overlap", &|at| {
            fs::write(segment(at, "p1", 16), [7; 9]).unwrap()
        }),
        ("no start", &|at| {
            fs::remove_file(at.join("p1/start")).unwrap()
        }),
        ("a short start", &|at| {
            fs::write(at.join("p1/start"), [12, 0, 0]).unwrap()
        }),
        ("an empty start", &|at| {
            fs::write(at.join("p1/start"), []).unwrap()
        }),
        // Taken at its word, this one deletes the whole log.
        ("a start with a wrong bit", &|at| {
            let mut start = fs::read(at.join("p1/start")).unwrap();
            start[5] ^= 0x40;
            fs::write(at.join("p1/start"), start).unwrap();
        }),
        ("a file that is no segment", &|at| {
            fs::write(at.join("p1/8.seg"), [7; 8]).unwrap()
        }),
    ];
    for (what, harm) in damage {
        let at = dir.path().join(what);
        copy(&whole, &at);
        assert_eq!(held(&open(&at).unwrap(), Class::P1), [7; 24]);
        harm(&at);
        let before = all(&at);
        assert!(open(&at).is_err(), "{what}");
        assert_eq!(all(&at), before, "{what}");
    }
    // Nor is a start that cannot be read one that is not there.
    fs::remove_file(whole.join("p1/start")).unwrap();
    fs::create_dir(whole.join("p1/start")).unwrap();
    fs::rename(segment(&whole, "p1", 8), segment(&whole, "p1", 0)).unwrap();
    assert!(open(&whole).is_err());
}

/// A trim writes the new start, and then deletes. The deletes reach the disk in any order.
#[test]
fn a_trim_cut_short_is_finished_or_has_not_been() {
    let dir = tempfile::tempdir().unwrap();
    let open = |at: &Path| FileStore::open_with_segment(at, 1 << 20, 4).unwrap();
    let data = b"0123456789abcdef";
    for new_start in [9, 12, 16] {
        let before = dir.path().join("before");
        let after = dir.path().join("after");
        let mut store = open(&before);
        store.append(Class::P1, data).unwrap();
        store.trim_front(Class::P1, 1).unwrap();
        drop(store);
        copy(&before, &after);
        let mut store = open(&after);
        store.trim_front(Class::P1, new_start).unwrap();
        drop(store);
        let start = fs::read(after.join("p1/start")).unwrap();

        let check = |at: &Path, from: u64| {
            let mut store = open(at);
            assert_eq!((store.start(Class::P1), store.end(Class::P1)), (from, 16));
            assert_eq!(held(&store, Class::P1), data[from as usize..]);
            // What a trim left below the start does not stay on the disk for good.
            for offset in (0..16).step_by(4) {
                let there = segment(at, "p1", offset).exists();
                assert_eq!(there, offset + 4 > from, "{offset} from {from}");
            }
            store.append(Class::P1, b"ghi").unwrap();
            drop(store);
            assert_eq!(held(&open(at), Class::P1)[16 - from as usize..], *b"ghi");
            fs::remove_dir_all(at).unwrap();
        };
        let at = dir.path().join("at");
        for n in 0..=start.len() {
            copy(&before, &at);
            fs::write(at.join("p1/start.tmp"), &start[..n]).unwrap();
            check(&at, 1);
        }
        let gone: Vec<u64> = (0..new_start / 4).map(|i| i * 4).collect();
        for deleted in 0..1u32 << gone.len() {
            copy(&before, &at);
            fs::write(at.join("p1/start"), &start).unwrap();
            for (i, offset) in gone.iter().enumerate() {
                if deleted >> i & 1 == 1 {
                    fs::remove_file(segment(&at, "p1", *offset)).unwrap();
                }
            }
            check(&at, new_start);
        }
        fs::remove_dir_all(before).unwrap();
        fs::remove_dir_all(after).unwrap();
    }
}

/// A truncate deletes the newest file first, and shortens the last one at the end.
#[test]
fn a_truncate_cut_short_leaves_no_hole() {
    let dir = tempfile::tempdir().unwrap();
    let open = |at: &Path| FileStore::open_with_segment(at, 1 << 20, 4).unwrap();
    let data = b"0123456789abcdef";
    let whole = dir.path().join("whole");
    let mut store = open(&whole);
    store.append(Class::P1, data).unwrap();
    drop(store);
    for new_end in 0..16u64 {
        let first = new_end.div_ceil(4).max(1);
        for deleted in 0..=4 - first {
            let at = dir.path().join("at");
            copy(&whole, &at);
            let end = 16 - deleted * 4;
            for i in 0..deleted {
                fs::remove_file(segment(&at, "p1", 12 - i * 4)).unwrap();
            }
            let mut store = open(&at);
            assert_eq!(held(&store, Class::P1), data[..end as usize]);
            // The log cuts it again, and goes on.
            store.truncate(Class::P1, new_end).unwrap();
            store.append(Class::P1, b"xyz").unwrap();
            drop(store);
            let store = open(&at);
            assert_eq!(
                held(&store, Class::P1),
                [&data[..new_end as usize], b"xyz"].concat()
            );
            fs::remove_dir_all(at).unwrap();
        }
    }
}

/// Puts something in the way of the next step on a file, and takes it away again.
struct Blocked(PathBuf, Option<PathBuf>);

impl Blocked {
    fn at(path: PathBuf) -> Self {
        let aside = path.exists().then(|| path.with_extension("aside"));
        if let Some(aside) = &aside {
            fs::rename(&path, aside).unwrap();
        }
        fs::create_dir(&path).unwrap();
        Self(path, aside)
    }

    fn lift(self) {
        fs::remove_dir(&self.0).unwrap();
        if let Some(aside) = self.1 {
            fs::rename(aside, self.0).unwrap();
        }
    }
}

/// A step that fails, on a disk that is full or dying, leaves the store as it says it is: what is
/// between its start and its end can be read, and opens again after a kill.
#[test]
fn after_a_step_that_fails_the_store_is_what_it_says() {
    let dir = tempfile::tempdir().unwrap();
    let open = |at: &Path| FileStore::open_with_segment(at, 1 << 20, 4).unwrap();
    let copies = tempfile::tempdir().unwrap();
    let as_after_a_kill = |store: &FileStore, name: &str| {
        let at = copies.path().join(name);
        copy(dir.path(), &at);
        let again = open(&at);
        assert_eq!(held(&again, Class::P1), held(store, Class::P1), "{name}");
        assert_eq!(again.start(Class::P1), store.start(Class::P1), "{name}");
    };
    let mut s = open(dir.path());
    s.append(Class::P1, b"0123456789abcdef").unwrap();

    // The start is not written, so nothing may be deleted.
    let blocked = Blocked::at(dir.path().join("p1/start.tmp"));
    assert_eq!(s.trim_front(Class::P1, 9), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(s.start(Class::P1), 0);
    assert_eq!(held(&s, Class::P1), b"0123456789abcdef");
    as_after_a_kill(&s, "trim, start");

    // A segment below the start is not deleted. The next trim does it.
    let blocked = Blocked::at(segment(dir.path(), "p1", 0));
    assert_eq!(s.trim_front(Class::P1, 5), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(held(&s, Class::P1), b"56789abcdef");
    as_after_a_kill(&s, "trim, delete");
    s.trim_front(Class::P1, 6).unwrap();
    assert!(!segment(dir.path(), "p1", 0).exists());

    // The newest segment is deleted, and the one before it is not.
    let blocked = Blocked::at(segment(dir.path(), "p1", 8));
    assert_eq!(s.truncate(Class::P1, 7), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(s.end(Class::P1), 12);
    assert_eq!(held(&s, Class::P1), b"6789ab");
    as_after_a_kill(&s, "truncate, delete");
    s.truncate(Class::P1, 7).unwrap();
    assert_eq!(held(&s, Class::P1), b"6");

    // The next segment is not made. The log cuts what was written, and later writes again.
    let blocked = Blocked::at(segment(dir.path(), "p1", 8));
    assert_eq!(s.append(Class::P1, b"xyz"), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(held(&s, Class::P1), b"6x");
    as_after_a_kill(&s, "append, next segment");
    s.truncate(Class::P1, 7).unwrap();
    s.append(Class::P1, b"XYZ").unwrap();
    assert_eq!(held(&s, Class::P1), b"6XYZ");
    as_after_a_kill(&s, "append again");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 40, ..ProptestConfig::default() })]

    /// Whatever is asked of it, and wherever it is opened again, it does what the store in memory
    /// does.
    #[test]
    fn it_does_what_the_store_in_memory_does(
        segment in 1u64..12,
        steps in proptest::collection::vec((0u8..5, 0usize..3, 0u64..24), 1..25),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut memory = MemStorage::new(60);
        let mut files = FileStore::open_with_segment(dir.path(), 60, segment).unwrap();
        for (i, (step, class, n)) in steps.into_iter().enumerate() {
            let class = Class::ALL[class];
            let data = vec![i as u8; n as usize];
            match step {
                0 | 1 => prop_assert_eq!(files.append(class, &data), memory.append(class, &data)),
                2 => {
                    let at = memory.start(class) + n;
                    prop_assert_eq!(files.trim_front(class, at), memory.trim_front(class, at));
                }
                3 => {
                    let at = memory.end(class).saturating_sub(n);
                    prop_assert_eq!(files.truncate(class, at), memory.truncate(class, at));
                }
                _ => {
                    drop(files);
                    files = FileStore::open_with_segment(dir.path(), 60, segment).unwrap();
                }
            }
            for class in Class::ALL {
                prop_assert_eq!(files.start(class), memory.start(class));
                prop_assert_eq!(files.end(class), memory.end(class));
                let mut buf = vec![0; (memory.end(class) - memory.start(class)) as usize];
                memory.read(class, memory.start(class), &mut buf).unwrap();
                prop_assert_eq!(held(&files, class), buf);
            }
        }
    }
}

#[test]
fn a_metadata_slot_is_the_old_or_the_new_and_never_half() {
    let dir = tempfile::tempdir().unwrap();
    let open = || FileStore::open(dir.path(), 1_000).unwrap();
    let mut store = open();
    store.write_meta(3, b"old").unwrap();
    for n in 0..=6 {
        fs::write(dir.path().join("meta/3.tmp"), &b"longer"[..n]).unwrap();
        assert_eq!(open().read_meta(3).unwrap().as_deref(), Some(&b"old"[..]));
    }
    store.write_meta(3, b"new").unwrap();
    assert_eq!(open().read_meta(3).unwrap().as_deref(), Some(&b"new"[..]));
    // A write that fails leaves the old one.
    let blocked = Blocked::at(dir.path().join("meta/3.tmp"));
    assert_eq!(store.write_meta(3, b"newer"), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(store.read_meta(3).unwrap().as_deref(), Some(&b"new"[..]));
    // What cannot be read is not what is not there: the engine would forget its epoch.
    let blocked = Blocked::at(dir.path().join("meta/3"));
    assert_eq!(store.read_meta(3), Err(StorageError::Io));
    blocked.lift();
    assert_eq!(store.read_meta(6), Err(StorageError::Io));
    assert_eq!(store.write_meta(6, b"x"), Err(StorageError::Io));
}

#[test]
fn the_seed_is_made_once() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("made/by/it"));
    let seed = home.seed().unwrap();
    assert_eq!(home.seed().unwrap(), seed);
    assert_eq!(fs::read(dir.path().join("made/by/it/seed")).unwrap(), seed);
    let other = Home::new(dir.path().join("other"));
    assert_ne!(other.seed().unwrap(), seed);
    // A kill before the rename: that seed was never used.
    for n in 0..=32 {
        let at = dir.path().join(n.to_string());
        fs::create_dir(&at).unwrap();
        fs::write(at.join("seed.tmp"), &seed[..n]).unwrap();
        let home = Home::new(&at);
        assert_eq!(home.seed().unwrap(), home.seed().unwrap());
    }
}

/// The device's key is its identity: whatever is wrong with the file, no other takes its place.
#[test]
fn a_seed_that_cannot_be_used_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let at = dir.path().join("seed");
    home.seed().unwrap();
    // The last is what a file system can leave of a file that was not synced.
    for damaged in [&[][..], &[1; 31], &[1; 33], &[0; 32]] {
        fs::write(&at, damaged).unwrap();
        assert!(matches!(home.seed(), Err(IdentityError::SeedDamaged)));
        assert_eq!(fs::read(&at).unwrap(), damaged);
    }
    let blocked = Blocked::at(at.clone());
    assert!(matches!(home.seed(), Err(IdentityError::Io(_))));
    blocked.lift();
    fs::remove_file(&at).unwrap();
    // Each of these is made only after the seed.
    fs::create_dir(home.log()).unwrap();
    assert!(matches!(home.seed(), Err(IdentityError::SeedLost)));
    fs::remove_dir(home.log()).unwrap();
    home.next_boot(0).unwrap();
    assert!(matches!(home.seed(), Err(IdentityError::SeedLost)));
    fs::remove_file(dir.path().join("boot")).unwrap();
    home.set_device_id([7; 16]).unwrap();
    assert!(matches!(home.seed(), Err(IdentityError::SeedLost)));
    assert!(!at.exists());
}

/// Whether there is a log may be what cannot be known. Then there may be one.
#[cfg(unix)]
#[test]
fn no_seed_is_made_while_the_log_cannot_be_looked_for() {
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("log", dir.path().join("log")).unwrap();
    assert!(Home::new(dir.path()).seed().is_err());
    assert!(!dir.path().join("seed").exists());
}

#[test]
fn a_boot_id_is_never_used_twice() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let (boot, tmp) = (dir.path().join("boot"), dir.path().join("boot.tmp"));
    home.seed().unwrap();
    assert_eq!(home.next_boot(0).unwrap(), 1);
    assert_eq!(home.next_boot(0).unwrap(), 2);
    let mut last = 2u32;
    // Killed while the count is written: it was not given out.
    for n in 0..=4 {
        fs::write(&tmp, &(last + 1).to_le_bytes()[..n]).unwrap();
        assert_eq!(home.next_boot(0).unwrap(), last + 1);
        last += 1;
    }
    // Killed after the rename: one is passed over.
    fs::write(&boot, (last + 1).to_le_bytes()).unwrap();
    assert_eq!(home.next_boot(0).unwrap(), last + 2);
    last += 2;
    // It is on the disk, or it is not given out.
    let blocked = Blocked::at(tmp.clone());
    assert!(matches!(home.next_boot(0), Err(IdentityError::Io(_))));
    blocked.lift();
    // The log's newest counts too.
    assert_eq!(home.next_boot(last).unwrap(), last + 1);
    assert_eq!(home.next_boot(90).unwrap(), 91);
    assert_eq!(home.next_boot(3).unwrap(), 92);
    // A count that is damaged or gone is found again in the log.
    for damaged in [&[][..], b"xx", &[1; 5]] {
        fs::write(&boot, damaged).unwrap();
        assert_eq!(home.next_boot(92).unwrap(), 93);
    }
    fs::remove_file(&boot).unwrap();
    assert_eq!(home.next_boot(92).unwrap(), 93);
    // One that cannot be read is not one that is gone.
    let blocked = Blocked::at(boot.clone());
    assert!(matches!(home.next_boot(0), Err(IdentityError::Io(_))));
    blocked.lift();
    // After the last there is no other.
    assert_eq!(home.next_boot(u32::MAX - 1).unwrap(), u32::MAX);
    for _ in 0..2 {
        assert!(matches!(home.next_boot(0), Err(IdentityError::NoBootLeft)));
    }
}

/// The log must not reach the server under two devices, so an id that was kept and cannot be
/// read is not one that was never kept.
#[test]
fn the_device_id_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let at = dir.path().join("device");
    home.seed().unwrap();
    assert_eq!(home.device_id().unwrap(), None);
    fs::write(dir.path().join("device.tmp"), [7; 9]).unwrap();
    assert_eq!(home.device_id().unwrap(), None);
    home.set_device_id([7; 16]).unwrap();
    assert_eq!(home.device_id().unwrap(), Some([7; 16]));
    for damaged in [&[][..], &[7; 15], &[7; 17]] {
        fs::write(&at, damaged).unwrap();
        assert!(matches!(
            home.device_id(),
            Err(IdentityError::DeviceDamaged)
        ));
    }
    let blocked = Blocked::at(at);
    assert!(matches!(home.device_id(), Err(IdentityError::Io(_))));
    blocked.lift();
    assert_eq!(hex(&[0, 0x0a, 0xff]), "000aff");
}
