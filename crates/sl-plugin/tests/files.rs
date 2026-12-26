//! The log's files: what every `Storage` must do, on a real file system.
use sl_core::log::DurableLog;
use sl_core::storage::Storage;
use sl_plugin::files::FileStore;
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
    let open = |at: &std::path::Path| {
        let store = FileStore::open_with_segment(at, 1 << 20, 300).unwrap();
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
        log.append(Class::P1, 1, i, 1, &[i as u8; 170]).unwrap();
    }
    let end = log.storage().end(Class::P1);
    drop(log);
    for cut in before..end {
        let at = dir.path().join(cut.to_string());
        copy(&first, &at);
        // A segment is made only once the one before it is whole on the disk.
        for entry in std::fs::read_dir(at.join("p1")).unwrap() {
            let path = entry.unwrap().path();
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            let Ok(offset) = stem.parse::<u64>() else {
                continue;
            };
            let len = std::fs::metadata(&path).unwrap().len();
            if offset > cut {
                std::fs::remove_file(&path).unwrap();
            } else if offset + len > cut {
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_len(cut - offset).unwrap();
            }
        }
        std::fs::write(at.join("meta.tmp"), b"half").unwrap();
        let mut log = open(&at);
        assert_eq!(seqs(&log), [0, 1, 2, 3, 4], "cut at {cut}");
        log.append(Class::P1, 1, 9, 1, &[9; 170]).unwrap();
        drop(log);
        assert_eq!(seqs(&open(&at)).len(), 6, "cut at {cut}");
        std::fs::remove_dir_all(at).unwrap();
    }
}

fn copy(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy(&path, &target);
        } else {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

#[test]
fn a_log_with_a_hole_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = FileStore::open_with_segment(dir.path(), 1 << 20, 8).unwrap();
    for _ in 0..3 {
        store.append(Class::P1, &[7; 8]).unwrap();
    }
    drop(store);
    let lane = dir.path().join("p1");
    let mut segments: Vec<_> = std::fs::read_dir(&lane)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    segments.sort();
    assert!(segments.len() >= 3);
    std::fs::remove_file(&segments[1]).unwrap();
    let refused = FileStore::open_with_segment(dir.path(), 1 << 20, 8);
    assert!(refused.is_err_and(|e| e.to_string().contains("not contiguous")));
}
