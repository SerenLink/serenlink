//! A disk with no room at all: a trim still frees what the server has backed up, and the plugin
//! still starts.
//!
//! In the suite a full disk is a link to `/dev/full` where the next temporary file is made: every
//! write to it fails as on a full disk. The two tests at the end need a real one, a small file
//! system of their own, and are run by hand:
//!
//! ```text
//! T=$(nix develop -c cargo test -p sl-plugin --test full_disk --no-run --message-format=json |
//!     jq -r 'select(.target.name == "full_disk").executable')
//! D=$(mktemp -d)
//! unshare -Urm sh -c "mount -t tmpfs -o size=1m none $D && SMALL_DISK=$D $T --ignored --test-threads=1"
//! ```
#![cfg(target_os = "linux")]
mod world;

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use sl_core::log::DurableLog;
use sl_core::storage::{Storage, StorageError};
use sl_plugin::files::FileStore;
use sl_plugin::identity::{Home, IdentityError};
use sl_plugin::settings::Settings;
use sl_plugin::shell::Shell;
use sl_proto::ids::Class;
use world::*;

const DATA: &[u8] = b"0123456789abcdef";

fn open(dir: &Path) -> FileStore {
    FileStore::open_with_segment(dir, 1 << 20, 4).unwrap()
}

/// The next write of `name` in `dir` finds the disk full.
fn no_room(dir: &Path, name: &str) {
    let tmp = dir.join(format!("{name}.tmp"));
    let _ = fs::remove_file(&tmp);
    symlink("/dev/full", tmp).unwrap();
}

/// The files that hold room back in the log at `log`, and that do hold some.
fn spares(log: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(log.join("spare")).into_iter().flatten();
    let paths = entries.map(|e| e.unwrap().path());
    let mut whole: Vec<_> = paths
        .filter(|p| fs::metadata(p).unwrap().len() >= 4096)
        .collect();
    whole.sort();
    whole
}

/// Another program took the room of all but the last `keep`.
fn lose_spares(log: &Path, keep: usize) {
    let all = spares(log);
    for path in &all[..all.len() - keep] {
        fs::remove_file(path).unwrap();
        symlink("/dev/full", path).unwrap();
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

fn segments(dir: &Path) -> Vec<u64> {
    let paths = fs::read_dir(dir.join("p1"))
        .unwrap()
        .map(|e| e.unwrap().path());
    let segments = paths.filter(|p| p.extension().is_some_and(|x| x == "seg"));
    let mut offsets: Vec<u64> = segments
        .map(|p| p.file_stem().unwrap().to_str().unwrap().parse().unwrap())
        .collect();
    offsets.sort_unstable();
    offsets
}

fn held(store: &FileStore) -> Vec<u8> {
    let start = store.start(Class::P1);
    let mut buf = vec![0; (store.end(Class::P1) - start) as usize];
    store.read(Class::P1, start, &mut buf).unwrap();
    buf
}

/// The first `start` is a new file, and the later ones replace it.
#[test]
fn a_trim_needs_no_room() {
    let dir = tempfile::tempdir().unwrap();
    let p1 = dir.path().join("p1");
    let mut store = open(dir.path());
    store.append(Class::P1, DATA).unwrap();
    for (start, left) in [
        (5, &[4, 8, 12][..]),
        (6, &[4, 8, 12]),
        (12, &[12]),
        (16, &[]),
    ] {
        no_room(&p1, "start");
        store.trim_front(Class::P1, start).unwrap();
        // What was used is held back again.
        assert_eq!(spares(dir.path()).len(), 12);
        assert_eq!(segments(dir.path()), left);
        assert_eq!(held(&store), DATA[start as usize..]);
        assert_eq!(held(&open(dir.path())), DATA[start as usize..]);
        assert_eq!(fs::read(p1.join("start")).unwrap().len(), 16);
    }
    store.append(Class::P1, b"on").unwrap();
    assert_eq!(held(&open(dir.path())), b"on");
}

/// Any one that is left is enough, whatever became of the others.
#[test]
fn one_block_held_back_is_enough() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    store.append(Class::P1, DATA).unwrap();
    lose_spares(dir.path(), 1);
    no_room(&dir.path().join("p1"), "start");
    store.trim_front(Class::P1, 9).unwrap();
    assert_eq!(held(&open(dir.path())), DATA[9..]);
}

/// Without room for the new start nothing may be deleted.
#[test]
fn with_nothing_held_back_a_full_disk_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    store.append(Class::P1, DATA).unwrap();
    store.write_meta(4, b"old").unwrap();
    lose_spares(dir.path(), 0);
    no_room(&dir.path().join("p1"), "start");
    assert_eq!(store.trim_front(Class::P1, 9), Err(StorageError::Io));
    assert_eq!(segments(dir.path()), [0, 4, 8, 12]);
    assert_eq!(held(&store), DATA);
    lose_spares(dir.path(), 0);
    no_room(&dir.path().join("meta"), "4");
    assert_eq!(store.write_meta(4, b"new"), Err(StorageError::Io));
    assert_eq!(store.read_meta(4).unwrap().as_deref(), Some(&b"old"[..]));
    let again = open(dir.path());
    assert_eq!(held(&again), DATA);
    // There is room again.
    fs::remove_dir_all(dir.path().join("spare")).unwrap();
    let mut store = open(dir.path());
    assert_eq!(spares(dir.path()).len(), 12);
    store.trim_front(Class::P1, 9).unwrap();
    assert_eq!(segments(dir.path()), [8, 12]);
}

/// A trim of all that a class holds writes a metadata slot first.
#[test]
fn a_metadata_slot_needs_no_room() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    for slot in 0..6 {
        for data in [&[7; 4096][..], b"short", b"new"] {
            no_room(&dir.path().join("meta"), &slot.to_string());
            store.write_meta(slot, data).unwrap();
            assert_eq!(store.read_meta(slot).unwrap().as_deref(), Some(data));
            assert_eq!(spares(dir.path()).len(), 12);
        }
        // More than is held back in one file. The old one stays, and so does the room.
        no_room(&dir.path().join("meta"), &slot.to_string());
        assert_eq!(store.write_meta(slot, &[8; 4097]), Err(StorageError::Io));
        assert_eq!(store.read_meta(slot).unwrap().as_deref(), Some(&b"new"[..]));
        assert_eq!(spares(dir.path()).len(), 12);
        fs::remove_file(dir.path().join(format!("meta/{slot}.tmp"))).unwrap();
    }
}

/// A kill or a power cut between any two steps of a trim on a full disk.
#[test]
fn a_trim_cut_short_on_a_full_disk_is_finished_or_has_not_been() {
    let dir = tempfile::tempdir().unwrap();
    for (old, new) in [(0, 9), (1, 9), (1, 12), (1, 16)] {
        let (before, after) = (dir.path().join("before"), dir.path().join("after"));
        let mut store = open(&before);
        store.append(Class::P1, DATA).unwrap();
        store.trim_front(Class::P1, old).unwrap();
        drop(store);
        copy(&before, &after);
        open(&after).trim_front(Class::P1, new).unwrap();
        let start = fs::read(after.join("p1/start")).unwrap();

        let at = dir.path().join("at");
        let check = |from: u64| {
            let mut store = open(&at);
            assert_eq!(store.start(Class::P1), from);
            assert_eq!(held(&store), DATA[from as usize..]);
            assert_eq!(spares(&at).len(), 12);
            // The disk is still full, and the next trim still frees.
            no_room(&at.join("p1"), "start");
            store.trim_front(Class::P1, 16).unwrap();
            assert!(segments(&at).is_empty());
            drop(store);
            assert_eq!(open(&at).start(Class::P1), 16);
            fs::remove_dir_all(&at).unwrap();
        };
        // The temporary file is made, and has no room.
        copy(&before, &at);
        fs::write(at.join("p1/start.tmp"), []).unwrap();
        check(old);
        // The start is written over a block that was held back, and that one is cut.
        for n in 0..=start.len() {
            for len in [4096, 16] {
                copy(&before, &at);
                let spare = at.join("spare/0");
                let mut bytes = fs::read(&spare).unwrap();
                bytes[..n].copy_from_slice(&start[..n]);
                bytes.truncate(len);
                fs::write(&spare, bytes).unwrap();
                check(old);
            }
        }
        // It is renamed, and the deletes reach the disk in any order. What is held back again may
        // be cut short too.
        let gone: Vec<u64> = (0..new / 4).map(|i| i * 4).collect();
        for deleted in 0..1u32 << gone.len() {
            for refilled in [None, Some(0), Some(100)] {
                copy(&before, &at);
                fs::write(at.join("p1/start"), &start).unwrap();
                fs::remove_file(at.join("spare/0")).unwrap();
                for (i, offset) in gone.iter().enumerate() {
                    if deleted >> i & 1 == 1 {
                        fs::remove_file(at.join(format!("p1/{offset:020}.seg"))).unwrap();
                    }
                }
                if let Some(n) = refilled {
                    fs::write(at.join("spare/0"), vec![1; n]).unwrap();
                }
                check(new);
            }
        }
        fs::remove_dir_all(before).unwrap();
        fs::remove_dir_all(after).unwrap();
    }
}

/// A log of a version that held nothing back is the same log.
#[test]
fn a_log_without_room_held_back_gets_it_when_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    store.append(Class::P1, DATA).unwrap();
    store.trim_front(Class::P1, 5).unwrap();
    drop(store);
    fs::remove_dir_all(dir.path().join("spare")).unwrap();
    // The disk is full: it opens all the same.
    fs::create_dir(dir.path().join("spare")).unwrap();
    symlink("/dev/full", dir.path().join("spare/0")).unwrap();
    assert_eq!(held(&open(dir.path())), DATA[5..]);
    assert!(spares(dir.path()).is_empty());
    // And once there is room.
    assert_eq!(held(&open(dir.path())), DATA[5..]);
    let all = spares(dir.path());
    assert_eq!(all.len(), 12);
    // Zeros would take no room where files are compressed.
    let bytes = fs::read(&all[0]).unwrap();
    assert!(bytes.iter().filter(|b| **b == 0).count() < 100);
}

/// Nothing tries again to start the plugin, so a full disk must not be what stops it.
#[test]
fn a_start_needs_no_room() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    home.seed().unwrap();
    // No log yet, so nothing is held back, and no count that could be written over.
    no_room(dir.path(), "boot");
    assert!(matches!(home.next_boot(0), Err(IdentityError::Io(_))));
    assert!(!dir.path().join("boot").exists());
    assert_eq!(home.next_boot(0).unwrap(), 1);
    FileStore::open(&home.log(), 1 << 20).unwrap();
    no_room(dir.path(), "boot");
    assert_eq!(home.next_boot(0).unwrap(), 2);
    assert_eq!(spares(&home.log()).len(), 11);
    no_room(dir.path(), "device");
    home.set_device_id([7; 16]).unwrap();
    assert_eq!(home.device_id().unwrap(), Some([7; 16]));
    // The room is gone, or the log is of a version that held none back.
    fs::remove_dir_all(home.log().join("spare")).unwrap();
    for id in 3..6 {
        no_room(dir.path(), "boot");
        assert_eq!(home.next_boot(0).unwrap(), id);
        assert_eq!(fs::read(dir.path().join("boot")).unwrap(), id.to_le_bytes());
    }
    // A count that was damaged is whole again.
    fs::write(dir.path().join("boot"), b"damaged").unwrap();
    no_room(dir.path(), "boot");
    assert_eq!(home.next_boot(5).unwrap(), 6);
    assert_eq!(home.next_boot(0).unwrap(), 7);
}

/// A folder on a small file system that is this test's alone.
fn small_disk() -> tempfile::TempDir {
    let dir = std::env::var_os("SMALL_DISK").expect("SMALL_DISK: the folder of a small disk");
    tempfile::tempdir_in(dir).unwrap()
}

/// Another program takes every byte there is. How many it got.
fn take_all(dir: &Path) -> u64 {
    let path = dir.join("other-program");
    let mut file = File::options()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let before = file.metadata().unwrap().len();
    for size in [4096, 1] {
        while file.write(&vec![1; size]).is_ok_and(|n| n > 0) {
            assert!(
                file.metadata().unwrap().len() < 64 << 20,
                "not a small disk"
            );
        }
    }
    file.metadata().unwrap().len() - before
}

#[test]
#[ignore = "needs a small disk"]
fn on_a_real_full_disk_a_trim_frees_space() {
    let disk = small_disk();
    let at = disk.path().join("log");
    let open = || {
        let store = FileStore::open_with_segment(&at, 1 << 30, 64 << 10).unwrap();
        DurableLog::open(store).unwrap().0
    };
    let mut log = open();
    // The log fills the disk by itself, and what it cannot use goes to another program.
    let mut n = 0;
    while log.append(Class::P1, 1, n, 1, &[n as u8; 3000]).is_ok() {
        n += 1;
    }
    assert!(n > 100, "{n}");
    take_all(disk.path());
    assert!(fs::write(disk.path().join("probe"), [1]).is_err());
    // Trims that delete no segment give nothing back, and the other program takes what a
    // replacement leaves for a moment.
    for through in 1..=15 {
        log.ack(Class::P1, through, through).unwrap();
        assert_eq!(take_all(disk.path()), 0, "after {through}");
    }
    drop(log);
    let mut log = open();
    assert_eq!(log.first_retained_seq(Class::P1).unwrap(), 15);
    // One segment.
    log.ack(Class::P1, 30, 30).unwrap();
    assert!(take_all(disk.path()) >= 60 << 10);
    // All.
    log.ack(Class::P1, n, n).unwrap();
    assert_eq!(log.used(), 0);
    for i in 0..n / 2 {
        log.append(Class::P1, 1, n + i, 1, &[7; 3000]).unwrap();
    }
    drop(log);
    assert_eq!(open().read_all(Class::P1).unwrap().len() as u64, n / 2);
}

fn run(world: &mut World, shell: &mut Shell, seconds: u64) {
    for second in 0..seconds {
        for i in 0..20 {
            world.advance(50);
            let now = world.now_ms;
            let value = format!("{}.{i}", second * 7919 % 1000);
            let text = delta("made-up.1", &format!("environment.n{i}"), &value);
            shell.delta(world, &text, now, UTC_MS + now);
        }
        let now = world.now_ms;
        shell.poll(world, now);
        if second % 30 == 0 {
            world.ping();
        }
    }
}

/// The plugin with its server: the disk stays full of another program's file all the time, and
/// the plugin is started again on it.
#[test]
#[ignore = "needs a small disk"]
fn on_a_real_full_disk_the_plugin_uploads_and_goes_on() {
    let disk = small_disk();
    let home = disk.path().join("serenlink");
    let settings = Settings {
        server: Some((HOSTNAME.into(), 443)),
        device_id: Some(DEVICE),
        log_bytes: 64 << 20,
    };
    let mut world = World::new(1);
    let open = |world: &mut World| {
        let now = world.now_ms;
        Shell::open(world, build(), Home::new(&home), &settings, now)
    };
    let mut shell = open(&mut world).unwrap();
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    // The device has met its server, so that its files are all there but for the starts.
    world.down = true;
    run(&mut world, &mut shell, 60);
    // 80 KB are left, and the log takes them.
    let reserved = disk.path().join("other-program-2");
    fs::write(&reserved, vec![1; 80 << 10]).unwrap();
    take_all(disk.path());
    fs::remove_file(&reserved).unwrap();
    while !world.status().contains("disk full") {
        run(&mut world, &mut shell, 10);
        assert!(world.now_ms < 7_200_000);
    }
    take_all(disk.path());
    let boot = shell.engine().log().last_boot();
    drop(shell);
    // SignalK starts again.
    let mut shell = open(&mut world).unwrap();
    assert!(shell.engine().log().last_boot() >= boot);
    run(&mut world, &mut shell, 30);
    assert!(world.status().contains("disk full"), "{}", world.status());

    world.down = false;
    for _ in 0..40 {
        run(&mut world, &mut shell, 30);
        world.backup();
    }
    assert_eq!(world.status(), "Up to date · development build");
    assert!(shell.engine().log().used() < 80 << 10);
    let newest = |world: &World| {
        let blocks = world.server.stored(&DEVICE, Class::P1);
        blocks.iter().map(|b| b.block.boot_id).max()
    };
    assert_eq!(newest(&world), Some(2));
    // The other program's file is still there: the log lives on what it gave back.
    assert!(disk.path().join("other-program").exists());
}
