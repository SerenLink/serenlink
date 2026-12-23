use sl_core::mem_storage::MemStorage;
use sl_core::storage::{Storage, StorageError};
use sl_proto::ids::Class;

#[path = "storage_contract.rs"]
mod storage_contract;

#[test]
fn mem_storage_meets_the_contract() {
    storage_contract::check_all(&|capacity| MemStorage::new(capacity));
}

#[test]
fn offsets_are_logical_and_survive_trimming() {
    let mut s = MemStorage::new(1_000);
    s.append(Class::P1, b"abcdef").unwrap();
    s.trim_front(Class::P1, 4).unwrap();
    assert_eq!((s.start(Class::P1), s.end(Class::P1)), (4, 6));

    let mut buf = [0u8; 2];
    s.read(Class::P1, 4, &mut buf).unwrap();
    assert_eq!(&buf, b"ef");
    assert_eq!(s.read(Class::P1, 3, &mut buf), Err(StorageError::Io));

    s.append(Class::P1, b"gh").unwrap();
    assert_eq!(s.end(Class::P1), 8);
    s.truncate(Class::P1, 6).unwrap();
    assert_eq!(s.end(Class::P1), 6);
    assert_eq!(s.used(), 2);
}

#[test]
fn a_full_store_refuses_without_writing() {
    let mut s = MemStorage::new(4);
    assert_eq!(s.capacity(), 4);
    assert_eq!(s.append(Class::P0, b"abcde"), Err(StorageError::Full));
    assert_eq!(s.end(Class::P0), 0);
    s.append(Class::P0, b"abcd").unwrap();
}

#[test]
fn a_power_cut_leaves_a_torn_write_and_a_dead_store() {
    let mut s = MemStorage::new(1_000);
    s.cut_power_after(3);
    assert_eq!(s.append(Class::P0, b"abcdef"), Err(StorageError::Io));
    assert!(s.is_dead());
    assert_eq!(s.end(Class::P0), 3);
    assert_eq!(s.append(Class::P0, b"x"), Err(StorageError::Io));

    s.power_on();
    assert!(!s.is_dead());
    s.append(Class::P0, b"x").unwrap();
    assert_eq!(s.end(Class::P0), 4);
}

#[test]
fn a_write_that_fits_the_remaining_budget_completes() {
    let mut s = MemStorage::new(1_000);
    s.cut_power_after(6);
    s.append(Class::P0, b"abcdef").unwrap();
    assert!(!s.is_dead());
    assert_eq!(s.append(Class::P0, b"g"), Err(StorageError::Io));
}

#[test]
fn corrupting_flips_one_bit_and_corrupting_again_restores_it() {
    let mut storage = MemStorage::new(100);
    storage.append(Class::P0, &[0x00, 0xff]).unwrap();
    let read = |s: &MemStorage| {
        let mut b = [0u8; 2];
        s.read(Class::P0, 0, &mut b).unwrap();
        b
    };
    storage.corrupt(Class::P0, 0);
    storage.corrupt(Class::P0, 1);
    assert_eq!(read(&storage), [0x40, 0xbf]);
    storage.corrupt(Class::P0, 0);
    storage.corrupt(Class::P0, 1);
    assert_eq!(read(&storage), [0x00, 0xff]);
}
