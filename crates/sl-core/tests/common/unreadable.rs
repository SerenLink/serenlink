//! A storage with metadata slots that cannot be read.
#![allow(dead_code)]
use sl_core::mem_storage::MemStorage;
use sl_core::storage::{Storage, StorageError};
use sl_proto::ids::Class;

/// Wraps `MemStorage`; reads of `slots` fail, writes to them do not.
pub struct Unreadable {
    pub inner: MemStorage,
    slots: Vec<usize>,
}

impl Unreadable {
    pub fn new(inner: MemStorage, slots: &[usize]) -> Self {
        Self {
            inner,
            slots: slots.to_vec(),
        }
    }
}

impl Storage for Unreadable {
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
        self.inner.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.inner.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.inner.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        if self.slots.contains(&slot) {
            return Err(StorageError::Io);
        }
        self.inner.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_meta(slot, data)
    }
}
