//! The device's trust store: a compiled-in baseline, and whatever newer store was accepted since,
//! in two meta slots written alternately. A store is kept as the bytes it was signed as.
//!
//! A slot that cannot be read may hold the newest store. The device runs on the newest it can
//! read, the shell is told (`TrustAnchor::fault`), and the slot is not written until a later
//! `open` reads it.
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use sl_proto::refusal::Refusal;
use sl_proto::signed::{self, Kind};
use sl_proto::trust::{MAX_TRUST_STORE_BYTES, TrustStore};

use crate::storage::{Storage, StorageError};

/// The meta slots the trust store lives in.
pub const TRUST_SLOTS: [usize; 2] = [2, 3];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The compiled-in baseline does not verify: a firmware build error.
    Baseline(Refusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferError {
    /// The store was refused; nothing changed.
    Refused(Refusal),
    /// It could not be kept: writing it failed, or the only slot free for it is one that could
    /// not be read. The active store is unchanged, and so is the slot holding it.
    Storage(StorageError),
}

pub struct TrustAnchor {
    active: TrustStore,
    /// The slot holding the active store; `None` while the baseline is active.
    slot: Option<usize>,
    /// Why each of `TRUST_SLOTS` could not be read at `open`; `None` for one that was.
    unreadable: [Option<StorageError>; 2],
}

fn encode_slot(signed: &[u8]) -> Vec<u8> {
    let mut out = signed.to_vec();
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

fn decode_slot(bytes: &[u8]) -> Option<TrustStore> {
    let split = bytes.len().checked_sub(32)?;
    let (body, digest) = bytes.split_at(split);
    if Sha256::digest(body).as_slice() != digest {
        return None;
    }
    parse_unverified(body).ok()
}

/// The store in `signed`, its signatures not checked.
pub(crate) fn parse_unverified(signed: &[u8]) -> Result<TrustStore, Refusal> {
    let payload = signed::payload_unverified(signed, Kind::TrustStore, MAX_TRUST_STORE_BYTES)?;
    TrustStore::from_payload(&payload)
}

impl TrustAnchor {
    /// The newest of the baseline and every slot that holds an intact store. A slot's
    /// signature was checked when it was accepted and is not checked again: the key that
    /// signed it may have come from a store since overwritten. A slot written by a format 1
    /// device does not parse, and so counts as empty. One that cannot be read is passed over
    /// too, but remembered: see `fault`.
    pub fn open<S: Storage>(storage: &S, baseline: &[u8]) -> Result<Self, OpenError> {
        let mut active = TrustStore::open_baseline(baseline).map_err(OpenError::Baseline)?;
        let mut slot = None;
        let mut unreadable = [None; 2];
        for (i, fault) in TRUST_SLOTS.into_iter().zip(&mut unreadable) {
            let bytes = storage.read_meta(i).unwrap_or_else(|e| {
                *fault = Some(e);
                None
            });
            let Some(store) = bytes.and_then(|b| decode_slot(&b)) else {
                continue;
            };
            if store.version > active.version {
                active = store;
                slot = Some(i);
            }
        }
        Ok(Self {
            active,
            slot,
            unreadable,
        })
    }

    /// The error of a slot that could not be read at `open`, if there was one: the active store
    /// may then be older than one the device accepted before.
    pub fn fault(&self) -> Option<StorageError> {
        self.unreadable.iter().flatten().next().copied()
    }

    /// The slot the next store goes to: one that was read and does not hold the active store.
    /// With none, the error of the slot that could not be read.
    fn free_slot(&self) -> Result<usize, StorageError> {
        let mut none_free = StorageError::Io;
        for (i, fault) in TRUST_SLOTS.into_iter().zip(self.unreadable) {
            match fault {
                _ if self.slot == Some(i) => {}
                None => return Ok(i),
                Some(e) => none_free = e,
            }
        }
        Err(none_free)
    }

    pub fn active(&self) -> &TrustStore {
        &self.active
    }

    /// Accept `next` if the active store's keys signed it and it is newer, writing it to a slot
    /// that was read and does not hold the active store. With no such slot nothing changes: the
    /// store is not used from memory alone, as a reboot would silently undo it.
    pub fn offer<S: Storage>(&mut self, storage: &mut S, next: &[u8]) -> Result<(), OfferError> {
        let store = self
            .active
            .accept_successor(next)
            .map_err(OfferError::Refused)?;
        let target = self.free_slot().map_err(OfferError::Storage)?;
        storage
            .write_meta(target, &encode_slot(next))
            .map_err(OfferError::Storage)?;
        self.active = store;
        self.slot = Some(target);
        Ok(())
    }
}
