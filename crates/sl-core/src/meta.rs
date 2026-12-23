//! What the log must know when it holds no record to read it from (spec 4.1, "Metadata").
use alloc::vec::Vec;

use sl_proto::v2::frame::ChainHash;

use crate::log::OpenError;
use crate::storage::{Storage, StorageError};

/// The last byte is the version, as an ASCII digit. v1's magic is `SLM1`.
const MAGIC: &[u8; 4] = b"SLM2";
const LEN: usize = 4 + 8 + 1 + 16 + 72 + 96 + 13 + 4;

/// Small device state kept outside the log. Two copies are written alternately, so a torn
/// write leaves the previous copy intact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    pub generation: u64,
    pub epoch: Option<[u8; 16]>,
    /// Lower bound on the next sequence per class, for when the log is empty.
    pub next_seq: [u64; 3],
    pub committed_next: [u64; 3],
    pub backed_up_next: [u64; 3],
    /// Chain value of the newest record per class, for when the log is empty.
    pub chain: [ChainHash; 3],
    /// Boot id and seal time of the newest record of any class, for when the log is empty.
    pub newest: Option<(u32, u64)>,
}

fn array<const N: usize>(raw: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&raw[at..at + N]);
    out
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(raw, at))
}

impl Meta {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.push(u8::from(self.epoch.is_some()));
        out.extend_from_slice(&self.epoch.unwrap_or([0; 16]));
        for group in [&self.next_seq, &self.committed_next, &self.backed_up_next] {
            for value in group {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        for chain in &self.chain {
            out.extend_from_slice(chain);
        }
        let (boot_id, sealed_at_ms) = self.newest.unwrap_or((0, 0));
        out.push(u8::from(self.newest.is_some()));
        out.extend_from_slice(&boot_id.to_le_bytes());
        out.extend_from_slice(&sealed_at_ms.to_le_bytes());
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Meta> {
        if raw.len() != LEN || &raw[..4] != MAGIC {
            return None;
        }
        let (body, crc) = raw.split_at(LEN - 4);
        if crc32fast::hash(body).to_le_bytes() != crc {
            return None;
        }
        let generation = u64_at(raw, 4);
        // The largest generation has no successor: a copy carrying it could never be
        // replaced, so it is not a copy this code wrote.
        if generation == u64::MAX {
            return None;
        }
        let group = |at: usize| [u64_at(raw, at), u64_at(raw, at + 8), u64_at(raw, at + 16)];
        Some(Meta {
            generation,
            epoch: (raw[12] == 1).then(|| array(raw, 13)),
            next_seq: group(29),
            committed_next: group(53),
            backed_up_next: group(77),
            chain: [array(raw, 101), array(raw, 133), array(raw, 165)],
            newest: (raw[197] == 1)
                .then(|| (u32::from_le_bytes(array(raw, 198)), u64_at(raw, 202))),
        })
    }

    /// The newest valid copy, or the default when neither slot holds one. A slot that
    /// cannot be read is an error, not an empty slot: treating it as empty would silently
    /// forget the epoch. So is one another version wrote, unless the other slot holds a valid
    /// copy: then it is a copy of ours whose version digit rotted.
    pub fn load<S: Storage>(storage: &S) -> Result<Meta, OpenError> {
        let slots = [storage.read_meta(0)?, storage.read_meta(1)?];
        let newest = slots
            .iter()
            .flatten()
            .filter_map(|raw| Meta::decode(raw))
            .max_by_key(|meta| meta.generation);
        if let Some(meta) = newest {
            return Ok(meta);
        }
        for raw in slots.iter().flatten() {
            if let [b'S', b'L', b'M', digit @ b'0'..=b'9', ..] = raw[..]
                && digit != MAGIC[3]
            {
                return Err(OpenError::Version(digit - b'0'));
            }
        }
        Ok(Meta::default())
    }

    /// Write a new generation into the slot that does not hold the current one.
    pub fn store<S: Storage>(&mut self, storage: &mut S) -> Result<(), StorageError> {
        self.generation += 1;
        let written = storage.write_meta((self.generation % 2) as usize, &self.encode());
        if written.is_err() {
            // The next try must hit the same slot: the other one holds the only good copy.
            self.generation -= 1;
        }
        written
    }
}
