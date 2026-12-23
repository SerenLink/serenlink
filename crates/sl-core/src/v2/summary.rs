//! The gaps declared and not yet known to be backed up by the server, kept outside the log.
//!
//! A declaration is a P0 record, and a P0 record can rot before it is uploaded. Its own range is
//! then declared lost, but the gaps it carried cannot be read from it, so they are declared again
//! from here. Kept in two copies written alternately, like `Meta`, and written before the
//! declaration it covers is appended, so it never lags a durable one.
use alloc::vec::Vec;

use sl_proto::ids::Class;
use sl_proto::record::{Gap, GapReason};

use super::gaps::Dated;
use crate::storage::{Storage, StorageError};

const MAGIC: &[u8; 4] = b"SLG2";
/// Metadata slots holding the two copies.
const SLOTS: [usize; 2] = [4, 5];
/// Most gaps held. Past it they are merged, so that more may be said to be lost, never less.
pub const MAX_CARRIED: usize = 32;
/// One gap, at a fixed width.
const ENTRY_LEN: usize = 58;
/// Magic, generation and the two counts.
const HEAD_LEN: usize = 4 + 8 + 2 + 2;

/// A gap, and the P0 record that declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    /// The first sequence of that record. The gap stays here until the server's P0 backup mark
    /// passes it.
    pub carrier_seq: u64,
    /// The same as `carrier_seq`, unless gaps were merged: then the oldest record that carries a
    /// part of this one. Losing any record from here on may lose that part.
    pub since_seq: u64,
    pub gap: Dated,
}

impl Carried {
    fn absorb(&mut self, other: &Carried) {
        self.carrier_seq = self.carrier_seq.max(other.carrier_seq);
        self.since_seq = self.since_seq.min(other.since_seq);
        self.gap.absorb(&other.gap);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub generation: u64,
    pub gaps: Vec<Carried>,
    /// Gaps no record declares yet, for want of room. Kept here so that a power cut does not
    /// lose them.
    pub owed: Vec<Dated>,
}

fn put(out: &mut Vec<u8>, c: &Carried) {
    let g = &c.gap.gap;
    out.extend_from_slice(&c.carrier_seq.to_le_bytes());
    out.extend_from_slice(&c.since_seq.to_le_bytes());
    out.extend_from_slice(&c.gap.end_boot.to_le_bytes());
    out.push(g.reason as u8);
    out.push(g.lost_class);
    out.extend_from_slice(&g.from_boot.to_le_bytes());
    for v in [
        g.from_mono_ms,
        g.to_mono_ms,
        g.lost_first_seq,
        g.lost_records,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn u16_at(raw: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([raw[at], raw[at + 1]]))
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&raw[at..at + 4]);
    u32::from_le_bytes(b)
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[at..at + 8]);
    u64::from_le_bytes(b)
}

/// `raw` is `ENTRY_LEN` bytes.
fn get(raw: &[u8]) -> Option<Carried> {
    Some(Carried {
        carrier_seq: u64_at(raw, 0),
        since_seq: u64_at(raw, 8),
        gap: Dated {
            end_boot: u32_at(raw, 16),
            gap: Gap {
                reason: GapReason::from_u8(raw[20])?,
                lost_class: Class::from_u8(raw[21])? as u8,
                from_boot: u32_at(raw, 22),
                from_mono_ms: u64_at(raw, 26),
                to_mono_ms: u64_at(raw, 34),
                lost_first_seq: u64_at(raw, 42),
                lost_records: u64_at(raw, 50),
            },
        },
    })
}

impl Summary {
    /// Forget what the server has backed up.
    pub fn trim(&mut self, backed_up_next: u64) {
        self.gaps.retain(|c| c.carrier_seq >= backed_up_next);
    }

    /// What the P0 records from `first_seq` up to `end_seq` carried, which has to be declared
    /// again when they are lost.
    pub fn carried_in(&self, first_seq: u64, end_seq: u64) -> Vec<Dated> {
        self.gaps
            .iter()
            .filter(|c| c.since_seq < end_seq && first_seq <= c.carrier_seq)
            .map(|c| c.gap)
            .collect()
    }

    /// Add what the record about to be written at `carrier_seq` declares. What an earlier try at
    /// that record left here is replaced; what an older record declares stays, as this one may
    /// never become durable.
    pub fn add(&mut self, carrier_seq: u64, gaps: &[Dated]) {
        for gap in gaps {
            self.gaps
                .retain(|c| c.since_seq != carrier_seq || !gap.covers(&c.gap));
            self.gaps.push(Carried {
                carrier_seq,
                since_seq: carrier_seq,
                gap: *gap,
            });
        }
        if self.gaps.len() > MAX_CARRIED {
            self.shrink();
        }
    }

    /// Hold to the bound: first what repeats or touches becomes one, then each class's losses do,
    /// then the two oldest outages.
    fn shrink(&mut self) {
        let (mut outages, mut losses): (Vec<Carried>, Vec<Carried>) =
            core::mem::take(&mut self.gaps)
                .into_iter()
                .partition(|c| c.gap.is_outage());
        losses.sort_by_key(|c| {
            let g = &c.gap.gap;
            (g.lost_class, g.reason as u8, g.lost_first_seq)
        });
        losses = fold(losses, |last, next| {
            last.gap.gap.lost_class == next.gap.gap.lost_class
                && last.gap.gap.reason == next.gap.gap.reason
                && next.gap.gap.lost_first_seq <= last.gap.lost_end()
        });
        outages.sort_by_key(|c| (c.gap.start(), c.gap.end()));
        outages = fold(outages, |last, next| last.gap == next.gap);
        if losses.len() + outages.len() > MAX_CARRIED {
            for c in &mut losses {
                c.gap.gap.reason = GapReason::BufferEvicted;
            }
            losses = fold(losses, |last, next| {
                last.gap.gap.lost_class == next.gap.gap.lost_class
            });
        }
        while losses.len() + outages.len() > MAX_CARRIED {
            let second = outages.remove(1);
            outages[0].absorb(&second);
        }
        losses.append(&mut outages);
        self.gaps = losses;
    }

    pub fn encode(&self) -> Vec<u8> {
        let entries = self.gaps.len() + self.owed.len();
        let mut out = Vec::with_capacity(HEAD_LEN + entries * ENTRY_LEN + 4);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&(self.gaps.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.owed.len() as u16).to_le_bytes());
        for c in &self.gaps {
            put(&mut out, c);
        }
        for gap in &self.owed {
            put(
                &mut out,
                &Carried {
                    carrier_seq: 0,
                    since_seq: 0,
                    gap: *gap,
                },
            );
        }
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Summary> {
        if raw.len() < HEAD_LEN + 4 || &raw[..4] != MAGIC {
            return None;
        }
        let (body, crc) = raw.split_at(raw.len() - 4);
        if crc32fast::hash(body).to_le_bytes() != crc {
            return None;
        }
        // As for `Meta`: a copy with no successor is not one this code wrote.
        let generation = u64_at(body, 4);
        let (carried, owed) = (u16_at(body, 12), u16_at(body, 14));
        if generation == u64::MAX || body.len() != HEAD_LEN + (carried + owed) * ENTRY_LEN {
            return None;
        }
        let mut gaps = body[HEAD_LEN..]
            .chunks_exact(ENTRY_LEN)
            .map(get)
            .collect::<Option<Vec<_>>>()?;
        let owed = gaps.split_off(carried);
        Some(Summary {
            generation,
            gaps,
            owed: owed.iter().map(|c| c.gap).collect(),
        })
    }

    /// The newest readable copy, or an empty summary when neither slot holds one. A slot
    /// that cannot be read counts as empty: the declarations it covered are still in the log,
    /// and only a second fault, rot in one of them, would make the difference.
    pub fn load<S: Storage>(storage: &S) -> Summary {
        SLOTS
            .iter()
            .filter_map(|slot| storage.read_meta(*slot).ok().flatten())
            .filter_map(|raw| Summary::decode(&raw))
            .max_by_key(|summary| summary.generation)
            .unwrap_or_default()
    }

    /// Write a new generation into the slot that does not hold the current one.
    pub fn store<S: Storage>(&mut self, storage: &mut S) -> Result<(), StorageError> {
        self.generation += 1;
        let written = storage.write_meta(SLOTS[(self.generation % 2) as usize], &self.encode());
        if written.is_err() {
            // The next try must hit the same slot: the other one holds the only good copy.
            self.generation -= 1;
        }
        written
    }
}

/// Merge each entry into the one before it where `joins` says so.
fn fold(entries: Vec<Carried>, joins: impl Fn(&Carried, &Carried) -> bool) -> Vec<Carried> {
    let mut out: Vec<Carried> = Vec::with_capacity(entries.len());
    for next in entries {
        match out.last_mut() {
            Some(last) if joins(last, &next) => last.absorb(&next),
            _ => out.push(next),
        }
    }
    out
}
