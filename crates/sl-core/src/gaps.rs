//! Merging and bounding the gaps a declaration carries.
//!
//! A gap ends on the clock of its block's boot. A loss is restated by the boot that declares it,
//! but an outage carried over from an earlier boot must keep its end, so each gap travels with
//! the boot its end is on, and a declaration writes one block per such boot.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use sl_proto::record::{Gap, GapReason};

/// Most gaps naming lost records in one declaration; past it each class collapses to one.
pub const MAX_LOSS_GAPS: usize = 8;
/// Most outages (gaps naming no lost record) in one declaration; past it the two oldest become
/// one that spans both.
pub const MAX_OUTAGES: usize = 4;

/// A gap, and the boot whose clock `gap.to_mono_ms` is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dated {
    pub end_boot: u32,
    pub gap: Gap,
}

impl Dated {
    pub fn is_outage(&self) -> bool {
        self.gap.lost_records == 0
    }

    /// Whether this says at least what `other` does: a loss in sequence, an outage in time.
    pub fn covers(&self, other: &Dated) -> bool {
        if self.is_outage() != other.is_outage() {
            return false;
        }
        if self.is_outage() {
            return self.start() <= other.start() && self.end() >= other.end();
        }
        self.gap.lost_class == other.gap.lost_class
            && self.gap.lost_first_seq <= other.gap.lost_first_seq
            && self.lost_end() >= other.lost_end()
    }

    /// One past the last sequence number lost.
    pub(super) fn lost_end(&self) -> u64 {
        (self.gap.lost_first_seq).saturating_add(self.gap.lost_records)
    }

    pub(super) fn start(&self) -> (u32, u64) {
        (self.gap.from_boot, self.gap.from_mono_ms)
    }

    pub(super) fn end(&self) -> (u32, u64) {
        (self.end_boot, self.gap.to_mono_ms)
    }

    /// Widen to cover `other` as well, in time and, for losses, in sequence.
    pub(super) fn absorb(&mut self, other: &Dated) {
        let (start, end) = (self.start().min(other.start()), self.end().max(other.end()));
        if !self.is_outage() {
            let last = self.lost_end().max(other.lost_end());
            self.gap.lost_first_seq = self.gap.lost_first_seq.min(other.gap.lost_first_seq);
            self.gap.lost_records = last - self.gap.lost_first_seq;
        }
        (self.gap.from_boot, self.gap.from_mono_ms) = start;
        (self.end_boot, self.gap.to_mono_ms) = end;
    }
}

/// Merge what touches or overlaps, drop repeats, and hold to the bounds. It may say that more
/// was lost, or that an outage was longer, than is true; never less.
pub fn merge(gaps: impl IntoIterator<Item = Dated>) -> Vec<Dated> {
    let (mut outages, mut losses): (Vec<Dated>, Vec<Dated>) =
        gaps.into_iter().partition(Dated::is_outage);

    losses.sort_by_key(|d| (d.gap.lost_class, d.gap.reason as u8, d.gap.lost_first_seq));
    let mut merged: Vec<Dated> = Vec::new();
    for d in losses {
        match merged.last_mut() {
            Some(last)
                if last.gap.lost_class == d.gap.lost_class
                    && last.gap.reason == d.gap.reason
                    && d.gap.lost_first_seq <= last.lost_end() =>
            {
                last.absorb(&d);
            }
            _ => merged.push(d),
        }
    }
    if merged.len() > MAX_LOSS_GAPS {
        let mut by_class: BTreeMap<u8, Dated> = BTreeMap::new();
        for mut d in merged {
            d.gap.reason = GapReason::BufferEvicted;
            by_class
                .entry(d.gap.lost_class)
                .and_modify(|held| held.absorb(&d))
                .or_insert(d);
        }
        merged = by_class.into_values().collect();
    }

    outages.sort_by_key(|d| (d.start(), d.end()));
    outages.dedup();
    while outages.len() > MAX_OUTAGES {
        let second = outages.remove(1);
        outages[0].absorb(&second);
    }
    merged.extend(outages);
    merged
}

/// The gaps by the boot whose block must carry them: every loss in `this_boot`'s, ending at
/// `now_ms`, and each outage in the block of the boot it ends in. A loss that ends later than
/// `now_ms` on the clock of `this_boot` keeps its end, as the block may be dated before the loss. And
/// no block may hold a gap of its own boot that ends before it starts.
pub fn by_block(gaps: &[Dated], this_boot: u32, now_ms: u64) -> BTreeMap<u32, Vec<Gap>> {
    let mut blocks: BTreeMap<u32, Vec<Gap>> = BTreeMap::new();
    for d in gaps {
        let (boot, mut gap) = (d.end_boot, d.gap);
        let boot = if d.is_outage() { boot } else { this_boot };
        if !d.is_outage() {
            // Only what is on this boot's clock compares with `now_ms`.
            let on_ours = |boot, ms| if boot == this_boot { ms } else { 0 };
            gap.to_mono_ms = now_ms
                .max(on_ours(gap.from_boot, gap.from_mono_ms))
                .max(on_ours(d.end_boot, gap.to_mono_ms));
        }
        blocks.entry(boot).or_default().push(gap);
    }
    blocks
}
