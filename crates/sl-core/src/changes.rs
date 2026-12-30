//! Record on change (spec 4.2): what each signal of a class last recorded, and in which block.
use alloc::collections::BTreeMap;
use core::ops::Range;

use sl_proto::value::Value;

/// The block of a value not yet in the log. No range of sequence numbers holds it.
pub const UNSEALED: u64 = u64::MAX;

#[derive(Clone, Debug)]
struct Last {
    /// `None` when a late sample left it open which value is the newest.
    value: Option<Value>,
    at_ms: u64,
    /// First sequence of the block that holds it.
    block: u64,
}

/// The last recorded value of each signal, by local id. One per class.
#[derive(Clone, Debug, Default)]
pub struct Changes(BTreeMap<u32, Last>);

impl Changes {
    /// Whether a sample has to be recorded: the signal's first since boot or since its last
    /// value was lost, another value or value type, or one `heartbeat_ms` after the last. So is
    /// one from before the last: what the last says does not hold for it.
    pub fn wants(&self, local_id: u32, value: &Value, now_ms: u64, heartbeat_ms: u32) -> bool {
        let Some(last) = self.0.get(&local_id) else {
            return true;
        };
        let same = last.value.as_ref().is_some_and(|held| same(held, value));
        !same || now_ms < last.at_ms || now_ms - last.at_ms >= u64::from(heartbeat_ms)
    }

    /// Note a recorded sample, in the block that starts at `block`, or `UNSEALED`.
    pub fn recorded(&mut self, local_id: u32, value: Value, now_ms: u64, block: u64) {
        let newest = self.0.get(&local_id).map_or(0, |last| last.at_ms);
        let last = Last {
            value: (now_ms >= newest).then_some(value),
            at_ms: now_ms.max(newest),
            block,
        };
        self.0.insert(local_id, last);
    }

    /// A block that records `signals` is in the log, at `first_seq`. Blocks seal in the order
    /// they were filled, so the last to say so holds each signal's last value.
    pub fn sealed(&mut self, signals: impl IntoIterator<Item = u32>, first_seq: u64) {
        for id in signals {
            if let Some(last) = self.0.get_mut(&id) {
                last.block = first_seq;
            }
        }
    }

    /// Forget the signals of a block that will never be in the log, each given with the time of its
    /// newest sample there. One that was recorded again since has its last value in a later block.
    pub fn dropped(&mut self, signals: impl IntoIterator<Item = (u32, u64)>) {
        for (id, newest_ms) in signals {
            if self.0.get(&id).is_some_and(|last| last.at_ms <= newest_ms) {
                self.0.remove(&id);
            }
        }
    }

    /// Forget every value held by a block that starts in `lost`.
    pub fn forget(&mut self, lost: Range<u64>) {
        self.0.retain(|_, last| !lost.contains(&last.block));
    }
}

/// Bit for bit: 0.0 is not -0.0, and a NaN is itself.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::F32(a), Value::F32(b)) => a.to_bits() == b.to_bits(),
        (Value::F64(a), Value::F64(b)) => a.to_bits() == b.to_bits(),
        _ => a == b,
    }
}
