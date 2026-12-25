//! The limits on what a peer can cost that need protocol state: the
//! quarantine quota, repeated damage to one frame, and epoch fights. Reconnect rates and
//! decode cost belong to the shell, which also enforces the waits computed here.
use std::collections::VecDeque;

use sl_proto::ids::Class;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How many bytes of quarantined frames are kept at once, per device and class. Held by
    /// credit: a class with less than one whole frame of it left is granted none (spec 5.3).
    pub quarantine_quota: u64,
    /// More fresh epochs than this within `epoch_window_ms` moves an active device to
    /// `Hold`. `None`: no limit.
    pub epoch_fights: Option<u32>,
    pub epoch_window_ms: u64,
    /// The damaged arrival of the same `(class, first_seq)` that raises `RepeatedDamage`, and
    /// from which each further one makes the device wait. `None`: not counted.
    pub damage_alert_after: Option<u32>,
    /// The first wait; each further damaged arrival doubles it.
    pub damage_backoff_ms: u64,
    pub damage_backoff_max_ms: u64,
    /// Damaged frames remembered per device. The oldest is forgotten first: a damaged
    /// frame names a sequence that cannot be believed, so the set must stay bounded.
    pub damage_keys: usize,
    /// Committed ends queued for a backup mark, per device and class. At the limit a commit
    /// joins the newest entry, so memory stays bounded while no backup position arrives. That
    /// entry's mark may then move later than it could have, never earlier. A mark still owed is
    /// never dropped, so 0 acts as 1. `None`: one entry per commit.
    pub unbacked_max: Option<usize>,
}

impl Limits {
    pub fn production() -> Self {
        Self {
            quarantine_quota: 8 << 20,
            epoch_fights: Some(10),
            epoch_window_ms: 3_600_000,
            damage_alert_after: Some(3),
            damage_backoff_ms: 60_000,
            damage_backoff_max_ms: 3_600_000,
            damage_keys: 64,
            unbacked_max: Some(1_024),
        }
    }

    /// The limits the reference server does not have, off.
    pub fn reference() -> Self {
        Self {
            epoch_fights: None,
            damage_alert_after: None,
            unbacked_max: None,
            ..Self::production()
        }
    }
}

/// What one more damaged arrival of a frame costs its device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DamageVerdict {
    /// Raise `RepeatedDamage`: this arrival reached the threshold.
    pub alert: bool,
    /// Ask the shell to keep the device out this long before its next session.
    pub wait_ms: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct DamageLedger {
    counts: VecDeque<((Class, u64), u32)>,
}

impl DamageLedger {
    /// Nothing damaged is remembered: forgetting the ledger loses nothing.
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn record(&mut self, limits: &Limits, class: Class, first_seq: u64) -> DamageVerdict {
        let Some(after) = limits.damage_alert_after else {
            return DamageVerdict::default();
        };
        let key = (class, first_seq);
        let n = match self.counts.iter_mut().find(|(k, _)| *k == key) {
            Some((_, n)) => {
                *n += 1;
                *n
            }
            None => {
                if self.counts.len() >= limits.damage_keys {
                    self.counts.pop_front();
                }
                self.counts.push_back((key, 1));
                1
            }
        };
        if n < after {
            return DamageVerdict::default();
        }
        let doublings = (n - after).min(32);
        let wait_ms = limits
            .damage_backoff_ms
            .saturating_mul(1 << doublings)
            .min(limits.damage_backoff_max_ms);
        DamageVerdict {
            alert: n == after,
            wait_ms: Some(wait_ms),
        }
    }

    /// The frame arrived intact and was taken: forget its damage.
    pub fn clear(&mut self, class: Class, first_seq: u64) {
        self.counts.retain(|(k, _)| *k != (class, first_seq));
    }
}

#[derive(Clone, Debug, Default)]
pub struct EpochLedger {
    issued_ms: VecDeque<u64>,
}

impl EpochLedger {
    /// The ledger of a device just loaded, from the issue times the store returned.
    pub fn from_issued(mut issued_ms: Vec<u64>) -> Self {
        issued_ms.sort_unstable();
        Self {
            issued_ms: issued_ms.into(),
        }
    }

    /// Note a fresh epoch issued at `now_ms`. True when that makes more than the limit within
    /// the window: two copies of the device are taking the epoch from each other.
    pub fn issue(&mut self, limits: &Limits, now_ms: u64) -> bool {
        let Some(limit) = limits.epoch_fights else {
            return false;
        };
        self.issued_ms.push_back(now_ms);
        let floor = now_ms.saturating_sub(limits.epoch_window_ms);
        while self.issued_ms.front().is_some_and(|t| *t < floor) {
            self.issued_ms.pop_front();
        }
        self.issued_ms.len() > limit as usize
    }
}
