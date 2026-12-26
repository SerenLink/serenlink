//! Which paths are recorded, in which class and how often at most (spec 5.2). What is a change,
//! and when a heartbeat is due, is the engine's to say; this only limits the rate.
use std::collections::VecDeque;

use sl_proto::ids::Class;
use sl_proto::value::Value;

/// What to do with a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Another path has the same information, or nobody can read it.
    Drop,
    /// The time of the boat's receiver: an anchor, not a sample.
    Time,
    Record {
        class: Class,
        /// At most one value in this time; 0: no limit, except on a burst.
        every_ms: u64,
        /// Only numbers and booleans: the path is one that no rule names.
        scalars_only: bool,
    },
}

const fn record(class: Class, every_ms: u64) -> Rule {
    Rule::Record {
        class,
        every_ms,
        scalars_only: false,
    }
}

pub const ALARM: Rule = record(Class::P0, 0);
pub const POSITION: Rule = record(Class::P0, 1_000);
pub const STATE: Rule = record(Class::P0, 5_000);
pub const SENSOR: Rule = record(Class::P1, 2_000);
pub const UNNAMED: Rule = Rule::Record {
    class: Class::P1,
    every_ms: 10_000,
    scalars_only: true,
};

/// The rule for `path`: the first that matches.
pub fn rule(path: &str) -> Rule {
    let parts: Vec<&str> = path.split('.').collect();
    let root = parts[0];
    let last = parts[parts.len() - 1];
    // `charge` and `stateOfCharge`, but not `recharge`: the word itself, or it as the last word.
    let ends = |word: &str| {
        last == word
            || last
                .strip_suffix(&word[1..])
                .is_some_and(|rest| rest.ends_with(word[..1].to_ascii_uppercase().as_str()))
    };
    if root == "notifications" {
        return ALARM;
    }
    if path == "navigation.position" {
        return POSITION;
    }
    if path == "navigation.datetime" {
        return Rule::Time;
    }
    // Totals and counters another path repeats, satellite lists, raw diagnostics.
    let raw = root == "propulsion"
        && parts.iter().skip(2).any(|p| {
            ["diagnostic", "status", "raw", "error", "fault"]
                .iter()
                .any(|w| p.to_ascii_lowercase().contains(w))
        });
    if raw
        || path == "navigation.gnss.satellitesInView"
        || last == "consumedCharge"
        || last.starts_with("totalPanel")
        || ends("modeNumber")
    {
        return Rule::Drop;
    }
    // Where the boat is going, but not how far it still is, which never rests.
    let route = root == "navigation"
        && parts
            .iter()
            .any(|p| matches!(*p, "activeRoute" | "nextPoint" | "previousPoint"))
        && !["distance", "bearing", "velocity", "time"]
            .iter()
            .any(|w| last.starts_with(w));
    // Modes, names, states, gear, charge, yields, route and next point, steering.
    let state = matches!(
        last,
        "name"
            | "state"
            | "gear"
            | "tiltTrim"
            | "runTime"
            | "dischargedEnergy"
            | "stateOfCharge"
            | "lifetimeDischarge"
            | "systemYield"
            | "yieldToday"
            | "yieldYesterday"
    ) || ends("mode")
        || route
        || root == "steering"
        || root == "navigation"
            && (parts
                .get(1)
                .is_some_and(|p| p.starts_with("gnss") || p.starts_with("currentRoute"))
                || matches!(path, "navigation.magneticVariation" | "navigation.trip.log"));
    if state {
        return STATE;
    }
    if matches!(root, "environment" | "navigation" | "propulsion" | "tanks")
        || ["current", "power", "voltage", "temperature"]
            .iter()
            .any(|w| ends(w))
    {
        return SENSOR;
    }
    UNNAMED
}

/// A path without a limit falls back to one value in `BURST_EVERY_MS` while its last
/// `BURST_CHANGES` changes are within `BURST_MS`.
const BURST_CHANGES: usize = 20;
const BURST_MS: u64 = 10_000;
const BURST_EVERY_MS: u64 = 1_000;

/// The rate limit of one signal. The last value is never lost: one that comes too early is kept,
/// and is due when the time is up, unless a newer one took its place.
#[derive(Clone, Debug)]
pub struct Limiter {
    every_ms: u64,
    recorded_ms: Option<u64>,
    pending: Option<Value>,
    last: Option<Value>,
    changes: VecDeque<u64>,
}

impl Limiter {
    pub fn new(every_ms: u64) -> Self {
        Self {
            every_ms,
            recorded_ms: None,
            pending: None,
            last: None,
            changes: VecDeque::new(),
        }
    }

    fn every(&self, now_ms: u64) -> u64 {
        let burst = self.changes.len() == BURST_CHANGES
            && self
                .changes
                .front()
                .is_some_and(|t| now_ms.saturating_sub(*t) < BURST_MS);
        match self.every_ms {
            0 if burst => BURST_EVERY_MS,
            every => every,
        }
    }

    /// A value has come: it, if it is to be recorded now.
    pub fn take(&mut self, value: Value, now_ms: u64) -> Option<Value> {
        if self.every_ms == 0 && self.last.as_ref() != Some(&value) {
            if self.changes.len() == BURST_CHANGES {
                self.changes.pop_front();
            }
            self.changes.push_back(now_ms);
            self.last = Some(value.clone());
        }
        self.pending = Some(value);
        self.due(now_ms)
    }

    /// The value kept back, once its time has come.
    pub fn due(&mut self, now_ms: u64) -> Option<Value> {
        let wait = self
            .recorded_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < self.every(now_ms));
        if wait {
            return None;
        }
        let value = self.pending.take()?;
        self.recorded_ms = Some(now_ms);
        Some(value)
    }

    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Something else was recorded in this signal's place: what it kept back is out of date.
    pub fn forget(&mut self) {
        self.pending = None;
    }
}
