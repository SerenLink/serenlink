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
    // `mode` and `chargingMode`, but not `commode`: the word itself, or it as the last word.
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
        && parts.iter().skip(2).any(|part| {
            ["diagnostic", "status", "raw", "error", "fault"]
                .iter()
                .any(|word| has_word(part, word))
        });
    if raw
        || path == "navigation.gnss.satellitesInView"
        || last == "consumedCharge"
        || last.starts_with("totalPanel")
        || ends("modeNumber")
    {
        return Rule::Drop;
    }
    // Where the boat is going, but not how far it still is or when it is there, which never rest.
    let route = root == "navigation"
        && parts
            .iter()
            .any(|p| matches!(*p, "activeRoute" | "nextPoint" | "previousPoint"))
        && !["distance", "bearing", "velocity", "time", "estimatedTime"]
            .iter()
            .any(|w| last.starts_with(w));
    // The name of a piece of equipment. Elsewhere it can be a person's, as `skipperName` is.
    let name = last == "name"
        && matches!(
            root,
            "electrical" | "propulsion" | "sails" | "sensors" | "tanks"
        );
    // Modes, names, states, gear, charge, yields, route and next point, steering.
    let state = matches!(
        last,
        "gear"
            | "dischargedEnergy"
            | "stateOfCharge"
            | "lifetimeDischarge"
            | "systemYield"
            | "yieldToday"
            | "yieldYesterday"
    ) || ends("mode")
        || ends("state")
        || name
        || route
        || root == "steering";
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

/// Whether a word of the camel case `part` begins with `word`: `raw` is in `rawTemperature` and
/// in `engineRaw`, but not in `currentDraw`.
fn has_word(part: &str, word: &str) -> bool {
    let lower = part.to_ascii_lowercase();
    let bytes = part.as_bytes();
    lower.match_indices(word).any(|(at, _)| {
        at == 0 || bytes[at].is_ascii_uppercase() || !bytes[at - 1].is_ascii_alphabetic()
    })
}

/// A path without a limit falls back to one value in `BURST_EVERY_MS` while more than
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
    /// Of a path without a limit: the last value that came, and when the last changes did, one
    /// more than `BURST_CHANGES` at most.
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
        let burst = self.changes.len() > BURST_CHANGES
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
        self.note(&value, now_ms);
        self.pending = Some(value);
        self.due(now_ms)
    }

    /// A value has come that is not to wait. What was kept back is out of date.
    pub fn pass(&mut self, value: &Value, now_ms: u64) {
        self.note(value, now_ms);
        self.pending = None;
    }

    /// Count a change, on a path without a limit.
    fn note(&mut self, value: &Value, now_ms: u64) {
        if self.every_ms == 0 && self.last.as_ref() != Some(value) {
            self.changes.push_back(now_ms);
            if self.changes.len() > BURST_CHANGES + 1 {
                self.changes.pop_front();
            }
            self.last = Some(value.clone());
        }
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
