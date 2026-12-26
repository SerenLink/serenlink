//! From a delta to what the engine records: `delta`, `policy` and `signals` joined.
use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value as Json;
use sl_proto::block::{Define, Leap, TimeAnchor};
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::value::Value;

use crate::delta::{self, Update};
use crate::policy::{self, Limiter, Rule};
use crate::signals::{MAX_SIGNALS, Signals};

/// For this long after a start, a value heard more than `OLD_MS` ago is dropped: SignalK then
/// repeats what it last knew.
const START_MS: u64 = 10_000;
const OLD_MS: u64 = 60_000;
/// Text and structures of this many bytes or more are not recorded.
const MAX_JSON: usize = 4_096;
const ANCHOR_EVERY_MS: u64 = 600_000;
/// An anchor is valid when its source gave a position this recently.
const FIX_MS: u64 = 10_000;

/// What the recorder is to be given.
pub trait Out {
    /// `force`: record it even if the signal's last value was the same. So it is for every
    /// position, as the engine has it, and for the first value after a null or another type.
    fn sample(&mut self, class: Class, define: &Define, force: bool, now_ms: u64, value: Value);
    fn anchor(&mut self, anchor: TimeAnchor);
}

/// What was not recorded, and why. Shown in the status when not zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Paths that no rule names and that hold text or structures.
    pub paths_dropped: usize,
    /// Values that are not finite, out of range or too long.
    pub values_refused: u64,
    /// Values of signals beyond the limit of one boot, or whose path is too long.
    pub over_limit: u64,
    /// Paths with more than one source that has no NAME.
    pub contested: usize,
}

/// A null, as it is recorded. SignalK's text "null" has quotes.
const NULL: &[u8] = b"null";

struct Track {
    class: Class,
    limit: Limiter,
}

/// A path and a source. Its signals differ only in the type of their values.
type Place = (String, u64);

pub struct Intake {
    own: String,
    started_ms: u64,
    signals: Signals,
    tracks: HashMap<usize, Track>,
    /// The signal of the last value that came.
    current: HashMap<Place, usize>,
    /// The signal of the last value that was recorded, and whether it was a null.
    recorded: HashMap<Place, (usize, bool)>,
    /// Signals with a value kept back, so that a tick need not look at all.
    pending: BTreeSet<usize>,
    /// When each source last gave a position, by label.
    fixes: HashMap<String, u64>,
    /// When the last valid anchor was given, and the last that was not.
    anchored: Option<u64>,
    anchored_invalid: Option<u64>,
    dropped: HashSet<String>,
    /// Paths dropped since they were last asked for, for the debug log.
    newly_dropped: Vec<String>,
    counts: Counts,
}

impl Intake {
    /// `own` is the own vessel's context.
    pub fn new(own: String, now_ms: u64) -> Self {
        Self {
            own,
            started_ms: now_ms,
            signals: Signals::default(),
            tracks: HashMap::new(),
            current: HashMap::new(),
            recorded: HashMap::new(),
            pending: BTreeSet::new(),
            fixes: HashMap::new(),
            anchored: None,
            anchored_invalid: None,
            dropped: HashSet::new(),
            newly_dropped: Vec::new(),
            counts: Counts::default(),
        }
    }

    pub fn counts(&self) -> Counts {
        Counts {
            paths_dropped: self.dropped.len(),
            contested: self.signals.contested(),
            ..self.counts
        }
    }

    /// The paths that `Counts::contested` counts, in the order of the alphabet.
    pub fn contested_paths(&self) -> Vec<&str> {
        self.signals.contested_paths()
    }

    pub fn take_newly_dropped(&mut self) -> Vec<String> {
        std::mem::take(&mut self.newly_dropped)
    }

    /// A delta has come. `utc_ms` is the computer's clock, used for nothing but the age of a
    /// value just after a start.
    pub fn delta(&mut self, text: &str, now_ms: u64, utc_ms: u64, out: &mut impl Out) {
        let delta = delta::parse(text, &self.own);
        for (path, unit) in &delta.units {
            self.signals.unit(path, unit);
        }
        let starting = now_ms.saturating_sub(self.started_ms) < START_MS;
        for u in delta.updates {
            let old = u.utc_ms.is_some_and(|t| utc_ms.saturating_sub(t) > OLD_MS);
            if !(starting && old) {
                self.update(u, now_ms, out);
            }
        }
    }

    fn update(&mut self, u: Update, now_ms: u64, out: &mut impl Out) {
        let (class, every_ms, scalars_only) = match policy::rule(&u.path) {
            Rule::Drop => return,
            Rule::Time => return self.time(&u, now_ms, out),
            Rule::Record {
                class,
                every_ms,
                scalars_only,
            } => (class, every_ms, scalars_only),
        };
        let value = match self.value(&u, scalars_only) {
            Ok(Some(value)) => value,
            Ok(None) => return,
            Err(Refused) => {
                self.counts.values_refused += 1;
                return;
            }
        };
        // Also of a source that is not followed: it has a fix, which is what its time needs.
        if matches!(value, Value::Position { .. })
            && (self.fixes.len() < MAX_SIGNALS || self.fixes.contains_key(&u.source))
        {
            self.fixes.insert(u.source.clone(), now_ms);
        }
        if u.name == 0 && !self.signals.follows(&u.path, &u.source, now_ms) {
            return;
        }
        let Some(at) = self.signals.signal(&u.path, u.name, value.value_type()) else {
            self.counts.over_limit += 1;
            return;
        };
        let place = (u.path, u.name);
        let before = self.current.insert(place.clone(), at);
        if let Some(before) = before.filter(|b| *b != at)
            && let Some(track) = self.tracks.get_mut(&before)
        {
            track.limit.forget();
            self.pending.remove(&before);
        }
        let track = self.tracks.entry(at).or_insert_with(|| Track {
            class,
            limit: Limiter::new(every_ms),
        });
        // The last word of a source that goes away is not held back by a value just before it. It
        // is said once: a value held back since the last null leaves nothing to say.
        let due = if u.value.is_null() {
            track.limit.pass(&value, now_ms);
            let said = self.recorded.get(&place).is_some_and(|(_, null)| *null);
            (!said).then_some(value)
        } else {
            track.limit.take(value, now_ms)
        };
        if track.limit.is_pending() {
            self.pending.insert(at);
        } else {
            self.pending.remove(&at);
        }
        if let Some(value) = due {
            self.give(at, value, now_ms, out);
        }
    }

    /// Record what was kept back and is now due. Its time is now: it is what still holds.
    pub fn tick(&mut self, now_ms: u64, out: &mut impl Out) {
        let mut due = Vec::new();
        let tracks = &mut self.tracks;
        self.pending.retain(|&at| {
            let Some(track) = tracks.get_mut(&at) else {
                return false;
            };
            due.extend(track.limit.due(now_ms).map(|value| (at, value)));
            track.limit.is_pending()
        });
        for (at, value) in due {
            self.give(at, value, now_ms, out);
        }
    }

    fn give(&mut self, at: usize, value: Value, now_ms: u64, out: &mut impl Out) {
        let define = self.signals.define(at);
        let this = (at, matches!(&value, Value::Blob(b) if b == NULL));
        let place = (define.path.clone(), define.source);
        let before = self.recorded.insert(place, this);
        let force =
            matches!(value, Value::Position { .. }) || before.is_some_and(|before| before != this);
        out.sample(self.tracks[&at].class, define, force, now_ms, value);
    }

    /// The value as it is recorded; `None`: dropped by a rule, or counted as a dropped path.
    fn value(&mut self, u: &Update, scalars_only: bool) -> Result<Option<Value>, Refused> {
        if u.path == "navigation.position" && !u.value.is_null() {
            return position(&u.value);
        }
        Ok(Some(match &u.value {
            Json::Number(n) => Value::F64(n.as_f64().filter(|v| v.is_finite()).ok_or(Refused)?),
            Json::Bool(b) => Value::Bool(*b),
            // A path that no rule names has a null only after a number.
            Json::Null if scalars_only && !self.current.contains_key(&(u.path.clone(), u.name)) => {
                return Ok(None);
            }
            Json::Null => Value::Blob(NULL.to_vec()),
            _ if scalars_only => {
                if self.dropped.len() < MAX_SIGNALS && self.dropped.insert(u.path.clone()) {
                    self.newly_dropped.push(u.path.clone());
                }
                return Ok(None);
            }
            other => {
                let text = other.to_string().into_bytes();
                if text.len() >= MAX_JSON {
                    return Err(Refused);
                }
                Value::Blob(text)
            }
        }))
    }

    /// The boat's own time. It can be the computer's clock, sent back by another plugin, so only a
    /// source that also gives positions counts.
    ///
    /// An anchor that is not valid tells the device no time, so it does not hold back a valid one.
    /// It is only given while there is none: ten minutes hold one of each sort at most.
    fn time(&mut self, u: &Update, now_ms: u64, out: &mut impl Out) {
        let Some(fix_ms) = self.fixes.get(&u.source) else {
            return;
        };
        let valid = now_ms.saturating_sub(*fix_ms) <= FIX_MS;
        let long_ago = |given: Option<u64>| {
            given.is_none_or(|at| now_ms.saturating_sub(at) >= ANCHOR_EVERY_MS)
        };
        let due = long_ago(self.anchored) && (valid || long_ago(self.anchored_invalid));
        let Some(utc_ms) = u.value.as_str().and_then(delta::utc_ms).filter(|_| due) else {
            return;
        };
        if valid {
            self.anchored = Some(now_ms);
        } else {
            self.anchored_invalid = Some(now_ms);
        }
        out.anchor(TimeAnchor {
            mono_ms: now_ms,
            utc_ms,
            source: AnchorSource::Gnss,
            quality: 0,
            valid,
            leap: Leap::None,
        });
    }
}

struct Refused;

/// `None`: exactly 0, which receivers without a fix send.
fn position(v: &Json) -> Result<Option<Value>, Refused> {
    let degrees = |key: &str, most: f64| {
        let d = v.get(key).and_then(Json::as_f64).ok_or(Refused)?;
        (-most..=most).contains(&d).then_some(d).ok_or(Refused)
    };
    let (lat, lon) = (degrees("latitude", 90.0)?, degrees("longitude", 180.0)?);
    if lat == 0.0 || lon == 0.0 {
        return Ok(None);
    }
    let e7 = |d: f64| (d * 1e7).round() as i32;
    Ok(Some(Value::Position {
        lat_e7: e7(lat),
        lon_e7: e7(lon),
    }))
}
