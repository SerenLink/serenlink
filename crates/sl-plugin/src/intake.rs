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
    /// `force`: record it even if the signal's last value was the same.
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
    /// Values of signals beyond the limit of one boot.
    pub over_limit: u64,
    /// Paths with more than one source that has no NAME.
    pub contested: usize,
}

struct Track {
    class: Class,
    limit: Limiter,
    /// This path and source last recorded something of another type (a null, say): the engine
    /// must take the next value even if it equals the last of this signal.
    force: bool,
}

pub struct Intake {
    own: String,
    started_ms: u64,
    signals: Signals,
    tracks: HashMap<usize, Track>,
    /// The signal last recorded for a path and source.
    current: HashMap<(String, u64), usize>,
    /// Paths and sources whose last word is null.
    null: HashSet<(String, u64)>,
    /// Signals with a value kept back, so that a tick need not look at all.
    pending: BTreeSet<usize>,
    /// When each source last gave a position, by label.
    fixes: HashMap<String, u64>,
    /// When the last anchor was given, and whether it was valid.
    anchored: Option<(u64, bool)>,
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
            null: HashSet::new(),
            pending: BTreeSet::new(),
            fixes: HashMap::new(),
            anchored: None,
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
        let position = matches!(value, Value::Position { .. });
        // Also of a source that is not followed: it has a fix, which is what its time needs.
        if position && (self.fixes.len() < MAX_SIGNALS || self.fixes.contains_key(&u.source)) {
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
        let is_null = u.value.is_null();
        let was_null = self.null.contains(&place);
        if is_null && was_null {
            return;
        }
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
            force: false,
        });
        track.force |= is_null != was_null || before.is_some_and(|b| b != at);
        // The last word of a source that goes away is not held back by a value just before it.
        let due = if is_null {
            self.null.insert(place);
            track.limit.forget();
            Some(value)
        } else {
            self.null.remove(&place);
            track.limit.take(value, now_ms)
        };
        match due {
            Some(value) => {
                let force = std::mem::take(&mut track.force) || position;
                self.pending.remove(&at);
                out.sample(class, self.signals.define(at), force, now_ms, value);
            }
            None => {
                self.pending.insert(at);
            }
        }
    }

    /// Record what was kept back and is now due. Its time is now: it is what still holds.
    pub fn tick(&mut self, now_ms: u64, out: &mut impl Out) {
        let (signals, tracks) = (&self.signals, &mut self.tracks);
        self.pending.retain(|&at| {
            let Some(track) = tracks.get_mut(&at) else {
                return false;
            };
            if let Some(value) = track.limit.due(now_ms) {
                let force =
                    std::mem::take(&mut track.force) || matches!(value, Value::Position { .. });
                out.sample(track.class, signals.define(at), force, now_ms, value);
            }
            track.limit.is_pending()
        });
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
            Json::Null => Value::Blob(b"null".to_vec()),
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
    fn time(&mut self, u: &Update, now_ms: u64, out: &mut impl Out) {
        let Some(fix_ms) = self.fixes.get(&u.source) else {
            return;
        };
        let valid = now_ms.saturating_sub(*fix_ms) <= FIX_MS;
        // One without a fix does not keep the first one with a fix waiting.
        let due = self.anchored.is_none_or(|(at, was_valid)| {
            valid && !was_valid || now_ms.saturating_sub(at) >= ANCHOR_EVERY_MS
        });
        let Some(utc_ms) = u.value.as_str().and_then(delta::utc_ms).filter(|_| due) else {
            return;
        };
        self.anchored = Some((now_ms, valid));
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
