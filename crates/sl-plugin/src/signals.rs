//! The signals of one boot: local ids, definitions, and the source in force on a path.
use std::collections::HashMap;

use sl_proto::block::{DEFAULT_HEARTBEAT_MS, Define};
use sl_proto::record::Kind;
use sl_proto::value::ValueType;

/// Most signals of one boot.
pub const MAX_SIGNALS: usize = 2_000;
/// How long the source followed on a path is silent before another takes over.
pub const SILENT_MS: u64 = 60_000;
/// Longest path and unit, in bytes, that is recorded; SignalK's own are far shorter.
const MAX_TEXT: usize = 256;

/// How the values of `path` are to be averaged: 359 and 1 degrees make 0, not 180 (spec 5.4). By
/// the names that SignalK's schema gives in radians. Its widths (`deadZone`) and rates
/// (`rateOfTurn`) are linear, and so is all that is not a number.
fn kind(path: &str, value_type: ValueType) -> Kind {
    if value_type != ValueType::F64 {
        return Kind::Linear;
    }
    match path.rsplit('.').next().unwrap_or(path) {
        // A propeller's is a length.
        "pitch" if path.starts_with("propulsion.") => Kind::Linear,
        // Directions.
        "headingTrue"
        | "headingMagnetic"
        | "headingCompass"
        | "courseOverGroundTrue"
        | "courseOverGroundMagnetic"
        | "bearingTrackTrue"
        | "bearingTrackMagnetic"
        | "bearingTrue"
        | "bearingMagnetic"
        | "directionTrue"
        | "directionMagnetic"
        | "setTrue"
        | "setMagnetic"
        | "tackTrue"
        | "tackMagnetic" => Kind::WrappingAngle,
        // To either side of a zero.
        "angleApparent" | "angleTrueGround" | "angleTrueWater" | "windAngleApparent"
        | "windAngleTrue" | "rudderAngle" | "rudderAngleTarget" | "leewayAngle" | "leeway"
        | "thrustAngle" | "magneticVariation" | "magneticDeviation" | "targetAngle"
        | "beatAngle" | "gybeAngle" | "roll" | "pitch" => Kind::SignedAngle,
        _ => Kind::Linear,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    path: String,
    source: u64,
    value_type: ValueType,
}

#[derive(Debug)]
struct Followed {
    label: String,
    heard_ms: u64,
    /// Another source without a NAME has been heard on this path.
    contested: bool,
}

#[derive(Debug, Default)]
pub struct Signals {
    ids: HashMap<Key, usize>,
    defines: Vec<Define>,
    units: HashMap<String, String>,
    unnamed: HashMap<String, Followed>,
}

impl Signals {
    pub fn unit(&mut self, path: &str, unit: &str) {
        let known = self.units.len() < MAX_SIGNALS || self.units.contains_key(path);
        if known && path.len() <= MAX_TEXT && unit.len() <= MAX_TEXT {
            self.units.insert(path.into(), unit.into());
        }
    }

    /// Whether a value of `path` from the source labelled `label`, which has no NAME, counts.
    /// Two such sources would be one signal, whose line jumps between them.
    pub fn follows(&mut self, path: &str, label: &str, now_ms: u64) -> bool {
        let Some(followed) = self.unnamed.get_mut(path) else {
            if self.unnamed.len() < MAX_SIGNALS {
                let followed = Followed {
                    label: label.into(),
                    heard_ms: now_ms,
                    contested: false,
                };
                self.unnamed.insert(path.into(), followed);
            }
            return true;
        };
        if followed.label != label {
            followed.contested = true;
            if now_ms.saturating_sub(followed.heard_ms) < SILENT_MS {
                return false;
            }
            followed.label = label.into();
        }
        followed.heard_ms = now_ms;
        true
    }

    /// Paths on which more than one source without a NAME was heard.
    pub fn contested(&self) -> usize {
        self.unnamed.values().filter(|f| f.contested).count()
    }

    /// Those paths, in the order of the alphabet.
    pub fn contested_paths(&self) -> Vec<&str> {
        let contested = self.unnamed.iter().filter(|(_, f)| f.contested);
        let mut paths: Vec<&str> = contested.map(|(path, _)| path.as_str()).collect();
        paths.sort_unstable();
        paths
    }

    /// The signal's place in `define`; `None` when this boot has no room for another. A local id
    /// never passes to another signal, and metadata that comes later gives the signal its unit.
    pub fn signal(&mut self, path: &str, source: u64, value_type: ValueType) -> Option<usize> {
        let key = Key {
            path: path.into(),
            source,
            value_type,
        };
        let unit = self.units.get(path);
        if let Some(&at) = self.ids.get(&key) {
            if let Some(unit) = unit
                && self.defines[at].unit != *unit
            {
                self.defines[at].unit = unit.clone();
            }
            return Some(at);
        }
        if self.defines.len() >= MAX_SIGNALS || path.len() > MAX_TEXT {
            return None;
        }
        let at = self.defines.len();
        self.defines.push(Define {
            local_id: at as u32 + 1,
            stable_key: 0,
            path: path.into(),
            source,
            value_type,
            unit: unit.cloned().unwrap_or_default(),
            kind: kind(path, value_type),
            scale: None,
            heartbeat_ms: DEFAULT_HEARTBEAT_MS,
        });
        self.ids.insert(key, at);
        Some(at)
    }

    pub fn define(&self, at: usize) -> &Define {
        &self.defines[at]
    }
}
