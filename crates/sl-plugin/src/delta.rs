//! SignalK's deltas: which updates of the own vessel one carries, and the units in its metadata.
use serde_json::Value as Json;

#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub path: String,
    /// SignalK's own label of the source, to tell sources apart within a boot. Never recorded.
    pub source: String,
    /// The source's NMEA 2000 NAME, or 0 where the delta does not carry it.
    pub name: u64,
    /// When SignalK says the value was heard, if it says so readably.
    pub utc_ms: Option<u64>,
    pub value: Json,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Delta {
    pub updates: Vec<Update>,
    /// Path and unit, for each path whose metadata names a unit.
    pub units: Vec<(String, String)>,
}

/// What of `text` is about the own vessel, whose context is `own` (`vessels.` and its id). A
/// delta of another vessel, or one that cannot be read, is empty.
pub fn parse(text: &str, own: &str) -> Delta {
    let mut out = Delta::default();
    let Ok(doc) = serde_json::from_str::<Json>(text) else {
        return out;
    };
    let context = doc.get("context").and_then(Json::as_str);
    if context.is_some_and(|c| c != own && c != "vessels.self") {
        return out;
    }
    let list = |v: &Json, key: &str| v.get(key).and_then(Json::as_array).cloned();
    for update in list(&doc, "updates").unwrap_or_default() {
        let source = update.get("source");
        let name = source
            .and_then(|s| s.get("canName"))
            .and_then(Json::as_str)
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        let text_of = |v: Option<&Json>| v.and_then(Json::as_str).unwrap_or("").to_string();
        let label = match update.get("$source").and_then(Json::as_str) {
            Some(s) => s.to_string(),
            None => format!(
                "{}.{}",
                text_of(source.and_then(|s| s.get("label"))),
                text_of(source.and_then(|s| s.get("src")))
            ),
        };
        let heard = update.get("timestamp").and_then(Json::as_str);
        for v in list(&update, "values").unwrap_or_default() {
            let (Some(path), Some(value)) = (v.get("path").and_then(Json::as_str), v.get("value"))
            else {
                continue;
            };
            // An update of the vessel itself (its name, its MMSI) has an empty path.
            if path.is_empty() {
                continue;
            }
            out.updates.push(Update {
                path: path.to_string(),
                source: label.clone(),
                name,
                utc_ms: heard.and_then(utc_ms),
                value: value.clone(),
            });
        }
        for m in list(&update, "meta").unwrap_or_default() {
            let unit = m.get("value").and_then(|v| v.get("units"));
            if let (Some(path), Some(unit)) = (
                m.get("path").and_then(Json::as_str),
                unit.and_then(Json::as_str),
            ) {
                out.units.push((path.to_string(), unit.to_string()));
            }
        }
    }
    out
}

/// Epoch milliseconds of an RFC 3339 time in UTC, the form SignalK writes
/// (`2026-01-31T11:28:22.613Z`, any or no fraction); `None` for anything else.
pub fn utc_ms(text: &str) -> Option<u64> {
    let (date, clock) = text.strip_suffix('Z')?.split_once('T')?;
    let (clock, fraction) = clock.split_once('.').unwrap_or((clock, "0"));
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let field = |s: Option<&str>, n: usize| -> Option<u64> {
        let s = s.filter(|s| s.len() == n && all_digits(s))?;
        s.parse().ok()
    };
    let mut d = date.split('-');
    let (y, m, day) = (
        field(d.next(), 4)?,
        field(d.next(), 2)?,
        field(d.next(), 2)?,
    );
    let mut c = clock.split(':');
    let (h, min, sec) = (
        field(c.next(), 2)?,
        field(c.next(), 2)?,
        field(c.next(), 2)?,
    );
    let leap_year = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days_in_month = match m {
        2 => 28 + u64::from(leap_year),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    let fits = y >= 1970 && (1..=days_in_month).contains(&day) && h <= 23 && min <= 59 && sec <= 60;
    if d.next().is_some() || c.next().is_some() || !fits || !all_digits(fraction) {
        return None;
    }
    let ms = fraction
        .bytes()
        .chain(*b"00")
        .take(3)
        .fold(0, |n, b| n * 10 + u64::from(b - b'0'));
    // Days since 1970-01-01, counting years from March.
    let (yy, mm) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = yy * 365 + yy / 4 - yy / 100 + yy / 400 + (mm * 153 + 2) / 5 + day - 1 - 719_468;
    Some((((days * 24 + h) * 60 + min) * 60 + sec) * 1_000 + ms)
}
