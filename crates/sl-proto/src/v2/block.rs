//! Block codec v2 (spec 3.1, ADR 0007). A block is sealed every 5 s per class. Integer
//! sequences (times as offsets from the block's base, integers, positions, scaled floats) are
//! written as a series: the first value as a zigzag varint, then the deltas, zigzagged and bit
//! packed. A float column given a decimal `scale` is written as integers in units of
//! 10^scale, or, if any value is not finite or does not fit, raw (XOR with the previous
//! value, as v1). Each column says for itself how it is written; its signal's define holds the
//! signal's scale, and the decoder does not compare the two. Spec 3.1 states the whole byte
//! layout, which this file must match field for field. Varints must be in their shortest form,
//! so a block has exactly one encoding. For the same reason columns are written in order of
//! local id, each signal's in the order given (that order carries meaning), and a column is
//! never written with the value type and scale of its signal's previous column: the encoder
//! sorts the columns and merges such a column into that one, and the decoder refuses a column
//! whose local id is lower than the previous column's, or written like it with the same local
//! id. A column's samples are in time order, those of one time in the order given: the encoder
//! sorts them, after merging, and the decoder refuses a column out of order. A blob holds at
//! most [`MAX_BLOB`] bytes.
//! A block may not contradict itself: a local id has at most one define in it, a column has its
//! define's value type, when the block holds that define (one in an earlier block is out of a
//! block decoder's reach), a gap's lost class is a class id, and a gap from the block's own
//! boot does not end before it starts (two boots' clocks are not comparable).
//! Defines carry `scale` (only on a float signal, within [`MAX_SCALE`]) and `heartbeat_ms`
//! (spec 3.2); anchors carry validity and leap flags. Section 5 holds logbook entries (ADR
//! 0015): service, crew, laid-up periods, incidents and notes, signed and receipted like
//! instrument data.
//!
//! The encoder refuses whatever the decoder would refuse, with the error the decoder gives
//! first for it, before writing anything (`Block::encode`): a define's scale, a block that
//! contradicts itself as above, entry text and attachments over their caps, a blob over its
//! cap, more records than a `u32` counts. It also refuses a sample whose value is not its
//! column's type (spec 3.1: a column holds one value type), which no bytes can hold, as
//! `BadTag` of the column's value type. Any other block is written so it decodes: a column
//! scale it cannot write is written raw, columns are written stably sorted by local id, a
//! column written like its signal's previous column is merged into it, and each column's
//! samples are then stably sorted by time.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::bitpack::{pack, unpack, unzigzag, zigzag};
use crate::error::DecodeError;
use crate::ids::Class;
use crate::record::{AnchorSource, Gap, GapReason, Kind};
use crate::value::{Value, ValueType};
use crate::varint::{get_u64, put_u64};

pub const BLOCK_VERSION: u8 = 2;
pub const MAX_BLOCK_BYTES: usize = crate::block::MAX_BLOCK_BYTES;
pub const DEFAULT_HEARTBEAT_MS: u32 = 60_000;
/// 10^18 is the largest power of ten an i64 holds.
pub const MAX_SCALE: i8 = 18;
pub const MAX_ENTRY_TEXT: usize = 1024;
pub const MAX_ATTACHMENTS: usize = 8;
/// The longest blob value, in bytes: 16 KiB, the size of an artifact chunk (`MAX_CHUNK`).
pub const MAX_BLOB: usize = 16 * 1024;
/// Scaled integers stay within this, where an f64 is still exact.
const MAX_SCALED: f64 = 9.0e15;
const NO_SCALE: u8 = 0x80;

#[derive(Clone, Debug, PartialEq)]
pub struct Define {
    pub local_id: u32,
    pub stable_key: u64,
    pub path: String,
    pub source: u64,
    pub value_type: ValueType,
    pub unit: String,
    pub kind: Kind,
    pub scale: Option<i8>,
    pub heartbeat_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Leap {
    None = 0,
    Insert = 1,
    Delete = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeAnchor {
    pub mono_ms: u64,
    pub utc_ms: u64,
    pub source: AnchorSource,
    pub quality: u8,
    pub valid: bool,
    pub leap: Leap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    Note = 1,
    Service = 2,
    Crew = 3,
    LaidUpStart = 4,
    LaidUpEnd = 5,
    Incident = 6,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Option<EntryKind> {
        Some(match v {
            1 => EntryKind::Note,
            2 => EntryKind::Service,
            3 => EntryKind::Crew,
            4 => EntryKind::LaidUpStart,
            5 => EntryKind::LaidUpEnd,
            6 => EntryKind::Incident,
            _ => return None,
        })
    }
}

/// A logbook entry made on board. `utc_ms` is the time the user gave (an entry may describe
/// an earlier event); `mono_ms` is when it was entered. Attachments are SHA-256 hashes of
/// files kept elsewhere (invoices, photos).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub mono_ms: u64,
    pub utc_ms: u64,
    pub kind: EntryKind,
    pub text: String,
    pub attachments: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Column {
    pub local_id: u32,
    pub value_type: ValueType,
    /// How the column is written, not the signal's resolution, which its define holds. A
    /// column asked to be scaled is written raw when a value is not finite or does not fit;
    /// it then decodes with `scale: None`, its values exact. A column written with the value
    /// type and scale of its signal's previous column (the last before it with its local id,
    /// adjacent or not) is merged into that column by `encode`, which writes the columns
    /// stably sorted by local id.
    pub scale: Option<i8>,
    /// (monotonic ms, value). `encode` writes them stably sorted by time.
    pub samples: Vec<(u64, Value)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Block {
    pub boot_id: u32,
    pub table_version: u32,
    pub base_mono_ms: u64,
    pub defines: Vec<Define>,
    pub anchors: Vec<TimeAnchor>,
    pub gaps: Vec<Gap>,
    pub entries: Vec<Entry>,
    pub columns: Vec<Column>,
}

fn pow10(exp: u8) -> f64 {
    let mut p = 1.0f64;
    for _ in 0..exp {
        p *= 10.0;
    }
    p
}

/// Round half away from zero, without `std`. `x` is within `MAX_SCALED`, where every integer
/// is an f64, so the truncation and the fraction are exact (`x + 0.5` is not: it rounds
/// 0.49999999999999994 up and odd integers above 2^52 to even).
fn round(x: f64) -> i64 {
    let t = x as i64;
    let f = x - t as f64;
    if f >= 0.5 {
        t + 1
    } else if f <= -0.5 {
        t - 1
    } else {
        t
    }
}

fn to_units(x: f64, scale: i8) -> Option<i64> {
    let p = pow10(scale.unsigned_abs());
    let q = if scale <= 0 { x * p } else { x / p };
    if !q.is_finite() || !(-MAX_SCALED..=MAX_SCALED).contains(&q) {
        return None;
    }
    Some(round(q))
}

fn from_units(q: i64, scale: i8) -> f64 {
    let p = pow10(scale.unsigned_abs());
    if scale <= 0 {
        q as f64 / p
    } else {
        q as f64 * p
    }
}

/// The value `q` units decode to, if they re-encode as `q`: a value type that cannot hold
/// `q` exactly (an f32 above 2^24 units) or units beyond `MAX_SCALED` would give a second
/// encoding, so the encoder writes such a column raw and the decoder refuses them.
fn from_units_exact(q: i64, scale: i8, value_type: ValueType) -> Option<Value> {
    let x = from_units(q, scale);
    let (value, back) = match value_type {
        ValueType::F32 => {
            let x = x as f32;
            (Value::F32(x), to_units(f64::from(x), scale))
        }
        _ => (Value::F64(x), to_units(x, scale)),
    };
    (back == Some(q)).then_some(value)
}

/// Whether a define or a column of `value_type` may carry `scale`: a float, within
/// `MAX_SCALE`. The decoder refuses any other scale as `BadTag` of its byte.
fn scale_fits(scale: i8, value_type: ValueType) -> bool {
    (-MAX_SCALE..=MAX_SCALE).contains(&scale)
        && matches!(value_type, ValueType::F32 | ValueType::F64)
}

/// The value type each define of a block gives its signal, by local id.
type Defined = BTreeMap<u32, ValueType>;

/// Refuse a second define of one local id, identical or not.
fn check_define(defined: &Defined, local_id: u32) -> Result<(), DecodeError> {
    if defined.contains_key(&local_id) {
        return Err(DecodeError::Inconsistent);
    }
    Ok(())
}

/// Refuse a column whose value type is not its signal's define's, if the block holds it.
fn check_column(defined: &Defined, local_id: u32, t: ValueType) -> Result<(), DecodeError> {
    if defined.get(&local_id).is_some_and(|d| *d != t) {
        return Err(DecodeError::Inconsistent);
    }
    Ok(())
}

fn check_lost_class(class: u8) -> Result<(), DecodeError> {
    Class::from_u8(class)
        .map(|_| ())
        .ok_or(DecodeError::BadTag(class))
}

/// Refuse a gap that ends before it starts, in a block of boot `boot_id`. Its start is on the
/// clock of `from_boot` and its end on the block's, so they compare only within one boot.
fn check_gap_range(boot_id: u32, from_boot: u32, from: u64, to: u64) -> Result<(), DecodeError> {
    if from_boot == boot_id && from > to {
        return Err(DecodeError::Inconsistent);
    }
    Ok(())
}

/// Take `n` records from what a block may still hold, as the decoder does for each count it
/// reads.
fn take_records(left: &mut u64, n: u64) -> Result<usize, DecodeError> {
    if n > *left {
        return Err(DecodeError::TooManyRecords);
    }
    *left -= n;
    Ok(n as usize)
}

/// The column as scaled integers, if it declares a scale and every value is of its type and
/// fits. A value of another type, which `Block::check` refuses, is never read as units.
fn scaled(c: &Column) -> Option<(i8, Vec<i64>)> {
    let scale = c.scale.filter(|s| scale_fits(*s, c.value_type))?;
    let units = c
        .samples
        .iter()
        .map(|(_, v)| match (c.value_type, v) {
            (ValueType::F64, Value::F64(x)) => to_units(*x, scale),
            (ValueType::F32, Value::F32(x)) => to_units(f64::from(*x), scale),
            _ => None,
        })
        .map(|q| q.filter(|q| from_units_exact(*q, scale, c.value_type).is_some()))
        .collect::<Option<Vec<_>>>()?;
    Some((scale, units))
}

/// A series of integers: the first as a zigzag varint, then the deltas between neighbours,
/// zigzagged and bit packed. Writing the first value apart keeps a large starting value (a
/// latitude, an engine-hours counter) from widening every delta of the column.
fn put_series(out: &mut Vec<u8>, values: &[i64]) {
    let Some((first, rest)) = values.split_first() else {
        return;
    };
    put_u64(out, zigzag(*first));
    let mut prev = *first;
    let deltas: Vec<u64> = rest
        .iter()
        .map(|x| {
            let d = zigzag(x.wrapping_sub(prev));
            prev = *x;
            d
        })
        .collect();
    pack(out, &deltas);
}

fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// The boot a block belongs to, read from its first two fields (version, boot id) exactly as
/// `Block::decode_bounded` reads them, without decoding the rest: a frame's sealer checks a
/// block's boot against its header with this, so it cannot drift from the decoder.
pub(crate) fn boot_id(buf: &[u8]) -> Result<u32, DecodeError> {
    Reader {
        buf,
        pos: 0,
        records_left: 0,
    }
    .boot()
}

/// A LEB128 varint in its shortest form only, so one block or frame has one encoding; any other
/// is `NonCanonical`. One of more than 64 bits, or running past its tenth byte, is `Overflow`.
pub(crate) fn get_varint(buf: &[u8], pos: &mut usize) -> Result<u64, DecodeError> {
    let start = *pos;
    let v = get_u64(buf, pos)?;
    if *pos - start != varint_len(v) {
        return Err(DecodeError::NonCanonical);
    }
    Ok(v)
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u64(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

impl Block {
    pub fn new(boot_id: u32, table_version: u32, base_mono_ms: u64) -> Self {
        Self {
            boot_id,
            table_version,
            base_mono_ms,
            ..Self::default()
        }
    }

    /// Defines, anchors, gaps, entries and samples. `encode` refuses a block of more than
    /// `u32::MAX`, so the count saturates there rather than wrap.
    pub fn record_count(&self) -> u32 {
        let samples = self.columns.iter().map(|c| c.samples.len() as u64);
        let total = [
            self.defines.len(),
            self.anchors.len(),
            self.gaps.len(),
            self.entries.len(),
        ]
        .map(|n| n as u64)
        .into_iter()
        .chain(samples)
        .fold(0u64, u64::saturating_add);
        u32::try_from(total).unwrap_or(u32::MAX)
    }

    /// Append to the last column of this signal if it has the same type and scale, else
    /// start a new one. A column still written like its signal's previous one (both written
    /// raw) is merged into it by `encode`. The column's type is the value's, so a column built
    /// here only holds values of its type.
    pub fn push_sample(&mut self, local_id: u32, scale: Option<i8>, mono_ms: u64, value: Value) {
        let value_type = value.value_type();
        match self.columns.iter().rposition(|c| c.local_id == local_id) {
            Some(i)
                if self.columns[i].value_type == value_type && self.columns[i].scale == scale =>
            {
                self.columns[i].samples.push((mono_ms, value));
            }
            _ => self.columns.push(Column {
                local_id,
                value_type,
                scale,
                samples: vec![(mono_ms, value)],
            }),
        }
    }

    /// Append the block to `out`. What `decode_bounded` would refuse is refused with the error
    /// it would give first, and `out` is left as it was: a define's scale beyond [`MAX_SCALE`]
    /// (`-128` included, the byte for no scale) or on a signal that is not a float (`BadTag`
    /// of the scale byte), a gap's lost class over 2 (`BadTag`), two defines of one local id,
    /// a column of another value type than its signal's define in this block or a gap from the
    /// block's boot that ends before it starts (`Inconsistent`), entry text over
    /// [`MAX_ENTRY_TEXT`] bytes, more than [`MAX_ATTACHMENTS`] attachments or a blob over
    /// [`MAX_BLOB`] (`BadLength`), more than `u32::MAX` records (`TooManyRecords`). So is a
    /// sample whose value is not its column's type, which `push_sample` never builds but a
    /// column built by hand can (`BadTag` of the column's value type, in the decoder's order:
    /// at the samples of the column it is written in, in the order they are written). Columns
    /// are written stably sorted by local id, so a block decodes with its signals in that
    /// order, each signal's columns in the order given. A column written with the value type
    /// and scale of its signal's previous column, adjacent or not (built by hand, or kept
    /// apart by `push_sample` but both written raw), is written as part of that column. Each
    /// column's samples, once merged, are written stably sorted by time, so one late sample
    /// never makes a block impossible to write.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let runs = runs(&self.columns);
        self.check(&runs, u64::from(u32::MAX))?;

        out.push(BLOCK_VERSION);
        put_u64(out, u64::from(self.boot_id));
        put_u64(out, u64::from(self.table_version));
        put_u64(out, self.base_mono_ms);

        put_u64(out, self.defines.len() as u64);
        for d in &self.defines {
            put_u64(out, u64::from(d.local_id));
            put_u64(out, d.stable_key);
            put_str(out, &d.path);
            put_u64(out, d.source);
            out.push(d.value_type as u8);
            put_str(out, &d.unit);
            out.push(d.kind as u8);
            out.push(d.scale.map_or(NO_SCALE, |s| s as u8)); // checked by `check`
            put_u64(out, u64::from(d.heartbeat_ms));
        }

        put_u64(out, self.anchors.len() as u64);
        for a in &self.anchors {
            put_u64(out, a.mono_ms);
            put_u64(out, a.utc_ms);
            out.push(a.source as u8);
            out.push(a.quality);
            out.push(u8::from(a.valid) | (a.leap as u8) << 1);
        }

        put_u64(out, self.gaps.len() as u64);
        for g in &self.gaps {
            out.push(g.reason as u8);
            out.push(g.lost_class);
            put_u64(out, u64::from(g.from_boot));
            put_u64(out, g.from_mono_ms);
            put_u64(out, g.to_mono_ms);
            put_u64(out, g.lost_first_seq);
            put_u64(out, g.lost_records);
        }

        // Section 5: logbook entries.
        put_u64(out, self.entries.len() as u64);
        for e in &self.entries {
            put_u64(out, e.mono_ms);
            put_u64(out, e.utc_ms);
            out.push(e.kind as u8);
            put_str(out, &e.text);
            put_u64(out, e.attachments.len() as u64);
            for a in &e.attachments {
                out.extend_from_slice(a);
            }
        }

        put_u64(out, runs.len() as u64);
        for run in &runs {
            put_u64(out, u64::from(run.local_id));
            out.push(run.value_type as u8);
            put_u64(out, run.samples.len() as u64);
            match &run.scaled {
                Some((scale, _)) => {
                    out.push(1);
                    out.push(*scale as u8);
                }
                None => out.push(0),
            }
            let times: Vec<i64> = run
                .samples
                .iter()
                .map(|(t, _)| t.wrapping_sub(self.base_mono_ms) as i64)
                .collect();
            put_series(out, &times);
            match &run.scaled {
                Some((_, units)) => put_series(out, units),
                None => encode_raw(out, run.value_type, &run.samples),
            }
        }
        Ok(())
    }

    /// What `decode_bounded(.., max_records)` would refuse in this block as `encode` writes
    /// it (its columns as `runs`), in the order the decoder reads it, so the error is the
    /// one the decoder gives first. Everything else `encode` writes decodes. A sample whose
    /// value is not its column's type, which no bytes can hold, is refused where the decoder
    /// would read it, as `BadTag` of the column's value type.
    fn check(&self, runs: &[Run<'_>], max_records: u64) -> Result<(), DecodeError> {
        let mut left = max_records;
        take_records(&mut left, self.defines.len() as u64)?;
        let mut defined = Defined::new();
        for d in &self.defines {
            check_define(&defined, d.local_id)?;
            defined.insert(d.local_id, d.value_type);
            if let Some(s) = d.scale
                && !scale_fits(s, d.value_type)
            {
                return Err(DecodeError::BadTag(s as u8));
            }
        }
        take_records(&mut left, self.anchors.len() as u64)?;
        take_records(&mut left, self.gaps.len() as u64)?;
        for g in &self.gaps {
            check_lost_class(g.lost_class)?;
            check_gap_range(self.boot_id, g.from_boot, g.from_mono_ms, g.to_mono_ms)?;
        }
        take_records(&mut left, self.entries.len() as u64)?;
        for e in &self.entries {
            if e.text.len() > MAX_ENTRY_TEXT || e.attachments.len() > MAX_ATTACHMENTS {
                return Err(DecodeError::BadLength);
            }
        }
        for run in runs {
            check_column(&defined, run.local_id, run.value_type)?;
            take_records(&mut left, run.samples.len() as u64)?;
            // A value of another type than the run's cannot be written: `encode_raw` would
            // write it as a zero of that type.
            for (_, v) in &run.samples {
                if v.value_type() != run.value_type {
                    return Err(DecodeError::BadTag(run.value_type as u8));
                }
                if matches!(v, Value::Blob(b) if b.len() > MAX_BLOB) {
                    return Err(DecodeError::BadLength);
                }
            }
        }
        Ok(())
    }

    pub fn decode_bounded(buf: &[u8], max_records: u32) -> Result<Block, DecodeError> {
        let mut r = Reader {
            buf,
            pos: 0,
            records_left: u64::from(max_records),
        };
        let mut block = Block::new(r.boot()?, r.u32()?, r.u64()?);

        // Each rule is checked as soon as what it is about has been read, so the first broken
        // gives the error (spec 3.1), and `check` follows the same order.
        let mut defined = Defined::new();
        for _ in 0..r.records()? {
            let local_id = r.u32()?;
            check_define(&defined, local_id)?;
            let stable_key = r.u64()?;
            let path = r.string()?;
            let source = r.u64()?;
            let value_type = r.value_type()?;
            let unit = r.string()?;
            let kind = r.u8()?;
            let kind = Kind::from_u8(kind).ok_or(DecodeError::BadTag(kind))?;
            let scale = r.scale_byte(value_type)?;
            let heartbeat_ms = r.u32()?;
            defined.insert(local_id, value_type);
            block.defines.push(Define {
                local_id,
                stable_key,
                path,
                source,
                value_type,
                unit,
                kind,
                scale,
                heartbeat_ms,
            });
        }

        for _ in 0..r.records()? {
            let mono_ms = r.u64()?;
            let utc_ms = r.u64()?;
            let source = r.u8()?;
            let source = AnchorSource::from_u8(source).ok_or(DecodeError::BadTag(source))?;
            let quality = r.u8()?;
            let flags = r.u8()?;
            let leap = match (flags >> 1) & 0b11 {
                0 => Leap::None,
                1 => Leap::Insert,
                2 => Leap::Delete,
                _ => return Err(DecodeError::BadTag(flags)),
            };
            if flags & !0b111 != 0 {
                return Err(DecodeError::BadTag(flags));
            }
            block.anchors.push(TimeAnchor {
                mono_ms,
                utc_ms,
                source,
                quality,
                valid: flags & 1 == 1,
                leap,
            });
        }

        for _ in 0..r.records()? {
            let reason = r.u8()?;
            let reason = GapReason::from_u8(reason).ok_or(DecodeError::BadTag(reason))?;
            let lost_class = r.u8()?;
            check_lost_class(lost_class)?;
            let from_boot = r.u32()?;
            let from_mono_ms = r.u64()?;
            let to_mono_ms = r.u64()?;
            check_gap_range(block.boot_id, from_boot, from_mono_ms, to_mono_ms)?;
            block.gaps.push(Gap {
                reason,
                lost_class,
                from_boot,
                from_mono_ms,
                to_mono_ms,
                lost_first_seq: r.u64()?,
                lost_records: r.u64()?,
            });
        }

        for _ in 0..r.records()? {
            let mono_ms = r.u64()?;
            let utc_ms = r.u64()?;
            let kind = r.u8()?;
            let kind = EntryKind::from_u8(kind).ok_or(DecodeError::BadTag(kind))?;
            let text = r.string()?;
            if text.len() > MAX_ENTRY_TEXT {
                return Err(DecodeError::BadLength);
            }
            let n = r.u64()?;
            if n > MAX_ATTACHMENTS as u64 {
                return Err(DecodeError::BadLength);
            }
            let mut attachments = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let mut a = [0u8; 32];
                a.copy_from_slice(r.bytes(32)?);
                attachments.push(a);
            }
            block.entries.push(Entry {
                mono_ms,
                utc_ms,
                kind,
                text,
                attachments,
            });
        }

        // The previous column, as written: its local id, value type and scale. Columns come in
        // order of local id, so a signal's previous column, if any, is this one.
        let mut prev = None;
        for _ in 0..r.count()? {
            let local_id = r.u32()?;
            // The encoder writes columns in order of local id: one lower than the previous
            // column's is refused where it is read.
            if prev.is_some_and(|(id, _, _)| local_id < id) {
                return Err(DecodeError::NonCanonical);
            }
            let value_type = r.value_type()?;
            check_column(&defined, local_id, value_type)?;
            let n = r.records()?;
            let scale = match r.u8()? {
                0 => None,
                1 => {
                    let s = r.u8()? as i8;
                    if !scale_fits(s, value_type) {
                        return Err(DecodeError::BadTag(s as u8));
                    }
                    Some(s)
                }
                other => return Err(DecodeError::BadTag(other)),
            };
            // The encoder would have written this column as part of its signal's previous one.
            let column = (local_id, value_type, scale);
            if prev.replace(column) == Some(column) {
                return Err(DecodeError::NonCanonical);
            }
            let base = block.base_mono_ms;
            let times: Vec<u64> = r
                .series(n)?
                .into_iter()
                .map(|t| base.wrapping_add(t as u64))
                .collect();
            // The encoder would have sorted them.
            if !times.is_sorted() {
                return Err(DecodeError::NonCanonical);
            }
            let values = match scale {
                Some(s) => r
                    .series(n)?
                    .into_iter()
                    .map(|q| from_units_exact(q, s, value_type).ok_or(DecodeError::NonCanonical))
                    .collect::<Result<_, _>>()?,
                None => decode_raw(&mut r, value_type, n)?,
            };
            block.columns.push(Column {
                local_id,
                value_type,
                scale,
                samples: times.into_iter().zip(values).collect(),
            });
        }

        if r.pos != buf.len() {
            return Err(DecodeError::Trailing);
        }
        Ok(block)
    }
}

/// Columns of one signal written alike, as the one column the encoder writes them as: one local
/// id, value type and scale as written (`scaled` gives it, with the units, one a sample, when
/// the run is scaled), and all their samples in time order.
struct Run<'a> {
    local_id: u32,
    value_type: ValueType,
    scaled: Option<(i8, Vec<i64>)>,
    samples: Vec<&'a (u64, Value)>,
}

impl Run<'_> {
    /// Stably sort the samples by time, their units with them.
    fn sort_by_time(&mut self) {
        if self.samples.is_sorted_by_key(|s| s.0) {
            return;
        }
        if let Some((_, units)) = &mut self.scaled {
            let mut both: Vec<_> = self.samples.iter().copied().zip(units.drain(..)).collect();
            both.sort_by_key(|(s, _)| s.0);
            (self.samples, *units) = both.into_iter().unzip();
        } else {
            self.samples.sort_by_key(|s| s.0);
        }
    }
}

/// The runs `encode` writes, in its order: the columns stably sorted by local id, so each
/// signal's are together and in the order given, and a column written like its signal's
/// previous run (adjacent once sorted) joined to it; then each run's samples stably sorted by
/// time.
fn runs(columns: &[Column]) -> Vec<Run<'_>> {
    let mut sorted: Vec<&Column> = columns.iter().collect();
    sorted.sort_by_key(|c| c.local_id);
    let mut runs: Vec<Run<'_>> = Vec::new();
    for c in sorted {
        let scaled = scaled(c);
        if let Some(run) = runs
            .last_mut()
            .filter(|r| (r.local_id, r.value_type) == (c.local_id, c.value_type))
        {
            let merged = match (&mut run.scaled, scaled.as_ref()) {
                (None, None) => true,
                (Some((a, units)), Some((b, more))) if a == b => {
                    units.extend_from_slice(more);
                    true
                }
                _ => false,
            };
            if merged {
                run.samples.extend(&c.samples);
                continue;
            }
        }
        runs.push(Run {
            local_id: c.local_id,
            value_type: c.value_type,
            scaled,
            samples: c.samples.iter().collect(),
        });
    }
    runs.iter_mut().for_each(Run::sort_by_time);
    runs
}

/// `samples` raw, as `value_type`. `check` has refused any sample of another type; the
/// fallbacks for one (a zero of the column's type) only keep this total.
fn encode_raw(out: &mut Vec<u8>, value_type: ValueType, samples: &[&(u64, Value)]) {
    let samples = samples.iter();
    match value_type {
        ValueType::F64 => {
            let mut prev = 0u64;
            for (_, v) in samples {
                let bits = if let Value::F64(x) = v {
                    x.to_bits()
                } else {
                    0
                };
                out.extend_from_slice(&(bits ^ prev).to_le_bytes());
                prev = bits;
            }
        }
        ValueType::F32 => {
            let mut prev = 0u32;
            for (_, v) in samples {
                let bits = if let Value::F32(x) = v {
                    x.to_bits()
                } else {
                    0
                };
                out.extend_from_slice(&(bits ^ prev).to_le_bytes());
                prev = bits;
            }
        }
        ValueType::I64 => {
            let ints: Vec<i64> = samples
                .map(|(_, v)| if let Value::I64(x) = v { *x } else { 0 })
                .collect();
            put_series(out, &ints);
        }
        ValueType::Bool => {
            let bits: Vec<u64> = samples
                .map(|(_, v)| u64::from(matches!(v, Value::Bool(true))))
                .collect();
            pack(out, &bits);
        }
        ValueType::Enum => {
            let values: Vec<u64> = samples
                .map(|(_, v)| {
                    if let Value::Enum(x) = v {
                        u64::from(*x)
                    } else {
                        0
                    }
                })
                .collect();
            pack(out, &values);
        }
        ValueType::Position => {
            let (lats, lons): (Vec<i64>, Vec<i64>) = samples
                .map(|(_, v)| match v {
                    Value::Position { lat_e7, lon_e7 } => (i64::from(*lat_e7), i64::from(*lon_e7)),
                    _ => (0, 0),
                })
                .unzip();
            put_series(out, &lats);
            put_series(out, &lons);
        }
        ValueType::Blob => {
            for (_, v) in samples {
                let bytes: &[u8] = if let Value::Blob(b) = v { b } else { &[] };
                put_u64(out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
        }
    }
}

fn decode_raw(
    r: &mut Reader<'_>,
    value_type: ValueType,
    n: usize,
) -> Result<Vec<Value>, DecodeError> {
    let mut values = Vec::with_capacity(n);
    match value_type {
        ValueType::F64 => {
            let mut prev = 0u64;
            for _ in 0..n {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(r.bytes(8)?);
                prev ^= u64::from_le_bytes(raw);
                values.push(Value::F64(f64::from_bits(prev)));
            }
        }
        ValueType::F32 => {
            let mut prev = 0u32;
            for _ in 0..n {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(r.bytes(4)?);
                prev ^= u32::from_le_bytes(raw);
                values.push(Value::F32(f32::from_bits(prev)));
            }
        }
        ValueType::I64 => {
            for x in r.series(n)? {
                values.push(Value::I64(x));
            }
        }
        ValueType::Bool => {
            for b in unpack(r.buf, &mut r.pos, n)? {
                match b {
                    0 => values.push(Value::Bool(false)),
                    1 => values.push(Value::Bool(true)),
                    _ => return Err(DecodeError::BadTag(b as u8)),
                }
            }
        }
        ValueType::Enum => {
            for x in unpack(r.buf, &mut r.pos, n)? {
                values.push(Value::Enum(
                    u32::try_from(x).map_err(|_| DecodeError::Overflow)?,
                ));
            }
        }
        ValueType::Position => {
            let lats = r.series(n)?;
            let lons = r.series(n)?;
            for (lat, lon) in lats.into_iter().zip(lons) {
                values.push(Value::Position {
                    lat_e7: i32::try_from(lat).map_err(|_| DecodeError::Overflow)?,
                    lon_e7: i32::try_from(lon).map_err(|_| DecodeError::Overflow)?,
                });
            }
        }
        ValueType::Blob => {
            for _ in 0..n {
                let len = r.count()?;
                if len > MAX_BLOB {
                    return Err(DecodeError::BadLength);
                }
                values.push(Value::Blob(r.bytes(len)?.to_vec()));
            }
        }
    }
    Ok(values)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    records_left: u64,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// A block's version, which must be `BLOCK_VERSION`, then its boot id.
    fn boot(&mut self) -> Result<u32, DecodeError> {
        let version = self.u8()?;
        if version != BLOCK_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        self.u32()
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        get_varint(self.buf, &mut self.pos)
    }

    /// `n` integers written by `put_series`.
    fn series(&mut self, n: usize) -> Result<Vec<i64>, DecodeError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let first = unzigzag(self.u64()?);
        let deltas = unpack(self.buf, &mut self.pos, n - 1)?;
        let mut out = Vec::with_capacity(n);
        out.push(first);
        let mut prev = first;
        for d in deltas {
            prev = prev.wrapping_add(unzigzag(d));
            out.push(prev);
        }
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        u32::try_from(self.u64()?).map_err(|_| DecodeError::Overflow)
    }

    /// A count or length: never more than the bytes left, checked before allocating.
    fn count(&mut self) -> Result<usize, DecodeError> {
        let n = self.u64()?;
        if n > self.remaining() as u64 {
            return Err(DecodeError::BadLength);
        }
        Ok(n as usize)
    }

    /// A count of records, also held against the block's record allowance.
    fn records(&mut self) -> Result<usize, DecodeError> {
        let n = self.u64()?;
        // A packed column of zeros takes one byte for any count, so the allowance, not the
        // input length, bounds what is allocated.
        take_records(&mut self.records_left, n)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        let n = self.count()?;
        core::str::from_utf8(self.bytes(n)?)
            .map(String::from)
            .map_err(|_| DecodeError::BadUtf8)
    }

    fn value_type(&mut self) -> Result<ValueType, DecodeError> {
        let tag = self.u8()?;
        ValueType::from_u8(tag).ok_or(DecodeError::BadTag(tag))
    }

    /// A define's scale: `NO_SCALE`, or one a signal of `value_type` may carry.
    fn scale_byte(&mut self, value_type: ValueType) -> Result<Option<i8>, DecodeError> {
        let b = self.u8()?;
        if b == NO_SCALE {
            return Ok(None);
        }
        if !scale_fits(b as i8, value_type) {
            return Err(DecodeError::BadTag(b));
        }
        Ok(Some(b as i8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No test can hold `u32::MAX` records in memory, so the encoder's record check is run
    /// here against a smaller allowance, as `decode_bounded` is.
    #[test]
    fn the_encoder_holds_a_block_to_the_decoders_record_allowance() {
        let mut b = Block::new(1, 1, 0);
        b.gaps.push(Gap {
            reason: GapReason::PowerOff,
            lost_class: 0,
            from_boot: 0,
            from_mono_ms: 0,
            to_mono_ms: 0,
            lost_first_seq: 0,
            lost_records: 0,
        });
        for t in 0..4 {
            b.push_sample(1, None, t, Value::I64(0));
            b.push_sample(2, None, t, Value::Bool(true));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        let runs = runs(&b.columns);
        assert_eq!(b.check(&runs, 9), Ok(()));
        assert_eq!(Block::decode_bounded(&buf, 9).map(|_| ()), Ok(()));
        for max in [0, 1, 4, 8] {
            assert_eq!(b.check(&runs, max), Err(DecodeError::TooManyRecords));
            assert_eq!(
                Block::decode_bounded(&buf, max as u32),
                Err(DecodeError::TooManyRecords)
            );
        }
    }

    /// A column of signal `local_id` holding `n` I64 samples, the second a Bool when `wrong`.
    fn ints(local_id: u32, n: u64, wrong: bool) -> Column {
        let samples = (0..n)
            .map(|t| match t {
                1 if wrong => (t, Value::Bool(true)),
                _ => (t, Value::I64(t as i64)),
            })
            .collect();
        Column {
            local_id,
            value_type: ValueType::I64,
            scale: None,
            samples,
        }
    }

    /// A sample of another type is refused at its run's samples: after that run's record
    /// count, before the next run's.
    #[test]
    fn a_sample_of_another_type_is_refused_after_its_runs_record_count() {
        let bad_tag = Err(DecodeError::BadTag(ValueType::I64 as u8));
        let mut b = Block::new(1, 1, 0);
        // One run that holds a Bool and overflows the allowance.
        b.columns = vec![ints(1, 4, true)];
        let one = runs(&b.columns);
        assert_eq!(b.check(&one, 3), Err(DecodeError::TooManyRecords));
        assert_eq!(b.check(&one, 4), bad_tag);
        // A Bool in the first run, the allowance overflowed by the second.
        b.columns = vec![ints(1, 2, true), ints(2, 3, false)];
        let two = runs(&b.columns);
        assert_eq!(two.len(), 2);
        assert_eq!(b.check(&two, 4), bad_tag);
        assert_eq!(b.check(&two, 1), Err(DecodeError::TooManyRecords));
        // A Bool in the second run, the allowance overflowed by it.
        b.columns = vec![ints(1, 2, false), ints(2, 3, true)];
        let two = runs(&b.columns);
        assert_eq!(b.check(&two, 4), Err(DecodeError::TooManyRecords));
        assert_eq!(b.check(&two, 5), bad_tag);
    }

    /// A column written like its signal's previous column, other signals' columns between, is
    /// read with that column: its records and samples come before theirs.
    #[test]
    fn a_column_merged_into_its_signals_previous_column_is_checked_with_it() {
        let bad_tag = Err(DecodeError::BadTag(ValueType::I64 as u8));
        let mut b = Block::new(1, 1, 0);
        b.columns = vec![ints(1, 2, false), ints(2, 3, false), ints(1, 2, true)];
        let merged = runs(&b.columns);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].samples.len(), 4);
        // Signal 1's four samples overflow an allowance of 3, before signal 2's are counted.
        assert_eq!(b.check(&merged, 3), Err(DecodeError::TooManyRecords));
        // With 4, signal 1's Bool is read before signal 2's three samples overflow it.
        assert_eq!(b.check(&merged, 4), bad_tag);
    }
}
