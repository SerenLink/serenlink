//! Deterministic CBOR for signed payloads (spec 1.1): maps with non-negative integer keys in
//! ascending order, definite lengths and shortest integer forms, the core deterministic
//! encoding of RFC 8949 §4.2.1 as RFC 9052 applies it. A payload is accepted only if
//! re-encoding it reproduces its bytes. Keys below `OPTIONAL_KEYS_FROM` must be understood;
//! unknown keys from it on are ignored, so an optional field can be added without a format
//! bump.
//!
//! Every decode of received bytes goes through [`read`]: payloads here, COSE structures and
//! protected headers in `signed`, inclusion proofs in `receipt`. It bounds nesting at
//! [`MAX_DEPTH`] while decoding, before anything else recurses over the value (re-encoding, the
//! order check, `Drop`), so a hostile payload cannot exhaust a small device stack. And it reads
//! what a value under an ignored key may be, any well-formed and valid CBOR (spec 1.2), as the
//! independent verifier's cbor2 does: a bignum (tag 2 or 3) holds a byte string, and is not
//! limited to 128 bits. ciborium's own reader differs on both (it keeps a bignum tag over
//! anything as a plain tag, and refuses a negative bignum past `i128`), so `read` builds the
//! value from ciborium's low-level decoder instead; everything but bignums it reads as
//! ciborium does.
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use ciborium_ll::{Decoder, Header, simple, tag};
use coset::cbor::value::Value;

use super::refusal::Refusal;

pub const OPTIONAL_KEYS_FROM: u64 = 1000;

/// The deepest nesting of arrays, maps and tags a payload may have, its outer map counted as
/// one and map keys included (spec 1.2). A bignum (tag 2 or 3 over a byte string of at most 16
/// bytes) is an integer, not a level; over a longer byte string it is a level, like any other
/// tag. The deepest payload the format defines (the trust store: map, array, map) has 3; the
/// rest is room for optional fields from [`OPTIONAL_KEYS_FROM`]. Deeper is `Malformed`. The
/// same bound holds for a whole COSE structure, its tag counted as one (the deepest the format
/// defines, a COSE_Sign's per-signer unprotected header, is at 5), for each protected header
/// and for an inclusion proof.
pub const MAX_DEPTH: usize = 16;

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(value, &mut out).expect("CBOR into a Vec cannot fail");
    out
}

/// A map value with its keys in ascending order. Keys must be distinct.
pub fn map(mut fields: Vec<(u64, Value)>) -> Value {
    fields.sort_by_key(|(k, _)| *k);
    debug_assert!(
        fields.windows(2).all(|w| w[0].0 < w[1].0),
        "duplicate map key"
    );
    Value::Map(
        fields
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    )
}

pub fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

pub fn bytes(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

pub fn text(v: &str) -> Value {
    Value::Text(String::from(v))
}

/// A decoded payload map: the known keys only.
pub struct Map(BTreeMap<u64, Value>);

/// Decode a payload of at most `cap` bytes whose known keys are `known`.
pub fn decode(bytes: &[u8], cap: usize, known: &[u64]) -> Result<Map, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let value = read(&mut &bytes[..])?;
    if encode(&value) != bytes {
        return Err(Refusal::NonCanonical);
    }
    deterministic(&value)?;
    Map::from_value(value, known)
}

/// Read one CBOR item from the front of `bytes`, nested at most [`MAX_DEPTH`] deep, and leave
/// the rest in `bytes`: deeper is `Malformed`, refused before anything recurses over it, and so
/// is a bignum tag over anything but a byte string.
pub(crate) fn read(bytes: &mut &[u8]) -> Result<Value, Refusal> {
    item(&mut Decoder::from(bytes), MAX_DEPTH)
}

type Reader<'a, 'b> = Decoder<&'a mut &'b [u8]>;

/// One item, with `levels` more levels of nesting allowed for it. Apart from bignums, this is
/// ciborium's `Value` deserialization: the same headers give the same value or a refusal.
fn item(dec: &mut Reader, levels: usize) -> Result<Value, Refusal> {
    Ok(match pull(dec)? {
        Header::Positive(n) => Value::Integer(n.into()),
        Header::Negative(n) => Value::from(!i128::from(n)),
        Header::Bytes(len) => Value::Bytes(byte_string(dec, len)?),
        Header::Text(len) => Value::Text(text_string(dec, len)?),
        Header::Array(mut len) => {
            let levels = deeper(levels)?;
            let mut items = Vec::new();
            while more(dec, &mut len)? {
                items.push(item(dec, levels)?);
            }
            Value::Array(items)
        }
        Header::Map(mut len) => {
            let levels = deeper(levels)?;
            let mut entries = Vec::new();
            while more(dec, &mut len)? {
                let key = item(dec, levels)?;
                entries.push((key, item(dec, levels)?));
            }
            Value::Map(entries)
        }
        Header::Tag(tag @ (tag::BIGPOS | tag::BIGNEG)) => match pull(dec)? {
            // An integer, not a level (spec 1.2).
            Header::Bytes(Some(len)) if len <= 16 => bignum(tag, &byte_string(dec, Some(len))?),
            Header::Bytes(len) => {
                deeper(levels)?;
                bignum(tag, &byte_string(dec, len)?)
            }
            // RFC 8949 §3.4.3: a bignum's content is a byte string; anything else is invalid.
            _ => return Err(Refusal::Malformed),
        },
        Header::Tag(tag) => Value::Tag(tag, Box::new(item(dec, deeper(levels)?)?)),
        Header::Float(f) => Value::Float(f),
        Header::Simple(simple::FALSE) => Value::Bool(false),
        Header::Simple(simple::TRUE) => Value::Bool(true),
        Header::Simple(simple::NULL | simple::UNDEFINED) => Value::Null,
        Header::Simple(_) | Header::Break => return Err(Refusal::Malformed),
    })
}

fn pull(dec: &mut Reader) -> Result<Header, Refusal> {
    dec.pull().map_err(|_| Refusal::Malformed)
}

/// The levels left inside a container or tag that has `levels` allowed for it.
fn deeper(levels: usize) -> Result<usize, Refusal> {
    levels.checked_sub(1).ok_or(Refusal::Malformed)
}

/// Whether a container whose items left are `len` (`None`: indefinite, up to a break) holds
/// another item.
fn more(dec: &mut Reader, len: &mut Option<usize>) -> Result<bool, Refusal> {
    match len {
        Some(0) => Ok(false),
        Some(n) => {
            *n -= 1;
            Ok(true)
        }
        None => match pull(dec)? {
            Header::Break => Ok(false),
            header => {
                dec.push(header);
                Ok(true)
            }
        },
    }
}

/// The value ciborium gives a bignum: its magnitude without leading zeros, an integer if it
/// fits in 64 bits. A byte string with leading zeros, or one that fits, so reads as a value
/// that does not re-encode to its bytes: not deterministic (RFC 8949 §3.4.3, §4.2.1). Past
/// `i128` (a negative bignum of 16 bytes, magnitude 2^127 or more, or any of over 16 bytes)
/// it stays a tag over its bytes.
fn bignum(tag: u64, bytes: &[u8]) -> Value {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let magnitude = &bytes[start..];
    if magnitude.len() > 8 {
        return Value::Tag(tag, Box::new(Value::Bytes(magnitude.to_vec())));
    }
    let n = magnitude.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
    match tag {
        tag::BIGPOS => Value::Integer(n.into()),
        _ => Value::from(!i128::from(n)),
    }
}

/// The chunk a byte or text string is read in, so an untrusted length is never allocated up
/// front: the input runs out first. Its buffer is on the stack of a leaf call, not inlined into
/// `item`'s frame at every level.
const CHUNK: usize = 256;

#[inline(never)]
fn byte_string(dec: &mut Reader, len: Option<usize>) -> Result<Vec<u8>, Refusal> {
    let mut out = Vec::new();
    let mut buf = [0u8; CHUNK];
    let mut segments = dec.bytes(len);
    while let Some(mut segment) = segments.pull().map_err(|_| Refusal::Malformed)? {
        while let Some(chunk) = segment.pull(&mut buf).map_err(|_| Refusal::Malformed)? {
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

#[inline(never)]
fn text_string(dec: &mut Reader, len: Option<usize>) -> Result<String, Refusal> {
    let mut out = String::new();
    let mut buf = [0u8; CHUNK];
    let mut segments = dec.text(len);
    while let Some(mut segment) = segments.pull().map_err(|_| Refusal::Malformed)? {
        while let Some(chunk) = segment.pull(&mut buf).map_err(|_| Refusal::Malformed)? {
            out.push_str(chunk);
        }
    }
    Ok(out)
}

/// Re-encoding reproduces lengths and integer forms, but not map key order: a `Value::Map`
/// keeps its entries as read. So every map, at any depth and under any key (ignored ones
/// included), must have strictly ascending keys in the bytewise order of their encodings
/// (RFC 8949 §4.2.1), which also rules out duplicates.
pub(crate) fn deterministic(value: &Value) -> Result<(), Refusal> {
    match value {
        Value::Map(entries) => {
            let mut prev: Option<Vec<u8>> = None;
            for (k, v) in entries {
                let key = encode(k);
                if prev.as_ref().is_some_and(|p| key <= *p) {
                    return Err(Refusal::NonCanonical);
                }
                deterministic(k)?;
                deterministic(v)?;
                prev = Some(key);
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(deterministic),
        Value::Tag(_, inner) => deterministic(inner),
        _ => Ok(()),
    }
}

impl Map {
    /// A map nested in an already-checked payload.
    pub fn from_value(value: Value, known: &[u64]) -> Result<Map, Refusal> {
        let Value::Map(entries) = value else {
            return Err(Refusal::Malformed);
        };
        let mut out = BTreeMap::new();
        let mut prev: Option<u64> = None;
        for (k, v) in entries {
            let key = as_u64(&k)?;
            if prev.is_some_and(|p| key <= p) {
                return Err(Refusal::NonCanonical);
            }
            prev = Some(key);
            if known.contains(&key) {
                out.insert(key, v);
            } else if key < OPTIONAL_KEYS_FROM {
                return Err(Refusal::UnknownCritical);
            }
        }
        Ok(Map(out))
    }

    pub fn get(&self, key: u64) -> Option<&Value> {
        self.0.get(&key)
    }

    pub fn req(&self, key: u64) -> Result<&Value, Refusal> {
        self.get(key).ok_or(Refusal::Malformed)
    }

    pub fn u64(&self, key: u64) -> Result<u64, Refusal> {
        as_u64(self.req(key)?)
    }

    pub fn bytes(&self, key: u64) -> Result<&[u8], Refusal> {
        as_bytes(self.req(key)?)
    }

    pub fn text(&self, key: u64) -> Result<&str, Refusal> {
        as_text(self.req(key)?)
    }

    pub fn array(&self, key: u64) -> Result<&[Value], Refusal> {
        as_array(self.req(key)?)
    }
}

pub fn as_u64(v: &Value) -> Result<u64, Refusal> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| Refusal::Malformed),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_bytes(v: &Value) -> Result<&[u8], Refusal> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_text(v: &Value) -> Result<&str, Refusal> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_array(v: &Value) -> Result<&[Value], Refusal> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Refusal::Malformed),
    }
}

pub fn fixed<const N: usize>(v: &[u8]) -> Result<[u8; N], Refusal> {
    v.try_into().map_err(|_| Refusal::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use proptest::prelude::*;

    /// A CBOR head: major type, argument, written in its shortest form or (`wide` 1 to 4) in
    /// 1, 2, 4 or 8 bytes when it fits.
    fn head(major: u8, n: u64, wide: u8) -> Vec<u8> {
        let size: usize = match wide {
            0 if n < 24 => 0,
            0 => [1, 2, 4]
                .into_iter()
                .find(|s| n < 1 << (8 * s))
                .unwrap_or(8),
            w => [1, 2, 4, 8][usize::from(w - 1) % 4],
        };
        if size == 0 {
            return vec![major << 5 | n as u8];
        }
        let n = if size < 8 { n % (1 << (8 * size)) } else { n };
        let mut b = vec![major << 5 | (24 + size.trailing_zeros() as u8)];
        b.extend_from_slice(&n.to_be_bytes()[8 - size..]);
        b
    }

    fn string(major: u8, wide: u8, content: &[u8]) -> Vec<u8> {
        let mut b = head(major, content.len() as u64, wide);
        b.extend_from_slice(content);
        b
    }

    fn leaf() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            (0u8..2, any::<u64>(), 0u8..5).prop_map(|(m, n, w)| head(m, n, w)),
            (0u8..2, 0u64..30, 0u8..5).prop_map(|(m, n, w)| head(m, n, w)),
            (prop::collection::vec(any::<u8>(), 0..40), 0u8..3).prop_map(|(c, w)| string(2, w, &c)),
            ("[a-zé€]{0,12}", 0u8..3).prop_map(|(t, w)| string(3, w, t.as_bytes())),
            prop::collection::vec(any::<u8>(), 0..6).prop_map(|c| string(3, 0, &c)),
            prop::collection::vec(prop::collection::vec(any::<u8>(), 0..5), 0..3).prop_map(|s| {
                let mut b = vec![0x5f];
                s.iter().for_each(|c| b.extend(string(2, 0, c)));
                b.push(0xff);
                b
            }),
            prop::collection::vec("[a-z]{0,4}", 0..3).prop_map(|s| {
                let mut b = vec![0x7f];
                s.iter().for_each(|c| b.extend(string(3, 0, c.as_bytes())));
                b.push(0xff);
                b
            }),
            (prop::sample::select(vec![0xf9u8, 0xfa, 0xfb]), any::<u64>()).prop_map(|(h, bits)| {
                let mut b = vec![h];
                b.extend_from_slice(&bits.to_be_bytes()[..1 << (h - 0xf8)]);
                b
            }),
            (0xe0u8..=0xf7).prop_map(|s| vec![s]),
            any::<u8>().prop_map(|s| vec![0xf8, s]),
            // Any one byte, but not a tag head, which could make a bignum tag of the next item.
            any::<u8>()
                .prop_filter("a tag head", |b| !(0xc2..=0xc3).contains(b)
                    && !(0xd8..=0xdb).contains(b))
                .prop_map(|b| vec![b]),
            // Bignums ciborium reads: up to 16 bytes, a negative one below 2^127.
            (2u8..4, prop::collection::vec(any::<u8>(), 0..17)).prop_map(|(t, mut c)| {
                if t == 3 && c.len() == 16 {
                    c[0] &= 0x7f;
                }
                let mut b = vec![0xc0 | t];
                b.extend(string(2, 0, &c));
                b
            }),
        ]
    }

    fn item() -> impl Strategy<Value = Vec<u8>> {
        leaf().prop_recursive(20, 256, 4, |inner| {
            let items = prop::collection::vec(inner.clone(), 0..4);
            prop_oneof![
                (items.clone(), 0u8..3, any::<bool>()).prop_map(|(v, w, indefinite)| {
                    let mut b = if indefinite {
                        vec![0x9f]
                    } else {
                        head(4, v.len() as u64, w)
                    };
                    v.iter().for_each(|i| b.extend(i));
                    if indefinite {
                        b.push(0xff);
                    }
                    b
                }),
                (items, 0u8..3, any::<bool>()).prop_map(|(v, w, indefinite)| {
                    let mut b = if indefinite {
                        vec![0xbf]
                    } else {
                        head(5, v.len() as u64 / 2, w)
                    };
                    v.iter().for_each(|i| b.extend(i));
                    if indefinite {
                        b.push(0xff);
                    }
                    b
                }),
                (
                    prop::sample::select(vec![0u64, 1, 6, 24, 1000, 55799, u64::MAX]),
                    0u8..3,
                    inner
                )
                    .prop_map(|(t, w, i)| {
                        let mut b = head(6, t, w);
                        b.extend(i);
                        b
                    }),
            ]
        })
    }

    /// An item under a chain of one-item arrays, one-entry maps and tags, so that the nesting
    /// bound is often reached.
    fn deep() -> impl Strategy<Value = Vec<u8>> {
        let open = prop::sample::select(vec![&[0x81u8][..], &[0xa1, 0x00], &[0xc6], &[0xd8, 0x18]]);
        (prop::collection::vec(open, 0..20), item()).prop_map(|(opens, i)| {
            let mut b: Vec<u8> = opens.concat();
            b.extend(i);
            b
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(5000))]

        /// Apart from the bignums ciborium refuses or keeps as tags, `read` decodes as
        /// ciborium's own reader does, refusals, nesting bound and bytes left over included.
        #[test]
        fn read_decodes_as_ciborium_does(b in deep(), cut in any::<prop::sample::Index>(), whole in any::<bool>()) {
            let b = if whole { &b[..] } else { &b[..cut.index(b.len() + 1)] };
            let (mut ours, mut theirs) = (b, b);
            let read = read(&mut ours);
            let reference: Result<Value, _> =
                coset::cbor::de::from_reader_with_recursion_limit(&mut theirs, MAX_DEPTH);
            match (read, reference) {
                (Ok(a), Ok(r)) => {
                    prop_assert_eq!(format!("{a:?}"), format!("{r:?}"));
                    prop_assert_eq!(ours.len(), theirs.len());
                }
                (Err(e), Err(_)) => prop_assert_eq!(e, Refusal::Malformed),
                (a, r) => prop_assert!(false, "read {a:?}, ciborium {r:?}"),
            }
        }
    }
}
