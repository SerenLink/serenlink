//! Deterministic CBOR for signed payloads (spec 1.1): maps with non-negative integer keys in
//! ascending order, definite lengths and shortest integer forms, the core deterministic
//! encoding of RFC 8949 §4.2.1 as RFC 9052 applies it. A payload is accepted only if
//! re-encoding it reproduces its bytes. Keys below `OPTIONAL_KEYS_FROM` must be understood;
//! unknown keys from it on are ignored, so an optional field can be added without a format
//! bump.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use coset::cbor::value::Value;

use super::refusal::Refusal;

pub const OPTIONAL_KEYS_FROM: u64 = 1000;

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(value, &mut out).expect("CBOR into a Vec cannot fail");
    out
}

/// A map value with its keys in ascending order.
pub fn map(mut fields: Vec<(u64, Value)>) -> Value {
    fields.sort_by_key(|(k, _)| *k);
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
    let value: Value = coset::cbor::de::from_reader(bytes).map_err(|_| Refusal::Malformed)?;
    if encode(&value) != bytes {
        return Err(Refusal::NonCanonical);
    }
    Map::from_value(value, known)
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
