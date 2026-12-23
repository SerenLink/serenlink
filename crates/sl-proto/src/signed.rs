//! The COSE envelope of every signed object (spec 1.1–1.4). Objects a release key signs are
//! COSE_Sign, one signature per half of each release key; device certificates and frames are
//! COSE_Sign1 under an Ed25519 key, all tagged (98 and 18) as RFC 9942 and RFC 9943 expect of
//! receipts and transparent statements. The body's protected header carries the content type, a
//! `format` version and the `crit` list; a verifier refuses any critical label it does not
//! know. Signatures are checked over the bytes as received: an object whose re-encoding
//! differs is refused, so nothing is ever re-encoded before verifying.
//!
//! Each object has exactly one encoding. Every protected header is in deterministic CBOR order.
//! A COSE_Sign has at least one signer: one with none is refused, by `payload_unverified` too,
//! and [`seal_multi`] refuses to write one.
//! The header of each signer of a COSE_Sign holds exactly a known `alg` and a 16-byte `kid`,
//! whether or not the verifier knows the key. The signatures are in strictly ascending order
//! by `kid` (bytewise), then by `alg` in the bytewise order of its CBOR label (Ed25519, −19,
//! before SLH-DSA, −65 537). So nobody can reorder or repeat a signature without being refused.
//! The body's header holds only the labels spec 1.2 lists for its kind, every kind alike, and
//! its `crit` list is in deterministic order with no label twice.
//!
//! Every object is parsed through [`from_tagged`], which bounds its nesting, and each protected
//! header's, at [`cbor::MAX_DEPTH`] before coset decodes anything with its default of 256, and
//! refuses another `format` before anything else in the body's header (spec 1.2).
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use coset::{
    AsCborValue, CborSerializable, CoseSign, CoseSign1, CoseSign1Builder, CoseSignBuilder,
    CoseSignatureBuilder, Header, HeaderBuilder, Label, ProtectedHeader, RegisteredLabel,
    RegisteredLabelWithPrivate, TaggedCborSerializable,
};

use super::alg::{self, Alg};
use super::cbor;
use super::refusal::Refusal;
use super::release::{ReleaseKey, ReleaseSecret, Roles};
use crate::auth::Signer;

pub const FORMAT: u64 = 2;
pub const FORMAT_LABEL: i64 = -65_538;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    TrustStore,
    ReleaseManifest,
    IdentityCert,
    DeviceCert,
    Frame,
    Receipt,
}

impl Kind {
    pub fn content_type(self) -> &'static str {
        match self {
            Kind::TrustStore => "application/x.serenlink.trust-store+cbor",
            Kind::ReleaseManifest => "application/x.serenlink.release-manifest+cbor",
            Kind::IdentityCert => "application/x.serenlink.identity-cert+cbor",
            Kind::DeviceCert => "application/x.serenlink.device-cert+cbor",
            Kind::Frame => "application/x.serenlink.frame+cbor",
            Kind::Receipt => "application/x.serenlink.receipt+cbor",
        }
    }
}

pub(crate) fn body_header(kind: Kind) -> HeaderBuilder {
    HeaderBuilder::new()
        .content_type(String::from(kind.content_type()))
        .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
        .value(FORMAT_LABEL, Value::Integer(FORMAT.into()))
}

/// Check the body's protected header: the content type, `crit`, and nothing the kind does not
/// list (spec 1.2). [`from_tagged`] has checked `format` first. `crit` is `format` and
/// `extra_crit`, the further private labels this kind marks critical (receipts: tree size and
/// time), each once and in deterministic order. `extra` are the kind's further non-critical
/// labels (receipts: `vds`). A COSE_Sign1 body also holds its one signer's `alg` and `kid`; a COSE_Sign body does not.
pub(crate) fn check_body(
    h: &Header,
    kind: Kind,
    extra_crit: &[i64],
    extra: &[i64],
) -> Result<(), Refusal> {
    match &h.content_type {
        Some(RegisteredLabel::Text(t)) if t == kind.content_type() => {}
        _ => return Err(Refusal::WrongContentType),
    }
    let mut prev: Option<Vec<u8>> = None;
    for c in &h.crit {
        let label = cbor::encode(&c.clone().to_cbor_value().map_err(|_| Refusal::Malformed)?);
        if prev.as_ref().is_some_and(|p| label <= *p) {
            return Err(Refusal::NonCanonical);
        }
        prev = Some(label);
    }
    let known = |c: &RegisteredLabelWithPrivate<coset::iana::HeaderParameter>| match c {
        RegisteredLabelWithPrivate::PrivateUse(l) => *l == FORMAT_LABEL || extra_crit.contains(l),
        _ => false,
    };
    if !h.crit.iter().all(known) {
        return Err(Refusal::UnknownCritical);
    }
    let format_label = RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL);
    if !h.crit.contains(&format_label)
        || extra_crit
            .iter()
            .any(|l| !h.crit.contains(&RegisteredLabelWithPrivate::PrivateUse(*l)))
    {
        return Err(Refusal::Malformed);
    }
    let listed = |l: &Label| match l {
        Label::Int(i) => *i == FORMAT_LABEL || extra_crit.contains(i) || extra.contains(i),
        Label::Text(_) => false,
    };
    let one_signer = matches!(kind, Kind::DeviceCert | Kind::Frame | Kind::Receipt);
    let only = Header {
        alg: if one_signer { h.alg.clone() } else { None },
        crit: h.crit.clone(),
        content_type: h.content_type.clone(),
        key_id: if one_signer {
            h.key_id.clone()
        } else {
            Vec::new()
        },
        rest: h.rest.iter().filter(|(l, _)| listed(l)).cloned().collect(),
        ..Header::default()
    };
    if *h != only {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// A counter signature (RFC 9052 §3.1): coset parses one as a `COSE_Signature`, protected
/// header and all, wherever a header holds it.
const COUNTER_SIGNATURE: i64 = coset::iana::HeaderParameter::CounterSignature as i64;

/// Parse a tagged COSE object without letting coset recurse past [`cbor::MAX_DEPTH`]. coset
/// reads with ciborium's default limit of 256, then decodes each protected header on its own,
/// and a counter signature's in turn: one fresh decode per level, with nothing bounding how
/// many headers nest inside one another's bytes. So the object is read here first with the
/// bound, and each protected header in it too, and a counter signature, which no object of this
/// format carries (spec 1.2), is refused before coset reaches it. The body's `format` is
/// checked here too, before coset refuses what it does not know in a later format's header.
pub(crate) fn from_tagged<T: TaggedCborSerializable>(bytes: &[u8]) -> Result<T, Refusal> {
    let mut rest = bytes;
    let value = cbor::read(&mut rest)?;
    if !rest.is_empty() {
        return Err(Refusal::Malformed);
    }
    let Value::Tag(tag, inner) = value else {
        return Err(Refusal::Malformed);
    };
    if tag != T::TAG {
        return Err(Refusal::Malformed);
    }
    // Both structures are arrays of four, the body's protected header first (RFC 9052 §4).
    let Value::Array(items) = *inner else {
        return Err(Refusal::Malformed);
    };
    let [Value::Bytes(protected), _, _, signatures] = items.as_slice() else {
        return Err(Refusal::Malformed);
    };
    if let Err(refusal) = format(protected) {
        // The object's own encoding comes first, as for an object of this format.
        let object = Value::Tag(tag, Box::new(Value::Array(items)));
        if cbor::encode(&object) != bytes {
            return Err(Refusal::NonCanonical);
        }
        cbor::deterministic(&object)?;
        return Err(refusal);
    }
    headers(&items)?;
    // A COSE_Sign's signatures, each `[protected, unprotected, signature]`.
    if T::TAG == CoseSign::TAG
        && let Value::Array(signatures) = signatures
    {
        for sig in signatures {
            if let Value::Array(sig) = sig {
                headers(sig)?;
            }
        }
    }
    T::from_cbor_value(Value::Array(items)).map_err(|_| Refusal::Malformed)
}

/// Spec 1.2: a verifier checks a body header's `format` before its other labels, so an object
/// of another format is refused for that, whatever else that format puts there. A header that
/// fails is held to its one encoding first; one that passes, `canonical_protected` checks.
fn format(protected: &[u8]) -> Result<(), Refusal> {
    let header = cbor::read(&mut &protected[..])?;
    let Value::Map(entries) = &header else {
        return Err(Refusal::Malformed);
    };
    let label = Value::Integer(FORMAT_LABEL.into());
    let refusal = match entries.iter().find(|(l, _)| *l == label) {
        Some((_, Value::Integer(i))) if *i == FORMAT.into() => return Ok(()),
        Some((_, Value::Integer(_))) => Refusal::UnsupportedFormat,
        _ => Refusal::Malformed,
    };
    if cbor::encode(&header) != protected {
        return Err(Refusal::NonCanonical);
    }
    cbor::deterministic(&header)?;
    Err(refusal)
}

/// The headers that `[protected, unprotected, …]` starts with: the protected one read with the
/// bound, and neither holding a counter signature.
fn headers(items: &[Value]) -> Result<(), Refusal> {
    if let Some(Value::Bytes(protected)) = items.first()
        && !protected.is_empty()
    {
        no_counter_signature(&cbor::read(&mut protected.as_slice())?)?;
    }
    items.get(1).map_or(Ok(()), no_counter_signature)
}

fn no_counter_signature(header: &Value) -> Result<(), Refusal> {
    let label = Value::Integer(COUNTER_SIGNATURE.into());
    match header {
        Value::Map(entries) if entries.iter().any(|(k, _)| *k == label) => Err(Refusal::Malformed),
        _ => Ok(()),
    }
}

pub(crate) fn canonical<T: TaggedCborSerializable + Clone>(
    object: &T,
    bytes: &[u8],
) -> Result<(), Refusal> {
    let again = object
        .clone()
        .to_tagged_vec()
        .map_err(|_| Refusal::Malformed)?;
    if again != bytes {
        return Err(Refusal::NonCanonical);
    }
    Ok(())
}

/// coset keeps a protected header's bytes as received, so re-encoding the object never
/// re-checks them: re-encode the parsed header and compare. coset writes the labels it does
/// not know in the order it read them, so the map's key order is checked on its own as well.
pub(crate) fn canonical_protected(p: &ProtectedHeader) -> Result<(), Refusal> {
    let Some(original) = &p.original_data else {
        return Ok(());
    };
    if original.is_empty() {
        return if p.header.is_empty() {
            Ok(())
        } else {
            Err(Refusal::NonCanonical)
        };
    }
    match p.header.clone().to_vec() {
        Ok(again) if again == *original => {}
        _ => return Err(Refusal::NonCanonical),
    }
    let value = cbor::read(&mut original.as_slice())?;
    cbor::deterministic(&value)
}

/// A signer's place in the order of signatures: by `alg` after `kid`, in the bytewise order
/// of the algorithm's CBOR label.
fn alg_rank(a: Alg) -> u8 {
    match a {
        Alg::Ed25519 => 0,
        Alg::SlhDsaSha2_128s => 1,
    }
}

/// A signer's protected header holds exactly a known `alg` and a 16-byte `kid` (spec 1.2),
/// whether or not the key is one the verifier knows.
fn signer(h: &Header) -> Result<([u8; 16], Alg), Refusal> {
    if !h.crit.is_empty() {
        return Err(Refusal::UnknownCritical);
    }
    let a = h
        .alg
        .as_ref()
        .and_then(Alg::from_cose)
        .ok_or(Refusal::UnknownAlgorithm)?;
    let kid = <[u8; 16]>::try_from(h.key_id.as_slice()).map_err(|_| Refusal::Malformed)?;
    let only = Header {
        alg: h.alg.clone(),
        key_id: h.key_id.clone(),
        ..Header::default()
    };
    if *h != only {
        return Err(Refusal::Malformed);
    }
    Ok((kid, a))
}

/// `encoded`, if its reader would take that many bytes: an encoder refuses past `cap` too.
pub(crate) fn capped(encoded: Vec<u8>, cap: usize) -> Result<Vec<u8>, Refusal> {
    if encoded.len() > cap {
        return Err(Refusal::TooLarge);
    }
    Ok(encoded)
}

/// Sign `payload` with both halves of every signer, in `kid` order; a signer given twice
/// signs once. No signer at all is `Malformed`, as every reader would refuse the object.
pub fn seal_multi(
    kind: Kind,
    payload: Vec<u8>,
    signers: &[&ReleaseSecret],
) -> Result<Vec<u8>, Refusal> {
    if signers.is_empty() {
        return Err(Refusal::Malformed);
    }
    let mut signers = signers.to_vec();
    signers.sort_by_key(|s| s.kid());
    signers.dedup_by_key(|s| s.kid());
    let mut builder = CoseSignBuilder::new()
        .protected(body_header(kind).build())
        .payload(payload);
    for signer in signers {
        for a in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
            let mut h = HeaderBuilder::new().key_id(signer.kid().to_vec()).build();
            h.alg = Some(a.to_cose());
            let sig = CoseSignatureBuilder::new().protected(h).build();
            builder = builder.add_created_signature(sig, b"", |tbs| signer.sign(a, tbs));
        }
    }
    // Cannot fail: `body_header` puts one label in `rest` and a signer's header none, so no
    // `DuplicateMapKey`, and writing into a `Vec` does not fail.
    Ok(builder
        .build()
        .to_tagged_vec()
        .expect("encoding a COSE_Sign cannot fail"))
}

fn parse_multi(bytes: &[u8], kind: Kind, cap: usize) -> Result<CoseSign, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign = from_tagged(bytes)?;
    canonical(&s, bytes)?;
    canonical_protected(&s.protected)?;
    let mut prev: Option<([u8; 16], u8)> = None;
    for sig in &s.signatures {
        canonical_protected(&sig.protected)?;
        if !sig.unprotected.is_empty() {
            return Err(Refusal::Malformed);
        }
        let (kid, a) = signer(&sig.protected.header)?;
        let place = (kid, alg_rank(a));
        if prev.is_some_and(|p| place <= p) {
            return Err(Refusal::NonCanonical);
        }
        prev = Some(place);
    }
    check_body(&s.protected.header, kind, &[], &[])?;
    // One or more signers (spec 1.1, RFC 9052 §4.1): coset decodes an empty array without
    // complaint, and `payload_unverified` must not hand out what no one signed.
    if !s.unprotected.is_empty() || s.payload.is_none() || s.signatures.is_empty() {
        return Err(Refusal::Malformed);
    }
    Ok(s)
}

/// The payload before any signature is checked: only to learn which keys and role to check
/// it against (a baseline store's own keys, a manifest's kind). Never act on it unverified.
pub fn payload_unverified(bytes: &[u8], kind: Kind, cap: usize) -> Result<Vec<u8>, Refusal> {
    Ok(parse_multi(bytes, kind, cap)?.payload.unwrap_or_default())
}

/// The payload, if at least `threshold` distinct keys among `keys` holding `role` signed it
/// with both halves. A signature by a key not in `keys` is ignored once its header has been
/// checked; a bad signature by one that is refuses the whole object.
pub fn open_multi(
    bytes: &[u8],
    kind: Kind,
    cap: usize,
    keys: &[ReleaseKey],
    role: Roles,
    threshold: usize,
) -> Result<Vec<u8>, Refusal> {
    let s = parse_multi(bytes, kind, cap)?;
    let mut halves: BTreeMap<[u8; 16], (bool, bool)> = BTreeMap::new();
    for sig in &s.signatures {
        let (kid, a) = signer(&sig.protected.header)?;
        let Some(key) = keys.iter().find(|k| k.kid() == kid) else {
            continue;
        };
        if !key.verify(a, &s.tbs_data(b"", sig), &sig.signature) {
            return Err(Refusal::BadSignature);
        }
        if !key.roles.contains(role) {
            continue;
        }
        let entry = halves.entry(kid).or_default();
        match a {
            Alg::Ed25519 => entry.0 = true,
            Alg::SlhDsaSha2_128s => entry.1 = true,
        }
    }
    if halves.values().filter(|(ed, slh)| *ed && *slh).count() < threshold.max(1) {
        return Err(Refusal::ThresholdNotMet);
    }
    Ok(s.payload.unwrap_or_default())
}

/// Sign `payload` with one Ed25519 key (device certificates, frames).
pub fn seal_one(kind: Kind, payload: Vec<u8>, signer: &dyn Signer) -> Vec<u8> {
    let mut h = body_header(kind)
        .key_id(alg::kid(&[&signer.public_key()[..]]).to_vec())
        .build();
    h.alg = Some(Alg::Ed25519.to_cose());
    CoseSign1Builder::new()
        .protected(h)
        .payload(payload)
        .create_signature(b"", |tbs| signer.sign(tbs).to_vec())
        .build()
        .to_tagged_vec()
        .expect("encoding a COSE_Sign1 cannot fail")
}

/// A COSE_Sign1 of `kind` in the one form it is written in, its signature not checked.
fn parse_one(bytes: &[u8], kind: Kind, cap: usize) -> Result<CoseSign1, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign1 = from_tagged(bytes)?;
    canonical(&s, bytes)?;
    canonical_protected(&s.protected)?;
    if !s.unprotected.is_empty() {
        return Err(Refusal::Malformed);
    }
    let h = &s.protected.header;
    check_body(h, kind, &[], &[])?;
    if h.alg.as_ref().and_then(Alg::from_cose) != Some(Alg::Ed25519) {
        return Err(Refusal::UnknownAlgorithm);
    }
    Ok(s)
}

/// The payload of a COSE_Sign1 before its signature is checked: for the holder of an object
/// it issued itself, or checked when it took it. Never act on it for one a peer sent.
pub fn payload_one_unverified(bytes: &[u8], kind: Kind, cap: usize) -> Result<Vec<u8>, Refusal> {
    let s = parse_one(bytes, kind, cap)?;
    if s.signature.len() != 64 {
        return Err(Refusal::BadSignature);
    }
    s.payload.ok_or(Refusal::Malformed)
}

pub fn open_one(
    bytes: &[u8],
    kind: Kind,
    cap: usize,
    public: &[u8; 32],
) -> Result<Vec<u8>, Refusal> {
    let s = parse_one(bytes, kind, cap)?;
    if s.protected.header.key_id.as_slice() != &alg::kid(&[&public[..]])[..] {
        return Err(Refusal::BadSignature);
    }
    if !alg::verify_ed25519(public, &s.tbs_data(b""), &s.signature) {
        return Err(Refusal::BadSignature);
    }
    s.payload.ok_or(Refusal::Malformed)
}
