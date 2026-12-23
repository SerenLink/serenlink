//! The transparency log's objects (spec 3.5, ADR 0012): log entries, signed checkpoints, COSE
//! Receipts of inclusion (RFC 9942 §5.2.1, VDS RFC9162_SHA256), evidence and anchors.
//!
//! - A **log entry** names what was registered, when, and its subject: a frame's device,
//!   epoch, class and sequence range, or a device certificate's device and serial. A monitor
//!   holding the log can therefore find two frames for one range, or two certificates for one
//!   device.
//! - A **checkpoint** is the log's root at a size, signed by one half of a log key within the
//!   key's validity window; a **receipt** is that checkpoint with its root detached and an
//!   inclusion proof added, so one signature serves every entry at that size.
//! - **Evidence** is a frame and its device certificate, each carrying two receipts (both
//!   halves of one log key, same checkpoint) and its registration time in the unprotected
//!   header, as RFC 9943 builds a transparent statement; plus the identity certificate and,
//!   once anchored, an **anchor**: the daily checkpoint, a consistency proof to it, and the
//!   RFC 3161 tokens over it. Without an anchor the times are SerenLink's claim.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use coset::{
    CoseSign1, CoseSign1Builder, Header, HeaderBuilder, Label, RegisteredLabelWithPrivate,
    TaggedCborSerializable,
};
use sha2::{Digest, Sha256};

use super::alg::Alg;
use super::cbor::{self, bytes, uint};
use super::device_cert::DeviceCert;
use super::frame::{self, Frame, FrameHeader};
use super::merkle::{self, Hash, MAX_CONSISTENCY_HASHES, MAX_PROOF_HASHES};
use super::refusal::Refusal;
use super::release::ReleaseSecret;
use super::signed::{self, FORMAT, FORMAT_LABEL, Kind};
use super::trust::TrustStore;

pub const RECEIPTS_LABEL: i64 = 394;
pub const VDS_LABEL: i64 = 395;
pub const VDP_LABEL: i64 = 396;
pub const INCLUSION_PROOFS: i64 = -1;
pub const RFC9162_SHA256: u64 = 1;
pub const TREE_SIZE_LABEL: i64 = -65_539;
pub const CHECKPOINT_MS_LABEL: i64 = -65_540;
pub const REGISTERED_MS_LABEL: i64 = -65_541;
/// An SLH-DSA receipt with a full-length proof is about 10 KB.
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024;
/// Exactly two receipts: the Ed25519 half of one log key, then its SLH-DSA half (spec 3.5).
pub const MAX_RECEIPTS: usize = 2;
pub const MAX_STATEMENT_BYTES: usize =
    frame::MAX_FRAME_BYTES + MAX_RECEIPTS * (MAX_RECEIPT_BYTES + 8) + 64;
/// Room for both checkpoints (about 8 KB), the longest consistency proof (2 KB) and four
/// time-stamp tokens of 13 KiB.
pub const MAX_ANCHOR_BYTES: usize = 64 * 1024;
/// Two independent time-stamping authorities sign each daily checkpoint (spec 3.5).
pub const MIN_TSA_TOKENS: usize = 2;
pub const MAX_TSA_TOKENS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    Genesis,
    Frame {
        device_id: [u8; 16],
        epoch: [u8; 16],
        class: u8,
        first_seq: u64,
        end_seq: u64,
    },
    DeviceCert {
        device_id: [u8; 16],
        serial: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// SHA-256 of the object exactly as signed: tagged, unprotected header empty.
    pub object_hash: [u8; 32],
    pub registered_ms: u64,
    pub subject: Subject,
}

impl LogEntry {
    /// Index 0 of every log, so every real entry's inclusion path is non-empty, as RFC 9942's
    /// inclusion proof requires.
    pub fn genesis(start_ms: u64) -> Self {
        Self {
            object_hash: [0; 32],
            registered_ms: start_ms,
            subject: Subject::Genesis,
        }
    }

    pub fn for_frame(signed_frame: &[u8], header: &FrameHeader, registered_ms: u64) -> Self {
        Self {
            object_hash: Sha256::digest(signed_frame).into(),
            registered_ms,
            subject: Subject::Frame {
                device_id: header.device_id,
                epoch: header.epoch,
                class: header.class as u8,
                first_seq: header.first_seq,
                end_seq: header.end_seq,
            },
        }
    }

    pub fn for_device_cert(signed_cert: &[u8], cert: &DeviceCert, registered_ms: u64) -> Self {
        Self {
            object_hash: Sha256::digest(signed_cert).into(),
            registered_ms,
            subject: Subject::DeviceCert {
                device_id: cert.device_id,
                serial: cert.serial,
            },
        }
    }

    /// `[kind, object_hash, registered_ms, subject…]`: kind 0 genesis, 1 frame, 2 device
    /// certificate.
    pub fn to_bytes(&self) -> Vec<u8> {
        let head = |kind: u64| {
            vec![
                uint(kind),
                bytes(&self.object_hash),
                uint(self.registered_ms),
            ]
        };
        let fields = match self.subject {
            Subject::Genesis => head(0),
            Subject::Frame {
                device_id,
                epoch,
                class,
                first_seq,
                end_seq,
            } => {
                let mut f = head(1);
                f.extend([
                    bytes(&device_id),
                    bytes(&epoch),
                    uint(class.into()),
                    uint(first_seq),
                    uint(end_seq),
                ]);
                f
            }
            Subject::DeviceCert { device_id, serial } => {
                let mut f = head(2);
                f.extend([bytes(&device_id), uint(serial)]);
                f
            }
        };
        cbor::encode(&Value::Array(fields))
    }

    pub fn leaf_hash(&self) -> Hash {
        merkle::leaf_hash(&self.to_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub tree_size: u64,
    pub checkpoint_ms: u64,
    pub root: Hash,
}

fn rest_u64(h: &Header, label: i64) -> Result<u64, Refusal> {
    match h
        .rest
        .iter()
        .find(|(l, _)| *l == Label::Int(label))
        .map(|(_, v)| v)
    {
        Some(v) => cbor::as_u64(v),
        None => Err(Refusal::Malformed),
    }
}

impl Checkpoint {
    fn protected(&self, kid: [u8; 16], alg: Alg) -> Header {
        // coset writes alg, crit, content type and kid, then these in insertion order:
        // 395 before the negative labels, which go by ascending magnitude.
        let mut h = HeaderBuilder::new()
            .content_type(String::from(Kind::Receipt.content_type()))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(TREE_SIZE_LABEL))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(CHECKPOINT_MS_LABEL))
            .key_id(kid.to_vec())
            .value(VDS_LABEL, uint(RFC9162_SHA256))
            .value(FORMAT_LABEL, uint(FORMAT))
            .value(TREE_SIZE_LABEL, uint(self.tree_size))
            .value(CHECKPOINT_MS_LABEL, uint(self.checkpoint_ms))
            .build();
        h.alg = Some(alg.to_cose());
        h
    }

    /// Signed with one half of the log key, root attached: what the gateway hands a device.
    pub fn sign(&self, log: &ReleaseSecret, alg: Alg) -> Vec<u8> {
        CoseSign1Builder::new()
            .protected(self.protected(log.kid(), alg))
            .payload(self.root.to_vec())
            .create_signature(b"", |tbs| log.sign(alg, tbs))
            .build()
            .to_tagged_vec()
            .expect("encoding a COSE_Sign1 cannot fail")
    }

    /// A checkpoint signed by either half of a log key `store` lists (a device's check).
    pub fn open(signed_checkpoint: &[u8], store: &TrustStore) -> Result<Checkpoint, Refusal> {
        Self::open_half(signed_checkpoint, store).map(|(cp, _, _)| cp)
    }

    fn open_half(
        signed_checkpoint: &[u8],
        store: &TrustStore,
    ) -> Result<(Checkpoint, [u8; 16], Alg), Refusal> {
        let s = parse(signed_checkpoint)?;
        if !s.unprotected.is_empty() {
            return Err(Refusal::Malformed);
        }
        let root: Hash = cbor::fixed(s.payload.as_deref().ok_or(Refusal::Malformed)?)?;
        check(&s, &root, store)
    }

    /// What the time-stamping authorities sign: SHA-256 of `[tree_size, checkpoint_ms, root]`.
    pub fn imprint(&self) -> [u8; 32] {
        let statement = Value::Array(vec![
            uint(self.tree_size),
            uint(self.checkpoint_ms),
            bytes(&self.root),
        ]);
        Sha256::digest(cbor::encode(&statement)).into()
    }
}

fn parse(bytes_: &[u8]) -> Result<CoseSign1, Refusal> {
    if bytes_.len() > MAX_RECEIPT_BYTES {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign1 = signed::from_tagged(bytes_)?;
    signed::canonical(&s, bytes_)?;
    signed::canonical_protected(&s.protected)?;
    Ok(s)
}

/// Check a checkpoint's protected header and its signature over `root`, by a log key the
/// store lists, within that key's validity window.
fn check(
    s: &CoseSign1,
    root: &Hash,
    store: &TrustStore,
) -> Result<(Checkpoint, [u8; 16], Alg), Refusal> {
    let h = &s.protected.header;
    signed::check_body(
        h,
        Kind::Receipt,
        &[TREE_SIZE_LABEL, CHECKPOINT_MS_LABEL],
        &[VDS_LABEL],
    )?;
    if rest_u64(h, VDS_LABEL)? != RFC9162_SHA256 {
        return Err(Refusal::Unsupported);
    }
    let alg = h
        .alg
        .as_ref()
        .and_then(Alg::from_cose)
        .ok_or(Refusal::UnknownAlgorithm)?;
    let kid = <[u8; 16]>::try_from(h.key_id.as_slice()).map_err(|_| Refusal::Malformed)?;
    let key = store
        .log_keys()
        .find(|k| k.kid() == kid)
        .ok_or(Refusal::BadSignature)?;
    let mut detached = s.clone();
    detached.payload = None;
    if !key.verify(alg, &detached.tbs_detached_data(root, b""), &s.signature) {
        return Err(Refusal::BadSignature);
    }
    let cp = Checkpoint {
        tree_size: rest_u64(h, TREE_SIZE_LABEL)?,
        checkpoint_ms: rest_u64(h, CHECKPOINT_MS_LABEL)?,
        root: *root,
    };
    if !key.valid_at(cp.checkpoint_ms) {
        return Err(Refusal::Stale);
    }
    Ok((cp, kid, alg))
}

/// A receipt that entry `leaf_index` is in the tree `signed_checkpoint` signs. Leaf 0 is
/// refused, as every reader refuses it: it is the genesis entry's (spec 3.5).
/// So is, as `TooLarge`, a receipt over [`MAX_RECEIPT_BYTES`].
pub fn receipt(
    signed_checkpoint: &[u8],
    leaf_index: u64,
    path: &[Hash],
) -> Result<Vec<u8>, Refusal> {
    let mut s = parse(signed_checkpoint)?;
    let size = rest_u64(&s.protected.header, TREE_SIZE_LABEL)?;
    if leaf_index == 0 || leaf_index >= size || path.is_empty() || path.len() > MAX_PROOF_HASHES {
        return Err(Refusal::Malformed);
    }
    let proof = cbor::encode(&Value::Array(vec![
        uint(size),
        uint(leaf_index),
        Value::Array(path.iter().map(|h| bytes(h)).collect()),
    ]));
    s.payload = None;
    s.unprotected = HeaderBuilder::new()
        .value(
            VDP_LABEL,
            Value::Map(vec![(
                Value::Integer(INCLUSION_PROOFS.into()),
                Value::Array(vec![Value::Bytes(proof)]),
            )]),
        )
        .build();
    let receipt = s.to_tagged_vec().map_err(|_| Refusal::Malformed)?;
    signed::capped(receipt, MAX_RECEIPT_BYTES)
}

/// A proof's hashes, at most `most` of them.
fn hashes(v: &Value, most: usize) -> Result<Vec<Hash>, Refusal> {
    let list = cbor::as_array(v)?;
    if list.len() > most {
        return Err(Refusal::Malformed);
    }
    list.iter()
        .map(|h| cbor::fixed::<32>(cbor::as_bytes(h)?))
        .collect()
}

/// Open a receipt for `entry`, a frame's or a device certificate's: the checkpoint, the leaf
/// index, the key id and the half used.
fn open_receipt(
    bytes_: &[u8],
    entry: &LogEntry,
    store: &TrustStore,
) -> Result<(Checkpoint, u64, [u8; 16], Alg), Refusal> {
    let s = parse(bytes_)?;
    if s.payload.is_some() {
        return Err(Refusal::Malformed);
    }
    let mut u = s.unprotected.clone();
    let rest = core::mem::take(&mut u.rest);
    if !u.is_empty() {
        return Err(Refusal::Malformed);
    }
    let proof_bytes = match rest.as_slice() {
        [(Label::Int(VDP_LABEL), Value::Map(vdp))] => match vdp.as_slice() {
            [(Value::Integer(k), Value::Array(proofs))]
                if i64::try_from(*k).ok() == Some(INCLUSION_PROOFS) && proofs.len() == 1 =>
            {
                cbor::as_bytes(&proofs[0])?
            }
            _ => return Err(Refusal::Malformed),
        },
        _ => return Err(Refusal::Malformed),
    };
    let proof = cbor::read(&mut &proof_bytes[..])?;
    if cbor::encode(&proof) != proof_bytes {
        return Err(Refusal::NonCanonical);
    }
    let [size, index, path] = cbor::as_array(&proof)? else {
        return Err(Refusal::Malformed);
    };
    let (size, index) = (cbor::as_u64(size)?, cbor::as_u64(index)?);
    // Leaf 0 is the genesis entry's, and evidence carries no receipt for that (spec 3.5).
    if index == 0 {
        return Err(Refusal::Malformed);
    }
    let path = hashes(path, MAX_PROOF_HASHES)?;
    if path.is_empty() {
        return Err(Refusal::Malformed);
    }
    let root = merkle::root_from_inclusion(&entry.leaf_hash(), index, size, &path)
        .ok_or(Refusal::Malformed)?;
    let (cp, kid, alg) = check(&s, &root, store)?;
    if cp.tree_size != size {
        return Err(Refusal::Malformed);
    }
    Ok((cp, index, kid, alg))
}

/// Two signatures as one hybrid pair: the Ed25519 half of a log key, then the SLH-DSA half
/// of the same key. The other order is a second encoding of the same object.
fn hybrid_pair(first: ([u8; 16], Alg), second: ([u8; 16], Alg)) -> Result<(), Refusal> {
    if first.0 != second.0 || first.1 == second.1 {
        return Err(Refusal::ThresholdNotMet);
    }
    if first.1 != Alg::Ed25519 {
        return Err(Refusal::NonCanonical);
    }
    Ok(())
}

/// Receipts for one entry: exactly both halves of one log key, Ed25519 first, from one
/// checkpoint taken no earlier than the registration.
fn open_receipts(
    receipts: &[Value],
    entry: &LogEntry,
    store: &TrustStore,
) -> Result<(Checkpoint, u64), Refusal> {
    let opened = receipts
        .iter()
        .map(|r| open_receipt(cbor::as_bytes(r)?, entry, store))
        .collect::<Result<Vec<_>, _>>()?;
    let [(cp, index, kid, alg), (cp2, index2, kid2, alg2)] = opened.as_slice() else {
        // `detach` admits one or two: one is a single half.
        return Err(Refusal::ThresholdNotMet);
    };
    if (cp, index) != (cp2, index2) {
        return Err(Refusal::Malformed);
    }
    hybrid_pair((*kid, *alg), (*kid2, *alg2))?;
    if entry.registered_ms > cp.checkpoint_ms {
        return Err(Refusal::Malformed);
    }
    Ok((*cp, *index))
}

/// The caps on an encoded receipt or checkpoint, as `parse` applies them.
fn within_cap(items: &[Vec<u8>]) -> Result<(), Refusal> {
    if items.iter().any(|i| i.len() > MAX_RECEIPT_BYTES) {
        return Err(Refusal::TooLarge);
    }
    Ok(())
}

/// A signed object as evidence: its receipts and registration time in the unprotected header.
/// It refuses, as `verify_evidence` does, one receipt alone (`ThresholdNotMet`), none or more
/// than two (`Malformed`), and a receipt or a statement over its cap (`TooLarge`). It does not
/// open the receipts: that takes the log's entry and the trust store.
pub fn attach(
    signed_object: &[u8],
    registered_ms: u64,
    receipts: &[Vec<u8>],
) -> Result<Vec<u8>, Refusal> {
    let mut s: CoseSign1 = signed::from_tagged(signed_object)?;
    if !s.unprotected.is_empty() || receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
        return Err(Refusal::Malformed);
    }
    if receipts.len() < MAX_RECEIPTS {
        return Err(Refusal::ThresholdNotMet);
    }
    within_cap(receipts)?;
    s.unprotected = HeaderBuilder::new()
        .value(
            RECEIPTS_LABEL,
            Value::Array(receipts.iter().map(|r| Value::Bytes(r.clone())).collect()),
        )
        .value(REGISTERED_MS_LABEL, uint(registered_ms))
        .build();
    let statement = s.to_tagged_vec().map_err(|_| Refusal::Malformed)?;
    signed::capped(statement, MAX_STATEMENT_BYTES)
}

/// Split a transparent statement into the object as signed, its receipts and its time.
fn detach(statement: &[u8]) -> Result<(Vec<u8>, Vec<Value>, u64), Refusal> {
    if statement.len() > MAX_STATEMENT_BYTES {
        return Err(Refusal::TooLarge);
    }
    let mut s: CoseSign1 = signed::from_tagged(statement)?;
    signed::canonical(&s, statement)?;
    let mut u = core::mem::take(&mut s.unprotected);
    let rest = core::mem::take(&mut u.rest);
    if !u.is_empty() {
        return Err(Refusal::Malformed);
    }
    let (receipts, registered_ms) = match rest.as_slice() {
        [
            (Label::Int(RECEIPTS_LABEL), Value::Array(r)),
            (Label::Int(REGISTERED_MS_LABEL), ms),
        ] => (r.clone(), cbor::as_u64(ms)?),
        _ => return Err(Refusal::Malformed),
    };
    if receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
        return Err(Refusal::Malformed);
    }
    let signed_object = s.to_tagged_vec().map_err(|_| Refusal::Malformed)?;
    Ok((signed_object, receipts, registered_ms))
}

/// The anchor: the daily checkpoint signed by both halves of one log key, a consistency proof
/// from an evidence checkpoint to it, and RFC 3161 time-stamp tokens over its `imprint`. It
/// refuses, as `verify_evidence` does, other than two checkpoints, more than
/// [`MAX_CONSISTENCY_HASHES`] hashes and other than two to four tokens (`Malformed`), and a
/// checkpoint or an anchor over its cap (`TooLarge`). It does not open the checkpoints: that
/// takes the trust store.
pub fn anchor(
    signed_checkpoints: &[Vec<u8>],
    consistency: &[Hash],
    tsa_tokens: &[Vec<u8>],
) -> Result<Vec<u8>, Refusal> {
    if signed_checkpoints.len() != 2
        || consistency.len() > MAX_CONSISTENCY_HASHES
        || !(MIN_TSA_TOKENS..=MAX_TSA_TOKENS).contains(&tsa_tokens.len())
    {
        return Err(Refusal::Malformed);
    }
    within_cap(signed_checkpoints)?;
    let encoded = cbor::encode(&cbor::map(vec![
        (
            1,
            Value::Array(
                signed_checkpoints
                    .iter()
                    .map(|c| Value::Bytes(c.clone()))
                    .collect(),
            ),
        ),
        (
            2,
            Value::Array(consistency.iter().map(|h| bytes(h)).collect()),
        ),
        (
            3,
            Value::Array(tsa_tokens.iter().map(|t| Value::Bytes(t.clone())).collect()),
        ),
    ]));
    signed::capped(encoded, MAX_ANCHOR_BYTES)
}

/// A verified anchor. The time-stamp tokens are CMS signatures this `no_std` library does
/// not check: a full verifier checks each against `imprint` and its authority's certificate
/// before reporting their time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReport {
    pub checkpoint: Checkpoint,
    pub imprint: [u8; 32],
    pub tsa_tokens: Vec<Vec<u8>>,
}

fn open_anchor(
    bytes_: &[u8],
    from: &Checkpoint,
    store: &TrustStore,
) -> Result<AnchorReport, Refusal> {
    let m = cbor::decode(bytes_, MAX_ANCHOR_BYTES, &[1, 2, 3])?;
    let signed = m.array(1)?;
    if signed.len() != 2 {
        return Err(Refusal::Malformed);
    }
    let a = Checkpoint::open_half(cbor::as_bytes(&signed[0])?, store)?;
    let b = Checkpoint::open_half(cbor::as_bytes(&signed[1])?, store)?;
    if a.0 != b.0 {
        return Err(Refusal::ThresholdNotMet);
    }
    hybrid_pair((a.1, a.2), (b.1, b.2))?;
    let checkpoint = a.0;
    let path = hashes(m.req(2)?, MAX_CONSISTENCY_HASHES)?;
    if checkpoint.checkpoint_ms < from.checkpoint_ms
        || !merkle::verify_consistency(
            from.tree_size,
            &from.root,
            checkpoint.tree_size,
            &checkpoint.root,
            &path,
        )
    {
        return Err(Refusal::BrokenChain);
    }
    let tokens = m.array(3)?;
    if tokens.len() < MIN_TSA_TOKENS || tokens.len() > MAX_TSA_TOKENS {
        return Err(Refusal::Malformed);
    }
    Ok(AnchorReport {
        checkpoint,
        imprint: checkpoint.imprint(),
        tsa_tokens: tokens
            .iter()
            .map(|t| cbor::as_bytes(t).map(<[u8]>::to_vec))
            .collect::<Result<_, _>>()?,
    })
}

/// How the device key is protected (ADR 0013). Only verified attestation can raise it; none
/// exists yet, so every device is reported as software-held, whatever hardware id it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProtection {
    Software,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub frame: Frame,
    pub device: DeviceCert,
    pub registered_ms: u64,
    pub device_cert_registered_ms: u64,
    pub leaf_index: u64,
    pub checkpoint: Checkpoint,
    pub anchor: Option<AnchorReport>,
    pub key_protection: KeyProtection,
}

impl Evidence {
    /// Registration time minus the last sample's UTC time: how long after the data the log
    /// saw it. `None` if the frame has no anchored samples, or if the difference does not fit
    /// an `i64`: sample times come from device-signed anchors and can be any `u64`.
    pub fn lag_ms(&self) -> Option<i64> {
        let (_, last) = self.frame.summary.data_utc_ms?;
        i64::try_from(i128::from(self.registered_ms) - i128::from(last)).ok()
    }
}

/// What an insurer runs (spec goal 1). `frame` and `device_cert` are transparent statements;
/// `store` must come from a pinned root (`TrustStore::open_pinned`), never from the evidence.
pub fn verify_evidence(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    anchor: Option<&[u8]>,
    store: &TrustStore,
) -> Result<Evidence, Refusal> {
    let (signed_frame, frame_receipts, registered_ms) = detach(frame)?;
    let (signed_cert, cert_receipts, cert_ms) = detach(device_cert)?;
    let (frame, device) = frame::verify_chain_at(
        &signed_frame,
        &signed_cert,
        identity_cert,
        store,
        Some(registered_ms),
        Some(cert_ms),
    )?;
    let entry = LogEntry::for_frame(&signed_frame, &frame.header, registered_ms);
    let (checkpoint, leaf_index) = open_receipts(&frame_receipts, &entry, store)?;
    // The device's certificate was in the log before the frame, under the same checkpoint:
    // earlier in the log's order, not only by the time it claims, which the log sets.
    let cert_entry = LogEntry::for_device_cert(&signed_cert, &device, cert_ms);
    let (cert_checkpoint, cert_index) = open_receipts(&cert_receipts, &cert_entry, store)?;
    if cert_checkpoint != checkpoint || cert_ms > registered_ms || cert_index >= leaf_index {
        return Err(Refusal::Malformed);
    }
    let anchor = match anchor {
        Some(a) => Some(open_anchor(a, &checkpoint, store)?),
        None => None,
    };
    Ok(Evidence {
        frame,
        device,
        registered_ms,
        device_cert_registered_ms: cert_ms,
        leaf_index,
        checkpoint,
        anchor,
        key_protection: KeyProtection::Software,
    })
}
