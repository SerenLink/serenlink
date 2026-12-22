#![allow(dead_code)]
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{self, FrameHeader, SealedBlock};
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{Thresholds, TrustStore};
use sl_proto::value::Value;

/// A release key from fixed seeds, distinct per `n`.
pub fn secret(n: u8) -> ReleaseSecret {
    ReleaseSecret::from_seeds(&[n; 32], &[n.wrapping_add(100); 48])
}

pub const DEVICE_ID: [u8; 16] = [7; 16];

/// One release key (every role), one log key, a server identity and a device, all certified.
pub struct World {
    pub release: ReleaseSecret,
    pub log: ReleaseSecret,
    pub store: TrustStore,
    pub identity: KeySigner,
    pub identity_cert: Vec<u8>,
    pub device: KeySigner,
    pub device_cert: Vec<u8>,
}

pub fn world() -> World {
    let release = secret(1);
    let log = secret(9);
    let store = TrustStore {
        version: 1,
        fresh_until_ms: 2_000_000_000_000,
        release_keys: vec![release.public(Roles::ALL), log.public(Roles::LOG)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        identity_floor: vec![],
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
        revoked_devices: vec![],
    };
    // Not [9; 32]: that is the log key's Ed25519 seed, and the vectors must tell them apart.
    let identity = KeySigner::from_seed([11; 32]);
    let identity_cert = IdentityCert {
        public_key: identity.public_key(),
        hostnames: vec!["gateway.example".into()],
        serial: 2,
        hardware_ids: vec![],
    }
    .sign(&[&release])
    .unwrap();
    let device = KeySigner::from_seed([5; 32]);
    let device_cert = DeviceCert {
        public_key: device.public_key(),
        device_id: DEVICE_ID,
        hardware_id: "signalk-wasm".into(),
        serial: 3,
    }
    .sign(&identity)
    .unwrap();
    World {
        release,
        log,
        store,
        identity,
        identity_cert,
        device,
        device_cert,
    }
}

/// `n` sealed blocks of three scaled samples each, numbered from `first_seq`.
pub fn sealed_blocks(n: u64, first_seq: u64) -> Vec<SealedBlock> {
    let mut seq = first_seq;
    (0..n)
        .map(|i| {
            let mut b = Block::new(1, 1, i * 5_000);
            for j in 0..3u64 {
                b.push_sample(
                    1,
                    Some(-2),
                    i * 5_000 + j * 1_000,
                    Value::F64(12.5 + j as f64),
                );
            }
            let mut encoded = Vec::new();
            b.encode(&mut encoded).unwrap();
            let sealed = SealedBlock {
                first_seq: seq,
                count: b.record_count(),
                encoded,
            };
            seq += u64::from(sealed.count);
            sealed
        })
        .collect()
}

/// A frame of `n` blocks from `first_seq`, signed by the world's device.
pub fn signed_frame(w: &World, first_seq: u64, n: u64) -> Vec<u8> {
    let header = FrameHeader {
        device_id: DEVICE_ID,
        epoch: [2; 16],
        class: Class::P1,
        first_seq,
        end_seq: 0,
        chain_before: [0; 32],
        chain_after: [0; 32],
        compression: Compression::None,
        boot_ids: vec![1],
    };
    frame::seal(&header, &sealed_blocks(n, first_seq), &w.device).unwrap()
}

fn cbor(v: &sl_proto::v2::coset::cbor::value::Value) -> Vec<u8> {
    let mut out = Vec::new();
    sl_proto::v2::coset::cbor::ser::into_writer(v, &mut out).unwrap();
    out
}

/// `depth` one-element arrays around 5 written as `0x18 0x05`: nested `depth` deep and not
/// deterministic, so a decoder that reads it all refuses it as `NonCanonical`, and one that
/// stops at the nesting bound as `Malformed`.
pub fn deep(depth: usize) -> Vec<u8> {
    let mut b = vec![0x81; depth];
    b.extend([0x18, 0x05]);
    b
}

/// `{1000: value}`, `value` given as raw CBOR.
pub fn under_1000(value: &[u8]) -> Vec<u8> {
    let mut b = vec![0xa1, 0x19, 0x03, 0xe8];
    b.extend_from_slice(value);
    b
}

/// A protected header holding a counter signature (label 7) whose protected header holds
/// another, `levels` deep. coset decodes each level's header on its own, with a fresh
/// recursion limit, so the bstrs nest where no depth limit sees them.
pub fn countersigned(levels: usize) -> Vec<u8> {
    use sl_proto::v2::coset::cbor::value::Value;
    let mut h = vec![0xa0];
    for _ in 0..levels {
        let mut next = vec![0xa1, 0x07, 0x83];
        next.extend(cbor(&Value::Bytes(h)));
        next.extend([0xa0, 0x40]);
        h = next;
    }
    h
}

/// A tagged COSE_Sign1 or COSE_Sign with its body's unprotected header replaced by `header`,
/// given as raw CBOR.
pub fn with_unprotected(object: &[u8], header: &[u8]) -> Vec<u8> {
    use sl_proto::v2::coset::cbor::value::Value;
    let Value::Tag(tag, inner) = sl_proto::v2::coset::cbor::de::from_reader(object).unwrap() else {
        panic!("not a tagged object")
    };
    let Value::Array(items) = *inner else {
        panic!("not a COSE structure")
    };
    assert_eq!(items.len(), 4);
    let mut out = cbor(&Value::Tag(tag, Box::new(Value::Array(vec![]))));
    *out.last_mut().unwrap() = 0x84;
    out.extend(cbor(&items[0]));
    out.extend_from_slice(header);
    for item in &items[2..] {
        out.extend(cbor(item));
    }
    out
}
