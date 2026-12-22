//! The committed vectors (ADR 0014). Run with SL_REGEN_VECTORS=1 to rewrite them after an
//! intended format change; the diff is then part of the review.
mod common;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use common::{DEVICE_ID, signed_frame, world};
use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::Signer as _;
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind as SignalKind};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::block::{Block, Define, Entry, EntryKind, Leap, TimeAnchor};
use sl_proto::v2::coset::cbor::value::Value as Cbor;
use sl_proto::v2::coset::{CoseSign, CoseSign1, TaggedCborSerializable};
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::MAX_FRAME_RECORDS;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::merkle::MemTree;
use sl_proto::v2::receipt::{Checkpoint, LogEntry, anchor, attach, receipt, verify_evidence};
use sl_proto::v2::trust::TrustStore;
use sl_proto::value::{Value, ValueType};

const T0: u64 = 1_796_000_000_000;

/// Whether a run rewrites the vectors: `SL_REGEN_VECTORS=1` only, so `0` does not.
fn regen_from(var: Option<&str>) -> bool {
    var == Some("1")
}

/// The vectors' directory. In regen mode its first caller in a process rewrites every vector,
/// and the others wait for it: the tests run in parallel, and none may read a set half
/// written. Under nextest each test is its own process and rewrites the set (with the same
/// bytes), so each file is written aside and renamed into place, whole.
fn dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
        if regen_from(std::env::var("SL_REGEN_VECTORS").ok().as_deref()) {
            std::fs::create_dir_all(&dir).unwrap();
            for (name, bytes) in vectors() {
                let aside = dir.join(format!(".{name}.{}", std::process::id()));
                let written = std::fs::write(&aside, bytes)
                    .and_then(|()| std::fs::rename(&aside, dir.join(name)));
                if let Err(e) = written {
                    let _ = std::fs::remove_file(&aside);
                    panic!("{name}: {e}");
                }
            }
        }
        dir
    })
}

fn payload_multi(cose: &[u8]) -> Vec<u8> {
    CoseSign::from_tagged_slice(cose).unwrap().payload.unwrap()
}

fn payload_one(cose: &[u8]) -> Vec<u8> {
    CoseSign1::from_tagged_slice(cose).unwrap().payload.unwrap()
}

fn proof_of(receipt_bytes: &[u8]) -> Vec<u8> {
    let r = CoseSign1::from_tagged_slice(receipt_bytes).unwrap();
    let Cbor::Map(vdp) = &r.unprotected.rest[0].1 else {
        panic!("no vdp")
    };
    let Cbor::Array(proofs) = &vdp[0].1 else {
        panic!("no proofs")
    };
    let Cbor::Bytes(p) = &proofs[0] else {
        panic!("proof not bytes")
    };
    p.clone()
}

fn sample_block() -> Block {
    let mut b = Block::new(3, 1, 1_000_000);
    b.defines.push(Define {
        local_id: 1,
        stable_key: 1_303_060_001,
        path: "environment.wind.speedApparent".into(),
        source: 7,
        value_type: ValueType::F64,
        unit: "m/s".into(),
        kind: SignalKind::Linear,
        scale: Some(-2),
        heartbeat_ms: 60_000,
    });
    b.anchors.push(TimeAnchor {
        mono_ms: 1_000_100,
        utc_ms: T0,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::None,
    });
    b.gaps.push(Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: 2,
        from_mono_ms: 10,
        to_mono_ms: 20,
        lost_first_seq: 0,
        lost_records: 0,
    });
    b.entries.push(Entry {
        mono_ms: 1_000_200,
        utc_ms: T0 - 86_400_000,
        kind: EntryKind::Service,
        text: "Engine serviced: oil, filters, impeller".into(),
        attachments: vec![Sha256::digest(b"invoice").into()],
    });
    for i in 0..5u64 {
        let t = 1_000_000 + i * 2_000;
        b.push_sample(1, Some(-2), t, Value::F64(5.25 + i as f64 / 4.0));
        b.push_sample(2, None, t, Value::F32(i as f32 * 0.5));
        b.push_sample(3, None, t, Value::I64(-(i as i64) * 1_000));
        b.push_sample(4, None, t, Value::Bool(i % 2 == 0));
        b.push_sample(5, None, t, Value::Enum(i as u32));
        b.push_sample(
            6,
            None,
            t,
            Value::Position {
                lat_e7: 503_000_000 + i as i32,
                lon_e7: -12_000_000 - i as i32,
            },
        );
        b.push_sample(7, None, t, Value::Blob(vec![i as u8; 3]));
    }
    b
}

fn block() -> Vec<u8> {
    let mut out = Vec::new();
    sample_block().encode(&mut out).unwrap();
    out
}

fn manifest() -> Manifest {
    Manifest {
        kind: ArtifactKind::Firmware,
        version: 5,
        hardware_id: "signalk-wasm".into(),
        size: 5,
        sha256: Sha256::digest(b"image").into(),
        protocol_versions: vec![2],
        fresh_until_ms: None,
    }
}

fn vectors() -> Vec<(&'static str, Vec<u8>)> {
    let w = world();
    let manifest = manifest();
    let frame = signed_frame(&w, 100, 3);
    let identity = IdentityCert::open(&w.identity_cert, &w.store, None, None).unwrap();
    let cert = DeviceCert::open(&w.device_cert, &identity.public_key).unwrap();
    let header = sl_proto::v2::frame::open(&frame, &cert.public_key)
        .unwrap()
        .header;
    // The log: genesis, the device certificate, the frame.
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    let cert_entry = LogEntry::for_device_cert(&w.device_cert, &cert, T0 + 500);
    tree.push(&cert_entry.to_bytes());
    let entry = LogEntry::for_frame(&frame, &header, T0 + 1_000);
    tree.push(&entry.to_bytes());
    let cp = Checkpoint {
        tree_size: 3,
        checkpoint_ms: T0 + 60_000,
        root: tree.root(),
    };
    let both = [Alg::Ed25519, Alg::SlhDsaSha2_128s];
    let receipts_for = |index: u64| -> Vec<Vec<u8>> {
        let path = tree.inclusion_proof(index, 3).unwrap();
        both.iter()
            .map(|a| receipt(&cp.sign(&w.log, *a), index, &path).unwrap())
            .collect()
    };
    let frame_receipts = receipts_for(2);
    let cert_receipts = receipts_for(1);
    // The daily anchor: a later frame of the same device, the anchored checkpoint and a
    // consistency proof. Not a second genesis entry: spec 3.5 puts genesis at index 0 only.
    // The tokens are placeholders, not real RFC 3161 tokens; spec 3.5 asks for two.
    let mut later = tree.clone();
    let next = signed_frame(&w, 109, 1);
    let next_header = sl_proto::v2::frame::open(&next, &cert.public_key)
        .unwrap()
        .header;
    later.push(&LogEntry::for_frame(&next, &next_header, T0 + 70_000).to_bytes());
    let daily = Checkpoint {
        tree_size: 4,
        checkpoint_ms: T0 + 86_400_000,
        root: later.root(),
    };
    let anchor_bytes = anchor(
        &both
            .iter()
            .map(|a| daily.sign(&w.log, *a))
            .collect::<Vec<_>>(),
        &later.consistency_proof(3, 4).unwrap(),
        &[
            b"placeholder a, not an RFC 3161 token".to_vec(),
            b"placeholder b, not an RFC 3161 token".to_vec(),
        ],
    )
    .unwrap();
    let trust_store = w.store.sign(&[&w.release]).unwrap();
    let pin = Sha256::digest(&trust_store)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        + "\n";
    let release_manifest = manifest.sign(&[&w.release]).unwrap();
    let checkpoint = cp.sign(&w.log, Alg::Ed25519);
    vec![
        ("trust-store.payload.cbor", payload_multi(&trust_store)),
        ("trust-store.pin", pin.into_bytes()),
        ("trust-store.cose", trust_store),
        (
            "release-manifest.payload.cbor",
            payload_multi(&release_manifest),
        ),
        ("release-manifest.cose", release_manifest),
        (
            "identity-cert.payload.cbor",
            payload_multi(&w.identity_cert),
        ),
        ("identity-cert.cose", w.identity_cert.clone()),
        ("device-cert.payload.cbor", payload_one(&w.device_cert)),
        ("device-cert.cose", w.device_cert.clone()),
        (
            "device-cert.evidence.cose",
            attach(&w.device_cert, T0 + 500, &cert_receipts).unwrap(),
        ),
        ("block.bin", block()),
        ("frame.payload.cbor", payload_one(&frame)),
        ("frame.cose", frame.clone()),
        ("log-entry.frame.cbor", entry.to_bytes()),
        ("log-entry.device-cert.cbor", cert_entry.to_bytes()),
        ("checkpoint.cose", checkpoint.clone()),
        (
            "checkpoint.protected.cbor",
            CoseSign1::from_tagged_slice(&checkpoint)
                .unwrap()
                .protected
                .original_data
                .unwrap(),
        ),
        ("inclusion-proof.cbor", proof_of(&frame_receipts[0])),
        (
            "evidence.cose",
            attach(&frame, T0 + 1_000, &frame_receipts).unwrap(),
        ),
        ("anchor.cbor", anchor_bytes),
    ]
}

#[test]
fn committed_vectors_match() {
    for (name, bytes) in vectors() {
        let committed = std::fs::read(dir().join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}; run with SL_REGEN_VECTORS=1"));
        assert!(
            committed == bytes,
            "{name} differs from the committed vector"
        );
    }
}

#[test]
fn generation_is_deterministic() {
    assert_eq!(vectors(), vectors());
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The committed trust store, opened against the committed pin.
fn pinned_store() -> TrustStore {
    let pin_hex = String::from_utf8(read("trust-store.pin")).unwrap();
    let pin: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&pin_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    TrustStore::open_pinned(&[&read("trust-store.cose")], &pin).unwrap()
}

#[test]
fn the_evidence_vector_verifies_from_the_files_and_the_pin_alone() {
    let store = pinned_store();
    let v = verify_evidence(
        &read("evidence.cose"),
        &read("device-cert.evidence.cose"),
        &read("identity-cert.cose"),
        Some(&read("anchor.cbor")),
        &store,
    )
    .unwrap();
    assert_eq!(v.registered_ms, T0 + 1_000);
    assert_eq!(v.leaf_index, 2);
    assert_eq!(v.anchor.unwrap().checkpoint.tree_size, 4);
}

// Each vector also opens through the decoder a device or a verifier runs on it, so a vector
// the library refuses cannot be committed. The CDDL check covers the CBOR files only.

#[test]
fn the_trust_store_vectors_reopen() {
    let store = pinned_store();
    assert_eq!(store, world().store);
    assert_eq!(
        TrustStore::from_payload(&read("trust-store.payload.cbor")).unwrap(),
        store
    );
    assert_eq!(
        read("trust-store.payload.cbor"),
        payload_multi(&read("trust-store.cose"))
    );
}

#[test]
fn the_release_manifest_vectors_reopen() {
    let manifest = Manifest::open(
        &read("release-manifest.cose"),
        &pinned_store(),
        "signalk-wasm",
        None,
        None,
    )
    .unwrap();
    assert_eq!(manifest, self::manifest());
    assert_eq!(
        Manifest::from_payload(&read("release-manifest.payload.cbor")).unwrap(),
        manifest
    );
    assert_eq!(
        read("release-manifest.payload.cbor"),
        payload_multi(&read("release-manifest.cose"))
    );
}

#[test]
fn the_certificate_vectors_reopen() {
    // What `common::world` certifies: the vectors hold these, under its keys.
    let w = world();
    let identity = IdentityCert::open(
        &read("identity-cert.cose"),
        &pinned_store(),
        Some("gateway.example"),
        None,
    )
    .unwrap();
    assert_eq!(
        identity,
        IdentityCert {
            public_key: w.identity.public_key(),
            hostnames: vec!["gateway.example".into()],
            serial: 2,
            hardware_ids: vec![],
        }
    );
    assert_eq!(
        IdentityCert::from_payload(&read("identity-cert.payload.cbor")).unwrap(),
        identity
    );
    assert_eq!(
        read("identity-cert.payload.cbor"),
        payload_multi(&read("identity-cert.cose"))
    );
    let device = DeviceCert::open(&read("device-cert.cose"), &identity.public_key).unwrap();
    assert_eq!(
        device,
        DeviceCert {
            public_key: w.device.public_key(),
            device_id: DEVICE_ID,
            hardware_id: "signalk-wasm".into(),
            serial: 3,
        }
    );
    assert_eq!(
        DeviceCert::from_payload(&read("device-cert.payload.cbor")).unwrap(),
        device
    );
    assert_eq!(
        read("device-cert.payload.cbor"),
        payload_one(&read("device-cert.cose"))
    );
}

#[test]
fn the_frame_vectors_reopen() {
    let identity =
        IdentityCert::open(&read("identity-cert.cose"), &pinned_store(), None, None).unwrap();
    let device = DeviceCert::open(&read("device-cert.cose"), &identity.public_key).unwrap();
    // A frame has no decoder for its payload alone: `open` decodes it after the signature.
    let frame = sl_proto::v2::frame::open(&read("frame.cose"), &device.public_key).unwrap();
    // `common::signed_frame(&w, 100, 3)`: three blocks of three records from sequence 100.
    let h = &frame.header;
    assert_eq!(h.device_id, DEVICE_ID);
    assert_eq!(h.epoch, [2; 16]);
    assert_eq!(h.class, Class::P1);
    assert_eq!((h.first_seq, h.end_seq), (100, 109));
    assert_eq!(h.chain_before, [0; 32]);
    assert_eq!(h.compression, Compression::None);
    assert_eq!(h.boot_ids, vec![1]);
    assert_eq!(frame.blocks.len(), 3);
    assert_eq!(read("frame.payload.cbor"), payload_one(&read("frame.cose")));
}

#[test]
fn the_checkpoint_vectors_reopen() {
    let store = pinned_store();
    let checkpoint = Checkpoint::open(&read("checkpoint.cose"), &store).unwrap();
    // The log entry files are the committed certificate's and frame's entries, and the
    // checkpoint's root is the root of genesis and those two files.
    let identity = IdentityCert::open(&read("identity-cert.cose"), &store, None, None).unwrap();
    let device = DeviceCert::open(&read("device-cert.cose"), &identity.public_key).unwrap();
    let frame = sl_proto::v2::frame::open(&read("frame.cose"), &device.public_key).unwrap();
    assert_eq!(
        read("log-entry.device-cert.cbor"),
        LogEntry::for_device_cert(&read("device-cert.cose"), &device, T0 + 500).to_bytes()
    );
    assert_eq!(
        read("log-entry.frame.cbor"),
        LogEntry::for_frame(&read("frame.cose"), &frame.header, T0 + 1_000).to_bytes()
    );
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    tree.push(&read("log-entry.device-cert.cbor"));
    tree.push(&read("log-entry.frame.cbor"));
    assert_eq!(
        checkpoint,
        Checkpoint {
            tree_size: 3,
            checkpoint_ms: T0 + 60_000,
            root: tree.root(),
        }
    );
    assert_eq!(
        read("checkpoint.protected.cbor"),
        CoseSign1::from_tagged_slice(&read("checkpoint.cose"))
            .unwrap()
            .protected
            .original_data
            .unwrap()
    );
}

#[test]
fn the_block_vector_reopens() {
    let bytes = read("block.bin");
    let block = Block::decode_bounded(&bytes, MAX_FRAME_RECORDS).unwrap();
    assert_eq!(block, sample_block());
    let mut again = Vec::new();
    block.encode(&mut again).unwrap();
    assert_eq!(again, bytes);
}

#[test]
fn only_one_turns_regeneration_on() {
    assert!(regen_from(Some("1")));
    for off in [None, Some("0"), Some(""), Some("true")] {
        assert!(!regen_from(off), "{off:?}");
    }
}
