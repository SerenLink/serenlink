//! The test identity: what it signs verifies, and what it signed once it need not sign again.
use std::path::{Path, PathBuf};

use sl_proto::artifact::ArtifactKind;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::trust::TrustStore;
use sl_server_core::test_identity::{
    HARDWARE_ID, RELEASE_SEED, ROGUE_SEED, device_cert, identity, manifest, manifest_for,
    sign_manifest, signed_once, trust, trust_store,
};

fn cache() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-signatures")
}

/// A kind, its signers and a payload.
type Signing<'a> = (&'a str, &'a [[u8; 32]], &'a [u8]);

/// A payload no other run used, so the first call finds nothing kept.
fn fresh_payload(test: &str) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    format!("{test} {} {}", std::process::id(), now.as_nanos()).into_bytes()
}

fn kept_as(signed: &[u8]) -> Vec<PathBuf> {
    std::fs::read_dir(cache())
        .unwrap()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.starts_with(signed)))
        .collect()
}

#[test]
fn what_was_signed_once_is_kept() {
    let payload = fresh_payload("kept");
    let signed = [b"signed: ", &payload[..]].concat();
    let first = signed_once("test", &[[1; 32]], &payload, || signed.clone());
    assert_eq!(first, signed);
    let again = signed_once("test", &[[1; 32]], &payload, || panic!("signed twice"));
    assert_eq!(again, signed);
    for path in kept_as(&signed) {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn a_damaged_file_is_made_again() {
    let payload = fresh_payload("damaged");
    let signed = [b"signed: ", &payload[..]].concat();
    signed_once("test", &[[1; 32]], &payload, || signed.clone());
    let files = kept_as(&signed);
    assert_eq!(files.len(), 1);
    let whole = std::fs::read(&files[0]).unwrap();
    for at in [0, signed.len(), whole.len() - 1] {
        let mut rotten = whole.clone();
        rotten[at] ^= 1;
        std::fs::write(&files[0], rotten).unwrap();
        let mut calls = 0;
        let again = signed_once("test", &[[1; 32]], &payload, || {
            calls += 1;
            signed.clone()
        });
        assert_eq!((again, calls), (signed.clone(), 1), "byte {at}");
        assert_eq!(std::fs::read(&files[0]).unwrap(), whole, "byte {at}");
    }
    std::fs::remove_file(&files[0]).unwrap();
}

#[test]
fn all_that_decides_a_signature_has_a_file_of_its_own() {
    let payload = fresh_payload("apart");
    let longer = [&payload[..], b"!"].concat();
    let cases: [Signing; 5] = [
        ("one", &[[1; 32]], &payload),
        ("two", &[[1; 32]], &payload),
        ("one", &[[2; 32]], &payload),
        ("one", &[[1; 32], [2; 32]], &payload),
        ("one", &[[1; 32]], &longer),
    ];
    let mark = |i: usize| [&payload[..], format!(" case {i}").as_bytes()].concat();
    for (i, (kind, signers, payload)) in cases.iter().enumerate() {
        assert_eq!(signed_once(kind, signers, payload, || mark(i)), mark(i));
    }
    for (i, (kind, signers, payload)) in cases.iter().enumerate() {
        let kept = signed_once(kind, signers, payload, || panic!("case {i} not kept"));
        assert_eq!(kept, mark(i));
        for path in kept_as(&mark(i)) {
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
fn the_test_objects_verify() {
    let store = TrustStore::open_baseline(&trust_store()).unwrap();
    assert_eq!(store, trust());
    let id = identity("ingest.test");
    let device = [0xd1; 16];
    let cert = DeviceCert::open(&device_cert(&device, &[7; 32]), &id.public_key()).unwrap();
    assert_eq!((cert.device_id, cert.public_key), (device, [7; 32]));
    assert_eq!(cert.hardware_id, HARDWARE_ID);
    let other = device_cert(&[0xd2; 16], &[7; 32]);
    let other = DeviceCert::open(&other, &id.public_key()).unwrap();
    assert_ne!(cert.serial, other.serial, "serials are unique");
    for kind in ArtifactKind::ALL {
        let open = |signed: &[u8]| Manifest::open(signed, &store, HARDWARE_ID, Some(1), Some(9));
        let m = manifest_for(kind, 2, b"body");
        assert_eq!(open(&manifest(kind, 2, b"body")), Ok(m.clone()));
        assert!(m.body_matches(b"body"));
        assert_eq!(
            open(&sign_manifest(&m, &[ROGUE_SEED])),
            Err(Refusal::ThresholdNotMet)
        );
        assert!(open(&sign_manifest(&m, &[RELEASE_SEED, ROGUE_SEED])).is_ok());
    }
}
