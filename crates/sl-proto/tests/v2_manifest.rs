mod common;

use common::secret;
use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::v2::cbor::{self, bytes, map, text, uint};
use sl_proto::v2::coset::cbor::value::Value;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::signed::{self, Kind};
use sl_proto::v2::trust::{Thresholds, TrustStore};

fn store_with(key: &ReleaseSecret, roles: Roles) -> TrustStore {
    TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![key.public(roles)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        identity_floor: vec![],
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
        revoked_devices: vec![],
    }
}

/// `m` signed as given: `Manifest::sign`'s own checks bypassed.
fn hand_signed(m: &Manifest, key: &ReleaseSecret) -> Vec<u8> {
    signed::seal_multi(Kind::ReleaseManifest, m.to_payload(), &[key]).unwrap()
}

fn firmware(body: &[u8]) -> Manifest {
    Manifest {
        kind: ArtifactKind::Firmware,
        version: 5,
        hardware_id: "pi-linux-arm64".into(),
        size: body.len() as u64,
        sha256: Sha256::digest(body).into(),
        protocol_versions: vec![2],
        fresh_until_ms: None,
    }
}

#[test]
fn a_manifest_opens_for_its_hardware_and_matches_its_body() {
    let k = secret(1);
    let m = firmware(b"image");
    let opened = Manifest::open(
        &m.sign(&[&k]).unwrap(),
        &store_with(&k, Roles::ALL),
        "pi-linux-arm64",
        None,
        None,
    )
    .unwrap();
    assert_eq!(opened, m);
    assert!(opened.body_matches(b"image"));
    assert!(!opened.body_matches(b"imagf"));
}

#[test]
fn another_hardware_is_refused() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]).unwrap();
    assert_eq!(
        Manifest::open(
            &signed,
            &store_with(&k, Roles::ALL),
            "esp32s3-v1",
            None,
            None
        ),
        Err(Refusal::WrongHardware)
    );
}

#[test]
fn a_key_without_the_firmware_role_cannot_sign_firmware() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]).unwrap();
    assert_eq!(
        Manifest::open(
            &signed,
            &store_with(&k, Roles::TABLES),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn a_stale_manifest_is_refused_only_when_time_is_known() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Tables;
    m.fresh_until_ms = Some(1_000);
    let signed = m.sign(&[&k]).unwrap();
    let s = store_with(&k, Roles::ALL);
    assert_eq!(
        Manifest::open(&signed, &s, "pi-linux-arm64", None, Some(1_001)),
        Err(Refusal::Stale)
    );
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", None, Some(1_000)).is_ok());
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", None, None).is_ok());
}

#[test]
fn an_older_or_equal_version_is_not_installed_again() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]).unwrap();
    let s = store_with(&k, Roles::ALL);
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", Some(4), None).is_ok());
    assert_eq!(
        Manifest::open(&signed, &s, "pi-linux-arm64", Some(5), None),
        Err(Refusal::NotNewer)
    );
}

#[test]
fn a_v2_trust_store_fits_a_trust_manifest() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Trust;
    m.size = 24 * 1024;
    assert!(
        Manifest::open(
            &m.sign(&[&k]).unwrap(),
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        )
        .is_ok()
    );
}

#[test]
fn a_body_over_its_kind_limit_is_refused() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Configuration;
    m.fresh_until_ms = Some(u64::MAX);
    m.size = 64 * 1024 + 1;
    assert_eq!(m.sign(&[&k]), Err(Refusal::TooLarge));
    assert_eq!(
        Manifest::open(
            &hand_signed(&m, &k),
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::TooLarge)
    );
}

/// The payload fields of `firmware(b"image")`, to edit by hand.
fn fields() -> Vec<(u64, Value)> {
    vec![
        (1, uint(ArtifactKind::Firmware as u64)),
        (2, uint(5)),
        (3, text("pi-linux-arm64")),
        (4, uint(5)),
        (5, bytes(&Sha256::digest(b"image"))),
        (6, Value::Array(vec![uint(2)])),
    ]
}

fn with(key: u64, value: Value) -> Vec<u8> {
    let mut f = fields();
    f.retain(|(k, _)| *k != key);
    f.push((key, value));
    cbor::encode(&map(f))
}

#[test]
fn the_hand_built_payload_is_the_firmware_manifest() {
    assert_eq!(
        cbor::encode(&map(fields())),
        firmware(b"image").to_payload()
    );
}

#[test]
fn a_manifest_round_trips_with_several_protocol_versions_and_freshness() {
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Tables;
    m.protocol_versions = vec![2, 3, 70_000];
    m.fresh_until_ms = Some(1_700_000_000_000);
    assert_eq!(Manifest::from_payload(&m.to_payload()), Ok(m));
}

#[test]
fn tables_and_config_manifests_must_carry_fresh_until() {
    let k = secret(1);
    let s = store_with(&k, Roles::ALL);
    for kind in [ArtifactKind::Tables, ArtifactKind::Configuration] {
        let mut m = firmware(b"image");
        m.kind = kind;
        assert_eq!(
            Manifest::from_payload(&m.to_payload()),
            Err(Refusal::Malformed)
        );
        assert_eq!(m.sign(&[&k]), Err(Refusal::Malformed));
        assert_eq!(
            Manifest::open(&hand_signed(&m, &k), &s, "pi-linux-arm64", None, None),
            Err(Refusal::Malformed)
        );
        m.fresh_until_ms = Some(1_000);
        assert!(Manifest::open(&m.sign(&[&k]).unwrap(), &s, "pi-linux-arm64", None, None).is_ok());
    }
}

#[test]
fn firmware_and_trust_manifests_may_carry_fresh_until() {
    for kind in [ArtifactKind::Firmware, ArtifactKind::Trust] {
        let mut m = firmware(b"image");
        m.kind = kind;
        assert_eq!(Manifest::from_payload(&m.to_payload()), Ok(m.clone()));
        m.fresh_until_ms = Some(1_000);
        assert_eq!(Manifest::from_payload(&m.to_payload()), Ok(m));
    }
}

#[test]
fn an_empty_body_is_refused() {
    let k = secret(1);
    let m = firmware(b"");
    assert_eq!(
        Manifest::from_payload(&m.to_payload()),
        Err(Refusal::Malformed)
    );
    assert_eq!(m.sign(&[&k]), Err(Refusal::Malformed));
    assert_eq!(
        Manifest::open(
            &hand_signed(&m, &k),
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::Malformed)
    );
}

#[test]
fn protocol_versions_are_capped_at_16() {
    let mut m = firmware(b"image");
    m.protocol_versions = (1..=16).collect();
    assert!(Manifest::from_payload(&m.to_payload()).is_ok());
    m.protocol_versions = (1..=17).collect();
    assert_eq!(
        Manifest::from_payload(&m.to_payload()),
        Err(Refusal::TooLarge)
    );
    assert_eq!(m.sign(&[&secret(1)]), Err(Refusal::TooLarge));
}

#[test]
fn protocol_versions_are_strictly_ascending_for_decoder_and_encoder() {
    let key = secret(1);
    let mut m = firmware(b"image");
    // By value: 3 comes before 256, whatever their bytes.
    for versions in [vec![2, 3], vec![3, 256], vec![0, u32::MAX]] {
        m.protocol_versions = versions;
        assert_eq!(Manifest::from_payload(&m.to_payload()), Ok(m.clone()));
        assert!(m.sign(&[&key]).is_ok());
    }
    for versions in [vec![3, 2], vec![256, 3], vec![2, 2], vec![2, 3, 3]] {
        m.protocol_versions = versions;
        assert_eq!(
            Manifest::from_payload(&m.to_payload()),
            Err(Refusal::NonCanonical),
            "{m:?}"
        );
        assert_eq!(m.sign(&[&key]), Err(Refusal::NonCanonical), "{m:?}");
    }
}

#[test]
fn an_empty_protocol_versions_is_refused_by_decoder_and_encoder() {
    assert_eq!(
        Manifest::from_payload(&with(6, Value::Array(vec![]))),
        Err(Refusal::Malformed)
    );
    let mut m = firmware(b"image");
    m.protocol_versions = vec![];
    assert_eq!(m.sign(&[&secret(1)]), Err(Refusal::Malformed));
    let k = secret(1);
    let signed = hand_signed(&m, &k);
    assert_eq!(
        Manifest::open(
            &signed,
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_hardware_id_is_1_to_64_bytes() {
    let mut m = firmware(b"image");
    m.hardware_id = "a".repeat(64);
    assert!(Manifest::from_payload(&m.to_payload()).is_ok());
    for id in ["a".repeat(65), String::new()] {
        m.hardware_id = id;
        assert_eq!(
            Manifest::from_payload(&m.to_payload()),
            Err(Refusal::Malformed)
        );
        assert_eq!(m.sign(&[&secret(1)]), Err(Refusal::Malformed));
    }
}

#[test]
fn an_unknown_kind_is_refused() {
    for kind in [0, 5] {
        assert_eq!(
            Manifest::from_payload(&with(1, uint(kind))),
            Err(Refusal::Malformed)
        );
    }
}

#[test]
fn versions_beyond_u32_are_refused() {
    let big = u64::from(u32::MAX) + 1;
    assert_eq!(
        Manifest::from_payload(&with(2, uint(big))),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        Manifest::from_payload(&with(6, Value::Array(vec![uint(big)]))),
        Err(Refusal::Malformed)
    );
}

#[test]
fn an_unknown_key_below_1000_is_refused_and_from_1000_ignored() {
    assert_eq!(
        Manifest::from_payload(&with(8, uint(0))),
        Err(Refusal::UnknownCritical)
    );
    assert_eq!(
        Manifest::from_payload(&with(1000, uint(0))),
        Ok(firmware(b"image"))
    );
}

#[test]
fn a_non_canonical_payload_is_refused() {
    // The firmware manifest's fields, keys 2 and 1 swapped.
    let mut f = map(fields());
    if let Value::Map(entries) = &mut f {
        entries.swap(0, 1);
    }
    assert_eq!(
        Manifest::from_payload(&cbor::encode(&f)),
        Err(Refusal::NonCanonical)
    );
}

#[test]
fn a_threshold_of_two_is_not_met_by_one_key() {
    let (a, b) = (secret(1), secret(2));
    let mut s = store_with(&a, Roles::ALL);
    s.release_keys.push(b.public(Roles::ALL));
    s.thresholds.firmware = 2;
    let m = firmware(b"image");
    assert_eq!(
        Manifest::open(&m.sign(&[&a]).unwrap(), &s, "pi-linux-arm64", None, None),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn a_bad_signature_is_refused() {
    let k = secret(1);
    let mut signed = firmware(b"image").sign(&[&k]).unwrap();
    // The last byte is the last byte of the SLH-DSA signature.
    *signed.last_mut().unwrap() ^= 1;
    assert_eq!(
        Manifest::open(
            &signed,
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn a_manifest_sealed_as_another_kind_is_refused() {
    let k = secret(1);
    let signed =
        signed::seal_multi(Kind::TrustStore, firmware(b"image").to_payload(), &[&k]).unwrap();
    assert_eq!(
        Manifest::open(
            &signed,
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::WrongContentType)
    );
}

#[test]
fn a_threshold_of_two_is_met_by_two_release_keys() {
    let (a, b) = (secret(1), secret(2));
    let mut s = store_with(&a, Roles::ALL);
    s.release_keys.push(b.public(Roles::ALL));
    s.thresholds.firmware = 2;
    let m = firmware(b"image");
    let signed = m.sign(&[&a, &b]).unwrap();
    // Two hybrid signatures are about 16 KB: over the old 10 KiB cap, inside 32 KiB.
    assert!(signed.len() > 10 * 1024 && signed.len() <= 32 * 1024);
    assert_eq!(
        Manifest::open(&signed, &s, "pi-linux-arm64", None, None),
        Ok(m)
    );
}

#[test]
fn a_manifest_one_byte_over_32_kib_is_too_large() {
    use sl_proto::v2::manifest::MAX_MANIFEST_BYTES;
    assert_eq!(MAX_MANIFEST_BYTES, 32 * 1024);
    let k = secret(1);
    let s = store_with(&k, Roles::ALL);
    let over = vec![0u8; MAX_MANIFEST_BYTES + 1];
    assert_eq!(
        Manifest::open(&over, &s, "pi-linux-arm64", None, None),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn a_manifest_signed_past_32_kib_is_refused_when_signing() {
    // Each hybrid signature is about 8 KB: a fifth goes past what `open` reads.
    let keys = [1, 2, 3, 4, 5].map(secret);
    let signers: Vec<&ReleaseSecret> = keys.iter().collect();
    assert_eq!(firmware(b"image").sign(&signers), Err(Refusal::TooLarge));
}
