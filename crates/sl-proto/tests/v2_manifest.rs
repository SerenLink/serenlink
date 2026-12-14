mod common;

use common::secret;
use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{Thresholds, TrustStore};

fn store_with(key: &ReleaseSecret, roles: Roles) -> TrustStore {
    TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![key.public(roles)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![],
    }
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
        &m.sign(&[&k]),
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
    let signed = firmware(b"image").sign(&[&k]);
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
    let signed = firmware(b"image").sign(&[&k]);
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
    let signed = m.sign(&[&k]);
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
    let signed = firmware(b"image").sign(&[&k]);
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
            &m.sign(&[&k]),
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
    m.size = 64 * 1024 + 1;
    assert_eq!(
        Manifest::open(
            &m.sign(&[&k]),
            &store_with(&k, Roles::ALL),
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::TooLarge)
    );
}
