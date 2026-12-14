mod common;

use common::secret;
use sha2::{Digest, Sha256};
use sl_proto::v2::cbor::{self, map, uint};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{DeviceRevocation, MAX_TRUST_STORE_BYTES, Thresholds, TrustStore};

fn store(version: u64, keys: &[&ReleaseSecret]) -> TrustStore {
    TrustStore {
        version,
        fresh_until_ms: 2_000_000_000_000,
        release_keys: keys.iter().map(|k| k.public(Roles::ALL)).collect(),
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![7],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![DeviceRevocation {
            serial: 7,
            from_ms: 5_000,
        }],
    }
}

#[test]
fn the_payload_round_trips_with_and_without_a_tls_root() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.appliance_tls_root = Some(vec![0x30; 600]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.appliance_tls_root = Some(vec![]);
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_baseline_must_be_signed_by_its_own_keys() {
    let (a, b) = (secret(1), secret(2));
    let s = store(1, &[&a]);
    assert_eq!(TrustStore::open_baseline(&s.sign(&[&a])), Ok(s.clone()));
    assert_eq!(
        TrustStore::open_baseline(&s.sign(&[&b])),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn a_successor_needs_the_current_keys_and_its_own() {
    let (a, b) = (secret(1), secret(2));
    let current = store(1, &[&a]);
    // Rotation to a new key: signed by the current key and by the new one.
    let next = store(2, &[&b]);
    assert_eq!(
        current.accept_successor(&next.sign(&[&a, &b])),
        Ok(next.clone())
    );
    // Only the current key: the new key is not shown to be held.
    assert_eq!(
        current.accept_successor(&next.sign(&[&a])),
        Err(Refusal::ThresholdNotMet)
    );
    // Only the new key: no authority.
    assert_eq!(
        current.accept_successor(&next.sign(&[&b])),
        Err(Refusal::ThresholdNotMet)
    );
    assert_eq!(
        current.accept_successor(&store(1, &[&a]).sign(&[&a])),
        Err(Refusal::NotNewer)
    );
    // The rotated-to key now signs what follows.
    assert!(next.accept_successor(&store(3, &[&b]).sign(&[&b])).is_ok());
}

#[test]
fn a_verifier_starts_from_a_pinned_root() {
    let (a, b, stranger) = (secret(1), secret(2), secret(3));
    let genesis = store(1, &[&a]).sign(&[&a]);
    let next = store(2, &[&b]).sign(&[&a, &b]);
    let pin: [u8; 32] = Sha256::digest(&genesis).into();
    assert_eq!(
        TrustStore::open_pinned(&[&genesis, &next], &pin).map(|s| s.version),
        Ok(2)
    );
    // A self-signed store from anyone else is not the pinned root.
    let forged = store(1, &[&stranger]).sign(&[&stranger]);
    assert_eq!(
        TrustStore::open_pinned(&[&forged], &pin),
        Err(Refusal::NotPinned)
    );
    assert_eq!(TrustStore::open_pinned(&[], &pin), Err(Refusal::Malformed));
}

#[test]
fn a_full_store_signed_by_three_keys_fits_the_cap() {
    let (a, b, c) = (secret(1), secret(2), secret(3));
    let mut s = store(1, &[&a, &b, &c]);
    s.release_keys.extend([7, 8, 9].map(|n| {
        secret(n)
            .public(Roles::LOG)
            .with_window(1_000, Some(2_000_000_000_000))
    }));
    s.revoked_identity_serials = (100..164).collect();
    s.revoked_devices = (0..256)
        .map(|n| DeviceRevocation {
            serial: 1_000_000 + n,
            from_ms: 1_796_000_000_000,
        })
        .collect();
    s.appliance_tls_root = Some(vec![0x30; 2048]);
    s.thresholds = Thresholds {
        trust: 3,
        firmware: 3,
        tables: 3,
        config: 3,
        identity: 3,
    };
    let signed = s.sign(&[&a, &b, &c]);
    assert!(
        signed.len() <= MAX_TRUST_STORE_BYTES,
        "{} bytes",
        signed.len()
    );
    assert_eq!(TrustStore::open_baseline(&signed), Ok(s));
}

#[test]
fn bounds_and_thresholds_are_enforced() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = (0..65).collect();
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::TooLarge)
    );
    let mut s = store(1, &[&a]);
    s.thresholds.trust = 0;
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::Malformed)
    );
    // A threshold above the number of keys holding the role could never be met again.
    let mut s = store(1, &[&a]);
    s.thresholds.firmware = 2;
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_key_half_shared_between_entries_is_refused() {
    let (a, b) = (secret(1), secret(2));
    let mut s = store(1, &[&a, &b]);
    s.release_keys[1].ed25519 = s.release_keys[0].ed25519;
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn an_unknown_payload_key_below_1000_is_refused() {
    let b = cbor::encode(&map(vec![(1, uint(1)), (19, uint(0))]));
    assert_eq!(TrustStore::from_payload(&b), Err(Refusal::UnknownCritical));
}

#[test]
fn log_keys_are_listed_with_the_log_role_only() {
    let (a, log) = (secret(1), secret(9));
    let mut s = store(1, &[&a]);
    s.release_keys
        .push(log.public(Roles::LOG).with_window(10, Some(20)));
    let back = TrustStore::from_payload(&s.to_payload()).unwrap();
    assert_eq!(back, s);
    let key = back.log_keys().next().unwrap();
    assert!(key.valid_at(10) && key.valid_at(20) && !key.valid_at(9) && !key.valid_at(21));
    // A log key never counts as a release key.
    let signed_by_log = store(2, &[&a]).sign(&[&log]);
    assert_eq!(
        back.accept_successor(&signed_by_log),
        Err(Refusal::ThresholdNotMet)
    );
    // A key holding the log role and another is refused.
    let mut bad = store(1, &[&a]);
    bad.release_keys
        .push(log.public(Roles(Roles::LOG.0 | Roles::TRUST.0)));
    assert_eq!(
        TrustStore::from_payload(&bad.to_payload()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn freshness_and_revocation() {
    let a = secret(1);
    let s = store(1, &[&a]);
    assert!(s.is_fresh(2_000_000_000_000));
    assert!(!s.is_fresh(2_000_000_000_001));
    assert!(s.identity_ok(1));
    assert!(!s.identity_ok(0));
    assert!(!s.identity_ok(7));
    // Device serial 7 is revoked from 5,000 ms: earlier data stands, later or unknown does not.
    assert!(s.device_ok(7, Some(4_999)));
    assert!(!s.device_ok(7, Some(5_000)));
    assert!(!s.device_ok(7, None));
    assert!(s.device_ok(8, None));
    assert_eq!(s.threshold(Roles::FIRMWARE), 1);
}
