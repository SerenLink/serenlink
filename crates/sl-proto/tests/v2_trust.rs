mod common;

use common::secret;
use coset::cbor::value::Value;
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use sl_proto::v2::cbor::{self, bytes, map, uint};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseKey, ReleaseSecret, Roles};
use sl_proto::v2::trust::{
    DeviceRevocation, FloorStep, IdentityRevocation, MAX_FLOOR_STEPS, MAX_IDENTITY_FLOOR_STEPS,
    MAX_REVOKED_DEVICES, MAX_REVOKED_IDENTITIES, MAX_TLS_ROOT_BYTES, MAX_TRUST_STORE_BYTES,
    Thresholds, TrustStore,
};

/// A device floor of `(serial, from_ms)` steps.
fn floor(steps: &[(u64, u64)]) -> Vec<FloorStep> {
    steps
        .iter()
        .map(|&(serial, from_ms)| FloorStep { serial, from_ms })
        .collect()
}

/// Listed identity revocations of `(serial, from_ms)`.
fn identities(listed: &[(u64, u64)]) -> Vec<IdentityRevocation> {
    listed
        .iter()
        .map(|&(serial, from_ms)| IdentityRevocation { serial, from_ms })
        .collect()
}

fn store(version: u64, keys: &[&ReleaseSecret]) -> TrustStore {
    TrustStore {
        version,
        fresh_until_ms: 2_000_000_000_000,
        release_keys: keys.iter().map(|k| k.public(Roles::ALL)).collect(),
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        identity_floor: vec![],
        revoked_identity_serials: identities(&[(7, 5_000)]),
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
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
    assert_eq!(
        TrustStore::open_baseline(&s.sign(&[&a]).unwrap()),
        Ok(s.clone())
    );
    assert_eq!(
        TrustStore::open_baseline(&s.sign(&[&b]).unwrap()),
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
        current.accept_successor(&next.sign(&[&a, &b]).unwrap()),
        Ok(next.clone())
    );
    // Only the current key: the new key is not shown to be held.
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Err(Refusal::ThresholdNotMet)
    );
    // Only the new key: no authority.
    assert_eq!(
        current.accept_successor(&next.sign(&[&b]).unwrap()),
        Err(Refusal::ThresholdNotMet)
    );
    assert_eq!(
        current.accept_successor(&store(1, &[&a]).sign(&[&a]).unwrap()),
        Err(Refusal::NotNewer)
    );
    // The rotated-to key now signs what follows.
    assert!(
        next.accept_successor(&store(3, &[&b]).sign(&[&b]).unwrap())
            .is_ok()
    );
}

#[test]
fn a_verifier_starts_from_a_pinned_root() {
    let (a, b, stranger) = (secret(1), secret(2), secret(3));
    let genesis = store(1, &[&a]).sign(&[&a]).unwrap();
    let next = store(2, &[&b]).sign(&[&a, &b]).unwrap();
    let pin: [u8; 32] = Sha256::digest(&genesis).into();
    assert_eq!(
        TrustStore::open_pinned(&[&genesis, &next], &pin).map(|s| s.version),
        Ok(2)
    );
    // A self-signed store from anyone else is not the pinned root.
    let forged = store(1, &[&stranger]).sign(&[&stranger]).unwrap();
    assert_eq!(
        TrustStore::open_pinned(&[&forged], &pin),
        Err(Refusal::NotPinned)
    );
    assert_eq!(TrustStore::open_pinned(&[], &pin), Err(Refusal::Malformed));
}

#[test]
fn a_full_store_signed_by_three_keys_fits_the_cap() {
    // The worst case: every list at its cap, every integer 9 bytes wide (2^32 and up, or a
    // u32 at its widest), a full TLS root, six keys and three hybrid signatures. It comes to
    // 33,917 bytes of the 34,816, both floors full.
    const WIDE: u64 = 1 << 32;
    let (a, b, c) = (secret(1), secret(2), secret(3));
    let mut s = store(u64::MAX, &[&a, &b, &c]);
    s.fresh_until_ms = u64::MAX;
    s.release_keys.extend([7, 8, 9].map(|n| {
        secret(n)
            .public(Roles::LOG)
            .with_window(WIDE, Some(u64::MAX))
    }));
    s.min_identity_serial = WIDE;
    s.revoked_identity_serials = (0..MAX_REVOKED_IDENTITIES as u64)
        .map(|n| IdentityRevocation {
            serial: 2 * WIDE + n,
            from_ms: u64::MAX,
        })
        .collect();
    s.min_full_version = u32::MAX;
    // A full identity floor above the minimum, below the listed identities.
    s.identity_floor = (1..=MAX_IDENTITY_FLOOR_STEPS as u64)
        .map(|n| FloorStep {
            serial: WIDE + n,
            from_ms: WIDE + n,
        })
        .collect();
    // A full floor, below the listed revocations.
    s.device_floor = (1..=MAX_FLOOR_STEPS as u64)
        .map(|n| FloorStep {
            serial: WIDE + n,
            from_ms: WIDE + n,
        })
        .collect();
    s.revoked_devices = (0..MAX_REVOKED_DEVICES as u64)
        .map(|n| DeviceRevocation {
            serial: 2 * WIDE + n,
            from_ms: u64::MAX,
        })
        .collect();
    s.appliance_tls_root = Some(vec![0x30; MAX_TLS_ROOT_BYTES]);
    s.thresholds = Thresholds {
        trust: 3,
        firmware: 3,
        tables: 3,
        config: 3,
        identity: 3,
    };
    let signed = s.sign(&[&a, &b, &c]).unwrap();
    assert_eq!(signed.len(), 33_917);
    assert!(signed.len() <= MAX_TRUST_STORE_BYTES);
    assert_eq!(TrustStore::open_baseline(&signed), Ok(s));
}

#[test]
fn a_store_one_byte_over_34_kib_is_too_large() {
    assert_eq!(MAX_TRUST_STORE_BYTES, 34 * 1024);
    // At the cap the bytes are read, and are no COSE object.
    assert_eq!(
        TrustStore::open_baseline(&vec![0; MAX_TRUST_STORE_BYTES]),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        TrustStore::open_baseline(&vec![0; MAX_TRUST_STORE_BYTES + 1]),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn bounds_and_thresholds_are_enforced() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = (1..66)
        .map(|serial| IdentityRevocation { serial, from_ms: 1 })
        .collect();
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
    let signed_by_log = store(2, &[&a]).sign(&[&log]).unwrap();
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
    // Below the minimum: revoked whatever the registration time.
    assert!(s.identity_ok(1, None));
    assert!(!s.identity_ok(0, Some(0)));
    // Identity serial 7 is listed from 5,000 ms: device certificates registered before stand,
    // later or at no proven time do not.
    assert!(s.identity_ok(7, Some(4_999)));
    assert!(!s.identity_ok(7, Some(5_000)));
    assert!(!s.identity_ok(7, None));
    assert!(s.identity_ok(8, None));
    // Device serial 7 is revoked from 5,000 ms: earlier data stands, later or unknown does not.
    assert!(s.device_ok(7, Some(4_999)));
    assert!(!s.device_ok(7, Some(5_000)));
    assert!(!s.device_ok(7, None));
    assert!(s.device_ok(8, None));
    assert_eq!(s.threshold(Roles::FIRMWARE), 1);
}

#[test]
fn a_device_below_the_floor_is_refused_from_its_from_ms() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.device_floor = floor(&[(5, 3_000)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    // Below the floor's serial, data registered before its from_ms keeps its standing.
    assert!(s.device_ok(4, Some(2_999)));
    assert!(s.device_ok(0, Some(0)));
    assert!(!s.device_ok(4, Some(3_000)));
    assert!(!s.device_ok(4, None));
    assert!(s.device_ok(5, None));
    // A revocation at or above it still applies from its own from_ms.
    assert!(s.device_ok(7, Some(4_999)));
    assert!(!s.device_ok(7, Some(5_000)));
}

#[test]
fn each_serial_is_floored_from_the_first_step_above_it() {
    // Serials below 5 are revoked from 3,000 ms, 5 to 8 from 6,000 ms, 9 and up not at all.
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_devices = vec![];
    s.device_floor = floor(&[(5, 3_000), (9, 6_000)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    assert_eq!(s.floor_from(0), Some(3_000));
    assert_eq!(s.floor_from(4), Some(3_000));
    assert_eq!(s.floor_from(5), Some(6_000));
    assert_eq!(s.floor_from(8), Some(6_000));
    assert_eq!(s.floor_from(9), None);
    for serial in [0, 4] {
        assert!(s.device_ok(serial, Some(2_999)));
        assert!(!s.device_ok(serial, Some(3_000)));
    }
    for serial in [5, 8] {
        assert!(s.device_ok(serial, Some(5_999)));
        assert!(!s.device_ok(serial, Some(6_000)));
        assert!(!s.device_ok(serial, None));
    }
    assert!(s.device_ok(9, None));
}

#[test]
fn an_identity_below_the_floor_is_refused_from_its_from_ms() {
    // The identity floor reads as `[[min_identity_serial, 0]] ++ identity_floor`: below 1
    // revoked whatever the time, 1 to 4 from 3,000 ms, 5 to 8 from 6,000 ms, 9 and up not by
    // the floor.
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = vec![];
    s.identity_floor = floor(&[(5, 3_000), (9, 6_000)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    assert_eq!(s.identity_floor_from(0), Some(0));
    assert_eq!(s.identity_floor_from(1), Some(3_000));
    assert_eq!(s.identity_floor_from(4), Some(3_000));
    assert_eq!(s.identity_floor_from(5), Some(6_000));
    assert_eq!(s.identity_floor_from(8), Some(6_000));
    assert_eq!(s.identity_floor_from(9), None);
    assert!(!s.identity_ok(0, Some(0)));
    for serial in [1, 4] {
        assert!(s.identity_ok(serial, Some(2_999)));
        assert!(!s.identity_ok(serial, Some(3_000)));
        assert!(!s.identity_ok(serial, None));
    }
    for serial in [5, 8] {
        assert!(s.identity_ok(serial, Some(5_999)));
        assert!(!s.identity_ok(serial, Some(6_000)));
    }
    assert!(s.identity_ok(9, None));
    // A listed identity is revoked from its own time, inside a step's range (where only an
    // earlier time may be listed) or not; from 0, whatever the time.
    s.revoked_identity_serials = identities(&[(3, 1_000), (9, 7_000), (10, 0)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    for (serial, from_ms) in [(3, 1_000), (9, 7_000)] {
        assert!(s.identity_ok(serial, Some(from_ms - 1)));
        assert!(!s.identity_ok(serial, Some(from_ms)));
        assert!(!s.identity_ok(serial, None));
    }
    assert!(!s.identity_ok(10, Some(0)));
}

/// The store's payload with `edit` applied to its outer map, re-encoded as it stands.
fn edited(s: &TrustStore, edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let Ok(Value::Map(mut m)) = coset::cbor::de::from_reader(&s.to_payload()[..]) else {
        panic!("a store's payload is a map");
    };
    edit(&mut m);
    cbor::encode(&Value::Map(m))
}

/// `field` with `value` inserted, in key order, into the map of release key `index`.
fn key_field(s: &TrustStore, index: usize, field: u64, value: u64) -> Vec<u8> {
    edited(s, |m| {
        let Value::Array(keys) = &mut m[2].1 else {
            panic!("key 3 holds the release keys");
        };
        let Value::Map(k) = &mut keys[index] else {
            panic!("a release key is a map");
        };
        let at = k
            .iter()
            .position(|(f, _)| {
                f.as_integer()
                    .is_some_and(|f| u64::try_from(f).unwrap() > field)
            })
            .unwrap_or(k.len());
        k.insert(at, (uint(field), uint(value)));
    })
}

#[test]
fn an_explicit_valid_from_of_zero_is_non_canonical() {
    // Leaving `valid_from` out means 0: writing it out is a second encoding of the same store.
    let (a, log) = (secret(1), secret(9));
    let mut s = store(1, &[&a]);
    s.release_keys
        .push(log.public(Roles::LOG).with_window(0, Some(20)));
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    assert_eq!(
        TrustStore::from_payload(&key_field(&s, 1, 4, 0)),
        Err(Refusal::NonCanonical)
    );
    // The edit itself is sound: a valid_from of 1 written the same way is the store with it.
    let mut from_one = s.clone();
    from_one.release_keys[1].valid_from_ms = 1;
    assert_eq!(
        TrustStore::from_payload(&key_field(&s, 1, 4, 1)),
        Ok(from_one)
    );
}

/// The store's payload with key 10 set to `value`.
fn with_floor(s: &TrustStore, value: Value) -> Vec<u8> {
    edited(s, |m| m.push((uint(10), value)))
}

/// The store's payload with key 11 set to `value`.
fn with_identity_floor(s: &TrustStore, value: Value) -> Vec<u8> {
    edited(s, |m| m.push((uint(11), value)))
}

/// Key 10's value for `(serial, from_ms)` steps.
fn steps(steps: &[(u64, u64)]) -> Value {
    Value::Array(
        steps
            .iter()
            .map(|&(serial, from_ms)| pair(uint(serial), uint(from_ms)))
            .collect(),
    )
}

fn pair(serial: Value, from_ms: Value) -> Value {
    Value::Array(vec![serial, from_ms])
}

#[test]
fn a_device_floor_empty_or_at_serial_zero_is_non_canonical() {
    // An empty floor, or a step at 0, covers no certificate: the store without it, written
    // another way.
    let a = secret(1);
    let s = store(1, &[&a]);
    assert_eq!(s.to_payload(), edited(&s, |_| {}));
    for value in [steps(&[]), steps(&[(0, 5)]), steps(&[(0, 5), (3, 6)])] {
        assert_eq!(
            TrustStore::from_payload(&with_floor(&s, value.clone())),
            Err(Refusal::NonCanonical),
            "{value:?}"
        );
    }
    // The edit itself is sound: a floor at 1 written the same way is the store with it.
    let mut at_one = s.clone();
    at_one.device_floor = floor(&[(1, 5)]);
    assert_eq!(at_one.to_payload(), with_floor(&s, steps(&[(1, 5)])));
    assert_eq!(
        TrustStore::from_payload(&with_floor(&s, steps(&[(1, 5)]))),
        Ok(at_one)
    );
}

#[test]
fn floor_steps_not_strictly_ascending_in_serial_and_time_are_non_canonical() {
    // A lower step whose from_ms is not earlier than a higher step's would revoke lower serials
    // later than higher ones: only ascending steps read the same as first step or any step.
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_devices = vec![];
    for f in [
        floor(&[(5, 3_000), (5, 6_000)]),
        floor(&[(5, 3_000), (9, 3_000)]),
        floor(&[(5, 6_000), (9, 3_000)]),
        floor(&[(9, 3_000), (5, 1_000)]),
        floor(&[(9, 6_000), (5, 3_000)]),
    ] {
        s.device_floor = f;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{:?}",
            s.device_floor
        );
    }
    s.device_floor = floor(&[(5, 3_000), (9, 6_000)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s));
}

#[test]
fn a_device_floor_over_the_cap_is_too_large() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_devices = vec![];
    let n = MAX_FLOOR_STEPS as u64;
    s.device_floor = (1..=n)
        .map(|i| FloorStep {
            serial: i,
            from_ms: i,
        })
        .collect();
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.device_floor.push(FloorStep {
        serial: n + 1,
        from_ms: n + 1,
    });
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn a_device_floor_not_a_list_of_pairs_of_uints_is_malformed() {
    let a = secret(1);
    let s = store(1, &[&a]);
    let negative = Value::Integer((-1).into());
    // 2^64, a bignum of 9 bytes.
    let big = Value::Tag(2, Box::new(Value::Bytes(vec![1, 0, 0, 0, 0, 0, 0, 0, 0])));
    let one = |step| Value::Array(vec![step]);
    for value in [
        uint(5),
        pair(uint(5), uint(0)),
        one(uint(5)),
        one(Value::Array(vec![uint(5)])),
        one(Value::Array(vec![uint(5), uint(1), uint(2)])),
        one(pair(negative.clone(), uint(0))),
        one(pair(uint(5), negative)),
        one(pair(Value::Bool(true), uint(0))),
        one(pair(uint(5), Value::Bool(true))),
        one(pair(big.clone(), uint(0))),
        one(pair(uint(5), big)),
    ] {
        assert_eq!(
            TrustStore::from_payload(&with_floor(&s, value.clone())),
            Err(Refusal::Malformed),
            "{value:?}"
        );
    }
}

#[test]
fn an_identity_floor_empty_not_above_the_minimum_or_from_zero_is_non_canonical() {
    // Read as `[[min_identity_serial, 0]] ++ identity_floor`, the device floor's rules apply:
    // an empty floor is the store without it; a first step at or below the minimum revokes
    // nothing more; a first step from 0 is the minimum written another way.
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = vec![];
    for min in [0, 1] {
        s.min_identity_serial = min;
        for value in [
            steps(&[]),
            steps(&[(0, 5)]),
            steps(&[(min, 5)]),
            steps(&[(min, 5), (3, 6)]),
            steps(&[(3, 0)]),
            steps(&[(3, 0), (5, 6)]),
        ] {
            assert_eq!(
                TrustStore::from_payload(&with_identity_floor(&s, value.clone())),
                Err(Refusal::NonCanonical),
                "minimum {min}, {value:?}"
            );
        }
        // The edit itself is sound: a first step above the minimum, from 1 ms.
        let mut floored = s.clone();
        floored.identity_floor = floor(&[(min + 1, 1)]);
        assert_eq!(
            floored.to_payload(),
            with_identity_floor(&s, steps(&[(min + 1, 1)]))
        );
        assert_eq!(
            TrustStore::from_payload(&with_identity_floor(&s, steps(&[(min + 1, 1)]))),
            Ok(floored)
        );
    }
}

#[test]
fn identity_floor_steps_not_strictly_ascending_in_serial_and_time_are_non_canonical() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = vec![];
    for f in [
        floor(&[(5, 3_000), (5, 6_000)]),
        floor(&[(5, 3_000), (9, 3_000)]),
        floor(&[(5, 6_000), (9, 3_000)]),
        floor(&[(9, 3_000), (5, 1_000)]),
        floor(&[(9, 6_000), (5, 3_000)]),
    ] {
        s.identity_floor = f;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{:?}",
            s.identity_floor
        );
    }
    // Both floors at once, each with its own steps.
    s.identity_floor = floor(&[(5, 3_000), (9, 6_000)]);
    s.device_floor = floor(&[(2, 1_000)]);
    s.revoked_devices = vec![];
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s));
}

#[test]
fn an_identity_floor_over_the_cap_is_too_large() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = vec![];
    let n = MAX_IDENTITY_FLOOR_STEPS as u64;
    s.identity_floor = (2..n + 2)
        .map(|i| FloorStep {
            serial: i,
            from_ms: i,
        })
        .collect();
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.identity_floor.push(FloorStep {
        serial: n + 2,
        from_ms: n + 2,
    });
    assert_eq!(
        TrustStore::from_payload(&s.to_payload()),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn an_identity_floor_not_a_list_of_pairs_of_uints_is_malformed() {
    let a = secret(1);
    let s = store(1, &[&a]);
    let negative = Value::Integer((-1).into());
    let big = Value::Tag(2, Box::new(Value::Bytes(vec![1, 0, 0, 0, 0, 0, 0, 0, 0])));
    let one = |step| Value::Array(vec![step]);
    for value in [
        uint(5),
        pair(uint(5), uint(1)),
        one(uint(5)),
        one(Value::Array(vec![uint(5)])),
        one(Value::Array(vec![uint(5), uint(1), uint(2)])),
        one(pair(negative.clone(), uint(1))),
        one(pair(uint(5), negative)),
        one(pair(Value::Bool(true), uint(1))),
        one(pair(uint(5), Value::Bool(true))),
        one(pair(big.clone(), uint(1))),
        one(pair(uint(5), big)),
    ] {
        assert_eq!(
            TrustStore::from_payload(&with_identity_floor(&s, value.clone())),
            Err(Refusal::Malformed),
            "{value:?}"
        );
    }
}

#[test]
fn a_revocation_the_store_already_covers_is_non_canonical() {
    // Listing what the store's own minimum or floor revokes is a second encoding of it.
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.min_identity_serial = 5;
    // Below the minimum, which revokes from 0, every listed time is covered.
    for listed in [&[(3, 0), (7, 1)], &[(3, 9_000), (7, 1)], &[(4, 1), (7, 1)]] {
        s.revoked_identity_serials = identities(listed);
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{listed:?}"
        );
    }
    s.revoked_identity_serials = identities(&[(5, 0), (7, 1)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));

    // A timed step of the identity floor covers a listed identity from its own time on.
    s.identity_floor = floor(&[(7, 3_000), (9, 6_000)]);
    for listed in [(5, 3_000), (6, 4_000), (7, 6_000), (8, 7_000)] {
        s.revoked_identity_serials = identities(&[listed]);
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{listed:?}"
        );
    }
    s.revoked_identity_serials = identities(&[(6, 2_999), (7, 5_999), (9, 9_000)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));

    let r = |serial, from_ms| DeviceRevocation { serial, from_ms };
    s.device_floor = floor(&[(8, 5_000)]);
    for devices in [
        vec![r(7, 5_000)],
        vec![r(7, 6_000)],
        vec![r(3, 9_000), r(8, 1)],
    ] {
        s.revoked_devices = devices;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{:?}",
            s.revoked_devices
        );
    }
    // Revoked from before the floor's from_ms, or at or above its serial: not covered.
    s.revoked_devices = vec![r(7, 4_999), r(8, 1)];
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));

    // With two steps, each serial is covered from its own step's time.
    s.device_floor = floor(&[(5, 3_000), (9, 6_000)]);
    for devices in [vec![r(4, 3_000)], vec![r(5, 6_000)], vec![r(8, 7_000)]] {
        s.revoked_devices = devices;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical),
            "{:?}",
            s.revoked_devices
        );
    }
    s.revoked_devices = vec![r(4, 2_999), r(5, 5_999), r(9, 0)];
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s));
}

#[test]
fn revoked_identity_serials_out_of_order_or_repeated_are_non_canonical() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    for listed in [
        identities(&[(9, 1), (7, 2)]),
        identities(&[(7, 1), (7, 2)]),
        identities(&[(7, 1), (7, 1)]),
        identities(&[(3, 1), (9, 2), (7, 3)]),
    ] {
        s.revoked_identity_serials = listed;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical)
        );
    }
    // By serial only: from_ms needs no order across identities.
    s.revoked_identity_serials = identities(&[(3, 3), (7, 2), (9, 1)]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s));
}

#[test]
fn revoked_identities_not_a_list_of_pairs_of_uints_are_malformed() {
    let a = secret(1);
    let s = store(1, &[&a]);
    let negative = Value::Integer((-1).into());
    let one = |entry| Value::Array(vec![entry]);
    for value in [
        uint(7),
        pair(uint(7), uint(1)),
        // The bare serial this list once held.
        one(uint(7)),
        one(Value::Array(vec![uint(7)])),
        one(Value::Array(vec![uint(7), uint(1), uint(2)])),
        one(pair(negative.clone(), uint(1))),
        one(pair(uint(7), negative)),
        one(pair(Value::Bool(true), uint(1))),
        one(pair(uint(7), Value::Bool(true))),
    ] {
        let payload = edited(&s, |m| {
            let entry = m.iter_mut().find(|(k, _)| *k == uint(6)).unwrap();
            entry.1 = value.clone();
        });
        assert_eq!(
            TrustStore::from_payload(&payload),
            Err(Refusal::Malformed),
            "{value:?}"
        );
    }
}

#[test]
fn revoked_devices_out_of_serial_order_or_repeated_are_non_canonical() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    let r = |serial, from_ms| DeviceRevocation { serial, from_ms };
    for devices in [
        vec![r(9, 1), r(7, 2)],
        vec![r(7, 1), r(7, 2)],
        vec![r(7, 1), r(7, 1)],
    ] {
        s.revoked_devices = devices;
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::NonCanonical)
        );
    }
    // By serial only: from_ms needs no order across devices.
    s.revoked_devices = vec![r(7, 2), r(9, 1)];
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s));
}

#[test]
fn a_window_on_a_key_without_the_log_role_is_refused() {
    // Windows bind only log-key checkpoints: on another key one would look binding and not be.
    let (a, b) = (secret(1), secret(2));
    for (from, until) in [(5, None), (0, Some(10)), (5, Some(10))] {
        let mut s = store(1, &[&a, &b]);
        s.release_keys[1] = b.public(Roles::FIRMWARE).with_window(from, until);
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(Refusal::Malformed),
            "window {from}..{until:?}"
        );
    }
}

/// Device floor steps for the property test: ascending in serial and in time from positive
/// deltas (the first serial sometimes 0), half the time perturbed so that the order breaks, or
/// emptied.
fn floor_steps() -> impl Strategy<Value = Vec<(u64, u64)>> {
    (
        proptest::collection::vec((1u64..6, 1u64..4), 1..5),
        prop::option::of((0usize..4, 0u8..5)),
    )
        .prop_map(|(deltas, perturb)| {
            let (mut serial, mut from_ms) = (0, 0);
            let mut steps: Vec<(u64, u64)> = deltas
                .into_iter()
                .map(|(ds, dt)| {
                    serial += ds;
                    from_ms += dt;
                    (serial - 1, from_ms - 1)
                })
                .collect();
            if let Some((i, kind)) = perturb {
                let n = steps.len();
                let j = i % n.saturating_sub(1).max(1);
                match kind {
                    4 => steps.clear(),
                    _ if n < 2 => {}
                    0 => steps.swap(j, j + 1),
                    1 => steps[j + 1].0 = steps[j].0,
                    2 => steps[j + 1].1 = steps[j].1,
                    _ => steps[j + 1].1 = steps[j].1.saturating_sub(1),
                }
            }
            steps
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// One encoding (spec 1.5): every payload that decodes, extension keys aside (a decoder
    /// ignores them), is exactly what its store encodes to, with its revocation lists strictly
    /// ascending by serial.
    #[test]
    fn every_accepted_store_payload_is_its_stores_encoding(
        keys in proptest::collection::vec(
            (
                prop::sample::select(vec![0u64, 1, 2, 31, 32, 33]),
                prop::option::of(0u64..3),
                prop::option::of(0u64..3),
            ),
            0..4,
        ),
        min_identity in 0u64..3,
        identities in proptest::collection::vec((0u64..12, 0u64..10), 0..4),
        devices in proptest::collection::vec((0u64..12, 0u64..10), 0..4),
        floor in prop::option::of(floor_steps()),
        identity_floor in prop::option::of(floor_steps()),
        tls_root in prop::option::of(0usize..3),
    ) {
        // The first key holds every release role, so the thresholds of 1 can be met.
        let release_keys = core::iter::once((31, None, None))
            .chain(keys)
            .enumerate()
            .map(|(n, (roles, from, until))| {
                let mut k = vec![
                    (1, bytes(&[n as u8; 32])),
                    (2, bytes(&[n as u8 + 100; 32])),
                    (3, uint(roles)),
                ];
                k.extend(from.map(|v| (4, uint(v))));
                k.extend(until.map(|v| (5, uint(v))));
                map(k)
            })
            .collect();
        let mut fields = vec![
            (1, uint(1)),
            (2, uint(2)),
            (3, Value::Array(release_keys)),
            (4, map((1..=5).map(|n| (n, uint(1))).collect())),
            (5, uint(min_identity)),
            (
                6,
                Value::Array(
                    identities
                        .into_iter()
                        .map(|(s, f)| Value::Array(vec![uint(s), uint(f)]))
                        .collect(),
                ),
            ),
            (7, uint(2)),
            (
                9,
                Value::Array(
                    devices
                        .into_iter()
                        .map(|(s, f)| Value::Array(vec![uint(s), uint(f)]))
                        .collect(),
                ),
            ),
        ];
        fields.extend(tls_root.map(|n| (8, bytes(&vec![0x30; n]))));
        fields.extend(floor.map(|f| {
            let steps = f.into_iter().map(|(s, t)| Value::Array(vec![uint(s), uint(t)]));
            (10, Value::Array(steps.collect()))
        }));
        fields.extend(identity_floor.map(|f| {
            let steps = f.into_iter().map(|(s, t)| Value::Array(vec![uint(s), uint(t)]));
            (11, Value::Array(steps.collect()))
        }));
        let payload = cbor::encode(&map(fields));
        if let Ok(store) = TrustStore::from_payload(&payload) {
            prop_assert_eq!(store.to_payload(), payload);
            // The round trip alone keeps any order: one set of revocations, one order.
            prop_assert!(store.revoked_identity_serials.windows(2).all(|w| w[0].serial < w[1].serial));
            prop_assert!(store.revoked_devices.windows(2).all(|w| w[0].serial < w[1].serial));
            // Nor does it list what its own floors already revoke.
            prop_assert!(store.revoked_identity_serials.iter().all(|r| !store.identity_floor_covers(r)));
            prop_assert!(store.revoked_devices.iter().all(|r| !store.floor_covers(r)));
            // Its floor steps rise in serial and in time, from serial 1 at least.
            prop_assert!(store.device_floor.first().is_none_or(|f| f.serial > 0));
            prop_assert!(store
                .device_floor
                .windows(2)
                .all(|w| w[0].serial < w[1].serial && w[0].from_ms < w[1].from_ms));
            // Its identity floor's steps rise above the minimum's step at time 0.
            prop_assert!(store
                .identity_floor
                .first()
                .is_none_or(|f| f.serial > store.min_identity_serial && f.from_ms > 0));
            prop_assert!(store
                .identity_floor
                .windows(2)
                .all(|w| w[0].serial < w[1].serial && w[0].from_ms < w[1].from_ms));
        }
    }
}

#[test]
fn min_identity_serial_never_falls() {
    let a = secret(1);
    let mut current = store(1, &[&a]);
    current.min_identity_serial = 5;
    current.revoked_identity_serials = vec![];
    let mut next = store(2, &[&a]);
    next.revoked_identity_serials = vec![];
    next.min_identity_serial = 4;
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Err(Refusal::Malformed)
    );
    next.min_identity_serial = 5;
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Ok(next)
    );
}

#[test]
fn an_identity_revocation_is_never_dropped_nor_moved_later() {
    // Identity 7 is revoked from 5,000 ms.
    let a = secret(1);
    let current = store(1, &[&a]);
    let mut next = store(2, &[&a]);
    for listed in [&[][..], &[(8, 1)], &[(7, 5_001)]] {
        next.revoked_identity_serials = identities(listed);
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{listed:?}"
        );
    }
    // Revoking more, or from earlier, is growth.
    next.revoked_identity_serials = identities(&[(3, 9), (7, 4_000)]);
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Ok(next)
    );
}

#[test]
fn an_identity_revocation_leaves_only_when_the_new_floor_covers_it() {
    // Identity 7 is revoked from 5,000 ms; dropping it un-revokes it unless the successor's
    // minimum, or a timed step from that time or earlier, covers it.
    let a = secret(1);
    let current = store(1, &[&a]);
    let mut next = store(2, &[&a]);
    next.revoked_identity_serials = vec![];
    for (min, f) in [
        (1, vec![]),
        (7, vec![]),
        (1, floor(&[(7, 1)])),
        (1, floor(&[(8, 5_001)])),
        (1, floor(&[(7, 1_000), (9, 6_000)])),
        (7, floor(&[(8, 5_001)])),
    ] {
        next.min_identity_serial = min;
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "minimum {min}, {:?}",
            next.identity_floor
        );
    }
    for (min, f) in [
        (8, vec![]),
        (1, floor(&[(8, 5_000)])),
        (1, floor(&[(8, 1_000)])),
        (1, floor(&[(5, 1_000), (8, 5_000)])),
    ] {
        next.min_identity_serial = min;
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
}

#[test]
fn a_device_revocation_is_never_dropped_nor_moved_later() {
    // Device 7 is revoked from 5,000 ms.
    let a = secret(1);
    let current = store(1, &[&a]);
    let r = |serial, from_ms| DeviceRevocation { serial, from_ms };
    let mut next = store(2, &[&a]);
    for devices in [vec![], vec![r(8, 1)], vec![r(7, 5_001)]] {
        next.revoked_devices = devices;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{:?}",
            next.revoked_devices
        );
    }
    // Revoking more, or from earlier, is growth.
    next.revoked_devices = vec![r(3, 9), r(7, 4_000)];
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Ok(next)
    );
}

#[test]
fn the_device_floor_never_falls_nor_moves_later() {
    let a = secret(1);
    let mut current = store(1, &[&a]);
    current.device_floor = floor(&[(5, 5_000)]);
    let mut next = store(2, &[&a]);
    for f in [
        vec![],
        floor(&[(4, 5_000)]),
        floor(&[(5, 5_001)]),
        floor(&[(6, 5_001)]),
    ] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{:?}",
            next.device_floor
        );
    }
    // Higher, or from earlier, is growth.
    for f in [floor(&[(5, 5_000)]), floor(&[(6, 4_000)])] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
}

#[test]
fn a_successor_floor_revokes_each_old_steps_range_no_later() {
    // Serials below 5 are revoked from 3,000 ms, 5 to 8 from 6,000 ms.
    let a = secret(1);
    let mut current = store(1, &[&a]);
    current.revoked_devices = vec![];
    current.device_floor = floor(&[(5, 3_000), (9, 6_000)]);
    let mut next = store(2, &[&a]);
    next.revoked_devices = vec![];
    for f in [
        // A step dropped, lowered, or moved later, for any old step's range.
        vec![],
        floor(&[(5, 3_000)]),
        floor(&[(9, 6_000)]),
        floor(&[(5, 3_000), (8, 6_000)]),
        floor(&[(4, 3_000), (9, 6_000)]),
        floor(&[(5, 3_001), (9, 6_000)]),
        floor(&[(5, 3_000), (9, 6_001)]),
        floor(&[(5, 3_000), (7, 6_000), (9, 7_000)]),
    ] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{:?}",
            next.device_floor
        );
    }
    for f in [
        // Unchanged; a step added above; a step's serial raised; a step inserted below.
        floor(&[(5, 3_000), (9, 6_000)]),
        floor(&[(5, 3_000), (9, 6_000), (12, 8_000)]),
        floor(&[(6, 3_000), (9, 6_000)]),
        floor(&[(5, 2_000), (7, 3_000), (9, 6_000)]),
        // Two steps merged into the higher serial at the lower time, as at the cap: serials
        // 5 to 8 lose the standing of data registered from 3,000 to 6,000 ms.
        floor(&[(9, 3_000)]),
        floor(&[(9, 3_000), (12, 8_000)]),
    ] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
}

#[test]
fn a_device_revocation_leaves_only_when_the_new_floor_covers_it() {
    // Device 7 is revoked from 5,000 ms; dropping it un-revokes it unless the successor's
    // floor revokes it from that time or earlier.
    let a = secret(1);
    let current = store(1, &[&a]);
    let mut next = store(2, &[&a]);
    next.revoked_devices = vec![];
    for f in [
        vec![],
        floor(&[(7, 0)]),
        floor(&[(8, 5_001)]),
        floor(&[(5, 1_000), (8, 5_001)]),
        floor(&[(7, 1_000), (9, 6_000)]),
    ] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{:?}",
            next.device_floor
        );
    }
    for f in [
        floor(&[(8, 5_000)]),
        floor(&[(8, 1_000)]),
        floor(&[(5, 1_000), (8, 5_000)]),
    ] {
        next.device_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
}

#[test]
fn the_identity_floor_never_falls_nor_moves_later() {
    let a = secret(1);
    let mut current = store(1, &[&a]);
    current.revoked_identity_serials = vec![];
    current.identity_floor = floor(&[(5, 5_000)]);
    let mut next = store(2, &[&a]);
    next.revoked_identity_serials = vec![];
    for f in [
        vec![],
        floor(&[(4, 5_000)]),
        floor(&[(5, 5_001)]),
        floor(&[(6, 5_001)]),
    ] {
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{:?}",
            next.identity_floor
        );
    }
    // Higher, or from earlier, is growth; so is the minimum raised over the step's range,
    // which revokes it whatever the time.
    for (min, f) in [
        (1, floor(&[(5, 5_000)])),
        (1, floor(&[(6, 4_000)])),
        (3, floor(&[(5, 5_000)])),
        (5, vec![]),
        (6, floor(&[(9, 1)])),
    ] {
        next.min_identity_serial = min;
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
    // The minimum's own step, at time 0, never falls.
    current.min_identity_serial = 3;
    next.min_identity_serial = 2;
    next.identity_floor = floor(&[(5, 1)]);
    assert_eq!(
        current.accept_successor(&next.sign(&[&a]).unwrap()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_successor_identity_floor_revokes_each_old_steps_range_no_later() {
    // Identities below 1 are revoked whatever the time, 1 to 4 from 3,000 ms, 5 to 8 from
    // 6,000 ms.
    let a = secret(1);
    let mut current = store(1, &[&a]);
    current.revoked_identity_serials = vec![];
    current.identity_floor = floor(&[(5, 3_000), (9, 6_000)]);
    let mut next = store(2, &[&a]);
    next.revoked_identity_serials = vec![];
    for (min, f) in [
        // A step dropped, lowered, or moved later, for any old step's range.
        (1, vec![]),
        (1, floor(&[(5, 3_000)])),
        (1, floor(&[(9, 6_000)])),
        (1, floor(&[(5, 3_000), (8, 6_000)])),
        (1, floor(&[(4, 3_000), (9, 6_000)])),
        (1, floor(&[(5, 3_001), (9, 6_000)])),
        (1, floor(&[(5, 3_000), (9, 6_001)])),
        (1, floor(&[(5, 3_000), (7, 6_000), (9, 7_000)])),
        (5, floor(&[(9, 6_001)])),
        (8, floor(&[(9, 6_001)])),
    ] {
        next.min_identity_serial = min;
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Err(Refusal::Malformed),
            "{min}, {:?}",
            next.identity_floor
        );
    }
    for (min, f) in [
        // Unchanged; a step added above; a step's serial raised; a step inserted below.
        (1, floor(&[(5, 3_000), (9, 6_000)])),
        (1, floor(&[(5, 3_000), (9, 6_000), (12, 8_000)])),
        (1, floor(&[(6, 3_000), (9, 6_000)])),
        (1, floor(&[(5, 2_000), (7, 3_000), (9, 6_000)])),
        // Two steps merged into the higher serial at the lower time, as at the cap.
        (1, floor(&[(9, 3_000)])),
        // The minimum raised over a step, or over both.
        (5, floor(&[(9, 6_000)])),
        (9, vec![]),
        (9, floor(&[(12, 8_000)])),
    ] {
        next.min_identity_serial = min;
        next.identity_floor = f;
        assert_eq!(
            current.accept_successor(&next.sign(&[&a]).unwrap()),
            Ok(next.clone())
        );
    }
}

#[test]
fn sign_refuses_every_store_from_payload_refuses() {
    use Refusal::{Malformed, NonCanonical, TooLarge};
    let a = secret(1);
    // A key of made-up halves: nothing here reaches a signature.
    let key = |n: u8, roles: Roles| ReleaseKey {
        ed25519: [n; 32],
        slh_dsa: [n + 100; 32],
        roles,
        valid_from_ms: 0,
        valid_until_ms: None,
    };
    let devices = |listed: &[(u64, u64)]| -> Vec<DeviceRevocation> {
        listed
            .iter()
            .map(|&(serial, from_ms)| DeviceRevocation { serial, from_ms })
            .collect()
    };
    // `n` pairs rising in both, from (10, 10).
    let rising = |n: usize| (10..10 + n as u64).map(|i| (i, i)).collect::<Vec<_>>();
    type Edit<'a> = &'a dyn Fn(&mut TrustStore);
    let cases: &[(&str, Edit, Refusal)] = &[
        ("no key", &|s| s.release_keys.clear(), Malformed),
        (
            "7 keys",
            &|s| s.release_keys.extend((1..=6).map(|n| key(n, Roles::ALL))),
            TooLarge,
        ),
        (
            "a key of no role",
            &|s| s.release_keys.push(key(1, Roles(0))),
            Malformed,
        ),
        (
            "an unknown role",
            &|s| s.release_keys.push(key(1, Roles(1 << 6))),
            Malformed,
        ),
        (
            "the log role with another",
            &|s| {
                let both = Roles(Roles::LOG.0 | Roles::TRUST.0);
                s.release_keys.push(key(1, both));
            },
            Malformed,
        ),
        (
            "a start on a release key",
            &|s| s.release_keys[0].valid_from_ms = 1,
            Malformed,
        ),
        (
            "an end on a release key",
            &|s| s.release_keys[0].valid_until_ms = Some(1),
            Malformed,
        ),
        (
            "a window ending before it starts",
            &|s| {
                let log = key(1, Roles::LOG).with_window(2, Some(1));
                s.release_keys.push(log);
            },
            Malformed,
        ),
        (
            "a shared Ed25519 half",
            &|s| {
                let ed25519 = s.release_keys[0].ed25519;
                s.release_keys.push(ReleaseKey {
                    ed25519,
                    ..key(1, Roles::ALL)
                });
            },
            Malformed,
        ),
        (
            "a shared SLH-DSA half",
            &|s| {
                let slh_dsa = s.release_keys[0].slh_dsa;
                s.release_keys.push(ReleaseKey {
                    slh_dsa,
                    ..key(1, Roles::ALL)
                });
            },
            Malformed,
        ),
        ("trust threshold 0", &|s| s.thresholds.trust = 0, Malformed),
        (
            "trust above holders",
            &|s| s.thresholds.trust = 2,
            Malformed,
        ),
        (
            "firmware threshold 0",
            &|s| s.thresholds.firmware = 0,
            Malformed,
        ),
        (
            "firmware above holders",
            &|s| s.thresholds.firmware = 2,
            Malformed,
        ),
        (
            "tables threshold 0",
            &|s| s.thresholds.tables = 0,
            Malformed,
        ),
        (
            "tables above holders",
            &|s| s.thresholds.tables = 2,
            Malformed,
        ),
        (
            "config threshold 0",
            &|s| s.thresholds.config = 0,
            Malformed,
        ),
        (
            "config above holders",
            &|s| s.thresholds.config = 2,
            Malformed,
        ),
        (
            "identity threshold 0",
            &|s| s.thresholds.identity = 0,
            Malformed,
        ),
        (
            "identity above holders",
            &|s| s.thresholds.identity = 2,
            Malformed,
        ),
        (
            "too many identities",
            &|s| s.revoked_identity_serials = identities(&rising(MAX_REVOKED_IDENTITIES + 1)),
            TooLarge,
        ),
        (
            "identities out of order",
            &|s| s.revoked_identity_serials = identities(&[(8, 1), (7, 2)]),
            NonCanonical,
        ),
        (
            "an identity twice",
            &|s| s.revoked_identity_serials = identities(&[(7, 1), (7, 2)]),
            NonCanonical,
        ),
        (
            "an identity below the minimum",
            &|s| s.min_identity_serial = 8,
            NonCanonical,
        ),
        (
            "an identity its floor covers",
            &|s| s.identity_floor = floor(&[(8, 5_000)]),
            NonCanonical,
        ),
        (
            "too many identity floor steps",
            &|s| s.identity_floor = floor(&rising(MAX_IDENTITY_FLOOR_STEPS + 1)),
            TooLarge,
        ),
        (
            "an identity floor step at the minimum",
            &|s| s.identity_floor = floor(&[(1, 9_000)]),
            NonCanonical,
        ),
        (
            "an identity floor from 0",
            &|s| s.identity_floor = floor(&[(3, 0)]),
            NonCanonical,
        ),
        (
            "identity floor serials not rising",
            &|s| s.identity_floor = floor(&[(3, 1), (3, 2)]),
            NonCanonical,
        ),
        (
            "identity floor times not rising",
            &|s| s.identity_floor = floor(&[(3, 1), (4, 1)]),
            NonCanonical,
        ),
        (
            "an empty TLS root",
            &|s| s.appliance_tls_root = Some(vec![]),
            Malformed,
        ),
        (
            "a TLS root over its cap",
            &|s| s.appliance_tls_root = Some(vec![0x30; MAX_TLS_ROOT_BYTES + 1]),
            TooLarge,
        ),
        (
            "too many devices",
            &|s| s.revoked_devices = devices(&rising(MAX_REVOKED_DEVICES + 1)),
            TooLarge,
        ),
        (
            "devices out of order",
            &|s| s.revoked_devices = devices(&[(8, 1), (7, 2)]),
            NonCanonical,
        ),
        (
            "a device twice",
            &|s| s.revoked_devices = devices(&[(7, 1), (7, 2)]),
            NonCanonical,
        ),
        (
            "a device its floor covers",
            &|s| s.device_floor = floor(&[(8, 5_000)]),
            NonCanonical,
        ),
        (
            "too many device floor steps",
            &|s| s.device_floor = floor(&rising(MAX_FLOOR_STEPS + 1)),
            TooLarge,
        ),
        (
            "a device floor step at 0",
            &|s| s.device_floor = floor(&[(0, 1)]),
            NonCanonical,
        ),
        (
            "device floor serials not rising",
            &|s| s.device_floor = floor(&[(3, 1), (3, 2)]),
            NonCanonical,
        ),
        (
            "device floor times not rising",
            &|s| s.device_floor = floor(&[(3, 1), (4, 1)]),
            NonCanonical,
        ),
    ];
    for (name, edit, want) in cases {
        let mut s = store(1, &[&a]);
        edit(&mut s);
        assert_eq!(s.sign(&[&a]), Err(*want), "sign: {name}");
        assert_eq!(
            TrustStore::from_payload(&s.to_payload()),
            Err(*want),
            "{name}"
        );
    }
}

#[test]
fn a_store_signed_past_34_kib_is_refused_when_signing() {
    // Each hybrid signature is about 8 KB: a fifth goes past what `open_baseline` reads.
    let keys = [1, 2, 3, 4, 5].map(secret);
    let signers: Vec<&ReleaseSecret> = keys.iter().collect();
    assert_eq!(store(1, &signers).sign(&signers), Err(Refusal::TooLarge));
}
