mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::cbor::{self, bytes, map, uint};
use sl_proto::coset::cbor::value::Value;
use sl_proto::device_cert::{DeviceCert, MAX_DEVICE_CERT_BYTES};
use sl_proto::identity::IdentityCert;
use sl_proto::refusal::Refusal;
use sl_proto::release::{ReleaseSecret, Roles};
use sl_proto::signed::{Kind, seal_one};
use sl_proto::trust::{FloorStep, IdentityRevocation, Thresholds, TrustStore};

fn store_with(key: &ReleaseSecret) -> TrustStore {
    TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![key.public(Roles::ALL)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        identity_floor: vec![],
        revoked_identity_serials: vec![IdentityRevocation {
            serial: 4,
            from_ms: 5_000,
        }],
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
        revoked_devices: vec![],
    }
}

fn identity(serial: u64, hardware_ids: Vec<String>) -> IdentityCert {
    IdentityCert {
        public_key: KeySigner::from_seed([9; 32]).public_key(),
        hostnames: vec!["gateway.example".into()],
        serial,
        hardware_ids,
    }
}

#[test]
fn an_identity_certificate_opens_for_its_host_and_scope() {
    let k = secret(1);
    let store = store_with(&k);
    let cert = identity(2, vec!["pi-linux-arm64".into()]);
    let signed = cert.sign(&[&k]).unwrap();
    assert_eq!(
        IdentityCert::open(
            &signed,
            &store,
            Some("gateway.example"),
            Some("pi-linux-arm64")
        ),
        Ok(cert)
    );
    assert_eq!(
        IdentityCert::open(&signed, &store, Some("other.example"), None),
        Err(Refusal::WrongHost)
    );
    assert_eq!(
        IdentityCert::open(&signed, &store, None, Some("esp32s3-v1")),
        Err(Refusal::WrongHardware)
    );
}

#[test]
fn hostnames_and_scope_are_strictly_ascending_for_decoder_and_encoder() {
    let k = secret(1);
    let list = |l: &[&str]| l.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    // Bytewise over the UTF-8, not length first: "b" comes after "aa", "B" before "a", and a
    // prefix before what it starts.
    let ordered: [&[&str]; 4] = [&["aa", "b"], &["B", "a"], &["a", "a-b", "a.b"], &["z", "é"]];
    let refused: [&[&str]; 5] = [
        &["b", "aa"],
        &["a", "B"],
        &["a.b", "a"],
        &["a", "a"],
        &["a", "b", "b"],
    ];
    let with = |l: &[&str]| {
        let mut hosts = identity(2, vec![]);
        hosts.hostnames = list(l);
        [hosts, identity(2, list(l))]
    };
    for cert in ordered.into_iter().flat_map(with) {
        assert_eq!(
            IdentityCert::from_payload(&cert.to_payload()),
            Ok(cert.clone())
        );
        assert!(cert.sign(&[&k]).is_ok(), "{cert:?}");
    }
    for cert in refused.into_iter().flat_map(with) {
        assert_eq!(
            IdentityCert::from_payload(&cert.to_payload()),
            Err(Refusal::NonCanonical),
            "{cert:?}"
        );
        assert_eq!(cert.sign(&[&k]), Err(Refusal::NonCanonical), "{cert:?}");
    }
}

#[test]
fn an_unscoped_identity_serves_any_hardware() {
    let k = secret(1);
    let signed = identity(2, vec![]).sign(&[&k]).unwrap();
    assert!(IdentityCert::open(&signed, &store_with(&k), None, Some("esp32s3-v1")).is_ok());
}

#[test]
fn a_revoked_identity_is_refused() {
    let k = secret(1);
    let signed = identity(4, vec![]).sign(&[&k]).unwrap();
    assert_eq!(
        IdentityCert::open(&signed, &store_with(&k), None, None),
        Err(Refusal::Revoked)
    );
}

#[test]
fn a_listed_identity_stands_for_certificates_registered_before_its_from_ms() {
    // Identity 4 is listed from 5,000 ms.
    let k = secret(1);
    let signed = identity(4, vec![]).sign(&[&k]).unwrap();
    assert_eq!(
        IdentityCert::open_at(&signed, &store_with(&k), None, None, Some(4_999)),
        Ok(identity(4, vec![]))
    );
    for registered_ms in [Some(5_000), None] {
        assert_eq!(
            IdentityCert::open_at(&signed, &store_with(&k), None, None, registered_ms),
            Err(Refusal::Revoked),
            "{registered_ms:?}"
        );
    }
}

#[test]
fn an_identity_below_the_floor_stands_for_certificates_registered_before_its_from_ms() {
    // Identities 1 to 2 are revoked from 3,000 ms: a device certificate registered before
    // keeps its standing; one registered then or later, or at no proven time, does not.
    let k = secret(1);
    let store = TrustStore {
        identity_floor: vec![FloorStep {
            serial: 3,
            from_ms: 3_000,
        }],
        ..store_with(&k)
    };
    let signed = identity(2, vec![]).sign(&[&k]).unwrap();
    assert_eq!(
        IdentityCert::open_at(&signed, &store, None, None, Some(2_999)),
        Ok(identity(2, vec![]))
    );
    for registered_ms in [Some(3_000), None] {
        assert_eq!(
            IdentityCert::open_at(&signed, &store, None, None, registered_ms),
            Err(Refusal::Revoked),
            "{registered_ms:?}"
        );
    }
    assert_eq!(
        IdentityCert::open(&signed, &store, None, None),
        Err(Refusal::Revoked)
    );
    // Below the minimum: refused whatever the time.
    let signed = identity(0, vec![]).sign(&[&k]).unwrap();
    assert_eq!(
        IdentityCert::open_at(&signed, &store, None, None, Some(0)),
        Err(Refusal::Revoked)
    );
}

#[test]
fn an_identity_signed_by_a_stranger_is_refused() {
    let (k, stranger) = (secret(1), secret(2));
    let signed = identity(2, vec![]).sign(&[&stranger]).unwrap();
    assert_eq!(
        IdentityCert::open(&signed, &store_with(&k), None, None),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn a_device_certificate_is_small_and_bound_to_its_issuer() {
    let issuer = KeySigner::from_seed([9; 32]);
    let cert = DeviceCert {
        public_key: KeySigner::from_seed([5; 32]).public_key(),
        device_id: [7; 16],
        hardware_id: "signalk-wasm".into(),
        serial: 10,
    };
    let signed = cert.sign(&issuer).unwrap();
    assert!(
        signed.len() <= MAX_DEVICE_CERT_BYTES,
        "{} bytes",
        signed.len()
    );
    assert_eq!(
        DeviceCert::open(&signed, &issuer.public_key()),
        Ok(cert.clone())
    );
    let other = KeySigner::from_seed([8; 32]);
    assert_eq!(
        DeviceCert::open(&signed, &other.public_key()),
        Err(Refusal::BadSignature)
    );
    assert_eq!(DeviceCert::read_unverified(&signed), Ok(cert));
}

#[test]
fn a_certificate_read_without_its_issuer_is_still_held_to_the_format() {
    let cert = DeviceCert {
        public_key: [5; 32],
        device_id: [7; 16],
        hardware_id: "signalk-wasm".into(),
        serial: 10,
    };
    let signed = cert.sign(&KeySigner::from_seed([4; 32])).unwrap();
    // Only the signature, the last 64 bytes, may be wrong.
    let mut forged = signed.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(DeviceCert::read_unverified(&forged), Ok(cert.clone()));

    let read = |bytes: &[u8]| DeviceCert::read_unverified(bytes).err();
    assert_eq!(read(&[]), Some(Refusal::Malformed));
    assert_eq!(read(&signed[..signed.len() - 1]), Some(Refusal::Malformed));
    // An empty signature, written canonically: 0x58 0x40 and 64 bytes become 0x40.
    let unsigned = [&signed[..signed.len() - 66], &[0x40]].concat();
    assert_eq!(read(&unsigned), Some(Refusal::BadSignature));
    let too_long = [&signed[..], &[0; MAX_DEVICE_CERT_BYTES][..]].concat();
    assert_eq!(read(&too_long), Some(Refusal::TooLarge));
    let frame = seal_one(
        Kind::Frame,
        cert.to_payload(),
        &KeySigner::from_seed([4; 32]),
    );
    assert!(read(&frame).is_some(), "another kind of object");
    let nameless = DeviceCert {
        hardware_id: String::new(),
        ..cert
    };
    let nameless = seal_one(
        Kind::DeviceCert,
        nameless.to_payload(),
        &KeySigner::from_seed([4; 32]),
    );
    assert_eq!(read(&nameless), Some(Refusal::Malformed));
}

#[test]
fn an_identity_threshold_of_two_is_met_by_two_release_keys() {
    let (a, b) = (secret(1), secret(2));
    let mut store = store_with(&a);
    store.release_keys.push(b.public(Roles::ALL));
    store.thresholds.identity = 2;
    let cert = identity(2, vec![]);
    let signed = cert.sign(&[&a, &b]).unwrap();
    // Two hybrid signatures are about 16 KB: over the old 10 KiB cap, inside 32 KiB.
    assert!(signed.len() > 10 * 1024 && signed.len() <= 32 * 1024);
    assert_eq!(IdentityCert::open(&signed, &store, None, None), Ok(cert));
}

#[test]
fn an_identity_certificate_one_byte_over_32_kib_is_too_large() {
    use sl_proto::identity::MAX_IDENTITY_CERT_BYTES;
    assert_eq!(MAX_IDENTITY_CERT_BYTES, 32 * 1024);
    let store = store_with(&secret(1));
    let over = vec![0u8; MAX_IDENTITY_CERT_BYTES + 1];
    assert_eq!(
        IdentityCert::open(&over, &store, None, None),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn an_identity_certificates_limits_hold_for_decoder_and_encoder() {
    let k = secret(1);
    let names = |n: usize| (0..n).map(|i| format!("h{i:02}")).collect::<Vec<_>>();
    let with = |hostnames: Vec<String>, hardware_ids: Vec<String>| IdentityCert {
        hostnames,
        ..identity(2, hardware_ids)
    };
    let one = || names(1);
    for cert in [
        with(names(8), names(16)),
        with(vec!["a".repeat(253)], vec!["a".repeat(64)]),
    ] {
        let signed = cert.sign(&[&k]).unwrap();
        assert_eq!(
            IdentityCert::open(&signed, &store_with(&k), None, None),
            Ok(cert)
        );
    }
    for (name, cert, want) in [
        ("no hostname", with(vec![], vec![]), Refusal::Malformed),
        ("9 hostnames", with(names(9), vec![]), Refusal::TooLarge),
        (
            "an empty hostname",
            with(vec![String::new()], vec![]),
            Refusal::Malformed,
        ),
        (
            "a hostname of 254 bytes",
            with(vec!["a".repeat(254)], vec![]),
            Refusal::Malformed,
        ),
        ("a scope of 17", with(one(), names(17)), Refusal::TooLarge),
        (
            "an empty hardware id",
            with(one(), vec![String::new()]),
            Refusal::Malformed,
        ),
        (
            "a hardware id of 65 bytes",
            with(one(), vec!["a".repeat(65)]),
            Refusal::Malformed,
        ),
    ] {
        assert_eq!(
            IdentityCert::from_payload(&cert.to_payload()),
            Err(want),
            "{name}"
        );
        assert_eq!(cert.sign(&[&k]), Err(want), "sign: {name}");
    }
}

#[test]
fn an_identity_certificate_signed_past_32_kib_is_refused_when_signing() {
    // Each hybrid signature is about 8 KB: a fifth goes past what `open` reads.
    let keys = [1, 2, 3, 4, 5].map(secret);
    let signers: Vec<&ReleaseSecret> = keys.iter().collect();
    assert_eq!(identity(2, vec![]).sign(&signers), Err(Refusal::TooLarge));
}

#[test]
fn a_device_certificates_hardware_id_is_1_to_64_bytes_for_decoder_and_encoder() {
    let issuer = KeySigner::from_seed([9; 32]);
    let with = |hardware_id: String| DeviceCert {
        public_key: KeySigner::from_seed([5; 32]).public_key(),
        device_id: [7; 16],
        hardware_id,
        serial: u64::MAX,
    };
    let longest = with("a".repeat(64));
    let signed = longest.sign(&issuer).unwrap();
    assert_eq!(DeviceCert::open(&signed, &issuer.public_key()), Ok(longest));
    for cert in [with(String::new()), with("a".repeat(65))] {
        assert_eq!(
            DeviceCert::from_payload(&cert.to_payload()),
            Err(Refusal::Malformed)
        );
        assert_eq!(cert.sign(&issuer), Err(Refusal::Malformed));
    }
}

/// Written by hand: a certificate's fields are of fixed length in Rust, so `sign` cannot make
/// one of another.
#[test]
fn a_certificates_key_and_device_id_have_one_length() {
    let list = |s: &str| Value::Array(vec![Value::Text(s.into())]);
    let identity_of = |key: usize| {
        IdentityCert::from_payload(&cbor::encode(&map(vec![
            (1, bytes(&vec![9; key])),
            (2, list("gateway.example")),
            (3, uint(2)),
            (4, list("signalk-wasm")),
        ])))
    };
    let device_of = |key: usize, id: usize| {
        DeviceCert::from_payload(&cbor::encode(&map(vec![
            (1, bytes(&vec![5; key])),
            (2, bytes(&vec![7; id])),
            (3, Value::Text("signalk-wasm".into())),
            (4, uint(10)),
        ])))
    };
    assert_eq!(identity_of(32).unwrap().public_key, [9; 32]);
    assert_eq!(device_of(32, 16).unwrap().device_id, [7; 16]);
    for key in [0, 31, 33] {
        assert_eq!(identity_of(key), Err(Refusal::Malformed), "{key}");
        assert_eq!(device_of(key, 16), Err(Refusal::Malformed), "{key}");
    }
    for id in [0, 15, 17] {
        assert_eq!(device_of(32, id), Err(Refusal::Malformed), "{id}");
    }
}
