mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::coset::cbor::value::Value;
use sl_proto::v2::coset::{
    CoseSign, CoseSign1, Header, Label, RegisteredLabelWithPrivate, TaggedCborSerializable,
};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{FORMAT_LABEL, Kind, open_multi, open_one, seal_multi, seal_one};

const CAP: usize = 64 * 1024;

fn reheader(bytes: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let mut s = CoseSign::from_tagged_slice(bytes).unwrap();
    edit(&mut s.protected.header);
    s.protected.original_data = None;
    s.to_tagged_vec().unwrap()
}

fn keep_only(bytes: &[u8], alg: Alg) -> Vec<u8> {
    let mut s = CoseSign::from_tagged_slice(bytes).unwrap();
    s.signatures
        .retain(|sig| sig.protected.header.alg.as_ref().and_then(Alg::from_cose) == Some(alg));
    s.to_tagged_vec().unwrap()
}

#[test]
fn one_release_key_meets_threshold_one() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]);
    let keys = [s.public(Roles::ALL)];
    assert_eq!(
        open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Ok(b"payload".to_vec())
    );
}

#[test]
fn threshold_two_needs_two_distinct_keys() {
    let (a, b) = (secret(1), secret(2));
    let keys = [a.public(Roles::ALL), b.public(Roles::ALL)];
    let one = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a]);
    assert_eq!(
        open_multi(&one, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2),
        Err(Refusal::ThresholdNotMet)
    );
    let twice = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &a]);
    assert_eq!(
        open_multi(&twice, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2),
        Err(Refusal::ThresholdNotMet)
    );
    let two = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &b]);
    assert!(open_multi(&two, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2).is_ok());
}

#[test]
fn a_key_without_the_role_does_not_count() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let keys = [s.public(Roles::FIRMWARE)];
    assert_eq!(
        open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn an_unknown_signer_is_ignored() {
    let (a, c) = (secret(1), secret(3));
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &c]);
    assert!(
        open_multi(
            &b,
            Kind::TrustStore,
            CAP,
            &[a.public(Roles::ALL)],
            Roles::TRUST,
            1
        )
        .is_ok()
    );
}

#[test]
fn either_half_alone_is_not_enough() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    for alg in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        let half = keep_only(&b, alg);
        assert_eq!(
            open_multi(&half, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
            Err(Refusal::ThresholdNotMet)
        );
    }
}

#[test]
fn the_wrong_kind_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let keys = [s.public(Roles::ALL)];
    assert_eq!(
        open_multi(&b, Kind::ReleaseManifest, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::WrongContentType)
    );
}

#[test]
fn an_unknown_critical_label_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let b = reheader(&b, |h| {
        h.crit.push(RegisteredLabelWithPrivate::PrivateUse(-65_600))
    });
    assert_eq!(
        open_multi(
            &b,
            Kind::TrustStore,
            CAP,
            &[s.public(Roles::ALL)],
            Roles::TRUST,
            1
        ),
        Err(Refusal::UnknownCritical)
    );
}

#[test]
fn another_format_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let b = reheader(&b, |h| {
        for (label, value) in h.rest.iter_mut() {
            if *label == Label::Int(FORMAT_LABEL) {
                *value = Value::Integer(3.into());
            }
        }
    });
    assert_eq!(
        open_multi(
            &b,
            Kind::TrustStore,
            CAP,
            &[s.public(Roles::ALL)],
            Roles::TRUST,
            1
        ),
        Err(Refusal::UnsupportedFormat)
    );
}

#[test]
fn over_the_cap_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    assert_eq!(
        open_multi(
            &b,
            Kind::TrustStore,
            100,
            &[s.public(Roles::ALL)],
            Roles::TRUST,
            1
        ),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn every_single_byte_change_is_refused() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]);
    for i in 0..b.len() {
        let mut m = b.clone();
        m[i] ^= 0x01;
        assert!(
            open_multi(&m, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1).is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn sign1_round_trips_and_refuses_another_key() {
    let device = KeySigner::from_seed([5; 32]);
    let b = seal_one(Kind::Frame, b"f".to_vec(), &device);
    assert_eq!(
        open_one(&b, Kind::Frame, CAP, &device.public_key()),
        Ok(b"f".to_vec())
    );
    let other = KeySigner::from_seed([6; 32]);
    assert_eq!(
        open_one(&b, Kind::Frame, CAP, &other.public_key()),
        Err(Refusal::BadSignature)
    );
    assert_eq!(
        open_one(&b, Kind::DeviceCert, CAP, &device.public_key()),
        Err(Refusal::WrongContentType)
    );
}

#[test]
fn a_non_empty_unprotected_header_is_refused() {
    let s = secret(1);
    let mut multi =
        CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s])).unwrap();
    multi
        .unprotected
        .rest
        .push((Label::Int(7), Value::Integer(1.into())));
    let b = multi.to_tagged_vec().unwrap();
    assert_eq!(
        open_multi(
            &b,
            Kind::TrustStore,
            CAP,
            &[s.public(Roles::ALL)],
            Roles::TRUST,
            1
        ),
        Err(Refusal::Malformed)
    );

    let device = KeySigner::from_seed([5; 32]);
    let mut one =
        CoseSign1::from_tagged_slice(&seal_one(Kind::Frame, b"f".to_vec(), &device)).unwrap();
    one.unprotected
        .rest
        .push((Label::Int(7), Value::Integer(1.into())));
    let b = one.to_tagged_vec().unwrap();
    assert_eq!(
        open_one(&b, Kind::Frame, CAP, &device.public_key()),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_per_signer_unprotected_label_is_refused() {
    let s = secret(1);
    let mut multi =
        CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s])).unwrap();
    multi.signatures[0]
        .unprotected
        .rest
        .push((Label::Int(7), Value::Integer(1.into())));
    let b = multi.to_tagged_vec().unwrap();
    assert_eq!(
        open_multi(
            &b,
            Kind::TrustStore,
            CAP,
            &[s.public(Roles::ALL)],
            Roles::TRUST,
            1
        ),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_protected_header_in_another_key_order_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let mut one =
        CoseSign1::from_tagged_slice(&seal_one(Kind::Frame, b"f".to_vec(), &device)).unwrap();
    let original = one.protected.original_data.clone().unwrap();
    let Value::Map(mut entries) =
        sl_proto::v2::coset::cbor::de::from_reader::<Value, _>(&original[..]).unwrap()
    else {
        panic!("protected header is not a map")
    };
    entries.reverse();
    let mut reordered = Vec::new();
    sl_proto::v2::coset::cbor::ser::into_writer(&Value::Map(entries), &mut reordered).unwrap();
    one.protected.original_data = Some(reordered);
    let b = one.to_tagged_vec().unwrap();
    assert_eq!(
        open_one(&b, Kind::Frame, CAP, &device.public_key()),
        Err(Refusal::NonCanonical)
    );
}

#[test]
fn sign1_every_single_byte_change_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let b = seal_one(Kind::Frame, b"frame".to_vec(), &device);
    for i in 0..b.len() {
        let mut m = b.clone();
        m[i] ^= 0x01;
        assert!(
            open_one(&m, Kind::Frame, CAP, &device.public_key()).is_err(),
            "byte {i}"
        );
    }
}
