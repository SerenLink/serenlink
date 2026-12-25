mod common;

use common::{countersigned, deep, secret, under_1000, with_unprotected};
use sha2::{Digest, Sha256};
use sl_proto::alg::{self, Alg};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::cbor::MAX_DEPTH;
use sl_proto::coset::cbor::value::Value;
use sl_proto::coset::{
    AsCborValue, CoseSign, CoseSign1, CoseSign1Builder, CoseSignBuilder, CoseSignatureBuilder,
    Header, HeaderBuilder, Label, RegisteredLabelWithPrivate, TaggedCborSerializable,
};
use sl_proto::identity::IdentityCert;
use sl_proto::manifest::Manifest;
use sl_proto::refusal::Refusal;
use sl_proto::release::{ReleaseSecret, Roles};
use sl_proto::signed::{
    FORMAT_LABEL, Kind, open_multi, open_one, payload_unverified, seal_multi, seal_one,
};
use sl_proto::trust::TrustStore;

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
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]).unwrap();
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
    let one = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a]).unwrap();
    assert_eq!(
        open_multi(&one, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2),
        Err(Refusal::ThresholdNotMet)
    );
    let twice = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &a]).unwrap();
    assert_eq!(
        open_multi(&twice, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2),
        Err(Refusal::ThresholdNotMet)
    );
    let two = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &b]).unwrap();
    assert!(open_multi(&two, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2).is_ok());
}

#[test]
fn a_key_without_the_role_does_not_count() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
    let keys = [s.public(Roles::FIRMWARE)];
    assert_eq!(
        open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::ThresholdNotMet)
    );
}

#[test]
fn an_unknown_signer_is_ignored() {
    let (a, c) = (secret(1), secret(3));
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &c]).unwrap();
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
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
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
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
    let keys = [s.public(Roles::ALL)];
    assert_eq!(
        open_multi(&b, Kind::ReleaseManifest, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::WrongContentType)
    );
}

#[test]
fn an_unknown_critical_label_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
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
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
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
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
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
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]).unwrap();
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
        CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap())
            .unwrap();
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
        CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap())
            .unwrap();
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
        sl_proto::coset::cbor::de::from_reader::<Value, _>(&original[..]).unwrap()
    else {
        panic!("protected header is not a map")
    };
    entries.reverse();
    let mut reordered = Vec::new();
    sl_proto::coset::cbor::ser::into_writer(&Value::Map(entries), &mut reordered).unwrap();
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

fn trust_store_body() -> Header {
    HeaderBuilder::new()
        .content_type(String::from(Kind::TrustStore.content_type()))
        .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
        .value(FORMAT_LABEL, Value::Integer(2.into()))
        .build()
}

/// A trust store signed by each `(secret, alg)` in the order given, every signer header
/// passed through `edit` before signing.
fn signed_by(signers: &[(&ReleaseSecret, Alg)], edit: impl Fn(&mut Header)) -> Vec<u8> {
    let mut builder = CoseSignBuilder::new()
        .protected(trust_store_body())
        .payload(b"p".to_vec());
    for (s, a) in signers {
        let mut h = HeaderBuilder::new().key_id(s.kid().to_vec()).build();
        h.alg = Some(a.to_cose());
        edit(&mut h);
        let sig = CoseSignatureBuilder::new().protected(h).build();
        builder = builder.add_created_signature(sig, b"", |tbs| s.sign(*a, tbs));
    }
    builder.build().to_tagged_vec().unwrap()
}

#[test]
fn a_protected_header_with_extra_labels_out_of_order_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let mut h = HeaderBuilder::new()
        .content_type(String::from(Kind::Frame.content_type()))
        .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
        .key_id(alg::kid(&[&device.public_key()[..]]).to_vec())
        .value(FORMAT_LABEL, Value::Integer(2.into()))
        .value(8, Value::Integer(0.into()))
        .build();
    h.alg = Some(Alg::Ed25519.to_cose());
    let b = CoseSign1Builder::new()
        .protected(h)
        .payload(b"f".to_vec())
        .create_signature(b"", |tbs| device.sign(tbs).to_vec())
        .build()
        .to_tagged_vec()
        .unwrap();
    assert_eq!(
        open_one(&b, Kind::Frame, CAP, &device.public_key()),
        Err(Refusal::NonCanonical)
    );
}

#[test]
fn a_signer_header_carries_only_alg_and_kid() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let both = [(&s, Alg::Ed25519), (&s, Alg::SlhDsaSha2_128s)];
    assert!(
        open_multi(
            &signed_by(&both, |_| {}),
            Kind::TrustStore,
            CAP,
            &keys,
            Roles::TRUST,
            1
        )
        .is_ok()
    );
    let extra = signed_by(&both, |h| h.rest.push((Label::Int(9), Value::Null)));
    assert_eq!(
        open_multi(&extra, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::Malformed)
    );
    let iv = signed_by(&both, |h| h.iv = vec![1, 2, 3]);
    assert_eq!(
        open_multi(&iv, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::Malformed)
    );
    let crit = signed_by(&both, |h| {
        h.crit.push(RegisteredLabelWithPrivate::PrivateUse(-65_600))
    });
    assert_eq!(
        open_multi(&crit, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::UnknownCritical)
    );
}

#[test]
fn an_unknown_signer_is_checked_before_it_is_ignored() {
    let (a, c) = (secret(1), secret(3));
    let keys = [a.public(Roles::ALL)];
    let mut signers = vec![
        (&a, Alg::Ed25519),
        (&a, Alg::SlhDsaSha2_128s),
        (&c, Alg::Ed25519),
    ];
    signers.sort_by_key(|(s, _)| s.kid());
    let c_kid = c.kid().to_vec();
    let mark = |h: &mut Header| h.key_id == c_kid;
    let crit = signed_by(&signers, |h| {
        if mark(h) {
            h.crit.push(RegisteredLabelWithPrivate::PrivateUse(-65_600));
        }
    });
    assert_eq!(
        open_multi(&crit, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::UnknownCritical)
    );
    let unknown_alg = signed_by(&signers, |h| {
        if mark(h) {
            h.alg = Some(RegisteredLabelWithPrivate::PrivateUse(-70_000));
        }
    });
    assert_eq!(
        open_multi(&unknown_alg, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::UnknownAlgorithm)
    );
    let short_kid = signed_by(&signers, |h| {
        if mark(h) {
            h.key_id.truncate(3);
        }
    });
    assert_eq!(
        open_multi(&short_kid, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::Malformed)
    );
}

/// `bytes` with the items of the signer at `at`, `[protected, unprotected, signature]`, passed
/// through `edit` as raw CBOR, so that they may be what coset cannot hold.
fn with_signer(bytes: &[u8], at: usize, edit: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
    let s = CoseSign::from_tagged_slice(bytes).unwrap();
    let mut object = s.to_cbor_value().unwrap();
    let signer = object.as_array_mut().unwrap()[3].as_array_mut().unwrap()[at]
        .as_array_mut()
        .unwrap();
    edit(signer);
    let mut out = Vec::new();
    let tagged = Value::Tag(CoseSign::TAG, Box::new(object));
    sl_proto::coset::cbor::ser::into_writer(&tagged, &mut out).unwrap();
    out
}

#[test]
fn an_unknown_signers_signature_is_a_byte_string() {
    let (a, c) = (secret(1), secret(3));
    let keys = [a.public(Roles::ALL)];
    let mut signers = vec![
        (&a, Alg::Ed25519),
        (&a, Alg::SlhDsaSha2_128s),
        (&c, Alg::Ed25519),
    ];
    signers.sort_by_key(|(s, _)| s.kid());
    let at = signers.iter().position(|(s, _)| s.kid() == c.kid());
    let at = at.unwrap();
    let sealed = signed_by(&signers, |_| {});
    let open = |bytes: &[u8], kind| {
        [
            open_multi(bytes, kind, CAP, &keys, Roles::TRUST, 1).err(),
            payload_unverified(bytes, kind, CAP).err(),
        ]
    };
    // Its length is not a rule: the signature of a key not known is not checked.
    for sig in [vec![], b"s".to_vec(), vec![0; 64]] {
        let b = with_signer(&sealed, at, |s| s[2] = Value::Bytes(sig));
        assert_eq!(open(&b, Kind::TrustStore), [None; 2]);
    }
    let unknown_alg = signed_by(&signers, |h| {
        h.alg = Some(RegisteredLabelWithPrivate::PrivateUse(-70_000));
    });
    for sig in [
        Value::Null,
        Value::Text("s".into()),
        Value::Integer(1.into()),
    ] {
        let b = with_signer(&sealed, at, |s| s[2] = sig.clone());
        assert_eq!(
            open(&b, Kind::TrustStore),
            [Some(Refusal::Malformed); 2],
            "{sig:?}"
        );
        // Before the body's kind, and before what any signer's header says.
        assert_eq!(open(&b, Kind::IdentityCert), [Some(Refusal::Malformed); 2]);
        let b = with_signer(&unknown_alg, at, |s| s[2] = sig.clone());
        assert_eq!(open(&b, Kind::TrustStore), [Some(Refusal::Malformed); 2]);
    }
    // Nor is a signer of other than three items one.
    let short = with_signer(&sealed, at, |s| s.truncate(2));
    assert_eq!(
        open(&short, Kind::TrustStore),
        [Some(Refusal::Malformed); 2]
    );
    let long = with_signer(&sealed, at, |s| s.push(Value::Null));
    assert_eq!(open(&long, Kind::TrustStore), [Some(Refusal::Malformed); 2]);
}

#[test]
fn signatures_must_be_in_kid_then_alg_order() {
    let (a, b) = (secret(1), secret(2));
    let keys = [a.public(Roles::ALL), b.public(Roles::ALL)];
    let sealed = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&b, &a]).unwrap();
    assert!(open_multi(&sealed, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2).is_ok());
    let mut reversed = CoseSign::from_tagged_slice(&sealed).unwrap();
    reversed.signatures.reverse();
    let reversed = reversed.to_tagged_vec().unwrap();
    assert_eq!(
        open_multi(&reversed, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2),
        Err(Refusal::NonCanonical)
    );
    let halves_swapped = signed_by(&[(&a, Alg::SlhDsaSha2_128s), (&a, Alg::Ed25519)], |_| {});
    assert_eq!(
        open_multi(
            &halves_swapped,
            Kind::TrustStore,
            CAP,
            &keys,
            Roles::TRUST,
            1
        ),
        Err(Refusal::NonCanonical)
    );
}

#[test]
fn a_repeated_signature_is_refused() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let repeated = signed_by(
        &[
            (&s, Alg::Ed25519),
            (&s, Alg::Ed25519),
            (&s, Alg::SlhDsaSha2_128s),
        ],
        |_| {},
    );
    assert_eq!(
        open_multi(&repeated, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::NonCanonical)
    );
}

fn reheader_one(bytes: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let mut s = CoseSign1::from_tagged_slice(bytes).unwrap();
    edit(&mut s.protected.header);
    s.protected.original_data = None;
    s.to_tagged_vec().unwrap()
}

fn private(l: i64) -> RegisteredLabelWithPrivate<sl_proto::coset::iana::HeaderParameter> {
    RegisteredLabelWithPrivate::PrivateUse(l)
}

/// The tree size label of a checkpoint: critical on a receipt, a label no other kind lists.
const TREE_SIZE: i64 = -65_539;

#[test]
fn a_body_crit_repeated_or_out_of_order_is_refused() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let multi = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
    let repeated = reheader(&multi, |h| h.crit.push(private(FORMAT_LABEL)));
    let reordered = reheader(&multi, |h| h.crit.insert(0, private(TREE_SIZE)));
    for b in [repeated, reordered] {
        assert_eq!(
            open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
            Err(Refusal::NonCanonical)
        );
    }

    let device = KeySigner::from_seed([5; 32]);
    let one = seal_one(Kind::Frame, b"f".to_vec(), &device);
    let repeated = reheader_one(&one, |h| h.crit.push(private(FORMAT_LABEL)));
    let reordered = reheader_one(&one, |h| h.crit.insert(0, private(TREE_SIZE)));
    for b in [repeated, reordered] {
        assert_eq!(
            open_one(&b, Kind::Frame, CAP, &device.public_key()),
            Err(Refusal::NonCanonical)
        );
    }
}

#[test]
fn a_body_label_its_kind_does_not_list_is_refused() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let multi = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]).unwrap();
    // A label no kind lists, after `format` in deterministic order; then the signer labels,
    // which a COSE_Sign body does not carry (they belong to each signature).
    let extra = reheader(&multi, |h| h.rest.push((Label::Int(-65_600), Value::Null)));
    let kid = reheader(&multi, |h| h.key_id = s.kid().to_vec());
    let alg = reheader(&multi, |h| h.alg = Some(Alg::Ed25519.to_cose()));
    for b in [extra, kid, alg] {
        assert_eq!(
            open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
            Err(Refusal::Malformed)
        );
    }
    // Under another format the label may be one it lists: that format is what is refused.
    let later = reheader(&multi, |h| {
        h.rest = vec![
            (Label::Int(FORMAT_LABEL), Value::Integer(3.into())),
            (Label::Int(-65_600), Value::Null),
        ]
    });
    assert_eq!(
        open_multi(&later, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1),
        Err(Refusal::UnsupportedFormat)
    );

    let device = KeySigner::from_seed([5; 32]);
    let one = seal_one(Kind::Frame, b"f".to_vec(), &device);
    let extra = reheader_one(&one, |h| h.rest.push((Label::Int(-65_600), Value::Null)));
    let tree_size = reheader_one(&one, |h| {
        h.rest
            .push((Label::Int(TREE_SIZE), Value::Integer(1.into())))
    });
    for b in [extra, tree_size] {
        assert_eq!(
            open_one(&b, Kind::Frame, CAP, &device.public_key()),
            Err(Refusal::Malformed)
        );
    }
}

/// Every way of opening a signed object: COSE_Sign1 for `one`, COSE_Sign for `multi`.
fn open_all(one: &[u8], multi: &[u8]) -> [Option<Refusal>; 3] {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let device = KeySigner::from_seed([5; 32]);
    [
        open_one(one, Kind::Frame, one.len(), &device.public_key()).err(),
        open_multi(multi, Kind::TrustStore, multi.len(), &keys, Roles::TRUST, 1).err(),
        payload_unverified(multi, Kind::TrustStore, multi.len()).err(),
    ]
}

fn sealed() -> (Vec<u8>, Vec<u8>) {
    let device = KeySigner::from_seed([5; 32]);
    (
        seal_one(Kind::Frame, b"f".to_vec(), &device),
        seal_multi(Kind::TrustStore, b"p".to_vec(), &[&secret(1)]).unwrap(),
    )
}

#[test]
fn a_cose_object_nested_beyond_the_bound_is_malformed() {
    let (one, multi) = sealed();
    // The tag, the COSE array and the unprotected map are the first three levels. At the
    // bound the object is read, and its re-encoding differs; past it, it is not read at all,
    // nor 100,000 levels, far past any stack.
    for (depth, refusal) in [
        (MAX_DEPTH - 3, Refusal::NonCanonical),
        (MAX_DEPTH - 2, Refusal::Malformed),
        (100_000, Refusal::Malformed),
    ] {
        let header = under_1000(&deep(depth));
        let opened = open_all(
            &with_unprotected(&one, &header),
            &with_unprotected(&multi, &header),
        );
        assert_eq!(opened, [Some(refusal); 3], "{depth}");
    }
}

#[test]
fn a_protected_header_nested_beyond_the_bound_is_malformed() {
    let (one, multi) = sealed();
    // The header's map is the first level.
    for (depth, refusal) in [
        (MAX_DEPTH - 1, Refusal::NonCanonical),
        (MAX_DEPTH, Refusal::Malformed),
    ] {
        let header = under_1000(&deep(depth));
        let mut s1 = CoseSign1::from_tagged_slice(&one).unwrap();
        s1.protected.original_data = Some(header.clone());
        let mut body = CoseSign::from_tagged_slice(&multi).unwrap();
        body.protected.original_data = Some(header.clone());
        let mut signer = CoseSign::from_tagged_slice(&multi).unwrap();
        signer.signatures[0].protected.original_data = Some(header);
        let opened = open_all(&s1.to_tagged_vec().unwrap(), &body.to_tagged_vec().unwrap());
        assert_eq!(opened, [Some(refusal); 3], "{depth}");
        let [_, by_signer, _] = open_all(&one, &signer.to_tagged_vec().unwrap());
        assert_eq!(by_signer, Some(refusal), "signer, {depth}");
    }
}

#[test]
fn a_counter_signature_is_refused_before_coset_recurses_into_it() {
    let (one, multi) = sealed();
    // Thousands of headers inside one another, each a fresh decode inside coset.
    let chain = countersigned(2_000);
    let mut s1 = CoseSign1::from_tagged_slice(&one).unwrap();
    s1.protected.original_data = Some(chain.clone());
    let mut body = CoseSign::from_tagged_slice(&multi).unwrap();
    body.protected.original_data = Some(chain.clone());
    let opened = open_all(&s1.to_tagged_vec().unwrap(), &body.to_tagged_vec().unwrap());
    assert_eq!(opened, [Some(Refusal::Malformed); 3], "protected");

    // The same in the unprotected header: `{7: [chain, {}, h'']}`.
    let mut header = vec![0xa1, 0x07, 0x83];
    sl_proto::coset::cbor::ser::into_writer(&Value::Bytes(chain), &mut header).unwrap();
    header.extend([0xa0, 0x40]);
    let opened = open_all(
        &with_unprotected(&one, &header),
        &with_unprotected(&multi, &header),
    );
    assert_eq!(opened, [Some(Refusal::Malformed); 3], "unprotected");
}

#[test]
fn a_counter_signature_in_a_signer_header_is_refused() {
    let (one, multi) = sealed();
    let mut s = CoseSign::from_tagged_slice(&multi).unwrap();
    s.signatures[0].protected.original_data = Some(countersigned(2_000));
    let [_, opened, unverified] = open_all(&one, &s.to_tagged_vec().unwrap());
    assert_eq!(opened, Some(Refusal::Malformed));
    assert_eq!(unverified, Some(Refusal::Malformed));
}

/// `bytes` with its body's protected header replaced by `header`, given as raw CBOR.
fn with_header<T>(bytes: &[u8], header: &Value) -> Vec<u8>
where
    T: TaggedCborSerializable + AsCborValue,
{
    let mut encoded = Vec::new();
    sl_proto::coset::cbor::ser::into_writer(header, &mut encoded).unwrap();
    let Value::Array(mut items) = T::from_tagged_slice(bytes)
        .unwrap()
        .to_cbor_value()
        .unwrap()
    else {
        panic!("not a COSE structure")
    };
    items[0] = Value::Bytes(encoded);
    let object = Value::Tag(T::TAG, Box::new(Value::Array(items)));
    let mut out = Vec::new();
    sl_proto::coset::cbor::ser::into_writer(&object, &mut out).unwrap();
    out
}

#[test]
fn another_format_is_refused_before_anything_else_in_the_header() {
    // Spec 1.2: what a later format may put in its header is not what it is refused for:
    // critical labels, a content type or an algorithm this build does not know, or labels and
    // values coset does not take.
    let (one, multi) = sealed();
    let int = |i: i64| Value::Integer(i.into());
    let text = |t: &str| Value::Text(t.into());
    let crit = |labels: &[Value]| (int(2), Value::Array(labels.to_vec()));
    let kind = |k: Kind| (int(3), text(k.content_type()));
    let format = |v: Value| (int(FORMAT_LABEL), v);
    let headers = |k: Kind, f: Value| {
        [
            vec![crit(&[int(FORMAT_LABEL)]), kind(k), format(f.clone())],
            vec![
                crit(&[int(FORMAT_LABEL), int(-65_600)]),
                kind(k),
                format(f.clone()),
                (int(-65_600), int(1)),
            ],
            vec![
                crit(&[int(500), int(FORMAT_LABEL)]),
                kind(k),
                format(f.clone()),
            ],
            vec![crit(&[]), kind(k), format(f.clone())],
            vec![
                crit(&[int(FORMAT_LABEL)]),
                (int(3), text("application/x.serenlink.new+cbor")),
                format(f.clone()),
            ],
            vec![(int(1), int(-999)), (int(3), int(-1)), format(f)],
        ]
    };
    let refusals = |f: Value, refusal: Refusal| {
        let ones = headers(Kind::Frame, f.clone());
        for (i, (a, b)) in ones
            .into_iter()
            .zip(headers(Kind::TrustStore, f))
            .enumerate()
        {
            let opened = open_all(
                &with_header::<CoseSign1>(&one, &Value::Map(a)),
                &with_header::<CoseSign>(&multi, &Value::Map(b)),
            );
            assert_eq!(opened, [Some(refusal); 3], "header {i}");
        }
    };
    for f in [0, 1, 3, -2] {
        refusals(int(f), Refusal::UnsupportedFormat);
    }
    // `format` not an integer is not another format.
    refusals(text("3"), Refusal::Malformed);
    refusals(Value::Float(3.0), Refusal::Malformed);

    // Its encoding comes first: a header out of deterministic order is refused for that.
    let disordered = Value::Map(vec![
        kind(Kind::Frame),
        crit(&[int(FORMAT_LABEL)]),
        format(int(3)),
    ]);
    let opened = open_all(
        &with_header::<CoseSign1>(&one, &disordered),
        &with_header::<CoseSign>(&multi, &disordered),
    );
    assert_eq!(opened, [Some(Refusal::NonCanonical); 3]);
}

/// `bytes` with every signature removed: a COSE_Sign no one signed (spec 1.1: one or more
/// signers; RFC 9052 §4.1: `[+ COSE_Signature]`).
fn unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut s = CoseSign::from_tagged_slice(bytes).unwrap();
    s.signatures.clear();
    s.to_tagged_vec().unwrap()
}

#[test]
fn a_cose_sign_with_no_signatures_is_malformed() {
    let (one, multi) = sealed();
    let opened = open_all(&one, &unsigned(&multi));
    assert_eq!(
        opened,
        [None, Some(Refusal::Malformed), Some(Refusal::Malformed)]
    );
    // Not even a threshold of none lets it through.
    let keys = [secret(1).public(Roles::ALL)];
    assert_eq!(
        open_multi(
            &unsigned(&multi),
            Kind::TrustStore,
            CAP,
            &keys,
            Roles::TRUST,
            0
        ),
        Err(Refusal::Malformed)
    );
}

#[test]
fn every_cose_sign_object_with_no_signatures_is_malformed() {
    let w = common::world();
    let store = unsigned(&w.store.sign(&[&w.release]).unwrap());
    assert_eq!(TrustStore::open_baseline(&store), Err(Refusal::Malformed));
    let pin: [u8; 32] = Sha256::digest(&store).into();
    assert_eq!(
        TrustStore::open_pinned(&[&store], &pin),
        Err(Refusal::Malformed)
    );
    let next = TrustStore {
        version: 2,
        ..w.store.clone()
    };
    assert_eq!(
        w.store
            .accept_successor(&unsigned(&next.sign(&[&w.release]).unwrap())),
        Err(Refusal::Malformed)
    );
    let manifest = firmware();
    assert_eq!(
        Manifest::open(
            &unsigned(&manifest.sign(&[&w.release]).unwrap()),
            &w.store,
            "pi-linux-arm64",
            None,
            None
        ),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        IdentityCert::open(&unsigned(&w.identity_cert), &w.store, None, None),
        Err(Refusal::Malformed)
    );
}

fn firmware() -> Manifest {
    Manifest {
        kind: ArtifactKind::Firmware,
        version: 5,
        hardware_id: "pi-linux-arm64".into(),
        size: 5,
        sha256: Sha256::digest(b"image").into(),
        protocol_versions: vec![2],
        fresh_until_ms: None,
    }
}

/// The encoder refuses what every reader refuses (#90): a COSE_Sign needs one or more signers.
#[test]
fn sealing_with_no_signers_is_refused() {
    assert_eq!(
        seal_multi(Kind::TrustStore, b"p".to_vec(), &[]),
        Err(Refusal::Malformed)
    );
    let w = common::world();
    assert_eq!(w.store.sign(&[]), Err(Refusal::Malformed));
    assert_eq!(firmware().sign(&[]), Err(Refusal::Malformed));
    let cert = IdentityCert {
        public_key: w.identity.public_key(),
        hostnames: vec!["gateway.example".into()],
        serial: 2,
        hardware_ids: vec![],
    };
    assert_eq!(cert.sign(&[]), Err(Refusal::Malformed));
}
