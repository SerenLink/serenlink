use ed25519_dalek::{Signer as _, SigningKey};
use sl_proto::v2::alg::{Alg, kid, verify_ed25519};
use sl_proto::v2::coset::{Algorithm, iana};
use sl_proto::v2::refusal::Refusal;

#[test]
fn algorithms_round_trip_through_their_cose_ids() {
    for a in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        assert_eq!(Alg::from_cose(&a.to_cose()), Some(a));
    }
}

#[test]
fn the_polymorphic_eddsa_id_is_not_accepted() {
    assert_eq!(
        Alg::from_cose(&Algorithm::Assigned(iana::Algorithm::EdDSA)),
        None
    );
}

#[test]
fn kid_is_16_bytes_and_depends_on_the_parts_and_their_order() {
    let a = kid(&[b"ab", b"c"]);
    assert_eq!(a, kid(&[b"ab", b"c"]));
    assert_ne!(a, kid(&[b"c", b"ab"]));
    assert_eq!(a.len(), 16);
}

#[test]
fn ed25519_verifies_and_refuses_a_changed_signature() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let public = key.verifying_key().to_bytes();
    let mut sig = key.sign(b"m").to_bytes();
    assert!(verify_ed25519(&public, b"m", &sig));
    assert!(!verify_ed25519(&public, b"n", &sig));
    sig[0] ^= 1;
    assert!(!verify_ed25519(&public, b"m", &sig));
}

#[test]
fn refusal_codes_are_stable() {
    assert_eq!(Refusal::Malformed.code(), 1);
    assert_eq!(Refusal::BadSignature.code(), 8);
    assert_eq!(Refusal::WrongDevice.code(), 17);
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ed25519_verifies_rfc_8032_test_1() {
    // RFC 8032 section 7.1, TEST 1: the empty message.
    let public: [u8; 32] = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        .try_into()
        .unwrap();
    let sig = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert!(verify_ed25519(&public, b"", &sig));
    let seed: [u8; 32] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .try_into()
        .unwrap();
    assert_eq!(
        SigningKey::from_bytes(&seed).sign(b"").to_bytes().to_vec(),
        sig
    );
}
