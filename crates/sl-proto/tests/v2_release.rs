mod common;

use common::secret;
use sl_proto::v2::alg::Alg;
use sl_proto::v2::release::Roles;

#[test]
fn both_halves_verify_and_refuse_another_message() {
    let s = secret(1);
    let k = s.public(Roles::ALL);
    for alg in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        let sig = s.sign(alg, b"m");
        assert!(k.verify(alg, b"m", &sig));
        assert!(!k.verify(alg, b"n", &sig));
    }
}

#[test]
fn signature_sizes_match_rfc_8032_and_fips_205() {
    let s = secret(1);
    assert_eq!(s.sign(Alg::Ed25519, b"m").len(), 64);
    assert_eq!(s.sign(Alg::SlhDsaSha2_128s, b"m").len(), 7856);
}

#[test]
fn a_half_does_not_verify_under_the_other_algorithm() {
    let s = secret(1);
    let k = s.public(Roles::ALL);
    assert!(!k.verify(Alg::SlhDsaSha2_128s, b"m", &s.sign(Alg::Ed25519, b"m")));
    assert!(!k.verify(Alg::Ed25519, b"m", &s.sign(Alg::SlhDsaSha2_128s, b"m")));
}

#[test]
fn the_same_seeds_give_the_same_key() {
    assert_eq!(secret(1).public(Roles::ALL), secret(1).public(Roles::ALL));
    assert_eq!(secret(1).kid(), secret(1).public(Roles::TRUST).kid());
    assert_ne!(secret(1).kid(), secret(2).kid());
}

#[test]
fn roles_contain_their_members_only() {
    assert!(Roles::ALL.contains(Roles::FIRMWARE));
    assert!(!Roles::TRUST.contains(Roles::FIRMWARE));
    assert!(!Roles::ALL.contains(Roles::LOG));
}

#[test]
fn a_window_includes_both_ends() {
    let k = secret(9).public(Roles::LOG).with_window(10, Some(20));
    assert!(!k.valid_at(9));
    assert!(k.valid_at(10));
    assert!(k.valid_at(20));
    assert!(!k.valid_at(21));
    // A release key has no window.
    assert!(secret(1).public(Roles::ALL).valid_at(u64::MAX));
}
