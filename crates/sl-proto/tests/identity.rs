//! The server's identity in a Challenge: what it signs, and what a device checks before it signs
//! anything. The certificate alone is tested in `v2_certs.rs`.
mod common;

use common::{World, secret, world};
use sl_proto::auth::{KeySigner, Signer as _, verify};
use sl_proto::v2::identity::{
    Challenged, IdentityCert, ServerIdentity, server_message, verify_identity,
};
use sl_proto::v2::refusal::Refusal;

/// The seed of `World::identity`.
const IDENTITY: [u8; 32] = [11; 32];
const HOST: &str = "gateway.example";
const HARDWARE: &str = "signalk-wasm";

const AT: Challenged = Challenged {
    binding: &[1; 32],
    nonce: &[5; 32],
    device_id: &[6; 16],
    hostname: HOST,
    hardware_id: HARDWARE,
};

/// What the server holding `cert` signs for the session `at`.
fn signature(cert: &[u8], at: &Challenged) -> [u8; 64] {
    ServerIdentity::new(IDENTITY, cert.to_vec())
        .unwrap()
        .sign_challenge(at.binding, at.nonce, at.device_id, at.hostname)
}

/// `World::identity` certified by the world's release key, for these hosts and this hardware.
fn cert(w: &World, serial: u64, host: &str, hardware: &[&str]) -> Vec<u8> {
    unsigned(serial, host, hardware)
        .sign(&[&w.release])
        .unwrap()
}

fn unsigned(serial: u64, host: &str, hardware: &[&str]) -> IdentityCert {
    IdentityCert {
        public_key: KeySigner::from_seed(IDENTITY).public_key(),
        hostnames: vec![host.into()],
        serial,
        hardware_ids: hardware.iter().map(|h| (*h).into()).collect(),
    }
}

#[test]
fn an_honest_challenge_verifies() {
    let w = world();
    let sig = signature(&w.identity_cert, &AT);
    assert_eq!(
        verify_identity(&w.store, &w.identity_cert, &sig, &AT),
        Ok(())
    );
}

#[test]
fn a_challenge_for_any_other_session_is_refused() {
    let w = world();
    let sig = signature(&w.identity_cert, &AT);
    let [binding, nonce] = [[2; 32]; 2];
    let others = [
        Challenged {
            binding: &binding,
            ..AT
        },
        Challenged {
            nonce: &nonce,
            ..AT
        },
        Challenged {
            device_id: &[7; 16],
            ..AT
        },
    ];
    for at in others {
        assert_eq!(
            verify_identity(&w.store, &w.identity_cert, &sig, &at),
            Err(Refusal::BadSignature),
            "{at:?}"
        );
    }
    for bad in [&sig[..63], &[]] {
        assert_eq!(
            verify_identity(&w.store, &w.identity_cert, bad, &AT),
            Err(Refusal::BadSignature)
        );
    }
}

#[test]
fn a_certificate_is_for_its_host_and_its_hardware() {
    let w = world();
    let check = |host, hardware: &[&str]| {
        let cert = cert(&w, 2, host, hardware);
        verify_identity(&w.store, &cert, &signature(&cert, &AT), &AT)
    };
    assert_eq!(check("other.example", &[]), Err(Refusal::WrongHost));
    // Hostnames compare exactly: the device is configured with the name as certified.
    assert_eq!(check("Gateway.example", &[]), Err(Refusal::WrongHost));
    assert_eq!(
        check(HOST, &["pi-linux-arm64"]),
        Err(Refusal::WrongHardware)
    );
    assert_eq!(check(HOST, &["pi-linux-arm64", HARDWARE]), Ok(()));
    // One that lists no hardware is for any.
    assert_eq!(check(HOST, &[]), Ok(()));
}

#[test]
fn an_unknown_release_key_and_a_revoked_serial_are_refused() {
    let w = world();
    let rogue = unsigned(2, HOST, &[]).sign(&[&secret(3)]).unwrap();
    let sig = signature(&rogue, &AT);
    assert_eq!(
        verify_identity(&w.store, &rogue, &sig, &AT),
        Err(Refusal::ThresholdNotMet)
    );
    let mut store = w.store.clone();
    store.min_identity_serial = 3;
    let sig = signature(&w.identity_cert, &AT);
    assert_eq!(
        verify_identity(&store, &w.identity_cert, &sig, &AT),
        Err(Refusal::Revoked)
    );
}

#[test]
fn a_store_is_not_a_certificate() {
    let w = world();
    let store = w.store.sign(&[&w.release]).unwrap();
    assert_eq!(
        verify_identity(&w.store, &store, &[0; 64], &AT),
        Err(Refusal::WrongContentType)
    );
}

/// One bit of each byte: the envelope, the payload, and both signatures.
#[test]
fn a_certificate_with_any_byte_changed_is_refused() {
    let w = world();
    let good = &w.identity_cert;
    let sig = signature(good, &AT);
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (store, sig) = (&w.store, &sig);
            s.spawn(move || {
                for i in (t..good.len()).step_by(threads) {
                    let mut bad = good.clone();
                    bad[i] ^= 1 << (i % 8);
                    assert!(
                        verify_identity(store, &bad, sig, &AT).is_err(),
                        "byte {i} of {}",
                        good.len()
                    );
                }
            });
        }
    });
}

#[test]
fn a_server_identity_refuses_a_certificate_for_another_key_or_garbage() {
    let w = world();
    assert_eq!(
        ServerIdentity::new([0x44; 32], w.identity_cert.clone()).unwrap_err(),
        Refusal::BadSignature
    );
    for garbage in [vec![], vec![0xff; 100]] {
        assert_eq!(
            ServerIdentity::new(IDENTITY, garbage).unwrap_err(),
            Refusal::Malformed
        );
    }
}

#[test]
fn the_server_signature_covers_every_field() {
    let w = world();
    let id = ServerIdentity::new(IDENTITY, w.identity_cert.clone()).unwrap();
    assert_eq!((id.serial(), id.cert()), (2, &w.identity_cert[..]));
    let sig = id.sign_challenge(&[1; 32], &[2; 32], &[3; 16], HOST);
    let ok = server_message(&[1; 32], &[2; 32], &[3; 16], HOST);
    assert!(verify(&id.public_key(), &ok, &sig));
    for other in [
        server_message(&[9; 32], &[2; 32], &[3; 16], HOST),
        server_message(&[1; 32], &[9; 32], &[3; 16], HOST),
        server_message(&[1; 32], &[2; 32], &[9; 16], HOST),
        server_message(&[1; 32], &[2; 32], &[3; 16], "other.test"),
    ] {
        assert!(!verify(&id.public_key(), &other, &sig));
    }
}

#[test]
fn server_message_is_fixed() {
    // context, then each field length-prefixed: a change here is a protocol change.
    let m = server_message(&[1; 32], &[2; 32], &[3; 16], "h");
    let mut want = b"serenlink-server-v1".to_vec();
    for f in [&[1u8; 32][..], &[2u8; 32][..], &[3u8; 16][..], b"h"] {
        want.extend_from_slice(&(f.len() as u32).to_le_bytes());
        want.extend_from_slice(f);
    }
    assert_eq!(m, want);
}
