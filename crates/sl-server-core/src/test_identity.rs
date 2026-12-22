//! Fixed keys for tests and simulations. Nothing a real device holds ever trusts
//! `RELEASE_SEED`: it is public.
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::identity::{IdentityCert, ServerIdentity, SignedIdentityCert};
use sl_proto::trust::{ReleaseKey, SignedTrustStore, TrustStore};
use sl_proto::wire::Challenge;

pub const RELEASE_KEY_ID: u32 = 1;
pub const RELEASE_SEED: [u8; 32] = [0x52; 32];
pub const IDENTITY_SEED: [u8; 32] = [0x49; 32];
pub const SERIAL: u64 = 1;
/// A release key no test trust store holds.
pub const ROGUE_SEED: [u8; 32] = [0x66; 32];

fn public(seed: &[u8; 32]) -> Vec<u8> {
    KeySigner::from_seed(*seed).public_key().to_vec()
}

/// Version 1: the test release key, `min_serial` 1, nothing revoked.
pub fn trust_store() -> SignedTrustStore {
    let store = TrustStore {
        version: 1,
        release_keys: vec![ReleaseKey {
            id: RELEASE_KEY_ID,
            pubkey: public(&RELEASE_SEED),
        }],
        min_serial: 1,
        revoked_serials: vec![],
        tls_roots: vec![],
    };
    SignedTrustStore::sign(&store, RELEASE_KEY_ID, &RELEASE_SEED)
}

/// The test identity for `hostname`, certified by the test release key.
pub fn identity(hostname: &str) -> ServerIdentity {
    identity_with(SERIAL, &[hostname], &RELEASE_SEED)
}

pub fn identity_with(serial: u64, hostnames: &[&str], release_seed: &[u8; 32]) -> ServerIdentity {
    let cert = IdentityCert {
        identity_pubkey: public(&IDENTITY_SEED),
        serial,
        hostnames: hostnames.iter().map(|h| (*h).to_string()).collect(),
    };
    let signed = SignedIdentityCert::sign(&cert, RELEASE_KEY_ID, release_seed);
    ServerIdentity::new(IDENTITY_SEED, signed.to_bytes())
        .expect("the test certificate names the test key")
}

/// The Challenge an honest server with the test identity for `hostname` sends `device_id` on
/// the channel `binding`, for tests that play the server by hand.
pub fn challenge(
    hostname: &str,
    binding: &[u8; 32],
    nonce: [u8; 32],
    device_id: &[u8],
) -> Challenge {
    let id = identity(hostname);
    Challenge {
        nonce: nonce.to_vec(),
        identity_cert: id.cert().to_vec(),
        identity_sig: id
            .sign_challenge(binding, &nonce, device_id, hostname)
            .to_vec(),
    }
}

/// The test trust store, opened: what every simulated device holds. Opened once, since the
/// sims and the hunt build a session for every device they make.
pub fn trust() -> TrustStore {
    static TRUST: std::sync::OnceLock<TrustStore> = std::sync::OnceLock::new();
    TRUST
        .get_or_init(|| {
            trust_store()
                .open_baseline()
                .expect("the test trust store verifies")
        })
        .clone()
}
