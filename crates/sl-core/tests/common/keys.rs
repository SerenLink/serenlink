//! Test keys local to the device tests, and what they sign. Not the server's test keys, on
//! purpose: the device crates depend on no server crate.
#![allow(dead_code)]
use std::path::Path;

use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::identity::{IdentityCert, ServerIdentity};
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseKey, ReleaseSecret, Roles};
use sl_proto::v2::signed::{self, Kind};
use sl_proto::v2::trust::{IdentityRevocation, Thresholds, TrustStore};

/// A release key is named by its Ed25519 seed, which decides its SLH-DSA half too.
pub const RELEASE: [u8; 32] = [0x11; 32];
pub const OTHER: [u8; 32] = [0x12; 32];
pub const ROGUE: [u8; 32] = [0x66; 32];
pub const IDENTITY: [u8; 32] = [0x22; 32];
pub const HARDWARE_ID: &str = "sl-test";
/// Long after every time a test names.
pub const FRESH_UNTIL_MS: u64 = 4_102_444_800_000;

/// `sl_server_core::test_identity::signed_once`, which the device's tests cannot call. The two
/// share the directory, as the file name covers all that decides the bytes.
pub fn signed_once(
    kind: &str,
    signers: &[[u8; 32]],
    payload: &[u8],
    sign: impl FnOnce() -> Vec<u8>,
) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-signatures");
    let mut h = Sha256::new();
    for part in [kind.as_bytes(), &signers.concat(), payload] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    let name: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(name);
    let kept = std::fs::read(&path).ok();
    if let Some((bytes, sum)) = kept.as_deref().and_then(|b| b.split_last_chunk::<32>())
        && Sha256::digest(bytes)[..] == sum[..]
    {
        return bytes.to_vec();
    }
    let signed = sign();
    let aside = path.with_extension(std::process::id().to_string());
    let checked = [&signed[..], &Sha256::digest(&signed)[..]].concat();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&aside, checked).and_then(|()| std::fs::rename(&aside, &path));
    signed
}

/// As `test_identity` derives it: a kept signature names the signer by its Ed25519 seed alone.
fn secret(seed: &[u8; 32]) -> ReleaseSecret {
    ReleaseSecret::from_seeds(seed, &[seed[0]; 48])
}

/// The public half of the release key `seed`, holding every role.
pub fn public(seed: &[u8; 32]) -> ReleaseKey {
    let halves = signed_once("public halves", &[*seed], &[], || {
        let key = secret(seed).public(Roles::ALL);
        [key.ed25519, key.slh_dsa].concat()
    });
    ReleaseKey {
        ed25519: halves[..32].try_into().unwrap(),
        slh_dsa: halves[32..].try_into().unwrap(),
        roles: Roles::ALL,
        valid_from_ms: 0,
        valid_until_ms: None,
    }
}

/// `payload` as a signed object of `kind`: unchecked, so it may be one no signer would make.
pub fn sign(kind: Kind, payload: Vec<u8>, signers: &[[u8; 32]]) -> Vec<u8> {
    signed_once(kind.content_type(), signers, &payload.clone(), || {
        let secrets: Vec<_> = signers.iter().map(secret).collect();
        let secrets: Vec<_> = secrets.iter().collect();
        signed::seal_multi(kind, payload, &secrets).unwrap()
    })
}

/// Store `version`, holding `keys`.
pub fn store_of(version: u64, keys: &[[u8; 32]]) -> TrustStore {
    TrustStore {
        version,
        fresh_until_ms: FRESH_UNTIL_MS,
        release_keys: keys.iter().map(public).collect(),
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        identity_floor: vec![],
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
        revoked_devices: vec![],
    }
}

pub fn sign_store(store: &TrustStore, signers: &[[u8; 32]]) -> Vec<u8> {
    sign(Kind::TrustStore, store.to_payload(), signers)
}

/// Store 1, holding `RELEASE`.
pub fn store(min_identity_serial: u64, revoked: &[u64]) -> TrustStore {
    TrustStore {
        min_identity_serial,
        revoked_identity_serials: revoked
            .iter()
            .map(|serial| IdentityRevocation {
                serial: *serial,
                from_ms: 0,
            })
            .collect(),
        ..store_of(1, &[RELEASE])
    }
}

pub fn baseline() -> Vec<u8> {
    sign_store(&store(1, &[]), &[RELEASE])
}

/// An identity for `host`, whatever the hardware.
pub fn identity(serial: u64, host: &str, release: &[u8; 32]) -> ServerIdentity {
    identity_for(serial, host, &[], release)
}

pub fn identity_for(
    serial: u64,
    host: &str,
    hardware_ids: &[&str],
    release: &[u8; 32],
) -> ServerIdentity {
    let cert = IdentityCert {
        public_key: KeySigner::from_seed(IDENTITY).public_key(),
        hostnames: vec![host.into()],
        serial,
        hardware_ids: hardware_ids.iter().map(|h| (*h).into()).collect(),
    };
    let signed = sign(Kind::IdentityCert, cert.to_payload(), &[*release]);
    ServerIdentity::new(IDENTITY, signed).unwrap()
}

/// What a manifest for `body` says, for this hardware and both protocols.
pub fn manifest(kind: ArtifactKind, version: u32, body: &[u8]) -> Manifest {
    Manifest {
        kind,
        version,
        hardware_id: HARDWARE_ID.into(),
        size: body.len() as u64,
        sha256: Sha256::digest(body).into(),
        protocol_versions: vec![1, 2],
        fresh_until_ms: Some(FRESH_UNTIL_MS),
    }
}

pub fn sign_manifest(m: &Manifest, signers: &[[u8; 32]]) -> Vec<u8> {
    sign(Kind::ReleaseManifest, m.to_payload(), signers)
}

/// `m` under the signatures of `signed`, which are another manifest's and so do not verify. The
/// two payloads must be of one length. Forgeries this way take no time to make.
pub fn tampered(signed: &[u8], m: &Manifest) -> Vec<u8> {
    let old = signed::payload_unverified(signed, Kind::ReleaseManifest, 1 << 16).unwrap();
    let new = m.to_payload();
    assert_eq!(old.len(), new.len());
    let at = signed.windows(old.len()).position(|w| w == old).unwrap();
    let mut out = signed.to_vec();
    out[at..at + new.len()].copy_from_slice(&new);
    out
}

/// What a signed manifest says, its signatures not checked.
pub fn read(signed: &[u8]) -> Result<Manifest, Refusal> {
    let payload = signed::payload_unverified(signed, Kind::ReleaseManifest, 1 << 16)?;
    Manifest::from_payload(&payload)
}
