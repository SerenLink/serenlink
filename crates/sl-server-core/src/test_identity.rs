//! Fixed keys for tests and simulations. Nothing a real device holds ever trusts
//! `RELEASE_SEED`: it is public.
use std::path::Path;

use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{ChainHash, FrameHeader, SealedBlock, block_hash, chain_hash, seal};
use sl_proto::v2::identity::{IdentityCert, ServerIdentity};
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::release::{ReleaseKey, ReleaseSecret, Roles};
use sl_proto::v2::signed::{self, Kind};
use sl_proto::v2::trust::{Thresholds, TrustStore};
use sl_proto::wire::{Challenge, DeviceState, Frame};

use crate::store::Registration;
use crate::types::{DeviceKey, Epoch};

/// The Ed25519 half of the test release key, which decides the SLH-DSA half too: a release key
/// is named by this seed here.
pub const RELEASE_SEED: [u8; 32] = [0x52; 32];
pub const IDENTITY_SEED: [u8; 32] = [0x49; 32];
pub const SERIAL: u64 = 1;
/// A release key no test trust store holds.
pub const ROGUE_SEED: [u8; 32] = [0x66; 32];
/// The hardware every simulated device is.
pub const HARDWARE_ID: &str = "sl-test";

/// Signing with SLH-DSA takes over a second, and nextest runs each test in a process of its own,
/// so what was signed once is kept under `target/`, by content. Fixed test keys only.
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
    if let Some(kept) = std::fs::read(&path).ok().and_then(|b| unwrap_checked(&b)) {
        return kept;
    }
    let signed = sign();
    let aside = path.with_extension(std::process::id().to_string());
    let _ = std::fs::create_dir_all(&dir);
    let _ =
        std::fs::write(&aside, wrap_checked(&signed)).and_then(|()| std::fs::rename(&aside, &path));
    signed
}

fn wrap_checked(bytes: &[u8]) -> Vec<u8> {
    [bytes, &Sha256::digest(bytes)].concat()
}

fn unwrap_checked(file: &[u8]) -> Option<Vec<u8>> {
    let (bytes, sum) = file.split_last_chunk::<32>()?;
    (Sha256::digest(bytes).as_slice() == sum).then(|| bytes.to_vec())
}

fn secret(seed: &[u8; 32]) -> ReleaseSecret {
    ReleaseSecret::from_seeds(seed, &[seed[0]; 48])
}

/// The public half of the release key `seed`, holding every role.
pub fn release_key(seed: &[u8; 32]) -> ReleaseKey {
    let halves = signed_once("public halves", &[*seed], &[], || {
        let key = secret(seed).public(Roles::ALL);
        [key.ed25519, key.slh_dsa].concat()
    });
    let half = |at: usize| halves[at..at + 32].try_into().expect("two halves of 32");
    ReleaseKey {
        ed25519: half(0),
        slh_dsa: half(32),
        roles: Roles::ALL,
        valid_from_ms: 0,
        valid_until_ms: None,
    }
}

/// `payload` signed as an object of `kind`, unchecked: it may be one no signer would make.
fn sign(kind: Kind, payload: Vec<u8>, signers: &[[u8; 32]]) -> Vec<u8> {
    signed_once(kind.content_type(), signers, &payload.clone(), || {
        let secrets: Vec<ReleaseSecret> = signers.iter().map(secret).collect();
        let secrets: Vec<&ReleaseSecret> = secrets.iter().collect();
        signed::seal_multi(kind, payload, &secrets).expect("there is a signer")
    })
}

/// Store `version` holding the release keys `keys`: never stale, identity serials from 1,
/// nothing revoked.
pub fn store_of(version: u64, keys: &[[u8; 32]]) -> TrustStore {
    TrustStore {
        version,
        fresh_until_ms: u64::MAX,
        release_keys: keys.iter().map(release_key).collect(),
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

/// Version 1, holding the test release key.
pub fn trust_store() -> Vec<u8> {
    sign_store(&store_of(1, &[RELEASE_SEED]), &[RELEASE_SEED])
}

/// The test identity for `hostname`, certified by the test release key for any hardware.
pub fn identity(hostname: &str) -> ServerIdentity {
    identity_with(SERIAL, &[hostname], &RELEASE_SEED)
}

pub fn identity_with(serial: u64, hostnames: &[&str], release_seed: &[u8; 32]) -> ServerIdentity {
    let cert = IdentityCert {
        public_key: KeySigner::from_seed(IDENTITY_SEED).public_key(),
        hostnames: hostnames.iter().map(|h| (*h).to_string()).collect(),
        serial,
        hardware_ids: vec![],
    };
    let signed = sign(Kind::IdentityCert, cert.to_payload(), &[*release_seed]);
    ServerIdentity::new(IDENTITY_SEED, signed).expect("the test certificate names the test key")
}

/// The certificate of `device`, issued by the test identity key. Serials are unique under a trust
/// chain (format spec 1.5), so each device id has its own, taken from its hash.
pub fn device_cert(device: &DeviceKey, public_key: &[u8; 32]) -> Vec<u8> {
    let hash = Sha256::digest(device);
    let serial = u64::from_be_bytes(hash[..8].try_into().expect("8 bytes"));
    let cert = DeviceCert {
        public_key: *public_key,
        device_id: *device,
        hardware_id: HARDWARE_ID.into(),
        serial,
    };
    cert.sign(&KeySigner::from_seed(IDENTITY_SEED))
        .expect("the test certificate is well formed")
}

/// What the registry says of `device`: the test hardware, and its certificate.
pub fn registration(device: &DeviceKey, public_key: [u8; 32], state: DeviceState) -> Registration {
    Registration {
        public_key,
        hardware_id: HARDWARE_ID.into(),
        certificate: device_cert(device, &public_key),
        state,
    }
}

/// What a frame made by hand is sealed as. Its range and `chain_after` follow from its blocks.
#[derive(Clone, Copy)]
pub struct SealAs {
    pub device: DeviceKey,
    pub epoch: Epoch,
    pub class: Class,
    pub first_seq: u64,
    pub chain_before: ChainHash,
}

/// `blocks` as one uncompressed frame signed by `signer`, its outer fields those of its header,
/// its cursor at its start, and its check taken.
pub fn frame_of(signer: &KeySigner, seal_as: &SealAs, blocks: &[Block]) -> Frame {
    let mut next = seal_as.first_seq;
    let mut sealed = Vec::new();
    for block in blocks {
        let mut encoded = Vec::new();
        block
            .encode(&mut encoded)
            .expect("a block the format allows");
        sealed.push(SealedBlock {
            first_seq: next,
            count: block.record_count(),
            encoded,
        });
        next += u64::from(block.record_count());
    }
    let mut boot_ids: Vec<u32> = blocks.iter().map(|b| b.boot_id).collect();
    boot_ids.sort_unstable();
    boot_ids.dedup();
    let header = FrameHeader {
        device_id: seal_as.device,
        epoch: seal_as.epoch,
        class: seal_as.class,
        first_seq: seal_as.first_seq,
        end_seq: next,
        chain_before: seal_as.chain_before,
        chain_after: seal_as.chain_before,
        compression: Compression::None,
        boot_ids,
    };
    let frame = seal(&header, &sealed, signer).expect("a frame the format allows");
    let chain_after = sealed.iter().fold(seal_as.chain_before, |chain, b| {
        let hash = block_hash(&b.encoded);
        chain_hash(&chain, b.first_seq, b.count, &hash)
    });
    Frame {
        class: seal_as.class as u32,
        first_seq: seal_as.first_seq,
        end_seq: next,
        cursor_seq: Some(seal_as.first_seq),
        chain_after: chain_after.to_vec(),
        frame,
        check: Vec::new(),
    }
    .with_check()
}

/// What a manifest for `body` says: the test hardware, protocols 1 and 2, never stale.
pub fn manifest_for(kind: ArtifactKind, version: u32, body: &[u8]) -> Manifest {
    Manifest {
        kind,
        version,
        hardware_id: HARDWARE_ID.into(),
        size: body.len() as u64,
        sha256: Sha256::digest(body).into(),
        protocol_versions: vec![1, 2],
        fresh_until_ms: Some(u64::MAX),
    }
}

/// `m` signed as it stands: no check is made, so that a test can forge one.
pub fn sign_manifest(m: &Manifest, signers: &[[u8; 32]]) -> Vec<u8> {
    sign(Kind::ReleaseManifest, m.to_payload(), signers)
}

/// `manifest_for`, signed by the test release key.
pub fn manifest(kind: ArtifactKind, version: u32, body: &[u8]) -> Vec<u8> {
    sign_manifest(&manifest_for(kind, version, body), &[RELEASE_SEED])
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
            TrustStore::open_baseline(&trust_store()).expect("the test trust store verifies")
        })
        .clone()
}
