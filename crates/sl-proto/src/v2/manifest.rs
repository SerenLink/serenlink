//! Release manifests (spec 1.5): what to install, for which hardware, speaking which protocol
//! versions, signed by release keys holding the role for its kind. A device refuses a
//! manifest for other hardware, and a stale one when it knows the time. A tables or config
//! manifest without `fresh_until` is malformed, and so is one for an empty body. The protocol
//! versions are a set: strictly ascending, or the manifest is `NonCanonical`.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::release::{ReleaseSecret, Roles};
use super::signed::{self, Kind};
use super::trust::TrustStore;
use crate::artifact::ArtifactKind;

pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
pub const MAX_HARDWARE_ID_LEN: usize = 64;
pub const MAX_PROTOCOL_VERSIONS: usize = 16;

/// The largest body a manifest of `kind` may describe: v1's limits, except a trust store,
/// which v2 makes larger.
pub fn max_body(kind: ArtifactKind) -> u64 {
    match kind {
        ArtifactKind::Trust => super::trust::MAX_TRUST_STORE_BYTES as u64,
        other => other.max_size(),
    }
}

pub fn role_for(kind: ArtifactKind) -> Roles {
    match kind {
        ArtifactKind::Configuration => Roles::CONFIG,
        ArtifactKind::Tables => Roles::TABLES,
        ArtifactKind::Firmware => Roles::FIRMWARE,
        ArtifactKind::Trust => Roles::TRUST,
    }
}

/// Tables and config must say how long they stay fresh; firmware and trust may.
fn needs_fresh_until(kind: ArtifactKind) -> bool {
    matches!(kind, ArtifactKind::Tables | ArtifactKind::Configuration)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub kind: ArtifactKind,
    pub version: u32,
    pub hardware_id: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub protocol_versions: Vec<u32>,
    pub fresh_until_ms: Option<u64>,
}

impl Manifest {
    /// The payload as the fields stand, unchecked: `sign` checks it.
    pub fn to_payload(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, uint(self.kind as u64)),
            (2, uint(self.version.into())),
            (3, text(&self.hardware_id)),
            (4, uint(self.size)),
            (5, bytes(&self.sha256)),
            (
                6,
                Value::Array(
                    self.protocol_versions
                        .iter()
                        .map(|v| uint((*v).into()))
                        .collect(),
                ),
            ),
        ];
        if let Some(fresh) = self.fresh_until_ms {
            fields.push((7, uint(fresh)));
        }
        cbor::encode(&map(fields))
    }

    pub fn from_payload(payload: &[u8]) -> Result<Manifest, Refusal> {
        let m = cbor::decode(payload, MAX_MANIFEST_BYTES, &[1, 2, 3, 4, 5, 6, 7])?;
        let kind = u32::try_from(m.u64(1)?)
            .ok()
            .and_then(ArtifactKind::from_u32)
            .ok_or(Refusal::Malformed)?;
        let hardware_id = m.text(3)?;
        if hardware_id.is_empty() || hardware_id.len() > MAX_HARDWARE_ID_LEN {
            return Err(Refusal::Malformed);
        }
        let versions = m.array(6)?;
        if versions.len() > MAX_PROTOCOL_VERSIONS {
            return Err(Refusal::TooLarge);
        }
        // Firmware that speaks no protocol can never reach the server (spec 4.2).
        if versions.is_empty() {
            return Err(Refusal::Malformed);
        }
        let protocol_versions = versions
            .iter()
            .map(|v| u32::try_from(cbor::as_u64(v)?).map_err(|_| Refusal::Malformed))
            .collect::<Result<Vec<_>, _>>()?;
        if !cbor::ascending(protocol_versions.iter()) {
            return Err(Refusal::NonCanonical);
        }
        let fresh_until_ms = match m.get(7) {
            Some(v) => Some(cbor::as_u64(v)?),
            None => None,
        };
        if fresh_until_ms.is_none() && needs_fresh_until(kind) {
            return Err(Refusal::Malformed);
        }
        let size = m.u64(4)?;
        if size == 0 {
            return Err(Refusal::Malformed);
        }
        Ok(Manifest {
            kind,
            version: u32::try_from(m.u64(2)?).map_err(|_| Refusal::Malformed)?,
            hardware_id: String::from(hardware_id),
            size,
            sha256: cbor::fixed(m.bytes(5)?)?,
            protocol_versions,
            fresh_until_ms,
        })
    }

    /// It refuses what a reader would: whatever [`Manifest::from_payload`] refuses, with its
    /// refusal (it sorts nothing), and as `TooLarge` a body over [`max_body`] or a manifest over
    /// [`MAX_MANIFEST_BYTES`] once signed, as [`Manifest::open`] does. No signer at all is
    /// `Malformed` (see [`signed::seal_multi`]).
    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Result<Vec<u8>, Refusal> {
        let payload = self.to_payload();
        Self::from_payload(&payload)?;
        if self.size > max_body(self.kind) {
            return Err(Refusal::TooLarge);
        }
        let signed = signed::seal_multi(Kind::ReleaseManifest, payload, signers)?;
        signed::capped(signed, MAX_MANIFEST_BYTES)
    }

    /// A manifest `store` vouches for, for `hardware_id`, newer than `current_version` (the
    /// version installed, if any: an older manifest is never installed again). `now_utc_ms` is
    /// trusted time, if the device has any; without it freshness cannot be judged and is not.
    pub fn open(
        signed_manifest: &[u8],
        store: &TrustStore,
        hardware_id: &str,
        current_version: Option<u32>,
        now_utc_ms: Option<u64>,
    ) -> Result<Manifest, Refusal> {
        let payload =
            signed::payload_unverified(signed_manifest, Kind::ReleaseManifest, MAX_MANIFEST_BYTES)?;
        let m = Self::from_payload(&payload)?;
        let role = role_for(m.kind);
        signed::open_multi(
            signed_manifest,
            Kind::ReleaseManifest,
            MAX_MANIFEST_BYTES,
            &store.release_keys,
            role,
            store.threshold(role),
        )?;
        if m.hardware_id != hardware_id {
            return Err(Refusal::WrongHardware);
        }
        if let (Some(now), Some(fresh)) = (now_utc_ms, m.fresh_until_ms)
            && now > fresh
        {
            return Err(Refusal::Stale);
        }
        if m.size > max_body(m.kind) {
            return Err(Refusal::TooLarge);
        }
        if current_version.is_some_and(|current| m.version <= current) {
            return Err(Refusal::NotNewer);
        }
        Ok(m)
    }

    pub fn body_matches(&self, body: &[u8]) -> bool {
        body.len() as u64 == self.size && Sha256::digest(body).as_slice() == self.sha256
    }
}
