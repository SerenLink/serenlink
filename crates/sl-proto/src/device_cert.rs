//! The device certificate (spec 1.5, ADR 0004): a device's key, id and hardware, issued by
//! the server identity key at pairing. It binds a device, not a boat: a resale changes the
//! owner, never the certificate.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::signed::{self, Kind};
use crate::auth::Signer;

pub const MAX_DEVICE_CERT_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub public_key: [u8; 32],
    pub device_id: [u8; 16],
    pub hardware_id: String,
    pub serial: u64,
}

impl DeviceCert {
    /// The payload as the fields stand, unchecked: `sign` checks it.
    pub fn to_payload(&self) -> Vec<u8> {
        cbor::encode(&map(vec![
            (1, bytes(&self.public_key)),
            (2, bytes(&self.device_id)),
            (3, text(&self.hardware_id)),
            (4, uint(self.serial)),
        ]))
    }

    pub fn from_payload(payload: &[u8]) -> Result<DeviceCert, Refusal> {
        let m = cbor::decode(payload, MAX_DEVICE_CERT_BYTES, &[1, 2, 3, 4])?;
        let hardware_id = m.text(3)?;
        if hardware_id.is_empty() || hardware_id.len() > super::manifest::MAX_HARDWARE_ID_LEN {
            return Err(Refusal::Malformed);
        }
        Ok(DeviceCert {
            public_key: cbor::fixed(m.bytes(1)?)?,
            device_id: cbor::fixed(m.bytes(2)?)?,
            hardware_id: String::from(hardware_id),
            serial: m.u64(4)?,
        })
    }

    /// It refuses what a reader would: whatever [`DeviceCert::from_payload`] refuses, with its
    /// refusal, and as `TooLarge` a certificate over [`MAX_DEVICE_CERT_BYTES`] once signed.
    pub fn sign(&self, identity: &dyn Signer) -> Result<Vec<u8>, Refusal> {
        let payload = self.to_payload();
        Self::from_payload(&payload)?;
        let signed = signed::seal_one(Kind::DeviceCert, payload, identity);
        signed::capped(signed, MAX_DEVICE_CERT_BYTES)
    }

    pub fn open(signed_cert: &[u8], identity_public: &[u8; 32]) -> Result<DeviceCert, Refusal> {
        let payload = signed::open_one(
            signed_cert,
            Kind::DeviceCert,
            MAX_DEVICE_CERT_BYTES,
            identity_public,
        )?;
        Self::from_payload(&payload)
    }

    /// What a certificate says, its signature not checked: for the registry that issued and
    /// holds it (section 6 of the device engine spec). A verifier uses [`DeviceCert::open`].
    pub fn read_unverified(signed_cert: &[u8]) -> Result<DeviceCert, Refusal> {
        let payload =
            signed::payload_one_unverified(signed_cert, Kind::DeviceCert, MAX_DEVICE_CERT_BYTES)?;
        Self::from_payload(&payload)
    }
}
