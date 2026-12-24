//! The server identity certificate (spec 1.5): the identity key, the hosts it may serve and
//! its scope of hardware, certified by release keys holding the identity role. No expiry
//! (ADR 0011): freshness and revocation come from the trust store. The hosts and the scope are
//! sets: each list is strictly ascending, bytewise, or the certificate is `NonCanonical`.
//!
//! With it, the signature that binds a session to the identity. Both ends sign the RFC 9266
//! `tls-exporter` value of their TLS 1.3 session (the binding), so a relay or a stolen TLS
//! certificate gets no session.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use coset::cbor::value::Value;
use ed25519_dalek::{Signer as _, SigningKey};

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::release::{ReleaseSecret, Roles};
use super::signed::{self, Kind};
use super::trust::TrustStore;
use crate::auth::verify;
use crate::lp::signed_message;

pub const MAX_IDENTITY_CERT_BYTES: usize = 32 * 1024;
pub const MAX_HOSTNAMES: usize = 8;
pub const MAX_HOSTNAME_LEN: usize = 253;
pub const MAX_HARDWARE_IDS: usize = 16;

const SERVER_CONTEXT: &[u8] = b"serenlink-server-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCert {
    pub public_key: [u8; 32],
    pub hostnames: Vec<String>,
    pub serial: u64,
    /// The hardware it may serve; empty means any.
    pub hardware_ids: Vec<String>,
}

/// A list of texts that acts as a set: strictly ascending, or `NonCanonical`.
fn texts(values: &[Value], max_count: usize, max_len: usize) -> Result<Vec<String>, Refusal> {
    if values.len() > max_count {
        return Err(Refusal::TooLarge);
    }
    let texts = values
        .iter()
        .map(|v| {
            let t = cbor::as_text(v)?;
            if t.is_empty() || t.len() > max_len {
                return Err(Refusal::Malformed);
            }
            Ok(String::from(t))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !cbor::ascending(texts.iter()) {
        return Err(Refusal::NonCanonical);
    }
    Ok(texts)
}

impl IdentityCert {
    /// The payload as the fields stand, unchecked: `sign` checks it.
    pub fn to_payload(&self) -> Vec<u8> {
        cbor::encode(&map(vec![
            (1, bytes(&self.public_key)),
            (
                2,
                Value::Array(self.hostnames.iter().map(|h| text(h)).collect()),
            ),
            (3, uint(self.serial)),
            (
                4,
                Value::Array(self.hardware_ids.iter().map(|h| text(h)).collect()),
            ),
        ]))
    }

    pub fn from_payload(payload: &[u8]) -> Result<IdentityCert, Refusal> {
        let m = cbor::decode(payload, MAX_IDENTITY_CERT_BYTES, &[1, 2, 3, 4])?;
        let hostnames = texts(m.array(2)?, MAX_HOSTNAMES, MAX_HOSTNAME_LEN)?;
        if hostnames.is_empty() {
            return Err(Refusal::Malformed);
        }
        Ok(IdentityCert {
            public_key: cbor::fixed(m.bytes(1)?)?,
            hostnames,
            serial: m.u64(3)?,
            hardware_ids: texts(
                m.array(4)?,
                MAX_HARDWARE_IDS,
                super::manifest::MAX_HARDWARE_ID_LEN,
            )?,
        })
    }

    /// It refuses what a reader would: whatever [`IdentityCert::from_payload`] refuses, with its
    /// refusal (hostnames or a scope out of order are never sorted here), and as `TooLarge` a
    /// certificate over [`MAX_IDENTITY_CERT_BYTES`] once signed. No signer at all is `Malformed`
    /// (see [`signed::seal_multi`]).
    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Result<Vec<u8>, Refusal> {
        let payload = self.to_payload();
        Self::from_payload(&payload)?;
        let signed = signed::seal_multi(Kind::IdentityCert, payload, signers)?;
        signed::capped(signed, MAX_IDENTITY_CERT_BYTES)
    }

    /// A certificate `store` vouches for. `hostname` and `hardware_id`, when given, must be
    /// within it; a third party verifying a record passes neither. With no proven time, an
    /// identity the store revokes from any time is refused (`open_at`).
    pub fn open(
        signed_cert: &[u8],
        store: &TrustStore,
        hostname: Option<&str>,
        hardware_id: Option<&str>,
    ) -> Result<IdentityCert, Refusal> {
        Self::open_at(signed_cert, store, hostname, hardware_id, None)
    }

    /// `open` for a device certificate registered at `registered_ms`, its proven (receipted)
    /// registration time, if any: a step of the identity floor, or a listed revocation,
    /// revokes an identity from its `from_ms`, so device certificates registered before keep
    /// their standing (ADR 0018, ADR 0023).
    pub fn open_at(
        signed_cert: &[u8],
        store: &TrustStore,
        hostname: Option<&str>,
        hardware_id: Option<&str>,
        registered_ms: Option<u64>,
    ) -> Result<IdentityCert, Refusal> {
        let payload = signed::open_multi(
            signed_cert,
            Kind::IdentityCert,
            MAX_IDENTITY_CERT_BYTES,
            &store.release_keys,
            Roles::IDENTITY,
            store.threshold(Roles::IDENTITY),
        )?;
        let cert = Self::from_payload(&payload)?;
        if !store.identity_ok(cert.serial, registered_ms) {
            return Err(Refusal::Revoked);
        }
        if let Some(host) = hostname
            && !cert.hostnames.iter().any(|h| h == host)
        {
            return Err(Refusal::WrongHost);
        }
        if let Some(hw) = hardware_id
            && !cert.hardware_ids.is_empty()
            && !cert.hardware_ids.iter().any(|h| h == hw)
        {
            return Err(Refusal::WrongHardware);
        }
        Ok(cert)
    }
}

/// What the server signs in its Challenge. Protocol 2 keeps it as it was (section 5.1 of the
/// device engine spec).
pub fn server_message(
    binding: &[u8; 32],
    nonce: &[u8; 32],
    device_id: &[u8],
    hostname: &str,
) -> Vec<u8> {
    signed_message(
        SERVER_CONTEXT,
        &[binding, nonce, device_id, hostname.as_bytes()],
    )
}

/// The gateway's identity key and its certificate. The key never leaves this value.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    key: SigningKey,
    signed_cert: Vec<u8>,
    cert: IdentityCert,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("serial", &self.cert.serial)
            .field("hostnames", &self.cert.hostnames)
            .field("hardware_ids", &self.cert.hardware_ids)
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    /// The certificate must parse and name this key: one that names another is `BadSignature`,
    /// since nothing this key signs would verify under it. Its release signatures are not
    /// checked here: that needs a trust store.
    pub fn new(seed: [u8; 32], signed_cert: Vec<u8>) -> Result<Self, Refusal> {
        let payload =
            signed::payload_unverified(&signed_cert, Kind::IdentityCert, MAX_IDENTITY_CERT_BYTES)?;
        let cert = IdentityCert::from_payload(&payload)?;
        let key = SigningKey::from_bytes(&seed);
        if cert.public_key != key.verifying_key().to_bytes() {
            return Err(Refusal::BadSignature);
        }
        Ok(Self {
            key,
            signed_cert,
            cert,
        })
    }

    /// The signed certificate, as it was given.
    pub fn cert(&self) -> &[u8] {
        &self.signed_cert
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.cert.public_key
    }

    pub fn serial(&self) -> u64 {
        self.cert.serial
    }

    pub fn hostnames(&self) -> &[String] {
        &self.cert.hostnames
    }

    pub fn sign_challenge(
        &self,
        binding: &[u8; 32],
        nonce: &[u8; 32],
        device_id: &[u8],
        hostname: &str,
    ) -> [u8; 64] {
        self.key
            .sign(&server_message(binding, nonce, device_id, hostname))
            .to_bytes()
    }
}

/// The device's own view of the session a Challenge must be for.
#[derive(Clone, Copy, Debug)]
pub struct Challenged<'a> {
    pub binding: &'a [u8; 32],
    pub nonce: &'a [u8; 32],
    pub device_id: &'a [u8],
    pub hostname: &'a str,
    pub hardware_id: &'a str,
}

/// The device's check of a Challenge: a certificate `store` vouches for, for this host and this
/// hardware, whose key signed this session. The device signs nothing unless this is `Ok`.
///
/// Hostnames compare exactly, so case-sensitively: the caller passes the configured hostname as
/// the certificate writes it.
pub fn verify_identity(
    store: &TrustStore,
    cert: &[u8],
    sig: &[u8],
    at: &Challenged,
) -> Result<(), Refusal> {
    let cert = IdentityCert::open(cert, store, Some(at.hostname), Some(at.hardware_id))?;
    let message = server_message(at.binding, at.nonce, at.device_id, at.hostname);
    if !verify(&cert.public_key, &message, sig) {
        return Err(Refusal::BadSignature);
    }
    Ok(())
}
