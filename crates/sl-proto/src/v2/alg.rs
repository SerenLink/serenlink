//! Signature algorithms and key ids (spec 1.3). Ed25519 uses the fully specified COSE id of
//! RFC 9864; SLH-DSA-SHA2-128s has no assigned id yet, so it uses a private-use one until its
//! draft becomes an RFC, and moving to the assigned id is a `format` bump.
use coset::{Algorithm, RegisteredLabelWithPrivate, iana};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const SLH_DSA_SHA2_128S_PRIVATE: i64 = -65_537;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Ed25519,
    SlhDsaSha2_128s,
}

impl Alg {
    pub fn to_cose(self) -> Algorithm {
        match self {
            Alg::Ed25519 => RegisteredLabelWithPrivate::Assigned(iana::Algorithm::Ed25519),
            Alg::SlhDsaSha2_128s => {
                RegisteredLabelWithPrivate::PrivateUse(SLH_DSA_SHA2_128S_PRIVATE)
            }
        }
    }

    pub fn from_cose(a: &Algorithm) -> Option<Alg> {
        match a {
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::Ed25519) => Some(Alg::Ed25519),
            RegisteredLabelWithPrivate::PrivateUse(SLH_DSA_SHA2_128S_PRIVATE) => {
                Some(Alg::SlhDsaSha2_128s)
            }
            _ => None,
        }
    }
}

/// A key's id: the first 16 bytes of SHA-256 over its public parts, in order. Every caller
/// passes fixed-length parts, so concatenation without lengths is unambiguous.
pub fn kid(public_parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for part in public_parts {
        hasher.update(part);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&hasher.finalize()[..16]);
    id
}

pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

pub fn verify_slh_dsa(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    use slh_dsa::signature::Verifier as _;
    let Ok(key) = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(&public[..]) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(signature) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}
