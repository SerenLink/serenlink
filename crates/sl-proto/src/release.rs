//! Release keys (spec 1.3–1.4, ADR 0002): each is a pair, Ed25519 and SLH-DSA-SHA2-128s, and
//! counts towards a threshold only when both of its signatures verify, so a break of either
//! algorithm alone forges nothing. Roles say what a key may sign; today one key holds all of
//! them (ADR 0003).
use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey};
use slh_dsa::Sha2_128s;
use slh_dsa::signature::{Keypair as _, Signer as _};

use super::alg::{self, Alg};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles(pub u8);

impl Roles {
    pub const TRUST: Roles = Roles(1 << 0);
    pub const FIRMWARE: Roles = Roles(1 << 1);
    pub const TABLES: Roles = Roles(1 << 2);
    pub const CONFIG: Roles = Roles(1 << 3);
    pub const IDENTITY: Roles = Roles(1 << 4);
    /// The online log key (spec 3.5). A key holding it holds no other role.
    pub const LOG: Roles = Roles(1 << 5);
    /// Every release role; never `LOG`.
    pub const ALL: Roles = Roles(0b1_1111);

    pub fn contains(self, other: Roles) -> bool {
        self.0 & other.0 == other.0
    }
}

/// A release key's public half, as a trust store carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseKey {
    pub ed25519: [u8; 32],
    pub slh_dsa: [u8; 32],
    pub roles: Roles,
    /// When the key may sign, in UTC ms. Used for log keys (spec 3.5): a checkpoint dated
    /// outside its key's window is refused, so a retired or compromised log key forges nothing
    /// new while honest receipts from its window still verify.
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
}

impl ReleaseKey {
    /// Over the pair, so both halves of one key carry the same `kid`.
    pub fn kid(&self) -> [u8; 16] {
        alg::kid(&[&self.ed25519[..], &self.slh_dsa[..]])
    }

    pub fn verify(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
        match alg {
            Alg::Ed25519 => alg::verify_ed25519(&self.ed25519, message, signature),
            Alg::SlhDsaSha2_128s => alg::verify_slh_dsa(&self.slh_dsa, message, signature),
        }
    }

    pub fn with_window(mut self, from_ms: u64, until_ms: Option<u64>) -> Self {
        self.valid_from_ms = from_ms;
        self.valid_until_ms = until_ms;
        self
    }

    pub fn valid_at(&self, utc_ms: u64) -> bool {
        utc_ms >= self.valid_from_ms && self.valid_until_ms.is_none_or(|until| utc_ms <= until)
    }
}

/// A release key's private half. Used only by the offline ceremony and by tests.
pub struct ReleaseSecret {
    ed25519: SigningKey,
    slh_dsa: slh_dsa::SigningKey<Sha2_128s>,
}

impl ReleaseSecret {
    /// From the ceremony's seeds: 32 bytes for Ed25519; 48 for SLH-DSA, being its `sk_seed`,
    /// `sk_prf` and `pk_seed` of 16 bytes each (FIPS 205 key generation).
    /// Both halves wipe themselves on drop; the seed arrays are the caller's to wipe.
    pub fn from_seeds(ed25519_seed: &[u8; 32], slh_dsa_seed: &[u8; 48]) -> Self {
        Self {
            ed25519: SigningKey::from_bytes(ed25519_seed),
            slh_dsa: slh_dsa::SigningKey::slh_keygen_internal(
                &slh_dsa_seed[..16],
                &slh_dsa_seed[16..32],
                &slh_dsa_seed[32..],
            ),
        }
    }

    pub fn public(&self, roles: Roles) -> ReleaseKey {
        let mut slh_dsa = [0u8; 32];
        slh_dsa.copy_from_slice(self.slh_dsa.verifying_key().to_bytes().as_slice());
        ReleaseKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            slh_dsa,
            roles,
            valid_from_ms: 0,
            valid_until_ms: None,
        }
    }

    pub fn kid(&self) -> [u8; 16] {
        self.public(Roles(0)).kid()
    }

    pub fn sign(&self, alg: Alg, message: &[u8]) -> Vec<u8> {
        match alg {
            Alg::Ed25519 => self.ed25519.sign(message).to_bytes().to_vec(),
            Alg::SlhDsaSha2_128s => self.slh_dsa.sign(message).to_bytes().as_slice().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both halves of a secret wipe themselves when dropped; this fails to compile if a
    /// dependency's `zeroize` feature goes missing.
    #[test]
    fn both_halves_wipe_on_drop() {
        fn wipes<T: zeroize::ZeroizeOnDrop>() {}
        wipes::<SigningKey>();
        wipes::<slh_dsa::SigningKey<Sha2_128s>>();
    }
}
