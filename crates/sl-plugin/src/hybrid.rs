//! X25519MLKEM768 for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05, group 0x11EC), from ring's X25519 and
//! RustCrypto's ML-KEM-768, since aws-lc-rs does not run in WASM. The ML-KEM part comes first in
//! all three (sections 4.1 to 4.3), although the group's name has it second:
//! - client share, 1216 bytes: encapsulation key (1184), X25519 public key (32);
//! - server share, 1120 bytes: ciphertext (1088), X25519 public key (32);
//! - shared secret, 64 bytes: ML-KEM's (32), X25519's (32).
//!
//! A server share of another length, or an X25519 secret of zeros, ends the handshake with
//! `illegal_parameter`, as sections 4.2 and 4.3 ask. ring refuses the zeros.

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::DecapsulationKey;
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::SystemRandom;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};

const CT_LEN: usize = 1088;
const X_LEN: usize = 32;

#[derive(Debug)]
pub struct X25519MlKem768;

pub static X25519MLKEM768: X25519MlKem768 = X25519MlKem768;

struct Active {
    ml_kem: DecapsulationKey,
    x25519: EphemeralPrivateKey,
    share: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        // Not `generate_keypair`, which panics when there are no random numbers.
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).map_err(|_| Error::FailedToGetRandomBytes)?;
        let ml_kem = DecapsulationKey::from_seed(seed.into());
        let x25519 = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        let x25519_public = x25519
            .compute_public_key()
            .map_err(|_| Error::General("no X25519 public key".into()))?;
        let mut share = ml_kem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(x25519_public.as_ref());
        Ok(Box::new(Active {
            ml_kem,
            x25519,
            share,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let refused = || Error::from(PeerMisbehaved::InvalidKeyShare);
        if peer.len() != CT_LEN + X_LEN {
            return Err(refused());
        }
        let (ciphertext, x25519_public) = peer.split_at(CT_LEN);
        let secret = self.ml_kem.decapsulate_slice(ciphertext);
        let mut secret = secret.map_err(|_| refused())?.to_vec();
        let peer = UnparsedPublicKey::new(&X25519, x25519_public);
        agree_ephemeral(self.x25519, &peer, |x| secret.extend_from_slice(x))
            .map_err(|_| refused())?;
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The layout of the draft, and what must end the handshake. That both sides get the same
    /// secret is tested against AWS-LC, in `tests/net.rs`.
    #[test]
    fn shares_have_the_drafts_sizes_and_others_are_refused() {
        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);
        let start = || X25519MLKEM768.start().unwrap();
        assert_eq!(start().pub_key().len(), 1184 + 32);
        let illegal = |share: &[u8]| {
            let refused = start().complete(share).err();
            assert_eq!(refused, Some(PeerMisbehaved::InvalidKeyShare.into()));
        };
        // X25519's base point, behind a ciphertext that gives some secret, as any does.
        let mut share = vec![1; 1088 + 32];
        share[1088..].copy_from_slice(&[0; 32]);
        illegal(&share);
        share[1088] = 9;
        assert_eq!(start().complete(&share).unwrap().secret_bytes().len(), 64);
        illegal(&share[..1119]);
        illegal(&[&share[..], &[0]].concat());
        illegal(&[]);
    }
}
