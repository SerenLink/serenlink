//! X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, codepoint 0x11EC) from ring's X25519 and
//! RustCrypto's pure-Rust ML-KEM-768, for targets where aws-lc-rs does not run (wasm32-wasip1).
//! Client share: ML-KEM encapsulation key (1184) || X25519 public (32).
//! Server share: ML-KEM ciphertext (1088) || X25519 public (32).
//! Shared secret: ML-KEM secret (32) || X25519 secret (32).

use ml_kem::MlKem768;
use ml_kem::kem::{Decapsulate, Kem, KeyExport};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::SystemRandom;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const X_LEN: usize = 32;

#[derive(Debug)]
pub struct X25519MlKem768;

pub static X25519MLKEM768: X25519MlKem768 = X25519MlKem768;

type Decap = Box<dyn FnOnce(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

struct Active {
    decap: Decap,
    x_priv: EphemeralPrivateKey,
    share: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (dk, ek) = MlKem768::generate_keypair();
        let x_priv = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| Error::General("x25519 keygen".into()))?;
        let x_pub = x_priv
            .compute_public_key()
            .map_err(|_| Error::General("x25519 pub".into()))?;
        let mut share = ek.to_bytes().to_vec();
        debug_assert_eq!(share.len(), EK_LEN);
        share.extend_from_slice(x_pub.as_ref());
        let decap: Decap =
            Box::new(move |ct: &[u8]| dk.decapsulate_slice(ct).ok().map(|k| k.to_vec()));
        Ok(Box::new(Active {
            decap,
            x_priv,
            share,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != CT_LEN + X_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ct, x_peer) = peer.split_at(CT_LEN);
        let mut secret = (self.decap)(ct).ok_or(Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let x = agree_ephemeral(self.x_priv, &UnparsedPublicKey::new(&X25519, x_peer), |k| {
            k.to_vec()
        })
        .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        secret.extend_from_slice(&x);
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
