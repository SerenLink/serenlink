#![allow(dead_code)]
use sl_proto::v2::release::ReleaseSecret;

/// A release key from fixed seeds, distinct per `n`.
pub fn secret(n: u8) -> ReleaseSecret {
    ReleaseSecret::from_seeds(&[n; 32], &[n.wrapping_add(100); 48])
}
