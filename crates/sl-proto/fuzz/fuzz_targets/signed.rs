#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::release::{ReleaseKey, Roles};
use sl_proto::v2::signed::{Kind, open_multi, open_one};

fuzz_target!(|data: &[u8]| {
    let key = ReleaseKey { ed25519: [1; 32], slh_dsa: [2; 32], roles: Roles::ALL, valid_from_ms: 0, valid_until_ms: None };
    let _ = open_multi(data, Kind::TrustStore, 64 * 1024, core::slice::from_ref(&key), Roles::TRUST, 1);
    let device = KeySigner::from_seed([5; 32]).public_key();
    let _ = open_one(data, Kind::DeviceCert, 1024, &device);
    let _ = sl_proto::v2::frame::open(data, &device);
});
