#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::signed::{Kind, seal_one};

// A device signs whatever payload it likes, so the fuzzer signs its input as the device would:
// that reaches the frame payload decoder behind the signature check.
static DEVICE: LazyLock<KeySigner> = LazyLock::new(|| KeySigner::from_seed([5; 32]));

fuzz_target!(|data: &[u8]| {
    let signed = seal_one(Kind::Frame, data.to_vec(), &*DEVICE);
    let _ = sl_proto::v2::frame::open(&signed, &DEVICE.public_key());
});
