#![no_main]
use libfuzzer_sys::fuzz_target;
use prost::Message;
use sl_proto::wire::{Body, Envelope};

fuzz_target!(|data: &[u8]| {
    let Ok(e) = Envelope::decode(data) else { return };
    match &e.body {
        Some(Body::Frame(f)) => {
            let _ = (f.is_intact(), sl_proto::v2::frame::open(&f.frame, &[1; 32]));
        }
        Some(Body::Welcome(w)) => {
            let _ = w.fields_check();
        }
        _ => {}
    }
});
