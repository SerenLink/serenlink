#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::v2::{device_cert::DeviceCert, identity::IdentityCert, manifest::Manifest, trust::TrustStore};

fuzz_target!(|data: &[u8]| {
    let _ = TrustStore::from_payload(data);
    let _ = Manifest::from_payload(data);
    let _ = IdentityCert::from_payload(data);
    let _ = DeviceCert::from_payload(data);
});
