#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::v2::receipt::{Checkpoint, verify_evidence};
use sl_proto::v2::trust::TrustStore;

// The committed vectors give the fuzzer a real store, certificates and evidence to mutate.
const STORE: &[u8] = include_bytes!("../../vectors/trust-store.cose");
const DEVICE: &[u8] = include_bytes!("../../vectors/device-cert.evidence.cose");
const IDENTITY: &[u8] = include_bytes!("../../vectors/identity-cert.cose");
const FRAME: &[u8] = include_bytes!("../../vectors/evidence.cose");

fuzz_target!(|data: &[u8]| {
    let store = TrustStore::open_baseline(STORE).expect("vector store");
    let _ = Checkpoint::open(data, &store);
    let _ = verify_evidence(data, DEVICE, IDENTITY, None, &store);
    let _ = verify_evidence(FRAME, data, IDENTITY, None, &store);
    let _ = verify_evidence(FRAME, DEVICE, IDENTITY, Some(data), &store);
});
