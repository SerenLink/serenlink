#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sl_proto::v2::receipt::{Checkpoint, verify_evidence};
use sl_proto::v2::trust::TrustStore;

// The committed vectors give the fuzzer a real store, certificates and evidence to mutate.
const STORE: &[u8] = include_bytes!("../../vectors/trust-store.cose");
const DEVICE: &[u8] = include_bytes!("../../vectors/device-cert.evidence.cose");
const IDENTITY: &[u8] = include_bytes!("../../vectors/identity-cert.cose");
const FRAME: &[u8] = include_bytes!("../../vectors/evidence.cose");
// Opened once: it verifies a hybrid signature, which would dominate every run.
static STORE_OPEN: LazyLock<TrustStore> =
    LazyLock::new(|| TrustStore::open_baseline(STORE).expect("vector store"));

fuzz_target!(|data: &[u8]| {
    let store = &*STORE_OPEN;
    let _ = Checkpoint::open(data, store);
    let _ = verify_evidence(data, DEVICE, IDENTITY, None, store);
    let _ = verify_evidence(FRAME, data, IDENTITY, None, store);
    let _ = verify_evidence(FRAME, DEVICE, IDENTITY, Some(data), store);
});
