//! No decoder panics on any input, and the codec round-trips what it should (ADR 0014).
mod common;

use std::sync::LazyLock;

use proptest::prelude::*;
use sl_proto::auth::Signer as _;
use sl_proto::v2::bitpack::unpack;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::receipt::{Checkpoint, verify_evidence};
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{Kind, open_multi, open_one, seal_one};
use sl_proto::v2::trust::TrustStore;
use sl_proto::value::Value;

/// Built once: each world costs SLH-DSA key generation and signing.
static WORLD: LazyLock<common::World> = LazyLock::new(common::world);

// The committed vectors: a real evidence statement whose certificate and anchor the tests replace.
const STORE: &[u8] = include_bytes!("../vectors/trust-store.cose");
const DEVICE: &[u8] = include_bytes!("../vectors/device-cert.evidence.cose");
const IDENTITY: &[u8] = include_bytes!("../vectors/identity-cert.cose");
const FRAME: &[u8] = include_bytes!("../vectors/evidence.cose");
const FRAME_PAYLOAD: &[u8] = include_bytes!("../vectors/frame.payload.cbor");
static VECTOR_STORE: LazyLock<TrustStore> =
    LazyLock::new(|| TrustStore::open_baseline(STORE).expect("vector store"));

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..1024)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn payload_decoders_never_panic(b in bytes()) {
        let _ = TrustStore::from_payload(&b);
        let _ = Manifest::from_payload(&b);
        let _ = IdentityCert::from_payload(&b);
        let _ = DeviceCert::from_payload(&b);
    }

    #[test]
    fn block_and_bitpack_decoders_never_panic(b in bytes(), n in 0usize..512) {
        let _ = Block::decode_bounded(&b, 10_000);
        let _ = unpack(&b, &mut 0, n);
    }

    #[test]
    fn signed_object_decoders_never_panic(b in bytes()) {
        let w = &*WORLD;
        let device = w.device.public_key();
        let _ = open_multi(&b, Kind::TrustStore, 64 * 1024, &w.store.release_keys, Roles::TRUST, 1);
        let _ = open_one(&b, Kind::DeviceCert, 1024, &device);
        let _ = sl_proto::v2::frame::open(&b, &device);
        let _ = Checkpoint::open(&b, &w.store);
        let _ = verify_evidence(&b, &w.device_cert, &w.identity_cert, None, &w.store);
    }

    // A device signs whatever payload it likes: the frame payload decoder must be total too.
    #[test]
    fn device_signed_frame_payloads_never_panic(b in bytes()) {
        let w = &*WORLD;
        let signed = seal_one(Kind::Frame, b, &w.device);
        let _ = sl_proto::v2::frame::open(&signed, &w.device.public_key());
    }

    #[test]
    fn a_mutated_device_signed_frame_payload_never_panics(i in any::<prop::sample::Index>(), x in 1u8..=255) {
        let w = &*WORLD;
        let mut payload = FRAME_PAYLOAD.to_vec();
        let at = i.index(payload.len());
        payload[at] ^= x;
        let signed = seal_one(Kind::Frame, payload, &w.device);
        let _ = sl_proto::v2::frame::open(&signed, &w.device.public_key());
    }

    #[test]
    fn a_mutated_valid_block_never_panics(i in any::<prop::sample::Index>(), x in 1u8..=255) {
        let mut b = Block::new(1, 1, 0);
        for t in 0..20u64 {
            b.push_sample(1, Some(-2), t * 1000, Value::F64(t as f64 / 3.0));
            b.push_sample(2, None, t * 1000, Value::Position { lat_e7: t as i32, lon_e7: -(t as i32) });
            b.push_sample(3, None, t * 1000, Value::Blob(vec![t as u8; 2]));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        let at = i.index(buf.len());
        buf[at] ^= x;
        let _ = Block::decode_bounded(&buf, 10_000);
    }

    #[test]
    fn integer_and_position_columns_round_trip(
        samples in proptest::collection::vec((any::<u64>(), any::<i64>(), any::<i32>(), any::<i32>(), any::<u32>()), 1..200)
    ) {
        let mut b = Block::new(1, 1, 0);
        for (t, v, lat, lon, e) in &samples {
            b.push_sample(1, None, *t, Value::I64(*v));
            b.push_sample(2, None, *t, Value::Position { lat_e7: *lat, lon_e7: *lon });
            b.push_sample(3, None, *t, Value::Enum(*e));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        // Written in time order, samples of one time in the order pushed (spec 3.1).
        for c in &mut b.columns {
            c.samples.sort_by_key(|(t, _)| *t);
        }
        prop_assert_eq!(Block::decode_bounded(&buf, u32::MAX).unwrap(), b);
    }

    #[test]
    fn scaled_floats_stay_within_half_their_resolution(
        values in proptest::collection::vec(-1.0e6f64..1.0e6, 1..200),
        scale in -4i8..=2,
    ) {
        let mut b = Block::new(1, 1, 0);
        for (i, v) in values.iter().enumerate() {
            b.push_sample(1, Some(scale), i as u64, Value::F64(*v));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        let back = Block::decode_bounded(&buf, u32::MAX).unwrap();
        let half = 10f64.powi(i32::from(scale)) / 2.0;
        for ((_, got), want) in back.columns[0].samples.iter().zip(&values) {
            let Value::F64(got) = got else { panic!("not F64") };
            prop_assert!((got - want).abs() <= half * (1.0 + 1e-9) + want.abs() * 1e-15, "{} vs {}", got, want);
        }
    }
}

proptest! {
    // Fewer cases: past the frame, every case verifies hybrid (SLH-DSA) signatures. The fuzz
    // target `evidence` covers this ground at scale.
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn evidence_parts_never_panic(b in bytes()) {
        // A valid frame statement, so the device certificate and the anchor are reached.
        let store = &*VECTOR_STORE;
        let _ = verify_evidence(FRAME, &b, IDENTITY, None, store);
        let _ = verify_evidence(FRAME, DEVICE, IDENTITY, Some(&b), store);
    }
}

/// The inputs the properties mutate are valid, so the decoders behind them are reached.
#[test]
fn the_mutated_inputs_start_valid() {
    let w = &*WORLD;
    let signed = seal_one(Kind::Frame, FRAME_PAYLOAD.to_vec(), &w.device);
    sl_proto::v2::frame::open(&signed, &w.device.public_key()).expect("vector payload opens");
    verify_evidence(FRAME, DEVICE, IDENTITY, None, &VECTOR_STORE)
        .expect("vector evidence verifies");
}
