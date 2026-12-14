mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::v2::block::{Block, Leap, TimeAnchor};
use sl_proto::v2::cbor::{self, bytes, map, uint};
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{FrameHeader, SealedBlock, open, seal, verify_chain, verify_chain_at};
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{Kind, seal_one};
use sl_proto::v2::trust::{DeviceRevocation, Thresholds, TrustStore};
use sl_proto::value::Value;

fn blocks(n: u64, first_seq: u64) -> Vec<SealedBlock> {
    (0..n)
        .scan(first_seq, |seq, i| {
            let mut b = Block::new(1, 1, i * 5_000);
            for j in 0..3u64 {
                b.push_sample(
                    1,
                    Some(-2),
                    i * 5_000 + j * 1_000,
                    Value::F64(12.5 + j as f64),
                );
            }
            let mut encoded = Vec::new();
            b.encode(&mut encoded);
            let sealed = SealedBlock {
                first_seq: *seq,
                count: b.record_count(),
                encoded,
            };
            *seq += u64::from(sealed.count);
            Some(sealed)
        })
        .collect()
}

fn header(compression: Compression) -> FrameHeader {
    FrameHeader {
        device_id: [7; 16],
        epoch: [2; 16],
        class: Class::P1,
        first_seq: 100,
        end_seq: 0,
        chain_before: [0; 32],
        chain_after: [0; 32],
        compression,
        boot_ids: vec![1],
    }
}

#[test]
fn a_frame_round_trips_with_its_blocks_and_chain() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(12, 100);
    let signed = seal(&header(Compression::None), &bs, &device).unwrap();
    let f = open(&signed, &device.public_key()).unwrap();
    assert_eq!(f.blocks, bs);
    assert_eq!(f.header.first_seq, 100);
    assert_eq!(f.header.end_seq, 136);
    assert_eq!(f.header.class, Class::P1);
}

#[cfg(feature = "zstd")]
#[test]
fn a_compressed_frame_round_trips_and_is_smaller() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(12, 100);
    let plain = seal(&header(Compression::None), &bs, &device).unwrap();
    let packed = seal(&header(Compression::Zstd), &bs, &device).unwrap();
    assert_eq!(open(&packed, &device.public_key()).unwrap().blocks, bs);
    assert!(packed.len() < plain.len());
}

#[test]
fn blocks_that_do_not_follow_each_other_are_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let mut bs = blocks(3, 100);
    bs[2].first_seq += 1;
    assert_eq!(
        seal(&header(Compression::None), &bs, &device),
        Err(Refusal::Malformed)
    );
    let bs = blocks(3, 101);
    assert_eq!(
        seal(&header(Compression::None), &bs, &device),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_frame_whose_chain_does_not_match_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(1, 100);
    let mut body = Vec::new();
    sl_proto::varint::put_u64(&mut body, u64::from(bs[0].count));
    sl_proto::varint::put_u64(&mut body, bs[0].encoded.len() as u64);
    body.extend_from_slice(&bs[0].encoded);
    let payload = cbor::encode(&map(vec![
        (1, bytes(&[7; 16])),
        (2, bytes(&[2; 16])),
        (3, uint(1)),
        (4, uint(100)),
        (5, uint(100 + u64::from(bs[0].count))),
        (6, bytes(&[0; 32])),
        (7, bytes(&[9; 32])),
        (8, uint(0)),
        (
            9,
            sl_proto::v2::coset::cbor::value::Value::Array(vec![uint(1)]),
        ),
        (10, bytes(&body)),
    ]));
    let signed = seal_one(Kind::Frame, payload, &device);
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::BrokenChain)
    );
}

#[test]
fn another_device_key_is_refused_and_every_byte_change_too() {
    let device = KeySigner::from_seed([5; 32]);
    let signed = seal(&header(Compression::None), &blocks(2, 100), &device).unwrap();
    assert_eq!(
        open(&signed, &KeySigner::from_seed([6; 32]).public_key()).err(),
        Some(Refusal::BadSignature)
    );
    for i in 0..signed.len() {
        let mut m = signed.clone();
        m[i] ^= 0x01;
        assert!(open(&m, &device.public_key()).is_err(), "byte {i}");
    }
}

#[test]
fn too_many_block_bytes_are_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let big = vec![SealedBlock {
        first_seq: 100,
        count: 1,
        encoded: vec![0; 256 * 1024 + 1],
    }];
    assert_eq!(
        seal(&header(Compression::None), &big, &device),
        Err(Refusal::TooLarge)
    );
}

#[test]
fn a_third_party_checks_frame_device_identity_and_store() {
    let release = secret(1);
    let store = TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![release.public(Roles::ALL)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![DeviceRevocation {
            serial: 13,
            from_ms: 5_000,
        }],
    };
    let identity = KeySigner::from_seed([9; 32]);
    let identity_cert = |hardware_ids: Vec<String>| {
        IdentityCert {
            public_key: identity.public_key(),
            hostnames: vec!["gateway.example".into()],
            serial: 2,
            hardware_ids,
        }
        .sign(&[&release])
    };
    let any = identity_cert(vec![]);
    let device = KeySigner::from_seed([5; 32]);
    let device_cert = |device_id: [u8; 16], serial: u64| {
        DeviceCert {
            public_key: device.public_key(),
            device_id,
            hardware_id: "signalk-wasm".into(),
            serial,
        }
        .sign(&identity)
    };
    let frame = seal(&header(Compression::None), &blocks(2, 100), &device).unwrap();

    assert!(verify_chain(&frame, &device_cert([7; 16], 12), &any, &store).is_ok());
    assert_eq!(
        verify_chain(&frame, &device_cert([8; 16], 12), &any, &store).err(),
        Some(Refusal::WrongDevice)
    );
    // Revoked from 5,000 ms: refused without a proven time, kept for data registered before.
    assert_eq!(
        verify_chain(&frame, &device_cert([7; 16], 13), &any, &store).err(),
        Some(Refusal::Revoked)
    );
    assert!(verify_chain_at(&frame, &device_cert([7; 16], 13), &any, &store, Some(4_999)).is_ok());
    // An identity scoped to other hardware cannot vouch for this device.
    let pi_only = identity_cert(vec!["pi-linux-arm64".into()]);
    assert_eq!(
        verify_chain(&frame, &device_cert([7; 16], 12), &pi_only, &store).err(),
        Some(Refusal::WrongHardware)
    );
}

#[test]
fn header_claims_are_checked_against_the_blocks() {
    let device = KeySigner::from_seed([5; 32]);
    // A block whose stated count is not its record count.
    let mut bs = blocks(1, 100);
    bs[0].count += 1;
    let signed = seal(&header(Compression::None), &bs, &device).unwrap();
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::Malformed)
    );
    // A block from a boot the header does not list.
    let mut h = header(Compression::None);
    h.boot_ids = vec![2];
    let signed = seal(&h, &blocks(1, 100), &device).unwrap();
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::Malformed)
    );
}

#[test]
fn the_summary_maps_samples_to_utc_by_the_anchors() {
    let device = KeySigner::from_seed([5; 32]);
    let mut b = Block::new(1, 1, 10_000);
    b.anchors.push(TimeAnchor {
        mono_ms: 10_000,
        utc_ms: 1_796_000_000_000,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::None,
    });
    for t in [10_500u64, 14_000] {
        b.push_sample(1, None, t, Value::I64(1));
    }
    let mut encoded = Vec::new();
    b.encode(&mut encoded);
    let sealed = vec![SealedBlock {
        first_seq: 100,
        count: b.record_count(),
        encoded,
    }];
    let f = open(
        &seal(&header(Compression::None), &sealed, &device).unwrap(),
        &device.public_key(),
    )
    .unwrap();
    assert_eq!(
        f.summary.data_utc_ms,
        Some((1_796_000_000_500, 1_796_000_004_000))
    );
    assert_eq!(f.summary.unanchored_samples, 0);
    // The fixture's blocks carry no anchor: their samples have no UTC time.
    let f = open(
        &seal(&header(Compression::None), &blocks(2, 100), &device).unwrap(),
        &device.public_key(),
    )
    .unwrap();
    assert_eq!(f.summary.data_utc_ms, None);
    assert_eq!(f.summary.unanchored_samples, 6);
}
