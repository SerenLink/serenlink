mod common;

use common::secret;
use proptest::prelude::*;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::block::{Block, Leap, TimeAnchor};
use sl_proto::cbor::{self, bytes, map, uint};
use sl_proto::compress::Compression;
use sl_proto::device_cert::DeviceCert;
use sl_proto::frame::{
    Frame, FrameHeader, MAX_FRAME_RECORDS, SealedBlock, Summary, block_hash, chain_hash, open,
    seal, verify_chain, verify_chain_at,
};
use sl_proto::identity::IdentityCert;
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::refusal::Refusal;
use sl_proto::release::Roles;
use sl_proto::signed::{Kind, seal_one};
use sl_proto::trust::{DeviceRevocation, FloorStep, Thresholds, TrustStore};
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
            b.encode(&mut encoded).unwrap();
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
        (9, sl_proto::coset::cbor::value::Value::Array(vec![uint(1)])),
        (10, bytes(&body)),
    ]));
    let signed = seal_one(Kind::Frame, payload, &device);
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::BrokenChain)
    );
}

#[test]
fn the_chain_depends_on_everything_before_it() {
    let start = [0u8; 32];
    let a = chain_hash(&start, 0, 3, &[1; 32]);
    assert_eq!(a, chain_hash(&start, 0, 3, &[1; 32]));
    for other in [
        chain_hash(&[9; 32], 0, 3, &[1; 32]),
        chain_hash(&start, 1, 3, &[1; 32]),
        chain_hash(&start, 0, 4, &[1; 32]),
        chain_hash(&start, 0, 3, &[2; 32]),
    ] {
        assert_ne!(a, other);
    }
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
        identity_floor: vec![],
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        device_floor: vec![],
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
        .unwrap()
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
        .unwrap()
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
    assert!(
        verify_chain_at(
            &frame,
            &device_cert([7; 16], 13),
            &any,
            &store,
            Some(4_999),
            Some(0)
        )
        .is_ok()
    );
    // A floor at serial 13 from 3,000 ms revokes serial 12 from then: data registered before
    // keeps its standing.
    let floored = TrustStore {
        device_floor: vec![FloorStep {
            serial: 13,
            from_ms: 3_000,
        }],
        ..store.clone()
    };
    let below = device_cert([7; 16], 12);
    assert_eq!(
        verify_chain(&frame, &below, &any, &floored).err(),
        Some(Refusal::Revoked)
    );
    assert_eq!(
        verify_chain_at(&frame, &below, &any, &floored, Some(3_000), Some(0)).err(),
        Some(Refusal::Revoked)
    );
    assert!(verify_chain_at(&frame, &below, &any, &floored, Some(2_999), Some(0)).is_ok());
    // An identity floor at serial 3 from 2,000 ms revokes identity 2 from then, for device
    // certificates registered from then: the frame's own time does not count.
    let retired = TrustStore {
        identity_floor: vec![FloorStep {
            serial: 3,
            from_ms: 2_000,
        }],
        ..store.clone()
    };
    let cert = device_cert([7; 16], 12);
    assert!(verify_chain_at(&frame, &cert, &any, &retired, Some(9_000), Some(1_999)).is_ok());
    for cert_ms in [Some(2_000), None] {
        assert_eq!(
            verify_chain_at(&frame, &cert, &any, &retired, Some(9_000), cert_ms).err(),
            Some(Refusal::Revoked),
            "{cert_ms:?}"
        );
    }
    assert_eq!(
        verify_chain(&frame, &cert, &any, &retired).err(),
        Some(Refusal::Revoked)
    );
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
    let signed = hand_sealed(&bs, &device);
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::Malformed)
    );
    // A block from a boot the header does not list (`seal` refuses to make one).
    let signed = hand_sealed(&[block_of_boot(2, 100)], &device);
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::Malformed)
    );
    // No boot listed at all.
    let signed = hand_sealed_with(&blocks(1, 100), &[], &device);
    assert_eq!(
        open(&signed, &device.public_key()).err(),
        Some(Refusal::Malformed)
    );
}

/// One block of three samples from boot `boot`.
fn block_of_boot(boot: u32, first_seq: u64) -> SealedBlock {
    let mut b = Block::new(boot, 1, 0);
    for t in 0..3u64 {
        b.push_sample(1, None, t * 1_000, Value::I64(1));
    }
    let mut encoded = Vec::new();
    b.encode(&mut encoded).unwrap();
    SealedBlock {
        first_seq,
        count: b.record_count(),
        encoded,
    }
}

#[test]
fn a_frames_boot_ids_are_strictly_ascending_and_all_used() {
    let device = KeySigner::from_seed([5; 32]);
    let two_boots = [block_of_boot(2, 100), block_of_boot(256, 103)];
    let open_with = |boots: &[u32]| {
        open(
            &hand_sealed_with(&two_boots, boots, &device),
            &device.public_key(),
        )
        .map(|f| f.header.boot_ids)
    };
    // By value: 2 comes before 256, whatever their bytes.
    assert_eq!(open_with(&[2, 256]), Ok(vec![2, 256]));
    // Blocks may come in any order of boot, and a boot may return.
    let interleaved = [
        block_of_boot(256, 100),
        block_of_boot(2, 103),
        block_of_boot(256, 106),
    ];
    let signed = hand_sealed_with(&interleaved, &[2, 256], &device);
    assert!(open(&signed, &device.public_key()).is_ok());
    for boots in [&[256, 2][..], &[2, 2, 256], &[2, 256, 256]] {
        assert_eq!(open_with(boots), Err(Refusal::NonCanonical), "{boots:?}");
    }
    for boots in [&[2, 3, 256][..], &[1, 2, 256], &[2, 256, 257]] {
        assert_eq!(open_with(boots), Err(Refusal::Malformed), "{boots:?}");
    }
}

#[test]
fn seal_refuses_boot_ids_open_would_refuse() {
    let device = KeySigner::from_seed([5; 32]);
    let seal_with = |boot_ids: Vec<u32>, bs: &[SealedBlock]| {
        let mut h = header(Compression::None);
        h.boot_ids = boot_ids;
        seal(&h, bs, &device)
    };
    // No boot listed.
    assert_eq!(seal_with(vec![], &blocks(1, 100)), Err(Refusal::Malformed));
    // A block whose boot the header does not list, first or later in the frame.
    assert_eq!(seal_with(vec![2], &blocks(1, 100)), Err(Refusal::Malformed));
    let two_boots = [block_of_boot(1, 100), block_of_boot(3, 103)];
    assert_eq!(seal_with(vec![1], &two_boots), Err(Refusal::Malformed));
    // A block too short to name its boot.
    let unreadable = [SealedBlock {
        first_seq: 100,
        count: 1,
        encoded: vec![2],
    }];
    assert_eq!(seal_with(vec![1], &unreadable), Err(Refusal::Malformed));
    // Out of order, or repeated: a second encoding of the set.
    for boots in [vec![3, 1], vec![1, 1, 3], vec![1, 3, 3]] {
        assert_eq!(
            seal_with(boots, &two_boots),
            Err(Refusal::NonCanonical),
            "seal"
        );
    }
    // A boot no block uses, wherever it is listed.
    for boots in [vec![1, 2, 3], vec![0, 1, 3], vec![1, 3, 4]] {
        assert_eq!(
            seal_with(boots, &two_boots),
            Err(Refusal::Malformed),
            "seal"
        );
    }
    // Exactly the boots used, ascending: sealed, and `open` agrees.
    let signed = seal_with(vec![1, 3], &two_boots).unwrap();
    assert_eq!(
        open(&signed, &device.public_key()).unwrap().blocks,
        two_boots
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
    b.encode(&mut encoded).unwrap();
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

/// A frame signed as given, its chain computed from the blocks: `seal`'s own checks bypassed.
fn hand_sealed(bs: &[SealedBlock], device: &KeySigner) -> Vec<u8> {
    hand_sealed_with(bs, &[1], device)
}

/// As `hand_sealed`, with the header listing `boot_ids`.
fn hand_sealed_with(bs: &[SealedBlock], boot_ids: &[u32], device: &KeySigner) -> Vec<u8> {
    hand_sealed_packed(bs, boot_ids, Compression::None, body_of(bs), device)
}

/// The blocks as a frame carries them, before compression.
fn body_of(bs: &[SealedBlock]) -> Vec<u8> {
    let mut body = Vec::new();
    for b in bs {
        sl_proto::varint::put_u64(&mut body, u64::from(b.count));
        sl_proto::varint::put_u64(&mut body, b.encoded.len() as u64);
        body.extend_from_slice(&b.encoded);
    }
    body
}

/// A signed frame whose header is that of `bs`, carrying `packed` as its blocks.
fn hand_sealed_packed(
    bs: &[SealedBlock],
    boot_ids: &[u32],
    compression: Compression,
    packed: Vec<u8>,
    device: &KeySigner,
) -> Vec<u8> {
    let fields = fields_of(bs, boot_ids, compression, &packed);
    seal_one(Kind::Frame, cbor::encode(&map(fields)), device)
}

/// The payload of `hand_sealed_packed`, field by field: field `n` is at `n - 1`.
fn fields_of(
    bs: &[SealedBlock],
    boot_ids: &[u32],
    compression: Compression,
    packed: &[u8],
) -> Vec<(u64, sl_proto::coset::cbor::value::Value)> {
    let chain = bs.iter().fold([0; 32], |chain, b| {
        chain_hash(&chain, b.first_seq, b.count, &block_hash(&b.encoded))
    });
    let last = bs.last().unwrap();
    vec![
        (1, bytes(&[7; 16])),
        (2, bytes(&[2; 16])),
        (3, uint(1)),
        (4, uint(bs[0].first_seq)),
        (5, uint(last.first_seq + u64::from(last.count))),
        (6, bytes(&[0; 32])),
        (7, bytes(&chain)),
        (8, uint(compression as u64)),
        (
            9,
            sl_proto::coset::cbor::value::Value::Array(
                boot_ids.iter().map(|b| uint(u64::from(*b))).collect(),
            ),
        ),
        (10, bytes(packed)),
    ]
}

/// Spec 3.3: each header field in its range, all else about the frame in order. The
/// larger numbers are ones a cast to the field's type would take for an honest value.
#[test]
fn open_refuses_a_header_field_outside_its_range() {
    use sl_proto::coset::cbor::value::Value as Cbor;

    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(2, 100);
    let honest = || fields_of(&bs, &[1], Compression::None, &body_of(&bs));
    let opened = |n: u64, value: Cbor| {
        let mut fields = honest();
        fields[n as usize - 1] = (n, value);
        let signed = seal_one(Kind::Frame, cbor::encode(&map(fields)), &device);
        open(&signed, &device.public_key()).map(|f| f.header)
    };
    for class in 0..3 {
        let header = opened(3, uint(class)).unwrap();
        assert_eq!(header.class as u64, class);
    }
    for class in [3, 257] {
        assert_eq!(opened(3, uint(class)), Err(Refusal::Malformed), "{class}");
    }
    assert!(opened(8, uint(0)).is_ok());
    for id in [2, 256] {
        assert_eq!(opened(8, uint(id)), Err(Refusal::Unsupported), "{id}");
    }
    for n in [1, 2, 6, 7] {
        let (_, Cbor::Bytes(whole)) = honest().swap_remove(n as usize - 1) else {
            panic!("field {n} is not a byte string");
        };
        assert!(opened(n, bytes(&whole)).is_ok(), "field {n}");
        let longer = [&whole[..], &[0]].concat();
        for wrong in [&whole[..whole.len() - 1], &longer] {
            assert_eq!(
                opened(n, bytes(wrong)),
                Err(Refusal::Malformed),
                "field {n} of {} bytes",
                wrong.len()
            );
        }
    }
    let boot = |id: u64| opened(9, Cbor::Array(vec![uint(id)]));
    assert_eq!(boot(1).unwrap().boot_ids, [1]);
    assert_eq!(boot((1 << 32) + 1), Err(Refusal::Malformed));
}

/// Every boot listed has its block, so only the count can refuse the seventeenth.
#[test]
fn a_frame_lists_at_most_16_boots_for_decoder_and_encoder() {
    let device = KeySigner::from_seed([5; 32]);
    let of_boots = |n: u32| {
        let bs: Vec<_> = (0..n)
            .map(|boot| block_of_boot(boot, 100 + 3 * u64::from(boot)))
            .collect();
        ((0..n).collect::<Vec<_>>(), bs)
    };
    let seal_with = |boot_ids: &[u32], bs: &[SealedBlock]| {
        let mut h = header(Compression::None);
        h.boot_ids = boot_ids.to_vec();
        seal(&h, bs, &device)
    };
    let (boots, bs) = of_boots(16);
    let signed = hand_sealed_with(&bs, &boots, &device);
    let frame = open(&signed, &device.public_key()).unwrap();
    assert_eq!(frame.header.boot_ids, boots);
    assert_eq!(seal_with(&boots, &bs), Ok(signed));
    let (boots, bs) = of_boots(17);
    assert_eq!(
        open(
            &hand_sealed_with(&bs, &boots, &device),
            &device.public_key()
        ),
        Err(Refusal::Malformed)
    );
    assert_eq!(seal_with(&boots, &bs), Err(Refusal::Malformed));
}

/// Spec 3.3: compressed blocks are exactly one zstd frame. libzstd's one-call decompression
/// takes any number of frames, skippable ones and (as built here) pre-1.0 ones included.
#[cfg(feature = "zstd")]
#[test]
fn compressed_blocks_are_exactly_one_zstd_frame() {
    use sl_proto::compress::compress;
    use sl_proto::frame::MAX_FRAME_BLOCKS_BYTES;

    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(2, 100);
    let body = body_of(&bs);
    let opened = |packed: Vec<u8>| {
        let signed = hand_sealed_packed(&bs, &[1], Compression::Zstd, packed, &device);
        open(&signed, &device.public_key()).map(|f| f.blocks)
    };
    let zstd = |data: &[u8]| compress(Compression::Zstd, data).unwrap();
    let skippable = |magic: u32, data: &[u8]| {
        let mut f = magic.to_le_bytes().to_vec();
        f.extend_from_slice(&(data.len() as u32).to_le_bytes());
        f.extend_from_slice(data);
        f
    };
    let one = zstd(&body);
    assert_eq!(opened(one.clone()), Ok(bs.clone()));

    let half = body.len() / 2;
    // A zstd v0.7 frame: its magic, a one-byte header stating no size, a window byte, one raw
    // block (type 1, then a big-endian size) and the end mark (type 3).
    let mut legacy = vec![0x27, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
    legacy.extend_from_slice(&[0x40, (body.len() >> 8) as u8, body.len() as u8]);
    legacy.extend_from_slice(&body);
    legacy.extend_from_slice(&[0xc0, 0, 0]);
    for (name, packed) in [
        (
            "two frames",
            [zstd(&body[..half]), zstd(&body[half..])].concat(),
        ),
        ("an empty second frame", [one.clone(), zstd(&[])].concat()),
        ("an empty first frame", [zstd(&[]), one.clone()].concat()),
        (
            "a skippable frame before",
            [skippable(0x184D_2A50, b"note"), one.clone()].concat(),
        ),
        (
            "an empty skippable frame before",
            [skippable(0x184D_2A5F, b""), one.clone()].concat(),
        ),
        (
            "a skippable frame after",
            [one.clone(), skippable(0x184D_2A50, b"note")].concat(),
        ),
        ("a skippable frame alone", skippable(0x184D_2A50, &body)),
        ("one trailing byte", [&one[..], &[0]].concat()),
        ("trailing bytes", [&one[..], b"trailing"].concat()),
        ("a cut frame", one[..one.len() - 1].to_vec()),
        ("no frame", vec![]),
        // One raw frame header (no size, 128 KiB window), a compressed block of three 0xff.
        (
            "a corrupt block",
            vec![
                0x28, 0xb5, 0x2f, 0xfd, 0, 0x38, 0x1d, 0, 0, 0xff, 0xff, 0xff,
            ],
        ),
        ("a pre-1.0 frame", legacy),
    ] {
        assert_eq!(opened(packed), Err(Refusal::Malformed), "{name}");
    }
    // One frame that decompresses past the blocks' cap is over a size cap, as uncompressed
    // blocks are.
    let over = vec![0; MAX_FRAME_BLOCKS_BYTES + 1];
    assert_eq!(opened(zstd(&over)), Err(Refusal::TooLarge));
}

/// Spec 3.3: a zstd window is at most 8 MiB, and a larger one is over a size cap. Every window
/// byte a frame header can hold (RFC 8878, 3.1.1.1.2), past what libzstd supports included; the
/// windows of single-segment frames are in `a_stated_content_size_over_the_cap_is_too_large`.
#[cfg(feature = "zstd")]
#[test]
fn a_zstd_window_is_at_most_8_mib() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(2, 100);
    let body = body_of(&bs);
    let opened = |packed: Vec<u8>| {
        let signed = hand_sealed_packed(&bs, &[1], Compression::Zstd, packed, &device);
        open(&signed, &device.public_key()).map(|f| f.blocks)
    };
    // The magic, a header of `descriptor` and `fields`, and the body as one last raw block.
    let raw = |descriptor: u8, fields: &[u8]| {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, descriptor];
        f.extend_from_slice(fields);
        f.extend_from_slice(&((body.len() as u32) << 3 | 1).to_le_bytes()[..3]);
        f.extend_from_slice(&body);
        f
    };
    for window in 0..=u8::MAX {
        let base = 1u64 << (10 + (window >> 3));
        let size = base + base / 8 * u64::from(window & 7);
        let want = if size <= 8 * 1024 * 1024 {
            Ok(bs.clone())
        } else {
            Err(Refusal::TooLarge)
        };
        assert_eq!(opened(raw(0, &[window])), want, "a window of {size}");
    }
    // The last window accepted is 8 MiB itself; the next one a header can state is 9 MiB.
    assert_eq!(opened(raw(0, &[0x68])), Ok(bs.clone()));
    assert_eq!(opened(raw(0, &[0x69])), Err(Refusal::TooLarge));

    // A small content size beside it does not excuse the window.
    let size = (body.len() as u32).to_le_bytes();
    assert_eq!(
        opened(raw(0x80, &[&[0x68], &size[..]].concat())),
        Ok(bs.clone())
    );
    assert_eq!(
        opened(raw(0x80, &[&[0x69], &size[..]].concat())),
        Err(Refusal::TooLarge)
    );
    // A single-segment frame states no window byte: its window is its content size, and the byte
    // in that place is the size's first (0xe9 here, a window over the limit if read as one).
    assert_eq!(opened(raw(0xa0, &size)), Ok(bs.clone()));
    let long = vec![0; 0xe9];
    let single = [
        &[0x28, 0xb5, 0x2f, 0xfd, 0x20, 0xe9, 0x49, 0x07, 0][..],
        &long,
    ]
    .concat();
    assert_eq!(opened(single), Err(Refusal::Malformed), "no blocks in it");
    // Over the limit is said first, whatever follows the header; a header cut before its window
    // is malformed.
    assert_eq!(
        opened(vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0x69]),
        Err(Refusal::TooLarge)
    );
    assert_eq!(
        opened(vec![0x28, 0xb5, 0x2f, 0xfd, 0]),
        Err(Refusal::Malformed)
    );
}

/// Spec 3.3: a content size over the blocks' cap is over a size cap, and in a single-segment frame
/// it is the window too. 2^64 - 1 and 2^64 - 2 are sizes like any other, though libzstd's
/// `ZSTD_getFrameContentSize` returns them for "not stated" and "error".
#[cfg(feature = "zstd")]
#[test]
fn a_stated_content_size_over_the_cap_is_too_large() {
    use sl_proto::frame::MAX_FRAME_BLOCKS_BYTES;

    const SINGLE_SEGMENT: u8 = 1 << 5;
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(2, 100);
    let body = body_of(&bs);
    let opened = |packed: &[u8]| {
        let signed = hand_sealed_packed(&bs, &[1], Compression::Zstd, packed.to_vec(), &device);
        open(&signed, &device.public_key()).map(|f| f.blocks)
    };
    let last_block = [
        &((body.len() as u32) << 3 | 1).to_le_bytes()[..3],
        &body[..],
    ]
    .concat();
    let cap = MAX_FRAME_BLOCKS_BYTES as u64;
    for single in [0, SINGLE_SEGMENT] {
        // A dictionary id field of 0, 1, 2 or 4 bytes; an id of 0 names no dictionary.
        for (dict_flag, dict_len) in [(0u8, 0usize), (1, 1), (2, 2), (3, 4)] {
            // The header: the magic, a descriptor, the window byte unless single-segment (8 MiB,
            // the largest allowed), the dictionary id and the content size in `len` bytes.
            let header = |size: u64, len: usize| {
                let size_flag = match len {
                    4 => 2 << 6,
                    _ => 3 << 6,
                };
                let mut h = vec![0x28, 0xb5, 0x2f, 0xfd, size_flag | single | dict_flag];
                if single == 0 {
                    h.push(0x68);
                }
                h.extend_from_slice(&[0; 4][..dict_len]);
                h.extend_from_slice(&size.to_le_bytes()[..len]);
                h
            };
            let case = |size: u64| format!("size {size}, single {single}, dictionary {dict_len}");
            for len in [4, 8] {
                let size = body.len() as u64;
                assert_eq!(
                    opened(&[header(size, len), last_block.clone()].concat()),
                    Ok(bs.clone()),
                    "{}",
                    case(size)
                );
                // At the cap, the size is only wrong for these blocks.
                assert_eq!(
                    opened(&[header(cap, len), last_block.clone()].concat()),
                    Err(Refusal::Malformed),
                    "{}",
                    case(cap)
                );
                for size in [cap + 1, 9 << 20] {
                    assert_eq!(
                        opened(&[header(size, len), last_block.clone()].concat()),
                        Err(Refusal::TooLarge),
                        "{}",
                        case(size)
                    );
                }
            }
            for size in [u64::MAX, u64::MAX - 1, u64::MAX - 2] {
                let h = header(size, 8);
                assert_eq!(
                    opened(&[h.clone(), last_block.clone()].concat()),
                    Err(Refusal::TooLarge),
                    "{}",
                    case(size)
                );
                // Said as soon as the header is whole; one cut anywhere in it is malformed.
                assert_eq!(opened(&h), Err(Refusal::TooLarge), "{}", case(size));
                for cut in 4..h.len() {
                    assert_eq!(
                        opened(&h[..cut]),
                        Err(Refusal::Malformed),
                        "{} cut at {cut}",
                        case(size)
                    );
                }
            }
        }
    }
}

/// RFC 8878, 3.1.1.2.4: a block decompresses to at most the smaller of the window and 128 KiB.
/// libzstd's one-call decompression holds every block to it only from 1.6.0 on.
#[cfg(feature = "zstd")]
#[test]
fn a_zstd_block_is_at_most_the_window_and_128_kib() {
    use sl_proto::compress::decompress;
    use sl_proto::error::DecodeError;
    use sl_proto::frame::MAX_FRAME_BLOCKS_BYTES;

    // Each window byte, and the most a block in that window may hold.
    for (window, limit) in [(0u8, 1024usize), (0x38, 128 * 1024), (0x68, 128 * 1024)] {
        for sized in [false, true] {
            // Frames of one block, its type and content, that decompress to `len` bytes.
            let unpacked = |rle: bool, len: usize| {
                let mut f = zstd_header(window, sized.then_some(len));
                let content = vec![b'a'; if rle { 1 } else { len }];
                f.extend_from_slice(&zstd_block(u32::from(rle), len, &content, true));
                decompress(Compression::Zstd, &f, MAX_FRAME_BLOCKS_BYTES).map(|out| out.len())
            };
            for rle in [false, true] {
                let case = format!("window {window:#x}, size stated {sized}, RLE {rle}");
                assert_eq!(unpacked(rle, limit), Ok(limit), "{case}");
                assert_eq!(
                    unpacked(rle, limit + 1),
                    Err(DecodeError::Truncated),
                    "{case}"
                );
            }
            // A compressed block's own size is held to the limit too. Of `size` bytes, it is a
            // 3-byte literals header (raw, 20-bit length), the literals, and no sequences: it
            // decompresses to 4 bytes less than its size.
            let compressed = |size: usize| {
                let len = size - 4;
                let mut content = ((len as u32) << 4 | 0b1100).to_le_bytes()[..3].to_vec();
                content.resize(3 + len, b'a');
                content.push(0);
                let mut f = zstd_header(window, sized.then_some(len));
                f.extend_from_slice(&zstd_block(2, size, &content, true));
                decompress(Compression::Zstd, &f, MAX_FRAME_BLOCKS_BYTES).map(|out| out.len())
            };
            let case = format!("window {window:#x}, size stated {sized}, compressed");
            assert_eq!(compressed(limit), Ok(limit - 4), "{case}");
            assert_eq!(compressed(limit + 1), Err(DecodeError::Truncated), "{case}");
            // So is what it decompresses to, however small it is: one literal, and one sequence
            // that repeats it `len - 1` times (RLE codes: 1 literal, the last offset, and a match
            // length code with its extra bits, below a 1 that ends the bitstream).
            let repeated = |len: usize| {
                let (code, base, bits) = match limit {
                    1024 => (45, 515, 9),
                    _ => (52, 65_539, 16),
                };
                let stream = (1u32 << bits | (len as u32 - 1 - base)).to_le_bytes();
                let mut content = vec![1 << 3, b'a', 1, 0x54, 1, 0, code];
                content.extend_from_slice(&stream[..bits / 8 + 1]);
                let mut f = zstd_header(window, sized.then_some(len));
                f.extend_from_slice(&zstd_block(2, content.len(), &content, true));
                decompress(Compression::Zstd, &f, MAX_FRAME_BLOCKS_BYTES).map(|out| out.len())
            };
            let case = format!("window {window:#x}, size stated {sized}, a match");
            assert_eq!(repeated(limit), Ok(limit), "{case}");
            assert_eq!(repeated(limit + 1), Err(DecodeError::Truncated), "{case}");
        }
    }

    // A single-segment frame has no window byte: its window is its content size, here the block's.
    for (len, want) in [
        (128 * 1024, Ok(128 * 1024)),
        (128 * 1024 + 1, Err(DecodeError::Truncated)),
    ] {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
        f.extend_from_slice(&(len as u32).to_le_bytes());
        f.extend_from_slice(&zstd_block(1, len, b"a", true));
        let got = decompress(Compression::Zstd, &f, MAX_FRAME_BLOCKS_BYTES).map(|out| out.len());
        assert_eq!(got, want, "single segment, {len} bytes");
    }

    // The same in a signed frame, where it is malformed: blocks over 1 KiB in a 1 KiB window.
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(60, 100);
    let body = body_of(&bs);
    assert!(body.len() > 1025);
    for sized in [false, true] {
        let opened = |first: usize| {
            let mut f = zstd_header(0, sized.then_some(body.len()));
            f.extend_from_slice(&zstd_block(0, first, &body[..first], false));
            let mut rest = body[first..].chunks(1024).peekable();
            while let Some(part) = rest.next() {
                f.extend_from_slice(&zstd_block(0, part.len(), part, rest.peek().is_none()));
            }
            let signed = hand_sealed_packed(&bs, &[1], Compression::Zstd, f, &device);
            open(&signed, &device.public_key()).map(|f| f.blocks)
        };
        assert_eq!(opened(1024), Ok(bs.clone()), "size stated {sized}");
        assert_eq!(opened(1025), Err(Refusal::Malformed), "size stated {sized}");
    }
}

/// RFC 8878, 3.1.1.3: a compressed block has a literals and a sequences section, of at least a
/// byte each.
#[cfg(feature = "zstd")]
#[test]
fn a_zstd_compressed_block_is_at_least_2_bytes() {
    use sl_proto::compress::decompress;
    use sl_proto::error::DecodeError;

    for sized in [false, true] {
        for (content, want) in [
            (&[][..], Err(DecodeError::Truncated)),
            (&[0], Err(DecodeError::Truncated)),
            (&[0, 0], Ok(b"ab".to_vec())),
        ] {
            let f = [
                zstd_header(0, sized.then_some(2)),
                zstd_block(0, 1, b"a", false),
                zstd_block(2, content.len(), content, false),
                zstd_block(0, 1, b"b", true),
            ]
            .concat();
            let got = decompress(Compression::Zstd, &f, 1024);
            assert_eq!(got, want, "{content:?}, size stated {sized}");
        }
    }
}

/// A block that decompresses to more than the maximum block size is malformed, though libzstd
/// reports some such blocks as it does an output with no room left. Over the cap is what passes
/// it before anything malformed is met.
#[cfg(feature = "zstd")]
#[test]
fn a_zstd_frame_is_too_large_only_when_its_output_passes_the_cap() {
    use sl_proto::compress::decompress;
    use sl_proto::error::DecodeError;
    use sl_proto::frame::MAX_FRAME_BLOCKS_BYTES;

    // Found by generating frames (#213): a 1 KiB window, a stated size of 2,130 bytes, and a
    // compressed block, made for a larger window, that decompresses to more than 1 KiB.
    let found = "28b52ffd800052080000940b0036581b8211101900190019009ca7e171ad2c5c4e9ad052785550a3eaf074ee\
        97fca07f0d064a68cf8f50668301e1070e2130b1701f53d86b27f578908005f6f90312718c6f65222dce60b4\
        ddb662a6f626eab13cccca0675731100a0a6034e0bcb67d3f47eedc459a9c2c7b4d54e7c018086a8a1a93415\
        0c4993140ad3012002428c61300f10109575716cd317e0809a27d1238d0e1c54a3a223da93ab58805046e01e\
        8a949f0e322046d52ca5f8fd99b6d7162377aa6740f86d1552984124d990830932cc298da79f5f017bcc4efd\
        57d7a68115a6406244a185721dc694d5240758c49c84b502a3dd37f02945539f745bc1323f8e7b6eb33d0c6f\
        07f0c341f1c9e55e62289784572d02887fe540acc5920401b67f5822c55e4580145263e83f98f9ecf52f88f7\
        65e3891ca54ee53568c47763dd902b34067b81645705993427d7fbc82544715e36f936a783120b54e991e54f\
        2df4b60ea99e1e30b0c810b523cfc573a852c05f7ba9e7af1557c911a2540103200072";
    let found: Vec<u8> = (0..found.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&found[i..i + 2], 16).unwrap())
        .collect();
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(2, 100);
    let opened = |packed: &[u8]| {
        let signed = hand_sealed_packed(&bs, &[1], Compression::Zstd, packed.to_vec(), &device);
        open(&signed, &device.public_key()).map(|f| f.blocks)
    };
    assert_eq!(opened(&found), Err(Refusal::Malformed));

    // Its compressed block, in a frame of a given window, with `before` bytes ahead of it in RLE
    // blocks and one byte after it.
    const BLOCK_AT: usize = 10;
    let size = u32::from_le_bytes([found[10], found[11], found[12], 0]) >> 3;
    let block = &found[BLOCK_AT..BLOCK_AT + 3 + size as usize];
    let max_block = |window: u8| if window == 0 { 1024 } else { 128 * 1024 };
    let frame = |window: u8, stated: Option<usize>, before: usize| {
        let mut f = zstd_header(window, stated);
        let mut left = before;
        while left > 0 {
            let len = left.min(max_block(window));
            f.extend_from_slice(&zstd_block(1, len, b"a", false));
            left -= len;
        }
        f.extend_from_slice(block);
        f.extend_from_slice(&zstd_block(1, 1, b"a", true));
        f
    };
    let cap = MAX_FRAME_BLOCKS_BYTES;
    let unpacked = |f: &[u8]| decompress(Compression::Zstd, f, cap).map(|out| out.len());
    // In a window it fits, the block is sound: this is what it holds.
    let len = unpacked(&frame(0x38, None, 0)).unwrap() - 1;
    assert!(len > 1024);

    for before in [0, 1, 1024, cap - len, cap - 1, cap] {
        // The block is met with no more than the cap written, so the frame is malformed.
        for stated in [None, Some((before + len + 1).min(cap))] {
            let f = frame(0, stated, before);
            let case = format!("{before} bytes before, size stated {stated:?}");
            assert_eq!(unpacked(&f), Err(DecodeError::Truncated), "{case}");
            assert_eq!(opened(&f), Err(Refusal::Malformed), "{case}");
        }
    }
    // Past the cap by then, by one byte or more, the frame is over it: the block is not read.
    for before in [cap + 1, cap + 2, cap + 1024, 2 * cap] {
        let got = opened(&frame(0, None, before));
        assert_eq!(got, Err(Refusal::TooLarge), "{before} bytes before");
    }

    // A well-formed frame, in every window from 128 KiB to 8 MiB: at the cap it is taken, over it
    // it is over the cap, whether the last bytes are the block's or an RLE block's.
    for window in 0x38..=0x68 {
        assert_eq!(unpacked(&frame(window, None, cap - len - 1)), Ok(cap));
        for before in [cap - len, cap - 1, cap, cap + 1, 4 * cap] {
            let case = format!("window {window:#x}, {before} bytes before");
            let total = before + len + 1;
            for stated in [None, Some(total)] {
                let f = frame(window, stated, before);
                assert_eq!(opened(&f), Err(Refusal::TooLarge), "{case}, {stated:?}");
            }
            // One that states the cap and holds more is not the frame its header states.
            let f = frame(window, Some(cap), before);
            assert_eq!(
                opened(&f),
                Err(Refusal::Malformed),
                "{case}, states the cap"
            );
        }
    }
}

/// A zstd frame's magic and header: its window byte, and its content size if it states one.
#[cfg(feature = "zstd")]
fn zstd_header(window: u8, size: Option<usize>) -> Vec<u8> {
    let mut h = vec![0x28, 0xb5, 0x2f, 0xfd, 0, window];
    if let Some(size) = size {
        h[4] = 2 << 6;
        h.extend_from_slice(&(size as u32).to_le_bytes());
    }
    h
}

/// A zstd block of type `kind` (0 raw, 1 RLE, 2 compressed), its size field `size`.
#[cfg(feature = "zstd")]
fn zstd_block(kind: u32, size: usize, content: &[u8], last: bool) -> Vec<u8> {
    let header = (size as u32) << 3 | kind << 1 | u32::from(last);
    [&header.to_le_bytes()[..3], content].concat()
}

/// The blocks below, by hand: version 2, boot 1, table 1, base 0, four empty sections, then
/// `columns` columns.
fn raw_block(columns: u8, bytes: &[&[u8]]) -> Vec<u8> {
    [&[2, 1, 1, 0, 0, 0, 0, 0, columns][..], &bytes.concat()].concat()
}

/// Spec 7: what a block or its framing breaks says which refusal the frame gets. The same
/// cases are `Reasons` in tools/test_verify_evidence.py.
#[test]
fn a_frame_refuses_a_block_for_the_reason_the_spec_gives() {
    use Refusal::{Malformed, NonCanonical, Unsupported};
    let device = KeySigner::from_seed([5; 32]);
    let opened = |encoded: &[u8], count: u32, body: Option<Vec<u8>>| {
        let bs = [SealedBlock {
            first_seq: 100,
            count,
            encoded: encoded.to_vec(),
        }];
        let body = body.unwrap_or_else(|| body_of(&bs));
        let signed = hand_sealed_packed(&bs, &[1], Compression::None, body, &device);
        open(&signed, &device.public_key()).map(|_| ())
    };
    // A column: local id, value type, sample count, no scale, the times 0, 0, .. as a series
    // (a zigzag varint, then a packed run), the values.
    let i64_7: &[u8] = &[1, 3, 1, 0, 0, 0, 14, 0];
    let bools: &[u8] = &[1, 4, 2, 0, 0, 0];
    let one = raw_block(1, &[i64_7]);
    assert_eq!(opened(&one, 1, None), Ok(()));
    assert_eq!(opened(&raw_block(1, &[bools, &[1, 1]]), 2, None), Ok(()));
    assert_eq!(
        opened(&raw_block(2, &[i64_7, &[2], &i64_7[1..]]), 2, None),
        Ok(())
    );
    let version = |v: u8| [&[v], &one[1..]].concat();
    // 9e15 + 1 scaled units, one past the range the encoder scales.
    let mut units = Vec::new();
    sl_proto::varint::put_i64(&mut units, 9_000_000_000_000_001);
    let mut over_u32 = Vec::new();
    sl_proto::varint::put_u64(&mut over_u32, 1 << 32);
    // Signal 1, an I64: local id, stable key, no path, source, type, no unit, kind, no scale,
    // heartbeat. Then a gap: reason, lost class, from boot, from, to, first lost, lost.
    let define: &[u8] = &[1, 0, 0, 0, 3, 0, 0, 0x80, 0];
    let twice_defined = [&[2, 1, 1, 0, 2], define, define, &[0, 0, 0, 0]].concat();
    let gap_of = |g: &[u8]| [&[2, 1, 1, 0, 0, 0, 1], g, &[0, 0]].concat();
    let defined = [&[2, 1, 1, 0, 1], define, &[0, 0, 0, 1], i64_7].concat();
    assert_eq!(opened(&defined, 2, None), Ok(()));
    assert_eq!(opened(&gap_of(&[1, 2, 1, 5, 6, 0, 0]), 1, None), Ok(()));
    assert_eq!(opened(&gap_of(&[1, 0, 7, 6, 5, 0, 0]), 1, None), Ok(()));
    for (name, encoded, count, want) in [
        ("version 0", version(0), 1, Unsupported),
        ("version 1", version(1), 1, Unsupported),
        ("version 3", version(3), 1, Unsupported),
        (
            "an overlong boot id",
            [&[2, 0x81, 0], &one[2..]].concat(),
            1,
            NonCanonical,
        ),
        (
            "an overlong value",
            raw_block(1, &[&i64_7[..6], &[0x8e, 0, 0]]),
            1,
            NonCanonical,
        ),
        (
            "an empty run at width 1",
            raw_block(1, &[&i64_7[..7], &[1]]),
            1,
            NonCanonical,
        ),
        (
            "a run at a wider width",
            raw_block(1, &[bools, &[2, 1]]),
            2,
            NonCanonical,
        ),
        (
            "a run of zeros at width 1",
            raw_block(1, &[bools, &[1, 0]]),
            2,
            NonCanonical,
        ),
        (
            "a run padded with ones",
            raw_block(1, &[bools, &[1, 0x81]]),
            2,
            NonCanonical,
        ),
        (
            "a lower local id",
            raw_block(2, &[&[2], &i64_7[1..], i64_7]),
            2,
            NonCanonical,
        ),
        (
            "a column written like its signal's previous one",
            raw_block(2, &[i64_7, i64_7]),
            2,
            NonCanonical,
        ),
        (
            "scaled units the encoder writes raw",
            raw_block(1, &[&[1, 1, 1, 1, 0, 0, 0], &units, &[0]]),
            1,
            NonCanonical,
        ),
        (
            "samples out of time order",
            raw_block(1, &[&[1, 4, 2, 0, 2, 1, 1, 0]]),
            2,
            NonCanonical,
        ),
        ("two defines of one local id", twice_defined, 2, Malformed),
        (
            "a lost class of 3",
            gap_of(&[1, 3, 1, 5, 6, 0, 0]),
            1,
            Malformed,
        ),
        (
            "a gap that ends before it starts",
            gap_of(&[1, 0, 1, 6, 5, 0, 0]),
            1,
            Malformed,
        ),
        (
            "a column of another type than its define",
            [&[2, 1, 1, 0, 1], define, &[0, 0, 0, 1], bools, &[0]].concat(),
            3,
            Malformed,
        ),
        ("a cut block", one[..one.len() - 1].to_vec(), 1, Malformed),
        ("an empty block", vec![], 1, Malformed),
        (
            "a byte after the block",
            [&one[..], &[0]].concat(),
            1,
            Malformed,
        ),
        (
            "a boot id over u32",
            [&[2], &over_u32[..], &one[2..]].concat(),
            1,
            Malformed,
        ),
        (
            "a varint over u64",
            raw_block(1, &[&i64_7[..6], &[0xff; 9], &[2, 0]]),
            1,
            Malformed,
        ),
        (
            "a varint over ten bytes",
            raw_block(1, &[&i64_7[..6], &[0x80; 10], &[0, 0]]),
            1,
            Malformed,
        ),
        (
            "a width over 64",
            raw_block(1, &[bools, &[65], &[0xff; 17]]),
            2,
            Malformed,
        ),
        (
            "an empty run at width 65",
            raw_block(1, &[&i64_7[..7], &[65]]),
            1,
            Malformed,
        ),
        (
            "an unknown value type",
            raw_block(1, &[&[1, 9], &i64_7[2..]]),
            1,
            Malformed,
        ),
        (
            "a scale on an integer column",
            raw_block(1, &[&[1, 3, 1, 1, 0, 0, 0, 14, 0]]),
            1,
            Malformed,
        ),
        ("a bool of 2", raw_block(1, &[bools, &[2, 2]]), 2, Malformed),
        (
            "more records than its count",
            raw_block(1, &[bools, &[1, 1]]),
            1,
            Malformed,
        ),
    ] {
        assert_eq!(opened(&encoded, count, None), Err(want), "{name}");
        // `seal` decodes each block, and refuses it as `open` does.
        let b = SealedBlock {
            first_seq: 100,
            count,
            encoded,
        };
        let sealed = seal(&header(Compression::None), &[b], &device);
        assert_eq!(sealed, Err(want), "seal: {name}");
    }
    // The framing's own varints: a block's count and its length.
    let len = one.len() as u8;
    for (name, head, want) in [
        ("an overlong count", &[0x81, 0, len][..], NonCanonical),
        ("an overlong length", &[1, 0x80 | len, 0], NonCanonical),
        ("a count of 0", &[0, len], Malformed),
        ("a length past the end", &[1, len + 1], Malformed),
    ] {
        let body = [head, &one].concat();
        assert_eq!(opened(&one, 1, Some(body)), Err(want), "{name}");
    }
    let body = [&over_u32[..], &[len], &one].concat();
    assert_eq!(
        opened(&one, 1, Some(body)),
        Err(Malformed),
        "a count over u32"
    );
}

#[test]
fn seal_refuses_a_block_whose_count_is_not_its_records() {
    let device = KeySigner::from_seed([5; 32]);
    // Three records claimed as four, and as two; first in the frame, and after a good block.
    for count in [2, 4] {
        for at in [0, 1] {
            let mut bs = blocks(2, 100);
            bs[at].count = count;
            bs[1].first_seq = 100 + u64::from(bs[0].count);
            assert_eq!(
                seal(&header(Compression::None), &bs, &device),
                Err(Refusal::Malformed),
                "block {at}, count {count}"
            );
            assert_eq!(
                open(&hand_sealed(&bs, &device), &device.public_key()).err(),
                Some(Refusal::Malformed)
            );
        }
    }
}

/// One block of `n` equal samples: a packed run, a few bytes for any `n`.
fn equal_samples(n: u64, first_seq: u64) -> SealedBlock {
    let mut b = Block::new(1, 1, 0);
    for _ in 0..n {
        b.push_sample(1, Some(-2), 0, Value::F64(1.0));
    }
    let mut encoded = Vec::new();
    b.encode(&mut encoded).unwrap();
    SealedBlock {
        first_seq,
        count: b.record_count(),
        encoded,
    }
}

#[test]
fn a_frame_holds_at_most_its_record_cap() {
    let device = KeySigner::from_seed([5; 32]);
    let at_cap = vec![equal_samples(MAX_FRAME_RECORDS as u64, 100)];
    let signed = seal(&header(Compression::None), &at_cap, &device).unwrap();
    assert_eq!(open(&signed, &device.public_key()).unwrap().blocks, at_cap);

    // Over the cap, in one block or summed across two.
    let one = vec![equal_samples(MAX_FRAME_RECORDS as u64 + 1, 100)];
    let two = vec![equal_samples(40_000, 100), equal_samples(40_000, 40_100)];
    for bs in [&one, &two] {
        assert_eq!(
            seal(&header(Compression::None), bs, &device),
            Err(Refusal::TooLarge)
        );
        assert_eq!(
            open(&hand_sealed(bs, &device), &device.public_key()).err(),
            Some(Refusal::TooLarge)
        );
    }
}

#[test]
fn a_block_claiming_a_huge_count_is_refused_before_it_is_decoded() {
    // A few bytes of packed run that would decode to four billion samples if allowed.
    let device = KeySigner::from_seed([5; 32]);
    let mut lying = equal_samples(1_000, 100);
    lying.count = u32::MAX;
    assert_eq!(
        open(&hand_sealed(&[lying], &device), &device.public_key()).err(),
        Some(Refusal::TooLarge)
    );
}

#[test]
fn a_sequence_past_the_end_of_u64_is_refused_when_sealing() {
    let device = KeySigner::from_seed([5; 32]);
    let mut h = header(Compression::None);
    h.first_seq = u64::MAX - 1;
    let bs = vec![equal_samples(3, u64::MAX - 1)];
    assert_eq!(seal(&h, &bs, &device), Err(Refusal::Malformed));
}

#[test]
fn a_sample_whose_utc_would_fall_outside_u64_counts_as_unanchored() {
    let device = KeySigner::from_seed([5; 32]);
    let mut b = Block::new(1, 1, 0);
    // 10 s of uptime at 1 s past the epoch: a sample at mono 0 would be 9 s before it.
    b.anchors.push(TimeAnchor {
        mono_ms: 10_000,
        utc_ms: 1_000,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::None,
    });
    b.anchors.push(TimeAnchor {
        mono_ms: 20_000,
        utc_ms: u64::MAX - 100,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::None,
    });
    for t in [0u64, 10_500, 20_050, 20_200] {
        b.push_sample(1, None, t, Value::I64(1));
    }
    let mut encoded = Vec::new();
    b.encode(&mut encoded).unwrap();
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
    assert_eq!(f.summary.data_utc_ms, Some((1_500, u64::MAX - 50)));
    assert_eq!(f.summary.unanchored_samples, 2);
}

/// The summary as first written (Task 10): every sample scans every anchor, O(samples ×
/// anchors). Kept as the reference the summary must equal, ties included.
fn reference_summary(decoded: &[Block]) -> Summary {
    fn to_utc(anchors: &[(u32, u64, u64)], boot: u32, mono: u64) -> Option<u64> {
        let of_boot = anchors.iter().filter(|(b, _, _)| *b == boot);
        let anchor = of_boot
            .clone()
            .filter(|(_, m, _)| *m <= mono)
            .max_by_key(|(_, m, _)| *m)
            .or_else(|| of_boot.min_by_key(|(_, m, _)| *m))?;
        let (_, anchor_mono, anchor_utc) = *anchor;
        if mono >= anchor_mono {
            anchor_utc.checked_add(mono - anchor_mono)
        } else {
            anchor_utc.checked_sub(anchor_mono - mono)
        }
    }
    let anchors: Vec<(u32, u64, u64)> = decoded
        .iter()
        .flat_map(|b| {
            b.anchors
                .iter()
                .filter(|a| a.valid)
                .map(move |a| (b.boot_id, a.mono_ms, a.utc_ms))
        })
        .collect();
    let mut summary = Summary::default();
    for b in decoded {
        for (mono, _) in b.columns.iter().flat_map(|c| c.samples.iter()) {
            match to_utc(&anchors, b.boot_id, *mono) {
                Some(utc) => {
                    let (lo, hi) = summary.data_utc_ms.unwrap_or((utc, utc));
                    summary.data_utc_ms = Some((lo.min(utc), hi.max(utc)));
                }
                None => summary.unanchored_samples += 1,
            }
        }
        summary.gaps.extend(b.gaps.iter().copied());
        summary.entries.extend(b.entries.iter().cloned());
    }
    summary
}

fn anchor(mono_ms: u64, utc_ms: u64, valid: bool) -> TimeAnchor {
    TimeAnchor {
        mono_ms,
        utc_ms,
        source: AnchorSource::Gnss,
        quality: 3,
        valid,
        leap: Leap::None,
    }
}

/// Seal `bs` as consecutive blocks of one frame listing their boots, and open it.
fn opened(bs: &[Block]) -> Frame {
    let device = KeySigner::from_seed([5; 32]);
    let mut seq = 100;
    let sealed: Vec<SealedBlock> = bs
        .iter()
        .map(|b| {
            let mut encoded = Vec::new();
            b.encode(&mut encoded).unwrap();
            let s = SealedBlock {
                first_seq: seq,
                count: b.record_count(),
                encoded,
            };
            seq += u64::from(s.count);
            s
        })
        .collect();
    let mut h = header(Compression::None);
    h.boot_ids = bs.iter().map(|b| b.boot_id).collect();
    h.boot_ids.sort_unstable();
    h.boot_ids.dedup();
    open(&seal(&h, &sealed, &device).unwrap(), &device.public_key()).unwrap()
}

/// The frame's summary, checked against the reference over the blocks it carries.
fn summary_and_reference(bs: &[Block]) -> (Summary, Summary) {
    let f = opened(bs);
    let decoded: Vec<Block> = f
        .blocks
        .iter()
        .map(|s| Block::decode_bounded(&s.encoded, s.count).unwrap())
        .collect();
    (f.summary, reference_summary(&decoded))
}

#[test]
fn anchors_tied_on_mono_resolve_in_frame_order() {
    // Two valid anchors of boot 1 at mono 1 000, in two blocks: a sample at or after them
    // takes the later one in the frame, a sample before both the earlier one.
    let mut first = Block::new(1, 1, 0);
    first.anchors.push(anchor(1_000, 50_000, true));
    first.push_sample(1, None, 1_500, Value::I64(1));
    let mut second = Block::new(1, 1, 0);
    second.anchors.push(anchor(1_000, 70_000, true));
    second.push_sample(1, None, 400, Value::I64(1));
    let (summary, reference) = summary_and_reference(&[first, second]);
    assert_eq!(summary.data_utc_ms, Some((49_400, 70_500)));
    assert_eq!(summary, reference);
}

/// xorshift64: the same "random" frame on every run, with no dependency.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn the_summary_equals_the_reference_over_many_anchors_and_samples() {
    let mut rng = 0x5e7e_11c0_ffee_u64;
    // Three boots: boot 3 has only invalid anchors, so its samples are unanchored. Anchors
    // come in no order, with repeats on mono, UTC near both ends of u64, and samples before,
    // between, on and after them.
    let bs: Vec<Block> = (0..24u64)
        .map(|i| {
            let boot = 1 + (i % 3) as u32;
            let mut b = Block::new(boot, 1, 0);
            for _ in 0..100 {
                let mono = next(&mut rng) % 50_000;
                let utc = match next(&mut rng) % 8 {
                    0 => next(&mut rng) % 30_000,
                    1 => u64::MAX - next(&mut rng) % 30_000,
                    _ => 1_796_000_000_000 + next(&mut rng) % 1_000_000,
                };
                b.anchors.push(anchor(
                    mono,
                    utc,
                    boot != 3 && !next(&mut rng).is_multiple_of(5),
                ));
            }
            for _ in 0..1_000 {
                b.push_sample(1, None, next(&mut rng) % 60_000, Value::I64(1));
            }
            b
        })
        .collect();
    let (summary, reference) = summary_and_reference(&bs);
    assert!(reference.unanchored_samples >= 8_000);
    assert!(reference.data_utc_ms.is_some());
    assert_eq!(summary, reference);
}

#[test]
fn a_frame_at_its_record_cap_of_anchors_and_samples_is_summarised() {
    // 16 384 anchors and 49 152 samples, 65 536 records: about 8 × 10^8 anchor visits for the
    // reference, a binary search per sample for the summary. Anchors in reverse order.
    let mut b = Block::new(1, 1, 0);
    for i in (0..16_384u64).rev() {
        b.anchors.push(anchor(4 * i, 1_000_000 + 4 * i, true));
    }
    for i in 0..16_384u64 {
        for d in 1..4 {
            b.push_sample(1, None, 4 * i + d, Value::I64(1));
        }
    }
    assert_eq!(b.record_count(), MAX_FRAME_RECORDS);
    let f = opened(&[b]);
    assert_eq!(
        f.summary.data_utc_ms,
        Some((1_000_001, 1_000_000 + 4 * 16_383 + 3))
    );
    assert_eq!(f.summary.unanchored_samples, 0);
}

fn utc() -> impl Strategy<Value = u64> {
    prop_oneof![0..64u64, (u64::MAX - 64)..=u64::MAX, any::<u64>()]
}

fn block() -> impl Strategy<Value = Block> {
    (
        1..=3u32,
        proptest::collection::vec((0..24u64, utc(), any::<bool>()), 0..6),
        proptest::collection::vec(0..24u64, 1..8),
    )
        .prop_map(|(boot, anchors, samples)| {
            let mut b = Block::new(boot, 1, 0);
            for (mono, utc, valid) in anchors {
                b.anchors.push(anchor(mono, utc, valid));
            }
            for mono in samples {
                b.push_sample(1, None, mono, Value::I64(1));
            }
            b
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Small monos over few boots: ties, repeats, boots with no valid anchor, and UTC that
    /// leaves u64, in any order.
    #[test]
    fn the_summary_equals_the_reference(bs in proptest::collection::vec(block(), 1..5)) {
        let (summary, reference) = summary_and_reference(&bs);
        prop_assert_eq!(summary, reference);
    }
}
