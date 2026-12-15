use sl_proto::error::DecodeError;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind};
use sl_proto::v2::block::{Block, Column, Define, Entry, EntryKind, Leap, MAX_BLOB, TimeAnchor};
use sl_proto::value::{Value, ValueType};

fn encoded(b: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    out
}

fn round_trip(b: &Block) -> Block {
    Block::decode_bounded(&encoded(b), u32::MAX).unwrap()
}

#[test]
fn raw_columns_of_every_type_round_trip_exactly() {
    let mut b = Block::new(3, 1, 1_000_000);
    for (i, t) in (0..20u64).map(|i| (i, 1_000_000 + i * 2_000)) {
        let i64v = i as i64;
        b.push_sample(1, None, t, Value::F64(1.0 / (i as f64 + 3.0)));
        b.push_sample(2, None, t, Value::F32(i as f32 * 0.1));
        b.push_sample(
            3,
            None,
            t,
            Value::I64(if i == 5 { i64::MIN } else { i64v * -7 }),
        );
        b.push_sample(4, None, t, Value::Bool(i % 3 == 0));
        b.push_sample(5, None, t, Value::Enum(i as u32 * 11));
        b.push_sample(
            6,
            None,
            t,
            Value::Position {
                lat_e7: 503_000_000 + i as i32,
                lon_e7: -12_000_000 - i as i32,
            },
        );
        b.push_sample(7, None, t, Value::Blob(vec![i as u8; i as usize]));
    }
    assert_eq!(round_trip(&b), b);
}

#[test]
fn scaled_columns_keep_values_within_half_their_resolution_and_shrink() {
    let mut scaled = Block::new(1, 1, 0);
    let mut raw = Block::new(1, 1, 0);
    let values: Vec<f64> = (0..300)
        .map(|i| 13.0 + (i as f64 * 0.37).sin() * 0.5)
        .collect();
    for (i, v) in values.iter().enumerate() {
        scaled.push_sample(1, Some(-2), i as u64 * 2_000, Value::F64(*v));
        raw.push_sample(1, None, i as u64 * 2_000, Value::F64(*v));
    }
    let back = round_trip(&scaled);
    for ((_, got), want) in back.columns[0].samples.iter().zip(&values) {
        let Value::F64(got) = got else {
            panic!("not F64")
        };
        assert!((got - want).abs() <= 0.005 + 1e-12, "{got} vs {want}");
    }
    assert!(encoded(&scaled).len() * 3 < encoded(&raw).len());
}

#[test]
fn a_scaled_column_with_a_non_finite_value_is_written_raw() {
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-1), 0, Value::F64(1.25));
    b.push_sample(1, Some(-1), 1, Value::F64(f64::NAN));
    let back = round_trip(&b);
    let Value::F64(first) = back.columns[0].samples[0].1 else {
        panic!()
    };
    let Value::F64(second) = back.columns[0].samples[1].1 else {
        panic!()
    };
    assert_eq!(first, 1.25);
    assert!(second.is_nan());
}

#[test]
fn defines_anchors_and_gaps_round_trip() {
    let mut b = Block::new(9, 4, 500);
    b.defines.push(Define {
        local_id: 1,
        stable_key: 1_303_060_001,
        path: "environment.wind.speedApparent".into(),
        source: 0xdead_beef,
        value_type: ValueType::F64,
        unit: "m/s".into(),
        kind: Kind::Linear,
        scale: Some(-2),
        heartbeat_ms: 60_000,
    });
    b.defines.push(Define {
        local_id: 2,
        stable_key: 0,
        path: "navigation.state".into(),
        source: 0,
        value_type: ValueType::Enum,
        unit: String::new(),
        kind: Kind::Enum,
        scale: None,
        heartbeat_ms: 300_000,
    });
    b.anchors.push(TimeAnchor {
        mono_ms: 600,
        utc_ms: 1_796_000_000_000,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::Insert,
    });
    b.gaps.push(Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: 8,
        from_mono_ms: 1,
        to_mono_ms: 2,
        lost_first_seq: 3,
        lost_records: 4,
    });
    b.entries.push(Entry {
        mono_ms: 700,
        utc_ms: 1_796_000_000_100,
        kind: EntryKind::Service,
        text: "Engine serviced: oil, filters, impeller".into(),
        attachments: vec![[0xab; 32]],
    });
    assert_eq!(round_trip(&b), b);
    assert_eq!(b.record_count(), 5);
}

#[test]
fn entry_limits_are_enforced() {
    let mut b = Block::new(1, 1, 0);
    b.entries.push(Entry {
        mono_ms: 0,
        utc_ms: 0,
        kind: EntryKind::Note,
        text: "x".repeat(1025),
        attachments: vec![],
    });
    assert_eq!(
        Block::decode_bounded(&encoded(&b), u32::MAX),
        Err(DecodeError::BadLength)
    );
    let mut b = Block::new(1, 1, 0);
    b.entries.push(Entry {
        mono_ms: 0,
        utc_ms: 0,
        kind: EntryKind::Note,
        text: String::new(),
        attachments: vec![[0; 32]; 9],
    });
    assert_eq!(
        Block::decode_bounded(&encoded(&b), u32::MAX),
        Err(DecodeError::BadLength)
    );
}

#[test]
fn every_truncation_is_refused() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..10u64 {
        b.push_sample(1, Some(-1), i * 1000, Value::F64(i as f64 / 10.0));
        b.push_sample(
            2,
            None,
            i * 1000,
            Value::Position {
                lat_e7: i as i32,
                lon_e7: -(i as i32),
            },
        );
    }
    let buf = encoded(&b);
    for n in 0..buf.len() {
        assert!(
            Block::decode_bounded(&buf[..n], u32::MAX).is_err(),
            "prefix {n}"
        );
    }
}

#[test]
fn limits_and_versions_are_enforced() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..10u64 {
        b.push_sample(1, None, i, Value::I64(i as i64));
    }
    let mut buf = encoded(&b);
    assert_eq!(
        Block::decode_bounded(&buf, 9),
        Err(DecodeError::TooManyRecords)
    );
    buf.push(0);
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::Trailing)
    );
    buf.pop();
    buf[0] = 1;
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::BadTag(1))
    );
}

#[test]
fn a_position_far_from_zero_packs_by_its_movement() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..60u64 {
        b.push_sample(
            1,
            None,
            i * 1_000,
            Value::Position {
                lat_e7: 503_000_000 + 3 * i as i32,
                lon_e7: -12_000_000 - 2 * i as i32,
            },
        );
    }
    let buf = encoded(&b);
    // Times step 1,000 ms (11 bits); positions step 3 and 2 (3-4 bits): far under 8 B a sample.
    assert!(buf.len() < 60 * 3, "{} bytes", buf.len());
    assert_eq!(round_trip(&b), b);
}

#[test]
fn an_overlong_varint_is_refused() {
    let b = Block::new(1, 1, 0);
    let mut buf = encoded(&b);
    // boot_id 1 written as 0x81 0x00 instead of 0x01.
    assert_eq!(buf[1], 0x01);
    buf.splice(1..2, [0x81, 0x00]);
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::Overflow)
    );
}

#[test]
fn scaled_values_round_half_away_from_zero_exactly() {
    for (x, want) in [
        (0.499_999_999_999_999_94, 0.0),
        (-0.499_999_999_999_999_94, 0.0),
        (2.5, 3.0),
        (-2.5, -3.0),
        (4_503_599_627_370_497.0, 4_503_599_627_370_497.0),
        (-4_503_599_627_370_497.0, -4_503_599_627_370_497.0),
    ] {
        let mut b = Block::new(1, 1, 0);
        b.push_sample(1, Some(0), 0, Value::F64(x));
        assert_eq!(
            round_trip(&b).columns[0].samples[0].1,
            Value::F64(want),
            "{x}"
        );
    }
}

#[test]
fn a_decoded_scaled_block_re_encodes_to_the_same_bytes() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for scale in -18i8..=18 {
        let mut b = Block::new(1, 1, 0);
        for i in 0..200u64 {
            let r = next();
            let magnitude = 10f64.powi((r % 40) as i32 - 20);
            let x = (r >> 11) as f64 / (1u64 << 53) as f64
                * magnitude
                * if r & 1 == 0 { 1.0 } else { -1.0 };
            b.push_sample(1, Some(scale), i, Value::F64(x));
            b.push_sample(2, Some(scale), i, Value::F32(x as f32));
        }
        let once = encoded(&b);
        let twice = encoded(&Block::decode_bounded(&once, u32::MAX).unwrap());
        assert_eq!(once, twice, "scale {scale}");
    }
}

/// A block of one column of one scaled sample at time 0, its value `q` units.
fn one_scaled_sample(value_type: ValueType, scale: i8, q: u64) -> Vec<u8> {
    let mut buf = vec![
        2,
        1,
        1,
        0,
        0,
        0,
        0,
        0,
        1,
        1,
        value_type as u8,
        1,
        1,
        scale as u8,
        0,
        0,
    ];
    let mut z = q << 1; // q is non-negative here: zigzag is q * 2.
    loop {
        let byte = (z & 0x7f) as u8;
        z >>= 7;
        if z == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
    buf.push(0);
    buf
}

#[test]
fn a_scaled_value_that_would_re_encode_differently_is_refused() {
    let ok = one_scaled_sample(ValueType::F32, 0, 1 << 24);
    assert!(Block::decode_bounded(&ok, u32::MAX).is_ok());
    // 2^24 + 1 units decode to the f32 2^24, which re-encodes as 2^24.
    let f32_inexact = one_scaled_sample(ValueType::F32, 0, (1 << 24) + 1);
    assert_eq!(
        Block::decode_bounded(&f32_inexact, u32::MAX),
        Err(DecodeError::Overflow)
    );
    // Beyond the scaled range the encoder writes raw, so scaled units there are not canonical.
    let too_big = one_scaled_sample(ValueType::F64, 0, 9_000_000_000_000_001);
    assert_eq!(
        Block::decode_bounded(&too_big, u32::MAX),
        Err(DecodeError::Overflow)
    );
    let at_limit = one_scaled_sample(ValueType::F64, 0, 9_000_000_000_000_000);
    assert!(Block::decode_bounded(&at_limit, u32::MAX).is_ok());
}

#[test]
fn a_scaled_column_written_raw_decodes_without_a_scale() {
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-2), 0, Value::F64(f64::INFINITY));
    b.push_sample(1, Some(-2), 1, Value::F64(1.5));
    let back = round_trip(&b);
    assert_eq!(back.columns[0].scale, None);
    assert_eq!(back.columns[0].samples, b.columns[0].samples);
}

/// A block of one blob column holding one blob of `len` bytes.
fn one_blob(len: usize) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, None, 0, Value::Blob(vec![0xab; len]));
    b
}

#[test]
fn a_blob_at_the_cap_round_trips() {
    assert_eq!(MAX_BLOB, 16 * 1024);
    let b = one_blob(MAX_BLOB);
    assert_eq!(round_trip(&b), b);
}

#[test]
fn encode_refuses_a_blob_over_the_cap_and_writes_nothing() {
    let mut out = vec![7];
    assert_eq!(
        one_blob(MAX_BLOB + 1).encode(&mut out),
        Err(DecodeError::BadLength)
    );
    assert_eq!(out, [7]);
}

#[test]
fn decode_refuses_a_blob_over_the_cap() {
    // The blob is the block's last field: its length as a varint (16,384 takes 3 bytes), then
    // its bytes. Lengthen it by one.
    let mut buf = encoded(&one_blob(MAX_BLOB));
    let len_at = buf.len() - MAX_BLOB - 3;
    assert_eq!(buf[len_at..len_at + 3], [0x80, 0x80, 0x01]);
    buf.truncate(len_at);
    buf.extend_from_slice(&[0x81, 0x80, 0x01]);
    buf.extend_from_slice(&[0xab; MAX_BLOB + 1]);
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::BadLength)
    );
}

fn column(local_id: u32, scale: Option<i8>, samples: Vec<(u64, Value)>) -> Column {
    Column {
        local_id,
        value_type: samples[0].1.value_type(),
        scale,
        samples,
    }
}

fn block_of(columns: Vec<Column>) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.columns = columns;
    b
}

#[test]
fn decode_refuses_adjacent_columns_of_one_signal_type_and_scale() {
    // Two columns of signals 1 and 2, then signal 2's id rewritten as 1. The second column
    // starts where a block of the first column alone ends (the column count stays one byte).
    let first = column(1, None, vec![(0, Value::I64(5))]);
    let second = column(2, None, vec![(1, Value::I64(6))]);
    let at = encoded(&block_of(vec![first.clone()])).len();
    let mut buf = encoded(&block_of(vec![first, second]));
    assert_eq!(buf[at], 2);
    buf[at] = 1;
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::BadTag(ValueType::I64 as u8))
    );
}

#[test]
fn adjacent_columns_of_one_signal_differing_in_type_or_scale_round_trip() {
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, None, 0, Value::I64(5));
    b.push_sample(1, None, 1, Value::Enum(5));
    b.push_sample(1, Some(-2), 2, Value::F64(1.25));
    b.push_sample(1, None, 3, Value::F64(1.25));
    b.push_sample(1, Some(-1), 4, Value::F64(1.5));
    assert_eq!(b.columns.len(), 5);
    assert_eq!(round_trip(&b), b);
}

#[test]
fn encode_merges_adjacent_columns_of_one_signal_type_and_scale() {
    let mut pushed = Block::new(1, 1, 0);
    for (t, x) in [(0, 1.25), (1, 2.5), (2, 2.75)] {
        pushed.push_sample(1, Some(-2), t, Value::F64(x));
        pushed.push_sample(2, None, t, Value::I64(t as i64));
    }
    let by_hand = block_of(vec![
        column(1, Some(-2), vec![(0, Value::F64(1.25))]),
        column(
            1,
            Some(-2),
            vec![(1, Value::F64(2.5)), (2, Value::F64(2.75))],
        ),
        column(2, None, vec![(0, Value::I64(0)), (1, Value::I64(1))]),
        column(2, None, vec![(2, Value::I64(2))]),
    ]);
    assert_eq!(encoded(&by_hand), encoded(&pushed));
    assert_eq!(round_trip(&by_hand), pushed);
}

#[test]
fn columns_written_raw_merge_with_a_raw_neighbour_of_their_signal() {
    // push_sample keeps these apart (their scales differ), but each is written raw: a float
    // that is not finite, and an integer, which is never scaled.
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-2), 0, Value::F64(f64::NAN));
    b.push_sample(1, None, 1, Value::F64(1.5));
    b.push_sample(2, Some(-2), 0, Value::I64(7));
    b.push_sample(2, None, 1, Value::I64(8));
    assert_eq!(b.columns.len(), 4);
    let once = encoded(&b);
    let back = Block::decode_bounded(&once, u32::MAX).unwrap();
    assert_eq!(back.columns.len(), 2);
    for (got, want) in back.columns.iter().zip([&b.columns[..2], &b.columns[2..]]) {
        assert_eq!(got.scale, None);
        let want: Vec<_> = want.iter().flat_map(|c| c.samples.clone()).collect();
        assert_eq!(got.samples.len(), want.len());
        assert_eq!(format!("{:?}", got.samples), format!("{want:?}"));
    }
    assert_eq!(encoded(&back), once);
}
