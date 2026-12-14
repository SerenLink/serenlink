use sl_proto::error::DecodeError;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind};
use sl_proto::v2::block::{Block, Define, Entry, EntryKind, Leap, TimeAnchor};
use sl_proto::value::{Value, ValueType};

fn encoded(b: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    b.encode(&mut out);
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
