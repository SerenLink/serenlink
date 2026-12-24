use std::collections::BTreeMap;

use proptest::prelude::*;
use sl_proto::bitpack::{pack, zigzag};
use sl_proto::block::{
    Block, Column, Define, Entry, EntryKind, Leap, MAX_ATTACHMENTS, MAX_BLOB, MAX_ENTRY_TEXT,
    MAX_SCALE, TimeAnchor,
};
use sl_proto::error::DecodeError;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind};
use sl_proto::value::{Value, ValueType};
use sl_proto::varint::put_u64;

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

/// Spec 3.1, worked out by hand: a raw F64 or F32 is its IEEE 754 bit pattern XORed with the
/// previous sample's (zero for the first), little-endian. The other tests write and read with
/// the same code, so they pass when both sides change together; this one does not.
#[test]
fn raw_float_bytes_are_frozen() {
    let mut b = Block::new(3, 1, 1_000);
    for (t, x) in [(1_000, 1.5), (1_001, -2.0), (1_002, 0.1)] {
        b.push_sample(1, None, t, Value::F64(x));
    }
    for (t, x) in [(1_000, 1.5), (1_001, 0.1)] {
        b.push_sample(2, None, t, Value::F32(x));
    }
    #[rustfmt::skip]
    let bytes = [
        // Version 2, boot 3, table 1, base 1,000; no defines, anchors, gaps or entries.
        0x02, 0x03, 0x01, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x00,
        // Two columns. Signal 1, F64, three samples, raw.
        0x02, 0x01, 0x02, 0x03, 0x00,
        // Times: offset 0, then two deltas of 1 (zigzag 2) at width 2.
        0x00, 0x02, 0x0a,
        // 1.5 is 3ff8000000000000.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f,
        // -2.0 is c000000000000000; with 1.5's bits, fff8000000000000.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0xff,
        // 0.1 is 3fb999999999999a; with -2.0's bits, ffb999999999999a.
        0x9a, 0x99, 0x99, 0x99, 0x99, 0x99, 0xb9, 0xff,
        // Signal 2, F32, two samples, raw. Times: offset 0, then one delta of 1 at width 2.
        0x02, 0x01, 0x02, 0x00, 0x00, 0x02, 0x02,
        // 1.5 is 3fc00000.
        0x00, 0x00, 0xc0, 0x3f,
        // 0.1 is 3dcccccd; with 1.5's bits, 020ccccd.
        0xcd, 0xcc, 0x0c, 0x02,
    ];
    assert_eq!(encoded(&b), bytes);
    assert_eq!(Block::decode_bounded(&bytes, 5), Ok(b));
}

/// Hold a byte of a block to its meanings: `block(value)` is written as `bytes(code)`, and reads
/// back, for each pair of `codes`; every other byte there is refused. The tests below give the
/// numbers of spec 3.1's tables as literals. Their blocks are version 2, boot 1, table 1, base 0,
/// one record and four empty sections.
fn assert_codes<T: Copy>(
    codes: &[(u8, T)],
    block: impl Fn(T) -> Block,
    bytes: impl Fn(u8) -> Vec<u8>,
) {
    for &(code, value) in codes {
        let b = block(value);
        assert_eq!(encoded(&b), bytes(code), "{b:?}");
        assert_eq!(Block::decode_bounded(&bytes(code), 1), Ok(b), "{code}");
    }
    for code in (0..=u8::MAX).filter(|c| codes.iter().all(|(known, _)| known != c)) {
        assert_eq!(
            Block::decode_bounded(&bytes(code), 1),
            Err(DecodeError::BadTag(code))
        );
    }
}

#[test]
fn value_types_have_the_specs_numbers() {
    assert_codes(
        &[
            (1, ValueType::F32),
            (2, ValueType::F64),
            (3, ValueType::I64),
            (4, ValueType::Bool),
            (5, ValueType::Enum),
            (6, ValueType::Position),
            (7, ValueType::Blob),
        ],
        |t| with_define(bare_define(t, Kind::Linear)),
        |code| vec![2, 1, 1, 0, 1, 1, 0, 0, 0, code, 0, 0, 0x80, 0, 0, 0, 0, 0],
    );
}

#[test]
fn signal_kinds_have_the_specs_numbers() {
    assert_codes(
        &[
            (0, Kind::Linear),
            (1, Kind::WrappingAngle),
            (2, Kind::SignedAngle),
            (3, Kind::Enum),
            (4, Kind::Bitfield),
            (5, Kind::Counter),
        ],
        |kind| with_define(bare_define(ValueType::I64, kind)),
        |code| vec![2, 1, 1, 0, 1, 1, 0, 0, 0, 3, 0, code, 0x80, 0, 0, 0, 0, 0],
    );
}

#[test]
fn anchor_sources_have_the_specs_numbers() {
    assert_codes(
        &[
            (1, AnchorSource::Gnss),
            (2, AnchorSource::N2k),
            (3, AnchorSource::Nmea0183),
            (4, AnchorSource::Ntp),
            (5, AnchorSource::Server),
            (6, AnchorSource::Rtc),
        ],
        |source| with_anchor(source, false, Leap::None),
        |code| vec![2, 1, 1, 0, 0, 1, 0, 0, code, 0, 0, 0, 0, 0],
    );
}

/// Bit 0 is validity; bits 1 and 2 are the leap second, 0 none, 1 inserted, 2 deleted.
#[test]
fn anchor_flags_have_the_specs_numbers() {
    assert_codes(
        &[
            (0b000, (false, Leap::None)),
            (0b001, (true, Leap::None)),
            (0b010, (false, Leap::Insert)),
            (0b011, (true, Leap::Insert)),
            (0b100, (false, Leap::Delete)),
            (0b101, (true, Leap::Delete)),
        ],
        |(valid, leap)| with_anchor(AnchorSource::Gnss, valid, leap),
        |code| vec![2, 1, 1, 0, 0, 1, 0, 0, 1, 0, code, 0, 0, 0],
    );
}

#[test]
fn gap_reasons_have_the_specs_numbers() {
    assert_codes(
        &[
            (1, GapReason::PowerOff),
            (2, GapReason::BufferEvicted),
            (3, GapReason::SourceSilent),
            (4, GapReason::OverQuotaDrop),
            (5, GapReason::UpdateReboot),
            (6, GapReason::Corrupt),
            (7, GapReason::Quarantined),
            (8, GapReason::HardwareSwap),
        ],
        |reason| {
            let mut b = with_gap(0, 0, 0, 0);
            b.gaps[0].reason = reason;
            b
        },
        |code| vec![2, 1, 1, 0, 0, 0, 1, code, 0, 0, 0, 0, 0, 0, 0, 0],
    );
}

#[test]
fn entry_kinds_have_the_specs_numbers() {
    assert_codes(
        &[
            (1, EntryKind::Note),
            (2, EntryKind::Service),
            (3, EntryKind::Crew),
            (4, EntryKind::LaidUpStart),
            (5, EntryKind::LaidUpEnd),
            (6, EntryKind::Incident),
        ],
        |kind| {
            let mut b = Block::new(1, 1, 0);
            b.entries.push(Entry {
                mono_ms: 0,
                utc_ms: 0,
                kind,
                text: String::new(),
                attachments: Vec::new(),
            });
            b
        },
        |code| vec![2, 1, 1, 0, 0, 0, 0, 1, 0, 0, code, 0, 0, 0],
    );
}

/// A define of signal 1 with every other field empty or zero.
fn bare_define(value_type: ValueType, kind: Kind) -> Define {
    Define {
        local_id: 1,
        stable_key: 0,
        path: String::new(),
        source: 0,
        value_type,
        unit: String::new(),
        kind,
        scale: None,
        heartbeat_ms: 0,
    }
}

fn with_anchor(source: AnchorSource, valid: bool, leap: Leap) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.anchors.push(TimeAnchor {
        mono_ms: 0,
        utc_ms: 0,
        source,
        quality: 0,
        valid,
        leap,
    });
    b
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
        Err(DecodeError::UnsupportedVersion(1))
    );
}

/// Samples of one signal go in one column, whatever comes between, until their type changes.
#[test]
fn samples_of_one_signal_share_a_column_until_the_type_changes() {
    let mut b = Block::new(1, 1, 0);
    for t in 0..50 {
        b.push_sample(9, None, t, Value::F64(1.0));
        b.push_sample(8, None, t, Value::Bool(true));
    }
    let shape = |b: &Block| -> Vec<_> {
        let of = |c: &Column| (c.local_id, c.value_type, c.samples.len());
        b.columns.iter().map(of).collect()
    };
    let (f64s, bools) = ((9, ValueType::F64, 50), (8, ValueType::Bool, 50));
    assert_eq!(shape(&b), [f64s, bools]);
    b.push_sample(9, None, 50, Value::I64(2));
    b.push_sample(9, None, 51, Value::I64(3));
    assert_eq!(shape(&b), [f64s, bools, (9, ValueType::I64, 2)]);
}

/// Each kind of record counts towards the limit: one of each alone is over a limit of nothing.
#[test]
fn the_record_limit_counts_every_kind_of_record() {
    let empty = Block::new(1, 1, 0);
    assert_eq!(empty.record_count(), 0);
    assert_eq!(
        Block::decode_bounded(&encoded(&empty), 0),
        Ok(empty.clone())
    );

    let mut defines = empty.clone();
    defines.defines.push(define(ValueType::F64, None));
    let mut anchors = empty.clone();
    anchors.anchors.push(TimeAnchor {
        mono_ms: 1_000,
        utc_ms: 2_000,
        source: AnchorSource::Gnss,
        quality: 3,
        valid: true,
        leap: Leap::None,
    });
    let mut gaps = empty.clone();
    gaps.gaps.push(Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: 0,
        from_mono_ms: 99,
        to_mono_ms: 0,
        lost_first_seq: 0,
        lost_records: 0,
    });
    let entries = with_entry("a note".into(), 1);
    let mut samples = empty;
    samples.push_sample(1, None, 5, Value::Bool(true));
    for block in [defines, anchors, gaps, entries, samples] {
        let bytes = encoded(&block);
        assert_eq!(block.record_count(), 1);
        assert_eq!(
            Block::decode_bounded(&bytes, 0),
            Err(DecodeError::TooManyRecords),
            "{block:?}"
        );
        assert_eq!(Block::decode_bounded(&bytes, 1), Ok(block));
    }
}

/// A column that says it holds three samples and then stops: with room for three records the
/// samples are looked for and found missing, without it they are never looked for.
#[test]
fn a_column_over_the_record_limit_is_refused_before_its_samples_are_read() {
    let mut bytes = with_columns(&[vec![1, ValueType::Bool as u8, 3, 0]]);
    assert_eq!(
        Block::decode_bounded(&bytes, 3),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        Block::decode_bounded(&bytes, 2),
        Err(DecodeError::TooManyRecords)
    );
    // Three equal times and three `false`: a first value and two runs at width 0.
    bytes.extend([0, 0, 0]);
    assert_eq!(
        Block::decode_bounded(&bytes, 3).map(|b| b.record_count()),
        Ok(3)
    );
}

/// A count of columns, or a length, over the bytes left is malformed (spec 3.1), and is refused
/// before anything is allocated for it.
#[test]
fn a_count_or_length_over_the_bytes_left_is_refused() {
    let about_four_billion = [0xff, 0xff, 0xff, 0xff, 0x0f];
    // Version, boot, table, base and four empty sections, then the count of columns.
    let columns = [&[2, 1, 1, 0, 0, 0, 0, 0][..], &about_four_billion].concat();
    // Version, boot, table, base, one define of signal 1 with no stable key, its path's length.
    let path = [&[2, 1, 1, 0, 1, 1, 0][..], &about_four_billion].concat();
    for bytes in [columns, path] {
        assert_eq!(
            Block::decode_bounded(&bytes, u32::MAX),
            Err(DecodeError::BadLength)
        );
    }
}

/// Spec 3.1: a Bool value over 1 is malformed.
#[test]
fn a_bool_other_than_zero_or_one_is_refused() {
    let bool_of = |value: u64| {
        // Signal 1, one sample, raw, at time 0; then the value, bit-packed.
        let mut c = vec![1, ValueType::Bool as u8, 1, 0, 0, 0];
        pack(&mut c, &[value]);
        Block::decode_bounded(&with_columns(&[c]), u32::MAX)
    };
    assert_eq!(
        bool_of(1).map(|b| b.columns[0].samples.clone()),
        Ok(vec![(0, Value::Bool(true))])
    );
    assert_eq!(bool_of(2), Err(DecodeError::BadTag(2)));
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
        Err(DecodeError::NonCanonical)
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
        Err(DecodeError::NonCanonical)
    );
    // Beyond the scaled range the encoder writes raw, so scaled units there are not canonical.
    let too_big = one_scaled_sample(ValueType::F64, 0, 9_000_000_000_000_001);
    assert_eq!(
        Block::decode_bounded(&too_big, u32::MAX),
        Err(DecodeError::NonCanonical)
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
        Err(DecodeError::NonCanonical)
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

#[test]
fn a_column_unlike_its_signals_previous_column_round_trips() {
    // Each column of signal 1 differs from signal 1's column before it, though not from an
    // earlier one: push_sample builds these, and they stay apart.
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-2), 0, Value::F64(1.25));
    b.push_sample(2, None, 0, Value::I64(7));
    b.push_sample(1, None, 1, Value::F64(1.5));
    b.push_sample(1, Some(-2), 2, Value::F64(2.75));
    b.push_sample(1, None, 3, Value::I64(5));
    b.push_sample(2, None, 3, Value::Bool(true));
    b.push_sample(1, None, 4, Value::Enum(5));
    b.push_sample(1, None, 5, Value::I64(6));
    assert_eq!(b.columns.len(), 8);
    assert_eq!(round_trip(&b), by_local_id(&b));
}

#[test]
fn encode_merges_a_column_into_its_signals_previous_column() {
    let merged = block_of(vec![
        column(
            1,
            Some(-2),
            vec![(0, Value::F64(1.25)), (2, Value::F64(2.75))],
        ),
        column(2, None, vec![(1, Value::I64(7))]),
        column(3, None, vec![(1, Value::Bool(true))]),
    ]);
    let by_hand = block_of(vec![
        column(1, Some(-2), vec![(0, Value::F64(1.25))]),
        column(2, None, vec![(1, Value::I64(7))]),
        column(3, None, vec![(1, Value::Bool(true))]),
        column(1, Some(-2), vec![(2, Value::F64(2.75))]),
    ]);
    assert_eq!(encoded(&by_hand), encoded(&merged));
    assert_eq!(round_trip(&by_hand), merged);
}

#[test]
fn a_column_written_raw_merges_into_its_signals_previous_raw_column() {
    // push_sample keeps signal 1's columns apart (their scales differ), but both are written
    // raw, the first for its value that is not finite.
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-2), 0, Value::F64(f64::NAN));
    b.push_sample(2, None, 0, Value::I64(7));
    b.push_sample(1, None, 1, Value::F64(1.5));
    assert_eq!(b.columns.len(), 3);
    let once = encoded(&b);
    let back = Block::decode_bounded(&once, u32::MAX).unwrap();
    assert_eq!(back.columns.len(), 2);
    assert_eq!((back.columns[0].local_id, back.columns[0].scale), (1, None));
    let want: Vec<_> = [&b.columns[0], &b.columns[2]]
        .iter()
        .flat_map(|c| c.samples.clone())
        .collect();
    assert_eq!(
        format!("{:?}", back.columns[0].samples),
        format!("{want:?}")
    );
    assert_eq!(back.columns[1], b.columns[1]);
    assert_eq!(encoded(&back), once);
}

#[test]
fn a_refusal_in_a_merged_column_comes_where_its_signals_previous_column_is_read() {
    // Signal 1's second column is written with its first, before signal 2's column, so its
    // sample of another type is the refusal the decoder reads first.
    let good = column(1, None, vec![(0, Value::I64(5))]);
    let blob_holding_an_int = Column {
        local_id: 2,
        value_type: ValueType::Blob,
        scale: None,
        samples: vec![(1, Value::I64(1))],
    };
    let int_holding_a_bool = mismatched(ValueType::I64, None, ValueType::Bool);
    assert_eq!(
        refused(&block_of(vec![
            good,
            blob_holding_an_int,
            int_holding_a_bool
        ])),
        DecodeError::BadTag(ValueType::I64 as u8)
    );
}

/// `b` with its columns stably sorted by local id: how `encode` writes them (spec 3.1, #121).
fn by_local_id(b: &Block) -> Block {
    let mut sorted = b.clone();
    sorted.columns.sort_by_key(|c| c.local_id);
    sorted
}

/// A column as `encode` writes it, alone, in a block of `block_of`.
fn column_bytes(c: &Column) -> Vec<u8> {
    let prefix = encoded(&block_of(Vec::new())).len();
    encoded(&block_of(vec![c.clone()]))[prefix..].to_vec()
}

/// A block of `block_of` holding columns written as `columns`, in that order, unchecked.
fn with_columns(columns: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = encoded(&block_of(Vec::new()));
    // The column count, the empty block's last byte, as a one-byte varint.
    assert!(columns.len() < 0x80);
    *buf.last_mut().unwrap() = columns.len() as u8;
    buf.extend(columns.concat());
    buf
}

#[test]
fn decode_refuses_a_column_whose_local_id_is_lower_than_the_previous_columns() {
    let one = column_bytes(&column(1, None, vec![(0, Value::I64(5))]));
    let two = column_bytes(&column(2, None, vec![(1, Value::Bool(true))]));
    let two_again = column_bytes(&column(2, None, vec![(2, Value::Enum(3))]));
    for ordered in [
        vec![one.clone(), two.clone()],
        vec![two.clone(), two_again.clone()],
        vec![one.clone(), two.clone(), two_again.clone()],
    ] {
        assert!(Block::decode_bounded(&with_columns(&ordered), u32::MAX).is_ok());
    }
    // The last: signal 1's second column, after signal 2's, is also written like signal 1's
    // previous column (#101), but its local id is read, and refused, first.
    for unordered in [
        vec![two.clone(), one.clone()],
        vec![two.clone(), two_again.clone(), one.clone()],
        vec![one.clone(), two.clone(), one.clone()],
    ] {
        assert_eq!(
            Block::decode_bounded(&with_columns(&unordered), u32::MAX),
            Err(DecodeError::NonCanonical)
        );
    }
}

#[test]
fn a_column_out_of_order_is_refused_before_the_rest_of_its_header_is_read() {
    // Signal 1's column holds three samples, over what is left of an allowance of three after
    // signal 2's one, and its value type byte is unknown: its local id is refused first.
    let two = column_bytes(&column(2, None, vec![(0, Value::I64(5))]));
    let mut one = column_bytes(&column(
        1,
        None,
        vec![(0, Value::I64(1)), (1, Value::I64(2)), (2, Value::I64(3))],
    ));
    assert_eq!(one[1], ValueType::I64 as u8);
    let buf = with_columns(&[two.clone(), one.clone()]);
    assert_eq!(
        Block::decode_bounded(&buf, 3),
        Err(DecodeError::NonCanonical)
    );
    one[1] = 0xff;
    assert_eq!(
        Block::decode_bounded(&with_columns(&[two, one]), u32::MAX),
        Err(DecodeError::NonCanonical)
    );
}

#[test]
fn encode_writes_columns_in_local_id_order() {
    let a = column(1, Some(-2), vec![(0, Value::F64(1.25))]);
    let b = column(2, None, vec![(1, Value::I64(7))]);
    let c = column(3, None, vec![(2, Value::Bool(true))]);
    let ordered = block_of(vec![a.clone(), b.clone(), c.clone()]);
    for columns in [
        vec![c.clone(), b.clone(), a.clone()],
        vec![b.clone(), a.clone(), c.clone()],
        vec![c.clone(), a.clone(), b.clone()],
    ] {
        let unordered = block_of(columns);
        assert_eq!(encoded(&unordered), encoded(&ordered));
        assert_eq!(round_trip(&unordered), ordered);
    }
}

#[test]
fn a_signals_columns_keep_their_written_order() {
    // Signal 2's columns come first as built, and each signal's differ in type or scale from
    // the one before: sorted by local id, each signal's columns stay in the order given.
    let mut b = Block::new(1, 1, 0);
    b.push_sample(2, None, 0, Value::Bool(true));
    b.push_sample(1, Some(-2), 0, Value::F64(1.25));
    b.push_sample(2, None, 1, Value::I64(7));
    b.push_sample(1, None, 1, Value::F64(1.5));
    b.push_sample(2, None, 2, Value::Bool(false));
    b.push_sample(1, Some(-2), 2, Value::F64(2.75));
    assert_eq!(b.columns.len(), 6);
    let back = round_trip(&b);
    assert_eq!(back, by_local_id(&b));
    let ids_and_types: Vec<_> = back
        .columns
        .iter()
        .map(|c| (c.local_id, c.value_type, c.scale))
        .collect();
    assert_eq!(
        ids_and_types,
        [
            (1, ValueType::F64, Some(-2)),
            (1, ValueType::F64, None),
            (1, ValueType::F64, Some(-2)),
            (2, ValueType::Bool, None),
            (2, ValueType::I64, None),
            (2, ValueType::Bool, None),
        ]
    );
}

#[test]
fn columns_sorted_by_local_id_then_merge_with_their_signals_previous_column() {
    // Signal 2's two raw I64 columns, with signal 1's between them, are one column once
    // sorted, written after signal 1's.
    let merged = block_of(vec![
        column(1, None, vec![(1, Value::Bool(true))]),
        column(2, None, vec![(0, Value::I64(7)), (2, Value::I64(8))]),
    ]);
    let by_hand = block_of(vec![
        column(2, None, vec![(0, Value::I64(7))]),
        column(1, None, vec![(1, Value::Bool(true))]),
        column(2, None, vec![(2, Value::I64(8))]),
    ]);
    assert_eq!(encoded(&by_hand), encoded(&merged));
    assert_eq!(round_trip(&by_hand), merged);
}

#[test]
fn a_refusal_comes_where_the_decoder_reads_its_column_in_local_id_order() {
    // Signal 2's blob holding an int is built first, but signal 1's column holding a bool is
    // written, and read, first.
    let blob_holding_an_int = Column {
        local_id: 2,
        value_type: ValueType::Blob,
        scale: None,
        samples: vec![(1, Value::I64(1))],
    };
    let int_holding_a_bool = mismatched(ValueType::I64, None, ValueType::Bool);
    assert_eq!(int_holding_a_bool.local_id, 1);
    assert_eq!(
        refused(&block_of(vec![blob_holding_an_int, int_holding_a_bool])),
        DecodeError::BadTag(ValueType::I64 as u8)
    );
}

/// `encode`'s refusal of `b`, checked to leave `out` as it was.
fn refused(b: &Block) -> DecodeError {
    let mut out = vec![7];
    let e = b.encode(&mut out).unwrap_err();
    assert_eq!(out, [7], "encode wrote before refusing");
    e
}

fn define(value_type: ValueType, scale: Option<i8>) -> Define {
    Define {
        local_id: 1,
        stable_key: 2,
        path: "a.b".into(),
        source: 3,
        value_type,
        unit: "m".into(),
        kind: Kind::Linear,
        scale,
        heartbeat_ms: 60_000,
    }
}

fn with_define(d: Define) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.defines.push(d);
    b
}

/// Where a block with a define of no scale is written with the define's scale byte.
fn define_scale_at() -> usize {
    let none = encoded(&with_define(define(ValueType::F64, None)));
    let zero = encoded(&with_define(define(ValueType::F64, Some(0))));
    let at: Vec<usize> = (0..none.len()).filter(|i| none[*i] != zero[*i]).collect();
    assert_eq!(at.len(), 1);
    assert_eq!(none[at[0]], 0x80);
    at[0]
}

#[test]
fn a_define_scale_beyond_max_scale_is_refused_by_the_encoder_and_the_decoder() {
    let at = define_scale_at();
    let none = encoded(&with_define(define(ValueType::F64, None)));
    for s in [-MAX_SCALE - 1, MAX_SCALE + 1, i8::MAX, -100] {
        assert_eq!(
            refused(&with_define(define(ValueType::F64, Some(s)))),
            DecodeError::BadTag(s as u8),
            "encode, scale {s}"
        );
        let mut buf = none.clone();
        buf[at] = s as u8;
        assert_eq!(
            Block::decode_bounded(&buf, u32::MAX),
            Err(DecodeError::BadTag(s as u8)),
            "decode, scale {s}"
        );
    }
    for s in [-MAX_SCALE, MAX_SCALE] {
        let b = with_define(define(ValueType::F64, Some(s)));
        assert_eq!(round_trip(&b), b, "scale {s}");
    }
}

#[test]
fn a_define_scale_of_minus_128_is_refused_not_written_as_no_scale() {
    // -128 is the byte that means no scale: written, it would decode as `None`.
    let none = with_define(define(ValueType::F64, None));
    assert_eq!(encoded(&none)[define_scale_at()], i8::MIN as u8);
    assert_eq!(
        refused(&with_define(define(ValueType::F64, Some(i8::MIN)))),
        DecodeError::BadTag(0x80)
    );
}

#[test]
fn a_scale_on_a_define_that_is_not_a_float_is_refused_by_the_encoder_and_the_decoder() {
    let at = define_scale_at();
    for value_type in [
        ValueType::I64,
        ValueType::Bool,
        ValueType::Enum,
        ValueType::Position,
        ValueType::Blob,
    ] {
        assert_eq!(
            refused(&with_define(define(value_type, Some(-2)))),
            DecodeError::BadTag(-2i8 as u8),
            "encode, {value_type:?}"
        );
        let unscaled = with_define(define(value_type, None));
        assert_eq!(round_trip(&unscaled), unscaled);
        let mut buf = encoded(&unscaled);
        buf[at] = -2i8 as u8;
        assert_eq!(
            Block::decode_bounded(&buf, u32::MAX),
            Err(DecodeError::BadTag(-2i8 as u8)),
            "decode, {value_type:?}"
        );
    }
    for value_type in [ValueType::F32, ValueType::F64] {
        let b = with_define(define(value_type, Some(-2)));
        assert_eq!(round_trip(&b), b);
    }
}

fn with_entry(text: String, attachments: usize) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.entries.push(Entry {
        mono_ms: 0,
        utc_ms: 0,
        kind: EntryKind::Note,
        text,
        attachments: vec![[0xab; 32]; attachments],
    });
    b
}

#[test]
fn entry_text_over_the_cap_is_refused_by_the_encoder_and_the_decoder() {
    // The cap counts bytes, not characters: 512 two-byte characters fill it.
    let at_cap = with_entry("é".repeat(MAX_ENTRY_TEXT / 2), 0);
    assert_eq!(round_trip(&at_cap), at_cap);
    for text in [
        "x".repeat(MAX_ENTRY_TEXT + 1),
        "é".repeat(MAX_ENTRY_TEXT / 2) + "x",
    ] {
        assert_eq!(refused(&with_entry(text, 0)), DecodeError::BadLength);
    }
    // The text ends the block but for its attachment count and the column count, both 0.
    let mut buf = encoded(&with_entry("x".repeat(MAX_ENTRY_TEXT), 0));
    let len_at = buf.len() - 2 - MAX_ENTRY_TEXT - 2;
    assert_eq!(buf[len_at..len_at + 2], [0x80, 0x08]);
    buf[len_at] = 0x81;
    buf.insert(len_at + 2, b'x');
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::BadLength)
    );
}

#[test]
fn attachments_over_the_cap_are_refused_by_the_encoder_and_the_decoder() {
    let at_cap = with_entry(String::new(), MAX_ATTACHMENTS);
    assert_eq!(round_trip(&at_cap), at_cap);
    assert_eq!(
        refused(&with_entry(String::new(), MAX_ATTACHMENTS + 1)),
        DecodeError::BadLength
    );
    // The attachments end the block but for the column count, 0.
    let mut buf = encoded(&at_cap);
    let n_at = buf.len() - 1 - 32 * MAX_ATTACHMENTS - 1;
    assert_eq!(buf[n_at], MAX_ATTACHMENTS as u8);
    buf[n_at] += 1;
    let end = buf.len() - 1;
    buf.splice(end..end, [0xab; 32]);
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::BadLength)
    );
}

#[test]
fn encode_gives_the_refusal_the_decoder_reads_first() {
    // Defines come before entries, and entries before columns.
    let mut b = one_blob(MAX_BLOB + 1);
    b.entries = with_entry(String::new(), MAX_ATTACHMENTS + 1).entries;
    b.defines.push(define(ValueType::I64, Some(3)));
    assert_eq!(refused(&b), DecodeError::BadTag(3));
    b.defines.clear();
    assert_eq!(refused(&b), DecodeError::BadLength);
}

const VALUE_TYPES: [ValueType; 7] = [
    ValueType::F32,
    ValueType::F64,
    ValueType::I64,
    ValueType::Bool,
    ValueType::Enum,
    ValueType::Position,
    ValueType::Blob,
];

/// A value of `value_type` that every column of that type can hold.
fn a_value(value_type: ValueType) -> Value {
    match value_type {
        ValueType::F32 => Value::F32(1.5),
        ValueType::F64 => Value::F64(1.5),
        ValueType::I64 => Value::I64(-3),
        ValueType::Bool => Value::Bool(true),
        ValueType::Enum => Value::Enum(4),
        ValueType::Position => Value::Position {
            lat_e7: 503_000_000,
            lon_e7: -12_000_000,
        },
        ValueType::Blob => Value::Blob(vec![0xab; 3]),
    }
}

/// A column of `value_type` and `scale` holding a value of its type, then one of `other`.
fn mismatched(value_type: ValueType, scale: Option<i8>, other: ValueType) -> Column {
    Column {
        local_id: 1,
        value_type,
        scale,
        samples: vec![(0, a_value(value_type)), (1, a_value(other))],
    }
}

#[test]
fn encode_refuses_a_sample_of_another_type_than_its_column() {
    for value_type in VALUE_TYPES {
        for other in VALUE_TYPES.into_iter().filter(|t| *t != value_type) {
            let b = block_of(vec![mismatched(value_type, None, other)]);
            assert_eq!(
                refused(&b),
                DecodeError::BadTag(value_type as u8),
                "{other:?} in a {value_type:?} column"
            );
        }
    }
    // A scaled float column too, an F32 in an F64 column (which `scaled` would read as if it
    // were F64) and an F64 in an F32 one included.
    for value_type in [ValueType::F32, ValueType::F64] {
        for other in VALUE_TYPES.into_iter().filter(|t| *t != value_type) {
            let b = block_of(vec![mismatched(value_type, Some(-2), other)]);
            assert_eq!(
                refused(&b),
                DecodeError::BadTag(value_type as u8),
                "{other:?} in a scaled {value_type:?} column"
            );
        }
    }
}

#[test]
fn push_sample_never_builds_a_column_holding_another_type() {
    let mut b = Block::new(1, 1, 0);
    for (t, value_type) in VALUE_TYPES.into_iter().cycle().take(21).enumerate() {
        b.push_sample(1, None, t as u64, a_value(value_type));
        b.push_sample(2, Some(-2), t as u64, a_value(value_type));
    }
    for c in &b.columns {
        assert!(
            c.samples
                .iter()
                .all(|(_, v)| v.value_type() == c.value_type)
        );
    }
    // Signal 2's columns that are not floats are written raw, so they decode unscaled. Signal
    // 1's columns are written before signal 2's.
    let samples = |b: &Block| -> Vec<(u32, u64, Value)> {
        b.columns
            .iter()
            .flat_map(|c| c.samples.iter().map(|(t, v)| (c.local_id, *t, v.clone())))
            .collect()
    };
    assert_eq!(samples(&round_trip(&b)), samples(&by_local_id(&b)));
}

#[test]
fn a_sample_of_another_type_is_refused_where_the_decoder_reads_the_samples() {
    let over_cap = |local_id| Column {
        local_id,
        value_type: ValueType::Blob,
        scale: None,
        samples: vec![(0, Value::Blob(vec![0xab; MAX_BLOB + 1]))],
    };
    let wrong = || mismatched(ValueType::Blob, None, ValueType::I64);
    // After defines and entries.
    let mut b = block_of(vec![wrong()]);
    b.entries = with_entry(String::new(), MAX_ATTACHMENTS + 1).entries;
    assert_eq!(refused(&b), DecodeError::BadLength);
    b.entries.clear();
    b.defines.push(define(ValueType::I64, Some(3)));
    assert_eq!(refused(&b), DecodeError::BadTag(3));
    // In order of local id, whatever order the columns are given in, and in sample order
    // within a column.
    let blob = ValueType::Blob as u8;
    for columns in [vec![wrong(), over_cap(2)], vec![over_cap(2), wrong()]] {
        assert_eq!(refused(&block_of(columns)), DecodeError::BadTag(blob));
    }
    for columns in [vec![over_cap(0), wrong()], vec![wrong(), over_cap(0)]] {
        assert_eq!(refused(&block_of(columns)), DecodeError::BadLength);
    }
    let mut c = wrong();
    c.samples.push((2, Value::Blob(vec![0xab; MAX_BLOB + 1])));
    assert_eq!(
        refused(&block_of(vec![c.clone()])),
        DecodeError::BadTag(blob)
    );
    // The same two samples the other way round in time, which is the order they are written in.
    (c.samples[1].0, c.samples[2].0) = (2, 1);
    assert_eq!(refused(&block_of(vec![c])), DecodeError::BadLength);
}

#[test]
fn a_sample_of_another_type_is_refused_in_columns_the_encoder_merges() {
    // Two adjacent raw I64 columns of one signal are written as one; a Bool in either is
    // still refused, and without it they still merge.
    let good = column(1, None, vec![(0, Value::I64(5)), (1, Value::I64(6))]);
    let bad = mismatched(ValueType::I64, None, ValueType::Bool);
    let i64_tag = DecodeError::BadTag(ValueType::I64 as u8);
    assert_eq!(refused(&block_of(vec![good.clone(), bad.clone()])), i64_tag);
    assert_eq!(refused(&block_of(vec![bad.clone(), good.clone()])), i64_tag);
    // A scaled F64 column holding an F32 is refused. Before, the F32 was read as F64 units,
    // so the column merged into its scaled neighbour and was written as F64.
    let scaled = column(1, Some(-2), vec![(0, Value::F64(1.25))]);
    let f32_in_it = mismatched(ValueType::F64, Some(-2), ValueType::F32);
    assert_eq!(
        refused(&block_of(vec![scaled, f32_in_it])),
        DecodeError::BadTag(ValueType::F64 as u8)
    );
    let merged = round_trip(&block_of(vec![good.clone(), good]));
    assert_eq!(merged.columns.len(), 1);
    assert_eq!(merged.columns[0].samples.len(), 4);
}

/// Where `a` and `b`, of one length, differ: one byte.
fn differs_at(a: &[u8], b: &[u8]) -> usize {
    assert_eq!(a.len(), b.len());
    let at: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
    assert_eq!(at.len(), 1);
    at[0]
}

fn define_of(local_id: u32, value_type: ValueType) -> Define {
    Define {
        local_id,
        ..define(value_type, None)
    }
}

fn with_defines(defines: Vec<Define>) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.defines = defines;
    b
}

#[test]
fn two_defines_of_one_local_id_are_refused_by_the_encoder_and_the_decoder() {
    let int = |id| define_of(id, ValueType::I64);
    let two = with_defines(vec![int(1), int(2)]);
    assert_eq!(round_trip(&two), two);
    // Defines may come in any order of local id.
    let falling = with_defines(vec![int(2), int(1)]);
    assert_eq!(round_trip(&falling), falling);
    // Identical or not, adjacent or not.
    for defines in [
        vec![int(1), int(1)],
        vec![int(1), define_of(1, ValueType::Bool)],
        vec![int(1), int(2), int(1)],
    ] {
        assert_eq!(refused(&with_defines(defines)), DecodeError::Inconsistent);
    }
    // The second define's local id, rewritten as the first's, is refused before the rest of the
    // define is read: here its stable key, not in its shortest form.
    let mut buf = encoded(&two);
    let at = differs_at(&buf, &encoded(&with_defines(vec![int(1), int(3)])));
    buf[at] = 1;
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::Inconsistent)
    );
    buf.splice(at + 1..at + 2, [0x82, 0]);
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::Inconsistent)
    );
    buf[at] = 2;
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::NonCanonical)
    );
    // And before the scale of the define it repeats is looked at by the encoder.
    let mut again = int(1);
    again.scale = Some(3);
    assert_eq!(
        refused(&with_defines(vec![int(1), again])),
        DecodeError::Inconsistent
    );
}

/// A block of boot 1 with one gap, from `from` of boot `from_boot` to `to`.
fn with_gap(lost_class: u8, from_boot: u32, from: u64, to: u64) -> Block {
    let mut b = Block::new(1, 1, 0);
    b.gaps.push(Gap {
        reason: GapReason::PowerOff,
        lost_class,
        from_boot,
        from_mono_ms: from,
        to_mono_ms: to,
        lost_first_seq: 0,
        lost_records: 0,
    });
    b
}

#[test]
fn a_gaps_lost_class_is_a_class_id_for_the_encoder_and_the_decoder() {
    let at = differs_at(
        &encoded(&with_gap(0, 1, 5, 6)),
        &encoded(&with_gap(1, 1, 5, 6)),
    );
    for class in 0..=u8::MAX {
        let b = with_gap(class, 1, 5, 6);
        let mut buf = encoded(&with_gap(0, 1, 5, 6));
        buf[at] = class;
        if class < 3 {
            assert_eq!(encoded(&b), buf);
            assert_eq!(round_trip(&b), b);
        } else {
            assert_eq!(refused(&b), DecodeError::BadTag(class));
            assert_eq!(
                Block::decode_bounded(&buf, u32::MAX),
                Err(DecodeError::BadTag(class))
            );
        }
    }
    // Read, and refused, before the gap's range.
    assert_eq!(refused(&with_gap(3, 1, 6, 5)), DecodeError::BadTag(3));
}

#[test]
fn a_gap_within_the_blocks_boot_that_ends_before_it_starts_is_refused() {
    // Another boot's clock is not comparable: a gap from it may have either order.
    for (from_boot, from, to) in [(1, 5, 5), (1, 5, 6), (0, 6, 5), (2, u64::MAX, 0)] {
        let b = with_gap(0, from_boot, from, to);
        assert_eq!(round_trip(&b), b);
    }
    assert_eq!(refused(&with_gap(0, 1, 6, 5)), DecodeError::Inconsistent);
    assert_eq!(
        refused(&with_gap(0, 1, u64::MAX, 0)),
        DecodeError::Inconsistent
    );
    let mut buf = encoded(&with_gap(0, 1, 6, 7));
    let at = differs_at(&buf, &encoded(&with_gap(0, 1, 6, 8)));
    buf[at] = 5;
    assert_eq!(
        Block::decode_bounded(&buf, u32::MAX),
        Err(DecodeError::Inconsistent)
    );
    // Refused once its end is read, before the fields after it: here one cut off.
    assert_eq!(
        Block::decode_bounded(&buf[..=at], u32::MAX),
        Err(DecodeError::Inconsistent)
    );
}

#[test]
fn a_column_of_another_type_than_its_define_is_refused_by_the_encoder_and_the_decoder() {
    for defined in VALUE_TYPES {
        for value_type in VALUE_TYPES {
            let mut b = block_of(vec![column(1, None, vec![(0, a_value(value_type))])]);
            let written = encoded(&b);
            b.defines.push(define_of(1, defined));
            // The same column, written after the define: a block's sections are only counts and
            // records, so the define goes in the empty define section.
            let empty = encoded(&block_of(Vec::new()));
            let define = &encoded(&with_defines(b.defines.clone()))[4..];
            let define = &define[..define.len() - 4];
            assert_eq!(empty[4..], [0; 5]);
            let buf = [&written[..4], define, &written[5..]].concat();
            if defined == value_type {
                assert_eq!(encoded(&b), buf);
                assert_eq!(round_trip(&b), b);
            } else {
                assert_eq!(refused(&b), DecodeError::Inconsistent);
                assert_eq!(
                    Block::decode_bounded(&buf, u32::MAX),
                    Err(DecodeError::Inconsistent),
                    "{value_type:?} against {defined:?}"
                );
            }
        }
    }
}

#[test]
fn a_column_is_held_to_its_own_signals_define_in_the_same_block() {
    // Signal 2 has no define here, so it may have been defined in an earlier block.
    let mut b = block_of(vec![
        column(1, None, vec![(0, Value::I64(1))]),
        column(2, None, vec![(0, Value::Bool(true))]),
        column(3, None, vec![(0, Value::Enum(1))]),
    ]);
    b.defines = vec![define_of(3, ValueType::Enum), define_of(1, ValueType::I64)];
    assert_eq!(round_trip(&b), b);
    // A scale is not compared (#48): raw against a scaled define, or at another scale.
    let mut b = block_of(vec![
        column(1, None, vec![(0, Value::F64(1.5))]),
        column(1, Some(-3), vec![(1, Value::F64(1.5))]),
    ]);
    b.defines = vec![define(ValueType::F64, Some(-2))];
    assert_eq!(round_trip(&b), b);
    // Each of a signal's columns is held to it, one with no samples too, and before its record
    // count is.
    let empty = Column {
        local_id: 1,
        value_type: ValueType::I64,
        scale: None,
        samples: vec![],
    };
    b.columns.push(empty);
    assert_eq!(refused(&b), DecodeError::Inconsistent);
}

/// A block at `base` of one raw Bool column whose samples, all false, are at `times`.
fn bools_at(base: u64, times: &[u64]) -> Vec<u8> {
    let mut buf = vec![2, 1, 1];
    put_u64(&mut buf, base);
    buf.extend_from_slice(&[0, 0, 0, 0, 1, 1, ValueType::Bool as u8]);
    put_u64(&mut buf, times.len() as u64);
    buf.push(0);
    let offsets: Vec<i64> = times.iter().map(|t| t.wrapping_sub(base) as i64).collect();
    if let Some(first) = offsets.first() {
        put_u64(&mut buf, zigzag(*first));
        let deltas: Vec<u64> = offsets
            .windows(2)
            .map(|w| zigzag(w[1].wrapping_sub(w[0])))
            .collect();
        pack(&mut buf, &deltas);
    }
    pack(&mut buf, &vec![0; times.len()]);
    buf
}

#[test]
fn the_decoder_refuses_a_column_out_of_time_order() {
    let decode = |buf: &[u8]| Block::decode_bounded(buf, u32::MAX).map(|_| ());
    // Absolute times are compared, as u64: `MAX` is after 0, whatever their offsets from the
    // base, which wrap.
    for (base, times) in [
        (0, vec![0, 0, 1, 5, 5]),
        (1_000, vec![0, 999, 1_000, u64::MAX]),
        (u64::MAX, vec![0, u64::MAX]),
        (1 << 63, vec![0, 1 << 63, u64::MAX]),
    ] {
        assert_eq!(decode(&bools_at(base, &times)), Ok(()), "{times:?}");
        let falling: Vec<u64> = times.iter().rev().copied().collect();
        assert_eq!(
            decode(&bools_at(base, &falling)),
            Err(DecodeError::NonCanonical),
            "{falling:?}"
        );
    }
    // Refused once the times are read, before the values: here none are there.
    let mut cut = bools_at(0, &[1, 0]);
    cut.pop();
    assert_eq!(decode(&cut), Err(DecodeError::NonCanonical));
}

#[test]
fn encode_writes_a_columns_samples_in_time_order() {
    let int = |t, v| (t, Value::I64(v));
    // Samples at one time keep the order given.
    let given = block_of(vec![column(
        1,
        None,
        vec![int(5, 1), int(3, 2), int(5, 3), int(3, 4), int(4, 5)],
    )]);
    let sorted = block_of(vec![column(
        1,
        None,
        vec![int(3, 2), int(3, 4), int(4, 5), int(5, 1), int(5, 3)],
    )]);
    assert_eq!(encoded(&given), encoded(&sorted));
    assert_eq!(round_trip(&given), sorted);
    // Scaled units move with their times.
    let given = block_of(vec![column(
        1,
        Some(-2),
        vec![(2, Value::F64(1.25)), (1, Value::F64(2.5))],
    )]);
    let sorted = block_of(vec![column(
        1,
        Some(-2),
        vec![(1, Value::F64(2.5)), (2, Value::F64(1.25))],
    )]);
    assert_eq!(round_trip(&given), sorted);
}

#[test]
fn encode_sorts_samples_after_merging_columns_and_never_across_columns() {
    let int = |t, v| (t, Value::I64(v));
    // Written alike, so one column: its samples are sorted together.
    let given = block_of(vec![
        column(1, None, vec![int(4, 1), int(9, 2)]),
        column(1, None, vec![int(4, 3), int(2, 4)]),
    ]);
    let merged = block_of(vec![column(
        1,
        None,
        vec![int(2, 4), int(4, 1), int(4, 3), int(9, 2)],
    )]);
    assert_eq!(round_trip(&given), merged);
    // A signal's columns that stay apart are each in order, not one after the other.
    let apart = block_of(vec![
        column(1, None, vec![int(9, 1)]),
        column(1, None, vec![(0, Value::Bool(true))]),
        column(1, None, vec![int(4, 2)]),
    ]);
    assert_eq!(round_trip(&apart), apart);
}

#[test]
fn a_refused_sample_is_the_first_in_time_order() {
    // As given, the blob over its cap comes first; as written, the int.
    let over_cap = Value::Blob(vec![0xab; MAX_BLOB + 1]);
    let blobs = |samples| Column {
        local_id: 1,
        value_type: ValueType::Blob,
        scale: None,
        samples,
    };
    let int_first = blobs(vec![(7, over_cap.clone()), (3, Value::I64(1))]);
    assert_eq!(
        refused(&block_of(vec![int_first])),
        DecodeError::BadTag(ValueType::Blob as u8)
    );
    let blob_first = blobs(vec![(7, Value::I64(1)), (3, over_cap)]);
    assert_eq!(refused(&block_of(vec![blob_first])), DecodeError::BadLength);
}

/// How many signals a generated block's columns belong to.
const SIGNALS: u32 = 3;

fn value_type() -> impl Strategy<Value = ValueType> {
    prop::sample::select(vec![
        ValueType::F32,
        ValueType::F64,
        ValueType::I64,
        ValueType::Bool,
        ValueType::Enum,
        ValueType::Position,
        ValueType::Blob,
    ])
}

/// No scale, a scale in or just beyond range, or any `i8`.
fn scale() -> impl Strategy<Value = Option<i8>> {
    prop_oneof![
        Just(None),
        (-MAX_SCALE - 2..=MAX_SCALE + 2).prop_map(Some),
        any::<i8>().prop_map(Some),
    ]
}

fn value(value_type: ValueType) -> BoxedStrategy<Value> {
    match value_type {
        ValueType::F32 => prop_oneof![any::<f32>(), -1.0e3f32..1.0e3]
            .prop_map(Value::F32)
            .boxed(),
        ValueType::F64 => prop_oneof![any::<f64>(), -1.0e6f64..1.0e6]
            .prop_map(Value::F64)
            .boxed(),
        ValueType::I64 => any::<i64>().prop_map(Value::I64).boxed(),
        ValueType::Bool => any::<bool>().prop_map(Value::Bool).boxed(),
        ValueType::Enum => any::<u32>().prop_map(Value::Enum).boxed(),
        ValueType::Position => (any::<i32>(), any::<i32>())
            .prop_map(|(lat_e7, lon_e7)| Value::Position { lat_e7, lon_e7 })
            .boxed(),
        // Mostly short, sometimes at the cap or one over it.
        ValueType::Blob => prop_oneof![
            8 => prop::collection::vec(any::<u8>(), 0..4),
            1 => (MAX_BLOB..=MAX_BLOB + 1).prop_map(|n| vec![0xab; n]),
        ]
        .prop_map(Value::Blob)
        .boxed(),
    }
}

/// Mostly a value of `value_type`, sometimes one of any type (spec 3.1: a column holds one).
fn sample_value(column_type: ValueType) -> BoxedStrategy<Value> {
    prop_oneof![
        12 => value(column_type),
        1 => value_type().prop_flat_map(value),
    ]
    .boxed()
}

/// Any time, or one of a few, so that samples share times.
fn time() -> impl Strategy<Value = u64> {
    prop_oneof![any::<u64>(), 0..4u64]
}

/// A column of one of `SIGNALS` signals.
fn any_column() -> impl Strategy<Value = Column> {
    (0..SIGNALS, value_type()).prop_flat_map(|(id, value_type)| column_of(id, value_type))
}

/// A column of signal `local_id`, its samples in any time order.
fn column_of(local_id: u32, value_type: ValueType) -> impl Strategy<Value = Column> {
    (
        scale(),
        prop::collection::vec((time(), sample_value(value_type)), 0..5),
    )
        .prop_map(move |(scale, samples)| Column {
            local_id,
            value_type,
            scale,
            samples,
        })
}

/// Each signal's value type, and one more no column has.
type Types = [ValueType; SIGNALS as usize + 1];

/// A signal of `types` and, mostly, its value type there; sometimes any (spec 3.1: a column's
/// value type is its define's, if the block has it).
fn signal(types: Types, signals: u32) -> impl Strategy<Value = (u32, ValueType)> {
    (
        0..signals,
        prop_oneof![7 => Just(None), 1 => value_type().prop_map(Some)],
    )
        .prop_map(move |(id, other)| (id, other.unwrap_or(types[id as usize])))
}

/// A column `encode` writes, alone or with others: one whose samples are all of its type and
/// within their caps.
fn encodable_column() -> impl Strategy<Value = Column> {
    any_column().prop_filter("encode refuses it", |c| {
        block_of(vec![c.clone()]).encode(&mut Vec::new()).is_ok()
    })
}

/// A define of one of `types`' signals, so that a block's repeat one and have columns.
/// Mostly with a scale it may have, so that most are written.
fn any_define(types: Types) -> impl Strategy<Value = Define> {
    (
        (
            signal(types, SIGNALS + 1),
            any::<u64>(),
            "\\PC{0,6}",
            any::<u64>(),
        ),
        (
            "\\PC{0,3}",
            prop::sample::select(vec![
                Kind::Linear,
                Kind::WrappingAngle,
                Kind::SignedAngle,
                Kind::Enum,
                Kind::Bitfield,
                Kind::Counter,
            ]),
        ),
        (scale(), prop::bool::weighted(0.8), any::<u32>()),
    )
        .prop_map(
            |(
                ((local_id, value_type), stable_key, path, source),
                (unit, kind),
                (scale, may_have, heartbeat_ms),
            )| {
                let float = matches!(value_type, ValueType::F32 | ValueType::F64);
                let scale =
                    scale.filter(|s| !may_have || float && (-MAX_SCALE..=MAX_SCALE).contains(s));
                Define {
                    local_id,
                    stable_key,
                    path,
                    source,
                    value_type,
                    unit,
                    kind,
                    scale,
                    heartbeat_ms,
                }
            },
        )
}

fn anchor() -> impl Strategy<Value = TimeAnchor> {
    (
        any::<u64>(),
        any::<u64>(),
        prop::sample::select(vec![
            AnchorSource::Gnss,
            AnchorSource::N2k,
            AnchorSource::Nmea0183,
            AnchorSource::Ntp,
            AnchorSource::Server,
            AnchorSource::Rtc,
        ]),
        any::<u8>(),
        any::<bool>(),
        prop::sample::select(vec![Leap::None, Leap::Insert, Leap::Delete]),
    )
        .prop_map(
            |(mono_ms, utc_ms, source, quality, valid, leap)| TimeAnchor {
                mono_ms,
                utc_ms,
                source,
                quality,
                valid,
                leap,
            },
        )
}

/// A gap in a block of boot `boot_id`, from that boot or another; mostly a class id 0 to 2.
fn gap(boot_id: u32) -> impl Strategy<Value = Gap> {
    (
        prop::sample::select(vec![
            GapReason::PowerOff,
            GapReason::BufferEvicted,
            GapReason::SourceSilent,
            GapReason::OverQuotaDrop,
            GapReason::UpdateReboot,
            GapReason::Corrupt,
            GapReason::Quarantined,
            GapReason::HardwareSwap,
        ]),
        prop_oneof![6 => 0..3u8, 1 => any::<u8>()],
        prop_oneof![Just(boot_id), any::<u32>()],
        (time(), time()),
        any::<[u64; 2]>(),
    )
        .prop_map(
            |(reason, lost_class, from_boot, (from_mono_ms, to_mono_ms), [c, d])| Gap {
                reason,
                lost_class,
                from_boot,
                from_mono_ms,
                to_mono_ms,
                lost_first_seq: c,
                lost_records: d,
            },
        )
}

fn entry() -> impl Strategy<Value = Entry> {
    (
        any::<u64>(),
        any::<u64>(),
        prop::sample::select(vec![
            EntryKind::Note,
            EntryKind::Service,
            EntryKind::Crew,
            EntryKind::LaidUpStart,
            EntryKind::LaidUpEnd,
            EntryKind::Incident,
        ]),
        prop_oneof![
            "\\PC{0,8}",
            (MAX_ENTRY_TEXT - 1..=MAX_ENTRY_TEXT + 1).prop_map(|n| "x".repeat(n)),
        ],
        prop::collection::vec(any::<[u8; 32]>(), 0..=MAX_ATTACHMENTS + 1),
    )
        .prop_map(|(mono_ms, utc_ms, kind, text, attachments)| Entry {
            mono_ms,
            utc_ms,
            kind,
            text,
            attachments,
        })
}

fn any_block() -> impl Strategy<Value = Block> {
    let types = [value_type(), value_type(), value_type(), value_type()];
    (any::<u32>(), types)
        .prop_flat_map(|(boot_id, types)| {
            let columns =
                signal(types, SIGNALS).prop_flat_map(|(id, value_type)| column_of(id, value_type));
            (
                (Just(boot_id), any::<u32>(), time()),
                prop::collection::vec(any_define(types), 0..3),
                prop::collection::vec(anchor(), 0..3),
                prop::collection::vec(gap(boot_id), 0..2),
                prop::collection::vec(entry(), 0..3),
                prop::collection::vec(columns, 0..6),
            )
        })
        .prop_map(
            |((boot_id, table_version, base_mono_ms), defines, anchors, gaps, entries, columns)| {
                Block {
                    boot_id,
                    table_version,
                    base_mono_ms,
                    defines,
                    anchors,
                    gaps,
                    entries,
                    columns,
                }
            },
        )
}

/// What `v` reads as once written at `scale`, if it fits: spec 3.1's scaling, worked out here
/// with `std`'s rounding and parsed powers of ten, not with the codec.
fn rescaled(v: &Value, scale: i8) -> Option<Value> {
    let p: f64 = format!("1e{}", scale.unsigned_abs()).parse().unwrap();
    let units = |x: f64| {
        let q = if scale <= 0 { x * p } else { x / p };
        // `+ 0.0`: units are integers, which have no -0.
        (q.is_finite() && q.abs() <= 9.0e15).then(|| q.round() + 0.0)
    };
    let stands_for = |u: f64| if scale <= 0 { u / p } else { u * p };
    match v {
        Value::F64(x) => {
            let u = units(*x)?;
            let y = stands_for(u);
            (units(y) == Some(u)).then_some(Value::F64(y))
        }
        Value::F32(x) => {
            let u = units(f64::from(*x))?;
            let y = stands_for(u) as f32;
            (units(f64::from(y)) == Some(u)).then_some(Value::F32(y))
        }
        _ => None,
    }
}

/// The scale `c` is written with: spec 3.1 writes a column scaled only if every value fits,
/// else raw. A sample of another type than its column, which `encode` refuses, does not.
fn written_scale(c: &Column) -> Option<i8> {
    c.scale.filter(|s| {
        (-MAX_SCALE..=MAX_SCALE).contains(s)
            && matches!(c.value_type, ValueType::F32 | ValueType::F64)
            && c.samples
                .iter()
                .all(|(_, v)| v.value_type() == c.value_type && rescaled(v, *s).is_some())
    })
}

/// `b`'s columns as the decoder reads them (spec 3.1): in order of local id, each signal's
/// columns in the order given (#121), and a column written like its signal's previous column
/// (the same local id, value type and written scale) written as part of it.
fn layout(b: &Block) -> Vec<Vec<&Column>> {
    let mut columns: Vec<&Column> = b.columns.iter().collect();
    columns.sort_by_key(|c| c.local_id);
    let mut runs: Vec<(ValueType, Option<i8>, Vec<&Column>)> = Vec::new();
    for c in columns {
        let written = (c.value_type, written_scale(c));
        match runs
            .iter_mut()
            .rev()
            .find(|r| r.2[0].local_id == c.local_id)
        {
            Some(r) if (r.0, r.1) == written => r.2.push(c),
            _ => runs.push((written.0, written.1, vec![c])),
        }
    }
    runs.into_iter().map(|r| r.2).collect()
}

/// The samples of the column that `run`, one of `layout`'s, is written as: all of its columns',
/// one time after the other, those of one time in the order given (#132). Each comes with the
/// column it was given in.
fn in_time_order<'a>(run: &[&'a Column]) -> Vec<(&'a Column, &'a (u64, Value))> {
    let mut at: BTreeMap<u64, Vec<_>> = BTreeMap::new();
    for c in run {
        for s in &c.samples {
            at.entry(s.0).or_default().push((*c, s));
        }
    }
    at.into_values().flatten().collect()
}

/// The error the decoder gives first for `b`, if `b` holds a value spec 3.1 refuses (two defines
/// of one local id, a define's scale beyond `MAX_SCALE` or on a signal that is not a float, a
/// gap's class id over 2 or its range, entry text or attachments over their caps, a column whose
/// value type is not its define's, a blob over its cap) or more records than a `u32` counts.
/// Worked out from the spec and the decoder's reading order (defines, anchors, gaps, entries,
/// columns as `layout` gives them, and a column's samples as `in_time_order` gives them), not
/// from the encoder's code. A sample whose
/// value is not its column's type cannot be written: it is refused as `BadTag` of the column's
/// value type, where the decoder would read it (owner's decision on #107).
fn first_refusal(b: &Block) -> Option<DecodeError> {
    let mut left = u64::from(u32::MAX);
    let mut take = |n: usize| {
        let n = n as u64;
        if n > left {
            return Err(DecodeError::TooManyRecords);
        }
        left -= n;
        Ok(())
    };
    let float = |t: ValueType| matches!(t, ValueType::F32 | ValueType::F64);
    let mut check = || -> Result<(), DecodeError> {
        take(b.defines.len())?;
        for (i, d) in b.defines.iter().enumerate() {
            if b.defines[..i].iter().any(|e| e.local_id == d.local_id) {
                return Err(DecodeError::Inconsistent);
            }
            if let Some(s) = d.scale
                && (!(-MAX_SCALE..=MAX_SCALE).contains(&s) || !float(d.value_type))
            {
                return Err(DecodeError::BadTag(s as u8));
            }
        }
        take(b.anchors.len())?;
        take(b.gaps.len())?;
        for g in &b.gaps {
            if g.lost_class > 2 {
                return Err(DecodeError::BadTag(g.lost_class));
            }
            if g.from_boot == b.boot_id && g.from_mono_ms > g.to_mono_ms {
                return Err(DecodeError::Inconsistent);
            }
        }
        take(b.entries.len())?;
        if b.entries
            .iter()
            .any(|e| e.text.len() > MAX_ENTRY_TEXT || e.attachments.len() > MAX_ATTACHMENTS)
        {
            return Err(DecodeError::BadLength);
        }
        for run in layout(b) {
            let signal = |d: &&Define| d.local_id == run[0].local_id;
            if let Some(d) = b.defines.iter().find(signal)
                && d.value_type != run[0].value_type
            {
                return Err(DecodeError::Inconsistent);
            }
            take(run.iter().map(|c| c.samples.len()).sum())?;
            for (c, (_, v)) in in_time_order(&run) {
                if v.value_type() != c.value_type {
                    return Err(DecodeError::BadTag(c.value_type as u8));
                }
                if matches!(v, Value::Blob(x) if x.len() > MAX_BLOB) {
                    return Err(DecodeError::BadLength);
                }
            }
        }
        Ok(())
    };
    check().err()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// The encoder refuses exactly the blocks the decoder would refuse, with the error the
    /// decoder gives first, writing nothing; any other block decodes, keeps its records, and
    /// re-encodes to the same bytes.
    #[test]
    fn the_encoder_refuses_exactly_what_the_decoder_refuses(b in any_block()) {
        let mut out = vec![7];
        match b.encode(&mut out) {
            Err(e) => {
                prop_assert_eq!(Some(e), first_refusal(&b));
                prop_assert_eq!(out, [7]);
            }
            Ok(()) => {
                prop_assert_eq!(first_refusal(&b), None);
                prop_assert_eq!(out[0], 7);
                let back = Block::decode_bounded(&out[1..], u32::MAX).unwrap();
                prop_assert_eq!(back.record_count(), b.record_count());
                prop_assert_eq!(&back.defines, &b.defines);
                prop_assert_eq!(&back.anchors, &b.anchors);
                prop_assert_eq!(&back.gaps, &b.gaps);
                prop_assert_eq!(&back.entries, &b.entries);
                let runs = layout(&b);
                prop_assert_eq!(back.columns.len(), runs.len());
                for (got, run) in back.columns.iter().zip(&runs) {
                    prop_assert_eq!((got.local_id, got.value_type), (run[0].local_id, run[0].value_type));
                    let scale = written_scale(run[0]);
                    prop_assert_eq!(got.scale, scale);
                    // Every sample, in time order: exact in a raw column, else rescaled.
                    // Compared as text, where a NaN equals itself.
                    let want: Vec<_> = in_time_order(run).into_iter().map(|(_, (t, v))| match scale {
                        Some(s) => (*t, rescaled(v, s).unwrap()),
                        None => (*t, v.clone()),
                    }).collect();
                    prop_assert_eq!(format!("{:?}", got.samples), format!("{want:?}"));
                }
                let mut again = Vec::new();
                back.encode(&mut again).unwrap();
                prop_assert_eq!(&again[..], &out[1..]);
            }
        }
    }

    /// The decoder takes a column whose times do not fall, and re-encodes it to the same bytes,
    /// and refuses any other (spec 3.1, #132), whatever the base the offsets wrap about.
    #[test]
    fn the_decoder_takes_a_column_only_in_time_order(
        base in time(),
        mut times in prop::collection::vec(time(), 0..5),
        sorted in any::<bool>(),
    ) {
        if sorted {
            times.sort();
        }
        let buf = bools_at(base, &times);
        match Block::decode_bounded(&buf, u32::MAX) {
            Ok(b) => {
                prop_assert!(times.windows(2).all(|w| w[0] <= w[1]));
                prop_assert_eq!(encoded(&b), buf);
            }
            Err(e) => {
                prop_assert!(times.windows(2).any(|w| w[0] > w[1]));
                prop_assert_eq!(e, DecodeError::NonCanonical);
            }
        }
    }

    /// Spec 3.1 (#121): signals' columns are written in order of local id, so moving one
    /// signal's columns before or after another's, each signal's kept in order, changes
    /// nothing `encode` gives, refusal or bytes.
    #[test]
    fn the_order_columns_of_different_signals_are_given_in_changes_nothing(
        b in any_block(),
        keys in prop::collection::vec(any::<u8>(), SIGNALS as usize),
    ) {
        let mut moved = b.clone();
        moved.columns.sort_by_key(|c| keys[c.local_id as usize]);
        let write = |b: &Block| {
            let mut out = Vec::new();
            b.encode(&mut out).map(|()| out)
        };
        prop_assert_eq!(write(&moved), write(&b));
    }

    /// The decoder takes two signals' columns in order of local id and refuses them the
    /// other way round, at the second column's local id (#121).
    #[test]
    fn the_decoder_refuses_columns_out_of_local_id_order(
        lo in encodable_column(),
        mut hi in encodable_column(),
        above in 1..SIGNALS,
    ) {
        // Whether a column encodes does not depend on its local id.
        hi.local_id = lo.local_id + above;
        let (lo, hi) = (column_bytes(&lo), column_bytes(&hi));
        let ordered = Block::decode_bounded(&with_columns(&[lo.clone(), hi.clone()]), u32::MAX);
        prop_assert_eq!(ordered.map(|b| b.columns.len()), Ok(2));
        prop_assert_eq!(
            Block::decode_bounded(&with_columns(&[hi, lo]), u32::MAX),
            Err(DecodeError::NonCanonical)
        );
    }

    /// A block's columns, as written, given back in any order: the decoder refuses them, or
    /// takes them and they re-encode to exactly those bytes (spec 3.1: one encoding, #121).
    /// Covers columns of several signals, a signal's own columns moved about, and merging.
    #[test]
    fn columns_written_in_any_order_decode_only_in_their_one_encoding(
        columns in prop::collection::vec(encodable_column(), 0..6),
        keys in prop::collection::vec(any::<u8>(), 6),
    ) {
        let b = block_of(columns);
        let mut out = Vec::new();
        b.encode(&mut out).unwrap();
        // Each column as decoded is one run, so written alone it gives that run's bytes.
        let written = Block::decode_bounded(&out, u32::MAX).unwrap().columns;
        let mut slices: Vec<(u8, Vec<u8>)> =
            written.iter().zip(&keys).map(|(c, k)| (*k, column_bytes(c))).collect();
        prop_assert_eq!(
            with_columns(&slices.iter().map(|s| s.1.clone()).collect::<Vec<_>>()),
            out
        );
        slices.sort_by_key(|s| s.0);
        let shuffled = with_columns(&slices.into_iter().map(|s| s.1).collect::<Vec<_>>());
        if let Ok(back) = Block::decode_bounded(&shuffled, u32::MAX) {
            let mut again = Vec::new();
            back.encode(&mut again).unwrap();
            prop_assert_eq!(again, shuffled);
        }
    }
}
