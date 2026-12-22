use sl_proto::error::DecodeError;
use sl_proto::v2::bitpack::{pack, unpack, unzigzag, zigzag};

fn round_trip(values: &[u64]) -> Vec<u8> {
    let mut buf = Vec::new();
    pack(&mut buf, values);
    let mut pos = 0;
    assert_eq!(unpack(&buf, &mut pos, values.len()).unwrap(), values);
    assert_eq!(pos, buf.len());
    buf
}

#[test]
fn values_round_trip_at_every_width() {
    for width in 0..=64u32 {
        let max = if width == 0 {
            0
        } else {
            u64::MAX >> (64 - width)
        };
        round_trip(&[0, max, max / 2, 1.min(max), max]);
    }
}

#[test]
fn all_zeros_take_one_byte() {
    assert_eq!(round_trip(&[0; 100]), [0]);
}

#[test]
fn small_values_pack_tightly() {
    // 8 values below 4: width 2, so 2 bytes after the width byte.
    assert_eq!(round_trip(&[3, 0, 1, 2, 3, 3, 0, 1]).len(), 3);
}

#[test]
fn zigzag_round_trips_signed_values() {
    for v in [0i64, -1, 1, -1000, 1000, i64::MIN, i64::MAX] {
        assert_eq!(unzigzag(zigzag(v)), v);
    }
    assert_eq!(zigzag(-1), 1);
    assert_eq!(zigzag(1), 2);
}

#[test]
fn truncated_input_is_refused() {
    let mut buf = Vec::new();
    pack(&mut buf, &[1000, 2000, 3000]);
    buf.pop();
    assert_eq!(unpack(&buf, &mut 0, 3), Err(DecodeError::Truncated));
}

#[test]
fn a_width_over_64_is_refused() {
    assert_eq!(unpack(&[65, 0], &mut 0, 1), Err(DecodeError::BadTag(65)));
}

#[test]
fn nonzero_padding_is_refused() {
    // width 1, one value 1, padding bits set.
    assert_eq!(
        unpack(&[1, 0b1111_1111], &mut 0, 1),
        Err(DecodeError::NonCanonical)
    );
}

#[test]
fn a_wider_width_than_needed_is_refused() {
    // [1] packs at width 1, [0] at width 0: any wider width is another encoding.
    assert_eq!(
        unpack(&[8, 0x01], &mut 0, 1),
        Err(DecodeError::NonCanonical)
    );
    assert_eq!(
        unpack(&[64, 0, 0, 0, 0, 0, 0, 0, 0], &mut 0, 1),
        Err(DecodeError::NonCanonical)
    );
}

#[test]
fn an_empty_run_is_width_zero_only() {
    assert_eq!(round_trip(&[]), [0]);
    assert_eq!(unpack(&[1], &mut 0, 0), Err(DecodeError::NonCanonical));
}
