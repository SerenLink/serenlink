use sl_proto::v2::cbor::{self, bytes, decode, map, text, uint};
use sl_proto::v2::refusal::Refusal;

#[test]
fn a_map_round_trips() {
    let b = cbor::encode(&map(vec![
        (2, text("x")),
        (1, uint(7)),
        (3, bytes(&[1, 2])),
    ]));
    let m = decode(&b, 100, &[1, 2, 3]).unwrap();
    assert_eq!(m.u64(1), Ok(7));
    assert_eq!(m.text(2), Ok("x"));
    assert_eq!(m.bytes(3), Ok(&[1u8, 2][..]));
}

#[test]
fn keys_are_written_in_ascending_order() {
    let b = cbor::encode(&map(vec![(2, uint(0)), (1, uint(0))]));
    assert_eq!(b, [0xa2, 0x01, 0x00, 0x02, 0x00]);
}

#[test]
fn a_non_shortest_integer_is_refused() {
    // {1: 5} with 5 written as 0x18 0x05.
    assert_eq!(
        decode(&[0xa1, 0x01, 0x18, 0x05], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn keys_out_of_order_are_refused() {
    assert_eq!(
        decode(&[0xa2, 0x02, 0x00, 0x01, 0x00], 100, &[1, 2]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn an_indefinite_length_map_is_refused() {
    assert_eq!(
        decode(&[0xbf, 0x01, 0x00, 0xff], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let mut b = cbor::encode(&map(vec![(1, uint(0))]));
    b.push(0x00);
    assert!(decode(&b, 100, &[1]).is_err());
}

#[test]
fn an_unknown_key_below_1000_is_refused() {
    let b = cbor::encode(&map(vec![(1, uint(0)), (5, uint(0))]));
    assert_eq!(decode(&b, 100, &[1]).err(), Some(Refusal::UnknownCritical));
}

#[test]
fn an_unknown_key_from_1000_is_ignored() {
    let b = cbor::encode(&map(vec![(1, uint(0)), (1000, uint(9))]));
    let m = decode(&b, 100, &[1]).unwrap();
    assert!(m.get(1000).is_none());
    assert_eq!(m.u64(1), Ok(0));
}

#[test]
fn over_the_cap_is_refused() {
    let b = cbor::encode(&map(vec![(1, bytes(&[0; 64]))]));
    assert_eq!(decode(&b, 10, &[1]).err(), Some(Refusal::TooLarge));
}

#[test]
fn a_missing_or_mistyped_field_is_malformed() {
    let b = cbor::encode(&map(vec![(1, text("x"))]));
    let m = decode(&b, 100, &[1, 2]).unwrap();
    assert_eq!(m.u64(1), Err(Refusal::Malformed));
    assert_eq!(m.u64(2), Err(Refusal::Malformed));
}

#[test]
fn a_nested_map_out_of_order_is_refused() {
    // {1: {2: 0, 1: 0}}
    assert_eq!(
        decode(&[0xa1, 0x01, 0xa2, 0x02, 0x00, 0x01, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn a_nested_duplicate_key_is_refused() {
    // {1: [{1: 0, 1: 0}]}
    assert_eq!(
        decode(&[0xa1, 0x01, 0x81, 0xa2, 0x01, 0x00, 0x01, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn nested_keys_follow_bytewise_order() {
    // {1: {-1: 0, 10: 0}}: 10 (0x0a) sorts before -1 (0x20), so this order is wrong.
    assert_eq!(
        decode(&[0xa1, 0x01, 0xa2, 0x20, 0x00, 0x0a, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
    // {1: {10: 0, -1: 0}} is the deterministic order.
    assert!(decode(&[0xa1, 0x01, 0xa2, 0x0a, 0x00, 0x20, 0x00], 100, &[1]).is_ok());
}

#[test]
fn a_map_under_an_ignored_key_is_still_checked() {
    // {1000: {2: 0, 1: 0}}
    assert_eq!(
        decode(
            &[0xa1, 0x19, 0x03, 0xe8, 0xa2, 0x02, 0x00, 0x01, 0x00],
            100,
            &[]
        )
        .err(),
        Some(Refusal::NonCanonical)
    );
}

/// `{1000: x}` with `x` built from `depth - 1` nested containers of the given header byte
/// (one-element array `0x81`, one-entry map `{0: …}` `0xa1 0x00`, or tag 6 `0xc6`) around 0:
/// `depth` levels of nesting in all, the outer map included.
fn nested(depth: usize, open: &[u8]) -> Vec<u8> {
    let mut b = vec![0xa1, 0x19, 0x03, 0xe8];
    for _ in 1..depth {
        b.extend_from_slice(open);
    }
    b.push(0x00);
    b
}

#[test]
fn nesting_up_to_the_limit_is_accepted() {
    for open in [&[0x81][..], &[0xa1, 0x00], &[0xc6]] {
        assert!(
            decode(&nested(cbor::MAX_DEPTH, open), 1000, &[]).is_ok(),
            "{open:02x?}"
        );
    }
}

#[test]
fn nesting_beyond_the_limit_is_malformed() {
    for open in [&[0x81][..], &[0xa1, 0x00], &[0xc6]] {
        assert_eq!(
            decode(&nested(cbor::MAX_DEPTH + 1, open), 1000, &[]).err(),
            Some(Refusal::Malformed),
            "{open:02x?}"
        );
    }
}

#[test]
fn hostile_nesting_is_refused_without_recursing_through_it() {
    // 100,000 levels: far past any stack, refused at the limit.
    let b = nested(100_000, &[0x81]);
    assert_eq!(decode(&b, b.len(), &[]).err(), Some(Refusal::Malformed));
}
