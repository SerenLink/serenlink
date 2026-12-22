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

/// Like [`nested`], with `leaf` in place of 0 at the bottom: `depth` levels in all when the leaf
/// is not itself a level.
fn nested_over(depth: usize, open: &[u8], leaf: &[u8]) -> Vec<u8> {
    let mut b = nested(depth, open);
    b.pop();
    b.extend_from_slice(leaf);
    b
}

/// Tag 2 or 3 over a byte string of `size` bytes whose first byte is `first`.
fn bignum(tag: u8, size: usize, first: u8) -> Vec<u8> {
    let mut b = vec![0xc0 | tag];
    if size < 24 {
        b.push(0x40 | size as u8);
    } else {
        b.extend_from_slice(&[0x58, size as u8]);
    }
    b.push(first);
    b.resize(b.len() + size - 1, 0);
    b
}

/// `{1000: x}`
fn extension(x: &[u8]) -> Vec<u8> {
    nested_over(1, &[], x)
}

#[test]
fn a_negative_bignum_of_16_bytes_is_accepted_whatever_its_magnitude() {
    // Magnitude 2^127 + 1 and 2^128: past `i128`, still valid CBOR (spec 1.2).
    for first in [0x80, 0xff] {
        let b = extension(&bignum(3, 16, first));
        assert!(decode(&b, 100, &[]).is_ok(), "{first:02x}");
    }
    // A positive one, and smaller negative ones, were always accepted.
    assert!(decode(&extension(&bignum(2, 16, 0xff)), 100, &[]).is_ok());
    assert!(decode(&extension(&bignum(3, 16, 0x7f)), 100, &[]).is_ok());
    assert!(decode(&extension(&bignum(3, 9, 0x01)), 100, &[]).is_ok());
}

#[test]
fn a_bignum_tag_over_anything_but_a_byte_string_is_malformed() {
    for content in [
        &[0x00][..],                              // 0
        &[0x60],                                  // ""
        &[0x80],                                  // []
        &[0xa0],                                  // {}
        &[0xd9, 0xd9, 0xf7, 0x41, 0x01],          // 55799(h'01')
        &[0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0], // 2(h'010000000000000000')
    ] {
        for tag in [0xc2, 0xc3] {
            let mut x = vec![tag];
            x.extend_from_slice(content);
            assert_eq!(
                decode(&extension(&x), 100, &[]).err(),
                Some(Refusal::Malformed),
                "{x:02x?}"
            );
        }
    }
}

#[test]
fn a_bignum_is_deterministic_only_without_leading_zeros() {
    for tag in [2, 3] {
        // 16 bytes or fewer were always so; over 16 too (spec 1.1, RFC 8949 §3.4.3).
        for size in [2, 16, 17, 20] {
            let b = extension(&bignum(tag, size, 0x00));
            assert_eq!(
                decode(&b, 100, &[]).err(),
                Some(Refusal::NonCanonical),
                "tag {tag}, {size} bytes"
            );
        }
        assert!(decode(&extension(&bignum(tag, 17, 0x01)), 100, &[]).is_ok());
        // Small enough for a plain integer: not deterministic as a bignum.
        assert_eq!(
            decode(&extension(&bignum(tag, 8, 0xff)), 100, &[]).err(),
            Some(Refusal::NonCanonical)
        );
    }
}

#[test]
fn a_bignum_of_up_to_16_bytes_is_an_integer_not_a_level() {
    // Spec 1.2: at the 17th position a bignum of 16 bytes or fewer passes, whatever its sign
    // and magnitude; over 16 bytes it is a level, as any other tag is.
    for open in [&[0x81][..], &[0xa1, 0x00], &[0xc6]] {
        for tag in [2, 3] {
            for (size, first) in [(9, 0x01), (16, 0x01), (16, 0x80), (16, 0xff)] {
                let b = nested_over(cbor::MAX_DEPTH, open, &bignum(tag, size, first));
                assert!(
                    decode(&b, 1000, &[]).is_ok(),
                    "{open:02x?} {tag} {size} {first}"
                );
            }
            let b = nested_over(cbor::MAX_DEPTH - 1, open, &bignum(tag, 17, 0x01));
            assert!(decode(&b, 1000, &[]).is_ok(), "{open:02x?} {tag}");
            let b = nested_over(cbor::MAX_DEPTH, open, &bignum(tag, 17, 0x01));
            assert_eq!(decode(&b, 1000, &[]).err(), Some(Refusal::Malformed));
        }
    }
}

#[test]
fn map_keys_and_empty_containers_count() {
    // {1000: {[[…[0]…]]: 0}}: 2 + arrays levels.
    let keyed = |arrays: usize| {
        let mut b = extension(&[0xa1]);
        b.resize(b.len() + arrays, 0x81);
        b.extend_from_slice(&[0x00, 0x00]);
        b
    };
    assert!(decode(&keyed(cbor::MAX_DEPTH - 2), 1000, &[]).is_ok());
    assert_eq!(
        decode(&keyed(cbor::MAX_DEPTH - 1), 1000, &[]).err(),
        Some(Refusal::Malformed)
    );
    assert!(
        decode(
            &nested_over(cbor::MAX_DEPTH - 1, &[0x81], &[0x80]),
            1000,
            &[]
        )
        .is_ok()
    );
    for empty in [0x80, 0xa0] {
        let b = nested_over(cbor::MAX_DEPTH, &[0x81], &[empty]);
        assert_eq!(decode(&b, 1000, &[]).err(), Some(Refusal::Malformed));
    }
}

// Spec 1.2 (#114): a value under an ignored key is in CBOR's generic data model, in
// deterministic encoding: no `undefined`, no simple value but false, true and null, tags other
// than 2 and 3 opaque, and a NaN only as `f97e00`. The independent verifier's `IgnoredValues`
// tests the same values.

#[test]
fn undefined_is_malformed() {
    for x in [
        &[0xf7][..],               // undefined
        &[0x81, 0xf7],             // [undefined]
        &[0xa1, 0xf7, 0x00],       // {undefined: 0}
        &[0xc6, 0xf7],             // 6(undefined)
        &[0xd9, 0xd9, 0xf7, 0xf7], // 55799(undefined)
    ] {
        assert_eq!(
            decode(&extension(x), 100, &[]).err(),
            Some(Refusal::Malformed),
            "{x:02x?}"
        );
    }
}

#[test]
fn a_simple_value_other_than_false_true_or_null_is_malformed() {
    for x in [
        &[0xe0][..],   // simple(0)
        &[0xf0],       // simple(16)
        &[0xf3],       // simple(19)
        &[0xf8, 0x20], // simple(32)
        &[0xf8, 0xff], // simple(255)
        &[0x81, 0xf0], // [simple(16)]
    ] {
        assert_eq!(
            decode(&extension(x), 100, &[]).err(),
            Some(Refusal::Malformed),
            "{x:02x?}"
        );
    }
    for x in [0xf4, 0xf5, 0xf6] {
        assert!(decode(&extension(&[x]), 100, &[]).is_ok(), "{x:02x}");
    }
    // false in two bytes is not well-formed (RFC 8949 §3.3).
    assert!(decode(&extension(&[0xf8, 0x14]), 100, &[]).is_err());
}

#[test]
fn a_tag_other_than_2_or_3_is_opaque() {
    // Its content is not checked against the tag, and the tag is kept as read.
    for x in [
        &[0xc0, 0x01][..],                     // 0(1): a date over an integer
        &[0xc1, 0x61, 0x61],                   // 1("a"): an epoch date over text
        &[0xc4, 0x00],                         // 4(0): a decimal fraction over an integer
        &[0xc1, 0x01],                         // 1(1): a valid epoch date
        &[0xd9, 0xd9, 0xf7, 0x00],             // 55799(0): self-described CBOR
        &[0xd8, 0x18, 0x00],                   // 24(0): encoded CBOR over an integer
        &[0xd8, 0x1c, 0x01],                   // 28(1): a shareable value
        &[0xd9, 0x01, 0x02, 0x80],             // 258([]): a set
        &[0xc1, 0xc1, 0x01],                   // 1(1(1))
        &[0xa1, 0xc0, 0x81, 0x01, 0xf6],       // {0([1]): null}
        &[0xd9, 0x03, 0xe8, 0xf9, 0x7e, 0x00], // 1000(NaN)
    ] {
        let m = decode(&extension(x), 100, &[1000]).unwrap_or_else(|e| panic!("{x:02x?}: {e:?}"));
        assert_eq!(cbor::encode(m.req(1000).unwrap()), x, "{x:02x?}");
    }
    // What the tag holds is still deterministic: 1(1.0 in four bytes), 0({1: 0, 0: 0}).
    for x in [
        &[0xc1, 0xfa, 0x3f, 0x80, 0x00, 0x00][..],
        &[0xc0, 0xa2, 0x01, 0x00, 0x00, 0x00],
    ] {
        assert_eq!(
            decode(&extension(x), 100, &[]).err(),
            Some(Refusal::NonCanonical),
            "{x:02x?}"
        );
    }
}

#[test]
fn a_nan_is_deterministic_only_as_f97e00() {
    assert!(decode(&extension(&[0xf9, 0x7e, 0x00]), 100, &[]).is_ok());
    for x in [
        &[0xf9, 0x7e, 0x01][..],               // a payload
        &[0xf9, 0x7f, 0xff],                   // a payload
        &[0xf9, 0x7c, 0x01],                   // signalling
        &[0xf9, 0xfe, 0x00],                   // negative
        &[0xfa, 0x7f, 0xc0, 0x00, 0x00],       // in four bytes
        &[0xfa, 0x7f, 0xc0, 0x00, 0x01],       // a payload half cannot hold
        &[0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0], // in eight bytes
        &[0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 1], // a payload single cannot hold
        &[0x81, 0xf9, 0x7e, 0x01],             // [NaN with a payload]
    ] {
        assert_eq!(
            decode(&extension(x), 100, &[]).err(),
            Some(Refusal::NonCanonical),
            "{x:02x?}"
        );
    }
}

#[test]
fn a_map_of_keys_equal_as_numbers_is_accepted() {
    // Spec 1.2: under an ignored key, 1 and true, 0 and false, 1 and 1.0 are distinct keys, as
    // their encodings are, whatever a verifier's language makes of them (#140).
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    for x in [
        "a20100f500",
        "a20000f400",
        "a20100f93c0000",
        "a2f9000000f9800000",
        "a2c24901000000000000000000fa5f80000000",
        "a281010081f500",
        "a2a1010000a1f50000",
        "a1c6a000",
        "a20100f5a20000f400",
    ] {
        assert!(decode(&extension(&hex(x)), 100, &[]).is_ok(), "{x}");
    }
    // Their order, and each key once, still hold.
    for x in ["a2f5000100", "a201000100", "a2f500f500", "a30100f5000100"] {
        assert_eq!(
            decode(&extension(&hex(x)), 100, &[]).err(),
            Some(Refusal::NonCanonical),
            "{x}"
        );
    }
    // And such a map is no payload: `true` is not a key the format reads.
    assert_eq!(
        decode(&hex("a20105f506"), 100, &[1]).err(),
        Some(Refusal::Malformed)
    );
}
