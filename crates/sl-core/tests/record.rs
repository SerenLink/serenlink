use proptest::prelude::*;
use sl_core::record::{
    HEADER_LEN, Header, MAX_RECORD_BLOCK, OVERHEAD, TRAILER_LEN, Trailer, build, last_trailer,
};
use sl_proto::frame::{block_hash, chain_hash};

fn rec(first_seq: u64, count: u32, block: &[u8]) -> (Header, Vec<u8>) {
    build(
        7,
        5_000,
        first_seq,
        count,
        [3; 32],
        block_hash(block),
        block,
    )
}

#[test]
fn a_record_reads_back_and_its_trailer_carries_the_chain() {
    let (h, bytes) = rec(40, 3, b"block");
    assert_eq!(bytes.len(), OVERHEAD + 5);
    let raw: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
    assert_eq!(Header::parse(&raw), Some(h));
    let t = Trailer::parse(&bytes[bytes.len() - TRAILER_LEN..]).unwrap();
    assert_eq!((t.first_seq, t.end_seq()), (40, 43));
    assert_eq!(
        t.chain_after,
        chain_hash(&[3; 32], 40, 3, &block_hash(b"block"))
    );
}

#[test]
fn a_trailer_needs_its_length_and_its_magic_whatever_its_checksum() {
    let (h, _) = rec(0, 1, b"x");
    let mut raw = Trailer::of(&h).encode();
    assert_eq!(Trailer::parse(&raw[..TRAILER_LEN - 1]), None);
    raw[0] ^= 1;
    let crc = crc32fast::hash(&raw[..TRAILER_LEN - 4]);
    raw[TRAILER_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Trailer::parse(&raw), None);
}

#[test]
fn a_header_no_append_could_write_is_not_a_header() {
    for (count, len) in [(0, 5), (65_537, 5), (1, MAX_RECORD_BLOCK as u32 + 1)] {
        let (mut h, _) = rec(0, 1, b"x");
        (h.count, h.len) = (count, len);
        assert_eq!(Header::parse(&h.encode()), None);
    }
}

#[test]
fn a_header_of_another_version_is_read_whatever_it_states() {
    let (mut h, _) = rec(0, 1, b"x");
    (h.version, h.count, h.len, h.first_seq) = (3, 0, u32::MAX, u64::MAX);
    assert_eq!(Header::parse(&h.encode()), Some(h));
    assert_eq!(h.end_seq(), u64::MAX);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The stored layout, byte for byte. If this test has to change, devices in the field can no
/// longer read their own logs.
#[test]
fn the_record_layout_is_frozen() {
    let (_, bytes) = build(
        0x0102_0304,
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2728,
        3,
        [0x33; 32],
        [0x44; 32],
        b"payload",
    );
    assert_eq!(
        hex(&bytes),
        "a6020403020118171615141312112827262524232221030000000700000033333333333333333333333333333333333333333333333333333333333333334444444444444444444444444444444444444444444444444444444444444444156a2c42d26b54737061796c6f61646a2827262524232221030000000700000003eec9eea577e68e650e87f76dbb73e24956cbf4462fadbfc1262b43dc7e6c7341664a86"
    );
}

#[test]
fn the_last_trailer_is_found_past_a_rotted_record_and_before_a_torn_one() {
    let mut tail = rec(40, 3, b"one").1;
    tail[2] ^= 0xFF; // more than one bit of the header
    let end = tail.len();
    let torn = rec(43, 1, b"two").1;
    tail.extend_from_slice(&torn[..torn.len() - 1]);
    let (t, at) = last_trailer(&tail, 40).unwrap();
    assert_eq!((t.end_seq(), at), (43, end));
    assert_eq!(last_trailer(&tail, 41), None, "a sequence never goes back");
    assert_eq!(
        last_trailer(&tail[HEADER_LEN..], 40),
        None,
        "its record must fit"
    );
}

proptest! {
    #[test]
    fn no_damaged_header_or_trailer_parses(at in 0usize..OVERHEAD, flip in 1u8..) {
        let (_, mut bytes) = rec(40, 3, b"");
        bytes[at] ^= flip;
        if at < HEADER_LEN {
            let raw: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
            prop_assert_eq!(Header::parse(&raw), None);
        } else {
            prop_assert_eq!(Trailer::parse(&bytes[HEADER_LEN..]), None);
        }
    }

    #[test]
    fn looking_for_a_trailer_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..400), floor: u64) {
        let _ = last_trailer(&tail, floor);
    }
}
