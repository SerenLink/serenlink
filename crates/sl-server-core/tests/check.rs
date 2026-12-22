use sl_proto::block::{Block, MAX_BLOCK_BYTES, block_hash, chain_hash};
use sl_proto::compress::{Compression, compress};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::Batch;
use sl_server_core::check::{Body, FRAME_FORMAT, MAX_RECORDS, Verdict, check_batch, read_body};

const START: [u8; 16] = [0; 16];

/// A block of `records` one-sample columns, encoded.
fn encoded(records: u32) -> Vec<u8> {
    let mut block = Block::new(1, 1);
    for i in 0..records {
        block.push_sample(i, 0, Value::Bool(true));
    }
    let mut out = Vec::new();
    block.encode(&mut out);
    out
}

/// A P1 batch at sequence 4 carrying `block`, hashed over `raw`, claiming `count`, sealed.
fn batch_of(raw: &[u8], block: Vec<u8>, compression: u32, count: u32) -> Batch {
    let hash = block_hash(raw);
    let mut b = Batch {
        class: 1,
        first_seq: 4,
        count,
        format_version: FRAME_FORMAT,
        compression,
        hash: hash.to_vec(),
        block,
        chain: chain_hash(&START, 4, count, &hash).to_vec(),
        cursor_seq: Some(4),
        check: Vec::new(),
    };
    b.check = b.header_check().to_vec();
    b
}

fn plain(records: u32) -> Batch {
    let raw = encoded(records);
    batch_of(&raw, raw.clone(), 0, records)
}

/// The batch with its check taken again over the header as it now stands.
fn resealed(mut b: Batch) -> Batch {
    b.check = b.header_check().to_vec();
    b
}

#[test]
fn an_intact_batch_carries_its_header_its_block_and_its_bytes() {
    let b = plain(3);
    let bytes = b.block.clone();
    let Verdict::Intact {
        header,
        body,
        block,
    } = check_batch(b)
    else {
        panic!("intact")
    };
    assert_eq!(
        (
            header.class,
            header.first_seq,
            header.count,
            header.end_seq,
            header.cursor_seq
        ),
        (Class::P1, 4, 3, 7, 4)
    );
    assert!(matches!(&body, Body::Block(decoded) if decoded.record_count() == 3));
    assert_eq!(block, bytes, "the bytes as they arrived are what is stored");
}

#[test]
fn a_zstd_block_is_checked_after_decompression() {
    let raw = encoded(3);
    let packed = compress(Compression::Zstd, &raw).unwrap();
    assert!(matches!(
        check_batch(batch_of(&raw, packed, 1, 3)),
        Verdict::Intact {
            body: Body::Block(_),
            ..
        }
    ));
}

#[test]
fn a_batch_without_a_check_is_malformed() {
    let mut b = plain(1);
    b.check.clear();
    assert_eq!(check_batch(b), Verdict::Malformed);
}

#[test]
fn what_cannot_be_believed_or_placed_is_malformed() {
    let cases: [fn(&mut Batch); 7] = [
        |b| b.class = 9,
        |b| b.hash = vec![1; 4],
        |b| b.chain = Vec::new(),
        |b| b.first_seq = u64::MAX,
        |b| b.cursor_seq = None,
        |b| b.count = 0,
        |b| b.block = vec![0; MAX_BLOCK_BYTES + 1],
    ];
    for (i, change) in cases.into_iter().enumerate() {
        let mut b = plain(1);
        change(&mut b);
        assert_eq!(check_batch(resealed(b)), Verdict::Malformed, "case {i}");
    }
}

#[test]
fn a_header_that_fails_its_check_is_damage_and_names_what_it_claims() {
    let damage: [fn(&mut Batch); 8] = [
        |b| b.first_seq = 10,
        |b| b.count = 5,
        |b| b.format_version = 5,
        |b| b.compression = 1,
        |b| b.class = 2,
        |b| b.cursor_seq = Some(0),
        |b| b.hash[3] ^= 4,
        |b| b.chain[3] ^= 4,
    ];
    for change in damage {
        let mut b = plain(1);
        change(&mut b);
        let expected = Verdict::Damaged {
            class: Class::from_u32(b.class).unwrap(),
            first_seq: b.first_seq,
        };
        assert_eq!(check_batch(b), expected);
    }
}

#[test]
fn a_body_is_read_in_the_order_the_reference_server_reads_it() {
    // An unknown format is set aside before anything is decompressed or hashed.
    let mut b = plain(1);
    b.format_version = 2;
    b.block[0] ^= 0xff;
    assert!(matches!(
        check_batch(resealed(b)),
        Verdict::Intact {
            body: Body::UnknownFormat,
            ..
        }
    ));
    // A count over the limit is refused before anything is decompressed.
    let mut b = plain(1);
    b.count = MAX_RECORDS + 1;
    assert!(matches!(
        check_batch(resealed(b)),
        Verdict::Intact {
            body: Body::Unreadable,
            ..
        }
    ));
}

#[test]
fn bytes_that_are_not_what_the_hash_was_taken_over_are_damage() {
    let raw = encoded(1);
    let packed = compress(Compression::Zstd, &raw).unwrap();
    let mut torn = packed.clone();
    torn.truncate(packed.len() - 2);
    let mut flipped = raw.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    // Torn zstd, zstd marked as plain, a compression that cannot be undone, a flipped byte.
    for (block, compression) in [(torn, 1), (packed.clone(), 0), (packed, 7), (flipped, 0)] {
        assert!(matches!(
            check_batch(batch_of(&raw, block, compression, 1)),
            Verdict::Intact {
                body: Body::Damaged,
                ..
            }
        ));
    }
}

#[test]
fn a_block_that_matches_its_hash_and_does_not_hold_its_claim_is_unreadable() {
    let junk = vec![0xff; 40];
    assert!(matches!(
        check_batch(batch_of(&junk, junk.clone(), 0, 1)),
        Verdict::Intact {
            body: Body::Unreadable,
            ..
        }
    ));
    for (held, claimed) in [(3, 1), (3, 2), (2, 3)] {
        let raw = encoded(held);
        assert!(
            matches!(
                check_batch(batch_of(&raw, raw.clone(), 0, claimed)),
                Verdict::Intact {
                    body: Body::Unreadable,
                    ..
                }
            ),
            "{held} held, {claimed} claimed"
        );
    }
}

#[test]
fn read_body_is_what_a_store_decodes_its_bytes_with() {
    let raw = encoded(2);
    let hash = block_hash(&raw);
    assert!(matches!(
        read_body(FRAME_FORMAT, 0, &raw, &hash, 2),
        Body::Block(_)
    ));
    assert_eq!(
        read_body(FRAME_FORMAT + 1, 0, &raw, &hash, 2),
        Body::UnknownFormat
    );
}
