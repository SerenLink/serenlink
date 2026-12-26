//! The framer (engine spec 4.3, 4.4): whatever the log holds, an unsent record always yields a
//! signed frame that opens, once a gap declares whatever `seal` refused before it.
mod common;

use common::rig::{MemLog, eager, is_declared, rewrite};
use proptest::prelude::*;
use sl_core::framer::{Built, Limits, MAX_BOOTS, Signing, next, plan};
use sl_core::log::{DurableLog, LostRange};
use sl_core::mem_storage::MemStorage;
use sl_core::record::{HEADER_LEN, Header, MAX_RECORD_BLOCK, build};
use sl_core::recorder::{Recorder, RecorderConfig, Restart};
use sl_core::storage::Storage as _;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::block::Block;
use sl_proto::compress::Compression;
use sl_proto::frame::{
    Frame, FrameHeader, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS, SealedBlock, block_hash, open,
    seal,
};
use sl_proto::ids::Class;
use sl_proto::record::GapReason;
use sl_proto::value::Value;

/// A log of `(boot, samples, hole before it)`, as headers and blocks.
fn log(shape: &[(u32, usize, bool)]) -> Vec<(Header, Vec<u8>)> {
    let (mut seq, mut chain) = (100, [0; 32]);
    shape
        .iter()
        .map(|&(boot, samples, hole)| {
            let mut b = Block::new(boot, 0, 0);
            for i in 0..samples as u64 {
                b.push_sample(1, None, i, Value::Blob(vec![i as u8; 900]));
            }
            let mut block = Vec::new();
            b.encode(&mut block).unwrap();
            seq += u64::from(hole);
            let (h, _) = build(
                boot,
                0,
                seq,
                b.record_count(),
                chain,
                block_hash(&block),
                &block,
            );
            (seq, chain) = (h.end_seq(), h.chain_after());
            (h, block)
        })
        .collect()
}

fn header(boot_id: u32, first_seq: u64, count: u32, len: usize) -> Header {
    let (mut h, _) = build(boot_id, 1_000, first_seq, count, [0; 32], [0; 32], b"");
    h.len = len as u32;
    h
}

#[test]
fn the_largest_record_fits_a_frame_on_its_own() {
    let p = plan(
        [
            header(1, 0, 65_536, MAX_RECORD_BLOCK),
            header(1, 65_536, 1, 1),
        ],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
}

#[test]
fn a_frame_ends_before_a_seventeenth_boot_and_before_a_hole() {
    let boots: Vec<Header> = (0..20).map(|b| header(b, b.into(), 1, 10)).collect();
    let p = plan(boots, &Limits::default()).unwrap();
    assert_eq!((p.records.len(), p.full), (MAX_BOOTS, true));
    let p = plan(
        [header(1, 0, 1, 10), header(1, 2, 1, 10)],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
}

#[test]
fn a_frame_waits_a_minute_unless_waiting_adds_nothing() {
    let p = plan([header(5, 0, 1, 10)], &Limits::default()).unwrap();
    assert!(!p.is_due(5, 60_999, false));
    assert!(p.is_due(5, 61_000, false));
    assert!(p.is_due(5, 1_000, true), "catching up");
    assert!(
        p.is_due(6, 0, false),
        "another boot's clock does not compare"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn every_log_is_sent_whole_in_frames_that_seal_accepts(
        shape in proptest::collection::vec((0u32..40, 1usize..30, any::<bool>()), 1..60),
    ) {
        let key = KeySigner::from_seed([5; 32]);
        let mut rest = &log(&shape)[..];
        while !rest.is_empty() {
            let p = plan(rest.iter().map(|(h, _)| *h), &Limits::default()).unwrap();
            let (now, later) = rest.split_at(p.records.len());
            let blocks: Vec<SealedBlock> = now
                .iter()
                .map(|(h, b)| SealedBlock { first_seq: h.first_seq, count: h.count, encoded: b.clone() })
                .collect();
            let head = FrameHeader {
                device_id: [7; 16],
                epoch: [8; 16],
                class: Class::P1,
                first_seq: now[0].0.first_seq,
                end_seq: 0,
                chain_before: now[0].0.chain_before,
                chain_after: [0; 32],
                compression: Compression::None,
                boot_ids: p.boot_ids(),
            };
            let frame = open(&seal(&head, &blocks, &key).unwrap(), &key.public_key()).unwrap();
            prop_assert_eq!(frame.header.chain_after, now.last().unwrap().0.chain_after());
            prop_assert_eq!(frame.blocks, blocks);
            rest = later;
        }
    }
}

#[test]
fn a_frame_takes_exactly_its_limits_and_no_more() {
    // A block of 200 bytes and one record costs 3 bytes of framing: 1 for the count, 2 for the
    // length.
    let two = [header(1, 0, 1, 200), header(1, 1, 1, 200)];
    let planned = |max_body, max_records| {
        let limits = Limits {
            max_body,
            max_records,
        };
        let p = plan(two, &limits).unwrap();
        (p.records.len(), p.full)
    };
    assert_eq!(planned(406, 2), (2, false));
    assert_eq!(planned(405, 2), (1, true));
    assert_eq!(planned(406, 1), (1, true));
    assert_eq!(planned(0, 0), (1, true), "the first always goes");
}

#[test]
fn limits_above_the_formats_do_not_make_a_frame_it_refuses() {
    let limits = Limits {
        max_body: usize::MAX,
        max_records: u32::MAX,
    };
    let half = MAX_FRAME_BLOCKS_BYTES / 2;
    let p = plan([header(1, 0, 1, half), header(1, 1, 1, half)], &limits).unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
    let p = plan(
        [
            header(1, 0, MAX_FRAME_RECORDS, 9),
            header(1, u64::from(MAX_FRAME_RECORDS), 1, 9),
        ],
        &limits,
    )
    .unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
}

#[test]
fn a_boot_that_comes_back_counts_once_and_boots_are_listed_in_order() {
    let mut boots: Vec<u32> = (0..16).rev().collect();
    boots.extend([3, 15]);
    let headers = (0u64..).zip(&boots).map(|(i, b)| header(*b, i, 1, 10));
    let p = plan(headers, &Limits::default()).unwrap();
    assert_eq!((p.records.len(), p.full), (18, false));
    assert_eq!(p.boot_ids(), (0..16).collect::<Vec<u32>>());
}

#[test]
fn nothing_unsent_makes_no_plan() {
    assert_eq!(plan([], &Limits::default()), None);
}

const DEVICE: [u8; 16] = [7; 16];
const EPOCH: [u8; 16] = [8; 16];

fn key() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

fn next_as(
    log: &mut MemLog,
    class: Class,
    limits: &Limits,
    compression: Compression,
) -> Option<Built> {
    let signing = Signing {
        device_id: DEVICE,
        epoch: EPOCH,
        compression,
        signer: &key(),
    };
    next(log, class, limits, &signing).unwrap()
}

fn opened(built: &Built) -> Frame {
    open(&built.signed, &key().public_key()).unwrap()
}

/// Bytes that do not compress.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    /// One blob.
    Blob(usize),
    /// Many equal samples in a few bytes.
    Run(u32),
    /// So many bytes short of the largest block the log takes.
    Large(usize),
}

fn block(boot: u32, shape: Shape, seed: u64) -> (u32, Vec<u8>) {
    let blobs = |sizes: &[usize]| {
        let mut b = Block::new(boot, 0, 0);
        for (i, len) in sizes.iter().enumerate() {
            b.push_sample(1, None, i as u64, Value::Blob(noise(*len, seed + i as u64)));
        }
        encoded(&b)
    };
    match shape {
        Shape::Blob(len) => blobs(&[len]),
        Shape::Run(n) => {
            let mut b = Block::new(boot, 0, 0);
            for i in 0..u64::from(n) {
                b.push_sample(1, None, i, Value::Bool(true));
            }
            encoded(&b)
        }
        Shape::Large(short) => {
            let mut sizes = [16 * 1024; 16];
            sizes[15] = 8 * 1024;
            sizes[15] += MAX_RECORD_BLOCK - short - blobs(&sizes).1.len();
            let made = blobs(&sizes);
            assert_eq!(made.1.len(), MAX_RECORD_BLOCK - short);
            made
        }
    }
}

fn encoded(b: &Block) -> (u32, Vec<u8>) {
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    (b.record_count(), out)
}

fn put(log: &mut MemLog, class: Class, boot: u32, shape: Shape) -> Header {
    let (count, block) = block(boot, shape, log.next_seq(class));
    log.append(class, boot, 0, count, &block).unwrap()
}

fn mem_log() -> MemLog {
    DurableLog::open(MemStorage::new(1 << 30)).unwrap().0
}

#[test]
fn a_full_frame_of_the_largest_record_opens() {
    let mut log = mem_log();
    let h = put(&mut log, Class::P1, 1, Shape::Large(0));
    put(&mut log, Class::P1, 1, Shape::Blob(1));
    for compression in [Compression::None, Compression::Zstd] {
        let built = next_as(&mut log, Class::P1, &Limits::default(), compression).unwrap();
        assert_eq!((built.first_seq, built.end_seq), (0, h.end_seq()));
        let header = opened(&built).header;
        // Noise only grows under zstd, so it goes as it is.
        assert_eq!(header.compression, Compression::None);
    }
}

#[test]
fn a_frame_is_compressed_when_asked_and_smaller() {
    let mut log = mem_log();
    let mut b = Block::new(1, 0, 0);
    b.push_sample(1, None, 0, Value::Blob(vec![9; 5_000]));
    let (count, bytes) = encoded(&b);
    log.append(Class::P2, 1, 0, count, &bytes).unwrap();
    let mut used = |asked| {
        let built = next_as(&mut log, Class::P2, &Limits::default(), asked).unwrap();
        let frame = opened(&built);
        assert_eq!(frame.blocks[0].encoded, bytes);
        frame.header.compression
    };
    assert_eq!(used(Compression::None), Compression::None);
    let zstd = if cfg!(feature = "zstd") {
        Compression::Zstd
    } else {
        Compression::None
    };
    assert_eq!(used(Compression::Zstd), zstd, "none in a build without it");
}

/// Zeros after noise, one more each time, until zstd saves exactly what it costs.
#[cfg(feature = "zstd")]
#[test]
fn a_frame_that_compression_leaves_as_long_goes_uncompressed() {
    let tie = (0..200).find_map(|zeros| {
        let mut blob = noise(100, 1);
        blob.resize(100 + zeros, 0);
        let mut b = Block::new(1, 0, 0);
        b.push_sample(1, None, 0, Value::Blob(blob));
        let (count, bytes) = encoded(&b);
        let mut log = mem_log();
        log.append(Class::P2, 1, 0, count, &bytes).unwrap();
        let plain = next_as(&mut log, Class::P2, &Limits::default(), Compression::None).unwrap();
        let mut header = opened(&plain).header;
        header.compression = Compression::Zstd;
        let blocks = [SealedBlock {
            first_seq: 0,
            count,
            encoded: bytes,
        }];
        let packed = seal(&header, &blocks, &key()).unwrap();
        (packed.len() == plain.signed.len()).then_some(log)
    });
    let mut log = tie.expect("a blob that zstd leaves as long");
    let built = next_as(&mut log, Class::P2, &Limits::default(), Compression::Zstd).unwrap();
    assert_eq!(opened(&built).header.compression, Compression::None);
}

#[test]
fn asking_for_a_frame_does_not_move_the_cursor() {
    let mut log = mem_log();
    put(&mut log, Class::P0, 1, Shape::Blob(10));
    let limits = Limits::default();
    let first = next_as(&mut log, Class::P0, &limits, Compression::None).unwrap();
    let again = next_as(&mut log, Class::P0, &limits, Compression::None);
    assert_eq!(again.as_ref(), Some(&first));
    log.mark_sent(Class::P0, first.end_seq).unwrap();
    assert_eq!(
        next_as(&mut log, Class::P0, &limits, Compression::None),
        None
    );
}

#[derive(Clone, Copy, Debug)]
enum Rot {
    HeaderBit(usize),
    Header,
    Block(usize),
    Trailer,
    /// Another block, with a checksum that fits it: the hash is the old one.
    Hash,
    /// Another block, with a checksum and a hash that fit it: only `seal` sees that it is none.
    Garbage,
}

#[derive(Clone, Debug)]
struct Put {
    boot: u32,
    shape: Shape,
    /// Sequence numbers used up before it, as for a block that had to be dropped.
    skipped: u32,
    /// What rots, and after how many of its class's frames.
    rot: Option<(Rot, usize)>,
}

fn rot() -> impl Strategy<Value = Rot> {
    prop_oneof![
        (0..HEADER_LEN).prop_map(Rot::HeaderBit),
        Just(Rot::Header),
        any::<usize>().prop_map(Rot::Block),
        Just(Rot::Trailer),
        Just(Rot::Hash),
        Just(Rot::Garbage),
    ]
}

fn puts() -> impl Strategy<Value = Vec<Put>> {
    let shape = prop_oneof![
        12 => (0usize..900).prop_map(Shape::Blob),
        2 => (1u32..=MAX_FRAME_RECORDS).prop_map(Shape::Run),
        1 => (0usize..200).prop_map(Shape::Large),
    ];
    let skipped = prop_oneof![5 => Just(0), 1 => 1u32..4];
    let rot = prop_oneof![3 => Just(None), 1 => (rot(), 0usize..4).prop_map(Some)];
    let put = (0u32..40, shape, skipped, rot).prop_map(|(boot, shape, skipped, rot)| Put {
        boot,
        shape,
        skipped,
        rot,
    });
    proptest::collection::vec(put, 0..30)
}

fn limits() -> impl Strategy<Value = Limits> {
    let of = |max_body, max_records| Limits {
        max_body,
        max_records,
    };
    prop_oneof![
        3 => Just(Limits::default()),
        1 => (0usize..5_000, 0u32..100).prop_map(move |(b, r)| of(b, r)),
        1 => Just(of(usize::MAX, u32::MAX)),
    ]
}

/// A record as it was written, and where.
struct Written {
    header: Header,
    block: Vec<u8>,
    offset: u64,
}

fn damage(log: &mut MemLog, class: Class, w: &Written, rot: Rot) {
    let trailer = HEADER_LEN + w.block.len();
    let bytes = match rot {
        Rot::HeaderBit(at) => at..at + 1,
        Rot::Header => 0..HEADER_LEN,
        Rot::Block(at) => HEADER_LEN + at % w.block.len()..HEADER_LEN + at % w.block.len() + 1,
        Rot::Trailer => trailer..trailer + 1,
        Rot::Hash | Rot::Garbage => {
            // No block starts so: its boot id would be a varint without an end.
            let garbage = vec![0xFF; w.block.len()];
            let hash = match rot {
                Rot::Hash => w.header.hash,
                _ => block_hash(&garbage),
            };
            return rewrite(log, class, w.offset, &w.header, &garbage, hash);
        }
    };
    for at in bytes {
        log.storage_mut().corrupt(class, w.offset + at as u64);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Every intact record comes out once, in order, in a frame that opens; every other is noted
    /// as lost. A frame never hides that something is missing, and none goes past a loss before a
    /// gap declares it.
    #[test]
    fn whatever_the_log_holds_every_unsent_record_goes_or_is_noted(
        classes in [puts(), puts(), puts()],
        limits in limits(),
        compression in prop_oneof![Just(Compression::None), Just(Compression::Zstd)],
        reopened in any::<bool>(),
    ) {
        let mut log = mem_log();
        let mut written: [Vec<Written>; 3] = Default::default();
        for class in Class::ALL {
            for p in &classes[class.index()] {
                if p.skipped > 0 {
                    log.skip(class, p.skipped).unwrap();
                }
                let (count, block) = block(p.boot, p.shape, log.next_seq(class));
                let offset = log.storage().end(class);
                let header = log.append(class, p.boot, 0, count, &block).unwrap();
                written[class.index()].push(Written { header, block, offset });
            }
        }
        for class in Class::ALL {
            let written = &written[class.index()];
            let mut lost = vec![false; written.len()];
            let mut hit = vec![false; written.len()];
            let mut noted: Vec<LostRange> = Vec::new();
            let mut reopen = reopened;
            let mut sent: Vec<SealedBlock> = Vec::new();
            let (mut frames, mut cursor) = (0, 0);
            loop {
                for (k, (w, p)) in written.iter().zip(&classes[class.index()]).enumerate() {
                    if let Some((rot, after)) = p.rot
                        && after == frames
                        && w.header.first_seq >= cursor
                        && !hit[k]
                    {
                        damage(&mut log, class, w, rot);
                        hit[k] = true;
                        lost[k] = !matches!(rot, Rot::Trailer);
                    }
                }
                if core::mem::take(&mut reopen) {
                    log = DurableLog::open(log.into_storage()).unwrap().0;
                }
                let Some(built) = next_as(&mut log, class, &limits, compression) else {
                    // At the end of the class, or held until a gap declares what was noted.
                    let undeclared = log.undeclared();
                    if undeclared.is_empty() {
                        break;
                    }
                    for lost in undeclared {
                        log.release(lost);
                        noted.push(lost);
                    }
                    continue;
                };
                for loss in log.undeclared().iter().filter(|loss| loss.class == class) {
                    prop_assert!(built.end_seq <= loss.first_seq, "past {loss:?}");
                }
                frames += 1;
                prop_assert!(frames <= written.len(), "more frames than records");
                let frame = opened(&built);
                let h = &frame.header;
                prop_assert_eq!((h.device_id, h.epoch, h.class), (DEVICE, EPOCH, class));
                prop_assert_eq!(built.class, class);
                prop_assert_eq!((built.first_seq, built.end_seq), (h.first_seq, h.end_seq));
                prop_assert_eq!(built.chain_after, h.chain_after);
                let of = |seq| written.iter().find(|w| w.header.first_seq == seq).unwrap();
                prop_assert_eq!(h.chain_before, of(h.first_seq).header.chain_before);
                prop_assert_eq!(h.chain_after, of(frame.blocks.last().unwrap().first_seq).header.chain_after());
                prop_assert!(h.first_seq >= cursor);
                cursor = built.end_seq;
                log.mark_sent(class, built.end_seq).unwrap();
                sent.extend(frame.blocks);
            }
            let intact: Vec<SealedBlock> = written
                .iter()
                .zip(&lost)
                .filter(|(_, lost)| !**lost)
                .map(|(w, _)| SealedBlock {
                    first_seq: w.header.first_seq,
                    count: w.header.count,
                    encoded: w.block.clone(),
                })
                .collect();
            prop_assert!(sent == intact, "sent {:?}", sent.iter().map(|b| b.first_seq).collect::<Vec<_>>());
            for (w, _) in written.iter().zip(&lost).filter(|(_, lost)| **lost) {
                let (first, end) = (w.header.first_seq, w.header.end_seq());
                prop_assert!(
                    noted.iter().any(|l| l.class == class && l.first_seq <= first && end <= l.end_seq()),
                    "{first} is lost in silence"
                );
            }
        }
    }
}

fn write(log: &mut MemLog, class: Class, boot: u32) -> Written {
    let (count, block) = block(boot, Shape::Blob(50), log.next_seq(class));
    let offset = log.storage().end(class);
    let header = log.append(class, boot, 0, count, &block).unwrap();
    Written {
        header,
        block,
        offset,
    }
}

/// Every frame a class sends before it holds or runs out, each opened, as the first sequences of
/// its blocks.
fn send_all(log: &mut MemLog, class: Class) -> Vec<Vec<u64>> {
    send_as_far(log, class).0
}

/// The same, and the end of the last frame: as far as the server's mark can be.
fn send_as_far(log: &mut MemLog, class: Class) -> (Vec<Vec<u64>>, u64) {
    let (mut frames, mut mark) = (Vec::new(), 0);
    while let Some(built) = next_as(log, class, &Limits::default(), Compression::None) {
        let frame = opened(&built);
        assert_eq!(built.chain_after, frame.header.chain_after);
        frames.push(frame.blocks.iter().map(|b| b.first_seq).collect());
        mark = built.end_seq;
        log.mark_sent(class, mark).unwrap();
        assert!(frames.len() < 100, "the same records again and again");
    }
    (frames, mark)
}

fn lost(class: Class, first_seq: u64) -> LostRange {
    LostRange {
        class,
        first_seq,
        count: 1,
    }
}

type Spoil = fn(&mut MemLog, Class, &Written);

/// A block that is not the one hashed, though its checksum is right and it still decodes.
fn swap_block(log: &mut MemLog, class: Class, w: &Written) {
    let mut other = w.block.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(Block::decode_bounded(&other, w.header.count).is_ok());
    rewrite(log, class, w.offset, &w.header, &other, w.header.hash);
}

/// What makes `seal` alone refuse a record: its checksum and its hash are right.
const REFUSED: [(&str, Spoil); 3] = [
    ("a block that does not decode", |log, class, w| {
        damage(log, class, w, Rot::Garbage);
    }),
    (
        "a block of more records than its header says",
        |log, class, w| {
            let two = (0..w.block.len())
                .map(|len| {
                    let mut b = Block::new(1, 0, 0);
                    b.push_sample(1, None, 0, Value::Blob(vec![7; len]));
                    b.push_sample(1, None, 1, Value::Blob(vec![]));
                    encoded(&b).1
                })
                .find(|two| two.len() == w.block.len())
                .unwrap();
            rewrite(log, class, w.offset, &w.header, &two, block_hash(&two));
        },
    ),
    ("a block of another boot", |log, class, w| {
        let mut other = Block::decode_bounded(&w.block, w.header.count).unwrap();
        other.boot_id += 1;
        let other = encoded(&other).1;
        rewrite(log, class, w.offset, &w.header, &other, block_hash(&other));
    }),
];

#[test]
fn a_block_that_is_not_the_one_hashed_holds_the_upload_until_a_gap_declares_it() {
    // As any rot does: a read that goes right after a restart would hide it.
    let class = Class::P1;
    let before: [&[&[u64]]; 3] = [&[], &[&[0]], &[&[0, 1]]];
    let after: [&[&[u64]]; 3] = [&[&[1, 2]], &[&[2]], &[]];
    for bad in 0..3 {
        let mut log = mem_log();
        let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
        swap_block(&mut log, class, &written[bad]);
        assert_eq!(send_all(&mut log, class), before[bad], "record {bad}");
        let loss = lost(class, bad as u64);
        assert_eq!(log.undeclared(), [loss], "record {bad}");
        log.release(loss);
        assert_eq!(send_all(&mut log, class), after[bad], "record {bad}");
    }
}

#[test]
fn the_upload_stops_at_a_refused_record_until_a_gap_declares_it() {
    let class = Class::P1;
    let before: [&[&[u64]]; 3] = [&[], &[&[0]], &[&[0, 1]]];
    let after: [&[&[u64]]; 3] = [&[&[1, 2, 3]], &[&[2, 3]], &[&[3]]];
    for (what, spoil) in REFUSED {
        for bad in 0..3 {
            let mut log = mem_log();
            let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
            spoil(&mut log, class, &written[bad]);
            let loss = lost(class, bad as u64);

            let (sent, mark) = send_as_far(&mut log, class);
            assert_eq!(sent, before[bad], "{what}, record {bad}");
            assert_eq!(log.undeclared(), [loss], "{what}, record {bad}");
            // What is sealed meanwhile waits too, and so does what is asked for again.
            write(&mut log, class, 1);
            log.ack(class, mark, 0).unwrap();
            assert!(send_all(&mut log, class).is_empty(), "{what}, record {bad}");
            log.rewind(class, 0).unwrap();
            assert_eq!(send_all(&mut log, class), before[bad], "{what}, again");
            assert_eq!(log.undeclared(), [loss], "{what}, record {bad}");

            log.release(loss);
            assert_eq!(
                send_all(&mut log, class),
                after[bad],
                "{what}, record {bad}"
            );
            log.ack(class, 4, 4).unwrap();
            assert_eq!(log.used(), 0, "{what}, record {bad}");
            // Once declared, it is passed over whatever is asked for again.
            write(&mut log, class, 1);
            log.rewind(class, 0).unwrap();
            assert_eq!(send_all(&mut log, class), [[4]], "{what}, record {bad}");
        }
    }
}

#[test]
fn a_new_epoch_does_not_end_the_hold() {
    let class = Class::P1;
    for (what, spoil) in REFUSED {
        let mut log = mem_log();
        let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
        spoil(&mut log, class, &written[1]);
        assert_eq!(send_all(&mut log, class), [[0]], "{what}");
        log.set_epoch([9; 16]).unwrap();
        assert_eq!(send_all(&mut log, class), [[0]], "{what}");
        log.release(lost(class, 1));
        log.set_epoch([10; 16]).unwrap();
        assert_eq!(send_all(&mut log, class), [[0], [2]], "{what}");
    }
}

#[test]
fn refused_records_are_noted_a_frame_at_a_time() {
    let class = Class::P2;
    for (what, spoil) in REFUSED {
        let mut log = mem_log();
        let written: Vec<Written> = (0..9).map(|_| write(&mut log, class, 1)).collect();
        for bad in [0, 1, 3, 4, 7] {
            spoil(&mut log, class, &written[bad]);
        }
        let limits = Limits {
            max_records: 6,
            ..Limits::default()
        };
        // One gap can declare the four that one frame would have held.
        assert_eq!(next_as(&mut log, class, &limits, Compression::None), None);
        let noted = [0, 1, 3, 4].map(|bad| lost(class, bad));
        assert_eq!(log.undeclared(), noted, "{what}");
        // The hold ends only when the first of them is declared, and stops at the next.
        log.release(noted[1]);
        assert!(send_all(&mut log, class).is_empty(), "{what}");
        log.release(noted[0]);
        assert_eq!(send_all(&mut log, class), [[2]], "{what}");
        for loss in noted {
            log.release(loss);
        }
        assert_eq!(send_all(&mut log, class), [[5, 6]], "{what}");
        assert_eq!(log.undeclared(), [lost(class, 7)], "{what}");
        log.release(lost(class, 7));
        assert_eq!(send_all(&mut log, class), [[8]], "{what}");
    }
}

#[test]
fn rot_before_a_refused_record_holds_too() {
    let class = Class::P1;
    for rot in [Rot::Block(3), Rot::Header] {
        let mut log = mem_log();
        let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
        damage(&mut log, class, &written[0], rot);
        damage(&mut log, class, &written[1], Rot::Garbage);
        assert!(send_all(&mut log, class).is_empty(), "{rot:?}");
        // No frame is planned behind it yet, so the refused record is met after its gap.
        assert_eq!(log.undeclared(), [lost(class, 0)], "{rot:?}");
        log.release(lost(class, 0));
        assert!(send_all(&mut log, class).is_empty(), "{rot:?}");
        assert_eq!(log.undeclared(), [lost(class, 1)], "{rot:?}");
        log.release(lost(class, 1));
        assert_eq!(send_all(&mut log, class), [[2]], "{rot:?}");
    }
}

/// The note of a refused record is in RAM, and `open` does not find such a record again (#226). So
/// the server's mark, as far as it can be, must not be past it when the note is forgotten.
#[test]
fn a_restart_before_the_gap_is_durable_does_not_hide_a_refused_record() {
    let cases = REFUSED
        .iter()
        .flat_map(|spoil| Class::ALL.map(|class| (spoil, class)))
        .flat_map(|case| [0, 1, 2].map(|bad| (case, bad)));
    for (((what, spoil), class), bad) in cases {
        let at = format!("{what}, {class:?} {bad}");
        let mut log = mem_log();
        let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
        spoil(&mut log, class, &written[bad]);
        let loss = lost(class, bad as u64);
        let (mut arrived, mut mark) = send_as_far(&mut log, class);
        assert_eq!(log.undeclared(), [loss], "{at}");
        log.ack(class, mark, mark).unwrap();

        let (mut log, recovery) = DurableLog::open(log.into_storage()).unwrap();
        assert!(recovery.corrupt.is_empty(), "{at}: `open` found it");
        // Not boot 2: with a record of that boot in the frame, `seal` would take the block of
        // another boot.
        let (mut rec, mut sealed) = (eager(3), Vec::new());
        rec.start(&recovery, Restart::PowerCut, 0, &mut log, &mut sealed)
            .unwrap();
        let mut declared = false;
        for t in 1..4 {
            // The Welcome, then what the server takes and backs up at once.
            log.ack(class, mark, mark).unwrap();
            log.rewind(class, mark).unwrap();
            let (sent, end) = send_as_far(&mut log, class);
            arrived.extend(sent);
            mark = mark.max(end);
            log.ack(class, mark, mark).unwrap();
            let kept = log.first_retained_seq(class).unwrap() <= loss.first_seq;
            assert!(kept || declared, "{at}: trimmed undeclared");
            rec.tick(t, &mut log, &mut sealed).unwrap();
            declared |= is_declared(&log, class, loss.first_seq);
        }
        assert!(declared, "{at}");
        let mut whole: Vec<u64> = (0..log.next_seq(class)).collect();
        whole.remove(bad);
        assert_eq!(arrived.concat(), whole, "{at}");
    }
}

#[test]
fn a_hold_on_p0_ends_with_the_gap_that_goes_into_p0() {
    for (what, spoil) in REFUSED {
        let mut log = mem_log();
        let written: Vec<Written> = (0..2).map(|_| write(&mut log, Class::P0, 1)).collect();
        write(&mut log, Class::P1, 1);
        let (mut rec, mut sealed) = (eager(1), Vec::new());
        rec.tick(0, &mut log, &mut sealed).unwrap();
        let gap_at = log.next_seq(Class::P0);
        spoil(&mut log, Class::P0, &written[0]);
        assert!(send_all(&mut log, Class::P0).is_empty(), "{what}");
        assert_eq!(send_all(&mut log, Class::P1), [[0]], "{what}: P1 waits too");

        rec.tick(1_000, &mut log, &mut sealed).unwrap();
        assert!(is_declared(&log, Class::P0, 0), "{what}");
        let sent = send_all(&mut log, Class::P0).concat();
        assert_eq!(sent, (1..=gap_at).collect::<Vec<_>>(), "{what}");
    }
}

#[test]
fn a_gap_that_cannot_be_written_keeps_the_hold_until_it_can() {
    let class = Class::P1;
    let mut log = mem_log();
    let written: Vec<Written> = (0..2).map(|_| write(&mut log, class, 1)).collect();
    let (mut rec, mut sealed) = (eager(1), Vec::new());
    rec.tick(0, &mut log, &mut sealed).unwrap();
    damage(&mut log, class, &written[0], Rot::Garbage);
    assert!(send_all(&mut log, class).is_empty());
    for t in 1..4 {
        log.storage_mut().cut_power_after(20);
        assert!(rec.tick(t, &mut log, &mut sealed).is_err());
        log.storage_mut().power_on();
        assert!(send_all(&mut log, class).is_empty(), "tick {t}");
    }
    rec.tick(4, &mut log, &mut sealed).unwrap();
    assert!(is_declared(&log, class, 0));
    assert_eq!(send_all(&mut log, class), [[1]]);
}

/// The hardest full store: what may be evicted for the gap, P2 alone, frees too little for it.
/// The classes above go on, and their trims make the room.
#[test]
fn a_full_store_does_not_keep_a_class_held_for_ever() {
    for rot in [Rot::Garbage, Rot::Block(3), Rot::Header] {
        let mut log = DurableLog::open(MemStorage::new(20_000)).unwrap().0;
        let written: Vec<Written> = (0..2).map(|_| write(&mut log, Class::P2, 1)).collect();
        let (mut rec, mut sealed) = (eager(1), Vec::new());
        rec.tick(0, &mut log, &mut sealed).unwrap();
        // A declaration may fill the store to the last byte, an ordinary record may not.
        for shape in [Shape::Blob(1_000), Shape::Blob(1)] {
            loop {
                let (count, block) = block(1, shape, log.next_seq(Class::P0));
                if log.append_declaration(1, 0, count, &block).is_err() {
                    break;
                }
            }
        }
        damage(&mut log, Class::P2, &written[0], rot);
        assert!(send_all(&mut log, Class::P2).is_empty());
        let loss = lost(Class::P2, 0);
        for t in 1..4 {
            rec.tick(t, &mut log, &mut sealed).unwrap();
            assert_eq!(
                log.undeclared(),
                [loss],
                "{rot:?}, tick {t}: there was room"
            );
            assert!(send_all(&mut log, Class::P2).is_empty(), "tick {t}");
        }
        let (sent, mark) = send_as_far(&mut log, Class::P0);
        assert_eq!(mark, log.next_seq(Class::P0), "{sent:?}");
        log.ack(Class::P0, mark, mark).unwrap();
        rec.tick(4, &mut log, &mut sealed).unwrap();
        assert!(is_declared(&log, Class::P2, 0));
        assert_eq!(send_all(&mut log, Class::P2), [[1]]);
    }
}

#[test]
fn a_record_no_frame_can_carry_is_declared_as_a_gap() {
    let swapped: (&str, Spoil) = ("a block that is not the one hashed", swap_block);
    for (what, spoil) in REFUSED.into_iter().chain([swapped]) {
        let mut log = mem_log();
        let written = write(&mut log, Class::P1, 1);
        write(&mut log, Class::P1, 1);
        let (mut log, recovery) = DurableLog::open(log.into_storage()).unwrap();
        let mut rec = Recorder::new(RecorderConfig::default(), 2).unwrap();
        let mut sealed = Vec::new();
        rec.start(&recovery, Restart::PowerCut, 0, &mut log, &mut sealed)
            .unwrap();
        spoil(&mut log, Class::P1, &written);
        let mut sent = send_all(&mut log, Class::P1);

        rec.tick(1_000, &mut log, &mut sealed).unwrap();
        assert!(log.undeclared().is_empty(), "{what}");
        sent.extend(send_all(&mut log, Class::P1));
        assert_eq!(sent, [[1]], "{what}");
        let declared = log.read_all(Class::P0).unwrap();
        let gaps = declared.iter().flat_map(|record| {
            Block::decode_bounded(&record.block, record.header.count)
                .unwrap()
                .gaps
        });
        let named: Vec<_> = gaps
            .filter(|gap| gap.reason == GapReason::Corrupt)
            .map(|gap| (gap.lost_class, gap.lost_first_seq, gap.lost_records))
            .collect();
        assert_eq!(named, [(Class::P1 as u8, 0, 1)], "{what}");
    }
}
