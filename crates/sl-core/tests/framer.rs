//! The framer (engine spec 4.3, 4.4): whatever the log holds, an unsent record always yields a
//! signed frame that opens.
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

type MemLog = DurableLog<MemStorage>;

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
            return rewrite(log, class, w, &garbage, hash);
        }
    };
    for at in bytes {
        log.storage_mut().corrupt(class, w.offset + at as u64);
    }
}

/// Put `block` in the place of a record's own, under a checksum that fits it.
fn rewrite(log: &mut MemLog, class: Class, w: &Written, block: &[u8], hash: [u8; 32]) {
    let h = &w.header;
    assert_eq!(block.len(), w.block.len());
    let (_, record) = build(
        h.boot_id,
        h.sealed_at_ms,
        h.first_seq,
        h.count,
        h.chain_before,
        hash,
        block,
    );
    let storage = log.storage_mut();
    let end = storage.end(class);
    let from = w.offset + record.len() as u64;
    let mut after = vec![0; (end - from) as usize];
    storage.read(class, from, &mut after).unwrap();
    storage.truncate(class, w.offset).unwrap();
    storage.append(class, &record).unwrap();
    storage.append(class, &after).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Every intact record comes out once, in order, in a frame that opens; every other is noted
    /// as lost. A frame never hides that something is missing.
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
            let mut sent: Vec<SealedBlock> = Vec::new();
            let (mut frames, mut cursor) = (0, 0);
            loop {
                for ((w, p), lost) in written.iter().zip(&classes[class.index()]).zip(&mut lost) {
                    if let Some((rot, after)) = p.rot
                        && after == frames
                        && w.header.first_seq >= cursor
                    {
                        damage(&mut log, class, w, rot);
                        *lost = !matches!(rot, Rot::Trailer);
                    }
                }
                if reopened && frames == 0 {
                    log = DurableLog::open(log.into_storage()).unwrap().0;
                }
                let Some(built) = next_as(&mut log, class, &limits, compression) else {
                    break;
                };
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
            let noted = log.undeclared();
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

/// Every frame a class still has to send, each opened, as the first sequences of its blocks.
fn send_all(log: &mut MemLog, class: Class) -> Vec<Vec<u64>> {
    let mut frames = Vec::new();
    while let Some(built) = next_as(log, class, &Limits::default(), Compression::None) {
        let frame = opened(&built);
        assert_eq!(built.chain_after, frame.header.chain_after);
        frames.push(frame.blocks.iter().map(|b| b.first_seq).collect());
        log.mark_sent(class, built.end_seq).unwrap();
        assert!(frames.len() < 100, "the same records again and again");
    }
    frames
}

fn lost(class: Class, first_seq: u64) -> LostRange {
    LostRange {
        class,
        first_seq,
        count: 1,
    }
}

type Spoil = fn(&mut MemLog, Class, &Written);

/// What makes a record one that no frame can carry, though its checksum is right.
const UNCARRIABLE: [(&str, Spoil); 4] = [
    ("a block that is not the one hashed", |log, class, w| {
        // It still decodes: only the hash tells.
        let mut other = w.block.clone();
        *other.last_mut().unwrap() ^= 1;
        assert!(Block::decode_bounded(&other, w.header.count).is_ok());
        rewrite(log, class, w, &other, w.header.hash);
    }),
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
            rewrite(log, class, w, &two, block_hash(&two));
        },
    ),
    ("a block of another boot", |log, class, w| {
        let mut other = Block::decode_bounded(&w.block, w.header.count).unwrap();
        other.boot_id += 1;
        let other = encoded(&other).1;
        rewrite(log, class, w, &other, block_hash(&other));
    }),
];

#[test]
fn a_record_no_frame_can_carry_is_noted_as_lost_and_the_rest_goes() {
    let class = Class::P1;
    let sent: [&[&[u64]]; 3] = [&[&[1, 2]], &[&[0], &[2]], &[&[0, 1]]];
    for (what, spoil) in UNCARRIABLE {
        for (bad, sent) in (0u64..).zip(sent) {
            let mut log = mem_log();
            let written: Vec<Written> = (0..3).map(|_| write(&mut log, class, 1)).collect();
            spoil(&mut log, class, &written[bad as usize]);

            assert_eq!(send_all(&mut log, class), sent, "{what}, record {bad}");
            assert_eq!(log.undeclared(), [lost(class, bad)], "{what}, record {bad}");

            // Nothing from the loss on is trimmed until a gap declares it.
            log.ack(class, 3, 3).unwrap();
            assert_eq!(log.first_retained_seq(class), Ok(bad), "{what}");
            assert_eq!(log.backed_up_next(class), bad, "{what}");
            log.release(lost(class, bad));
            log.ack(class, 3, 3).unwrap();
            assert_eq!(log.used(), 0, "{what}, record {bad}");

            // And the class goes on.
            write(&mut log, class, 1);
            assert_eq!(send_all(&mut log, class), [[3]], "{what}, record {bad}");
        }
    }
}

#[test]
fn records_no_frame_can_carry_are_noted_one_by_one() {
    let class = Class::P2;
    for (what, spoil) in UNCARRIABLE {
        let mut log = mem_log();
        let written: Vec<Written> = (0..6).map(|_| write(&mut log, class, 1)).collect();
        for bad in [0, 1, 3, 4] {
            spoil(&mut log, class, &written[bad]);
        }
        assert_eq!(send_all(&mut log, class), [[2], [5]], "{what}");
        let noted = [0, 1, 3, 4].map(|bad| lost(class, bad));
        assert_eq!(log.undeclared(), noted, "{what}");
        // Uploaded again from the start, they are passed over as before.
        log.rewind(class, 0).unwrap();
        assert_eq!(send_all(&mut log, class), [[2], [5]], "{what}");
        assert_eq!(log.undeclared(), noted, "{what}");
    }
}

#[test]
fn a_record_no_frame_can_carry_is_declared_as_a_gap() {
    for (what, spoil) in UNCARRIABLE {
        let mut log = mem_log();
        let written = write(&mut log, Class::P1, 1);
        write(&mut log, Class::P1, 1);
        let (mut log, recovery) = DurableLog::open(log.into_storage()).unwrap();
        let (mut rec, mut sealed) = (Recorder::new(RecorderConfig::default(), 2), Vec::new());
        rec.start(&recovery, Restart::PowerCut, 0, &mut log, &mut sealed)
            .unwrap();
        spoil(&mut log, Class::P1, &written);
        assert_eq!(send_all(&mut log, Class::P1), [[1]], "{what}");

        rec.tick(1_000, &mut log, &mut sealed).unwrap();
        assert!(log.undeclared().is_empty(), "{what}");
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
