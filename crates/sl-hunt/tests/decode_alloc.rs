//! No decode of hostile bytes may allocate more than four times what the blocks of a frame may
//! take, and beyond that only what its record limit lets a block hold. This binary holds a
//! single test, because the counting allocator is shared by every thread.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use sl_proto::auth::{KeySigner, Signer};
use sl_proto::compress::{Compression, compress, decompress};
use sl_proto::ids::Class;
use sl_proto::record::Kind;
use sl_proto::v2::block::{Block, Define};
use sl_proto::v2::frame::{self, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS};
use sl_proto::value::{Value, ValueType};
use sl_proto::varint::put_u64;
use sl_proto::wire::Envelope;
use sl_server_core::test_identity::{SealAs, frame_of};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Bytes allocated at the high point of `f`, beyond what was allocated when it started.
fn peak_during(f: impl FnOnce()) -> usize {
    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    f();
    PEAK.load(Ordering::Relaxed) - base
}

const LIMIT: usize = 4 * MAX_FRAME_BLOCKS_BYTES;
/// What decoding a block may allocate per record the limit lets it hold. The largest record in
/// memory is a `Define`, and a vector that grows by doubling briefly holds half as much again;
/// but no block of nothing else is as long as the limit, since each takes several bytes.
const PER_RECORD: usize = 128;
/// What a block decoded against a frame's whole record limit may allocate.
const BLOCK_LIMIT: usize = PER_RECORD * MAX_FRAME_RECORDS as usize;

fn signer() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

fn encoded(block: &Block) -> Vec<u8> {
    let mut raw = Vec::new();
    block.encode(&mut raw).expect("a block the format allows");
    raw
}

/// `block` as the only one of a signed frame.
fn signed(block: Block) -> Vec<u8> {
    let seal_as = SealAs {
        device: [1; 16],
        epoch: [2; 16],
        class: Class::P0,
        first_seq: 0,
        chain_before: [0; 32],
    };
    frame_of(&signer(), &seal_as, &[block]).frame
}

/// Blocks of as many records as a frame may hold, in the shapes that cost the most to hold: up
/// to the record limit, or to the bytes a frame's blocks may take.
fn fullest_blocks() -> Vec<(&'static str, Block)> {
    let mut one_column = Block::new(1, 1, 0);
    let mut many_columns = Block::new(1, 1, 0);
    let mut blobs = Block::new(1, 1, 0);
    let mut defines = Block::new(1, 1, 0);
    for i in 0..MAX_FRAME_RECORDS {
        one_column.push_sample(1, None, u64::from(i), Value::Bool(true));
    }
    for i in 0..25_000 {
        many_columns.push_sample(i, None, 0, Value::Bool(true));
        blobs.push_sample(1, None, u64::from(i), Value::Blob(vec![1; 8]));
    }
    for i in 0..20_000 {
        defines.defines.push(Define {
            local_id: i,
            stable_key: 0,
            path: String::new(),
            source: 0,
            value_type: ValueType::Bool,
            unit: String::new(),
            kind: Kind::Linear,
            scale: None,
            heartbeat_ms: 0,
        });
    }
    vec![
        ("one column", one_column),
        ("a column per sample", many_columns),
        ("blobs", blobs),
        ("defines", defines),
    ]
}

fn check(what: &str, input: &[u8]) {
    let block = peak_during(|| drop(Block::decode_bounded(input, MAX_FRAME_RECORDS)));
    assert!(
        block <= LIMIT + BLOCK_LIMIT,
        "{what}: a block's decode allocated {block} bytes"
    );
    let zstd = peak_during(|| drop(decompress(Compression::Zstd, input, MAX_FRAME_BLOCKS_BYTES)));
    assert!(zstd <= LIMIT, "{what}: decompress allocated {zstd} bytes");
    let env = peak_during(|| drop(Envelope::decode(input)));
    assert!(
        env <= LIMIT,
        "{what}: Envelope::decode allocated {env} bytes"
    );
    let opened = peak_during(|| drop(frame::open(input, &signer().public_key())));
    assert!(
        opened <= LIMIT + BLOCK_LIMIT,
        "{what}: frame::open allocated {opened} bytes"
    );
}

#[test]
fn no_decode_allocates_beyond_its_bound() {
    // Lengths that claim far more than the input holds.
    let mut lying = vec![2u8, 1];
    for _ in 0..2 {
        put_u64(&mut lying, 1);
    }
    put_u64(&mut lying, u64::MAX / 2);
    check("block claiming 2^63 defines", &lying);
    let mut columns = vec![2u8, 1];
    for _ in 0..6 {
        put_u64(&mut columns, 0);
    }
    put_u64(&mut columns, 1);
    put_u64(&mut columns, 1);
    columns.push(0);
    put_u64(&mut columns, 1 << 40);
    check("column claiming 2^40 samples", &columns);
    // A zstd frame header that declares a 4 GiB content size.
    check(
        "zstd frame declaring 4 GiB",
        &[
            0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ],
    );

    // ADV-002. One column of equal samples takes about a byte in this format, whatever their
    // number. Against a record limit it is given up on at the column's count.
    let mut run = Block::new(1, 1, 0);
    for _ in 0..MAX_FRAME_RECORDS {
        run.push_sample(1, Some(0), 0, Value::F64(1.0));
    }
    let wide = encoded(&run);
    assert!(wide.len() < 100, "a run of {} bytes", wide.len());
    for limit in [0, 1, MAX_FRAME_RECORDS - 1] {
        let peak = peak_during(|| assert!(Block::decode_bounded(&wide, limit).is_err()));
        assert!(
            peak <= 1024,
            "a block over a limit of {limit} records allocated {peak} bytes"
        );
    }
    // A block that holds as much as a frame allows is decoded, and what that costs is set by the
    // limit, whatever the size of the block. So is the frame it comes in.
    for (name, block) in fullest_blocks() {
        let raw = encoded(&block);
        assert!(raw.len() <= MAX_FRAME_BLOCKS_BYTES, "{name}");
        let peak = peak_during(|| {
            assert!(
                Block::decode_bounded(&raw, MAX_FRAME_RECORDS).is_ok(),
                "{name}"
            )
        });
        assert!(
            peak <= BLOCK_LIMIT,
            "{name}: decoding {} records allocated {peak} bytes, bound {BLOCK_LIMIT}",
            block.record_count()
        );
        let frame = signed(block);
        let peak = peak_during(|| {
            assert!(
                frame::open(&frame, &signer().public_key()).is_ok(),
                "{name}"
            )
        });
        assert!(
            peak <= LIMIT + BLOCK_LIMIT,
            "{name}: opening its frame allocated {peak} bytes"
        );
    }

    let mut b = Block::new(1, 1, 0);
    for i in 0..200 {
        b.push_sample(1, None, i * 1000, Value::F64(i as f64));
    }
    let raw = encoded(&b);
    let packed = compress(Compression::Zstd, &raw).unwrap();
    let frame = signed(b);
    let mut rng = SmallRng::seed_from_u64(1);
    for case in 0..3000 {
        let mut input = [&raw, &packed, &frame][case % 3].clone();
        for _ in 0..rng.gen_range(1..4) {
            let i = rng.gen_range(0..input.len());
            input[i] = rng.r#gen();
        }
        if rng.gen_bool(0.3) {
            input.truncate(rng.gen_range(0..input.len()));
        }
        check(&format!("mutation {case}"), &input);
    }
}
