//! No decode of hostile bytes may allocate more than four times `MAX_BLOCK_BYTES`, except a
//! block decoded against a record limit, whose bound is set by that limit. This binary holds
//! a single test, because the counting allocator is shared by every thread.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use sl_proto::block::{Block, MAX_BLOCK_BYTES};
use sl_proto::compress::{Compression, compress, decompress};
use sl_proto::record::{Define, Kind};
use sl_proto::value::{Value, ValueType};
use sl_proto::varint::put_u64;
use sl_proto::wire::Envelope;
use sl_sim::refserver::MAX_RECORDS;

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

const LIMIT: usize = 4 * MAX_BLOCK_BYTES;
/// What decoding a block may allocate per record the limit lets it hold. The largest record
/// in memory is a `Define`, and a vector that grows by doubling briefly holds half as much
/// again.
const PER_RECORD: usize = 128;

/// Blocks of exactly `MAX_RECORDS` records, in the shapes that cost the most to hold.
fn fullest_blocks() -> Vec<(&'static str, Vec<u8>)> {
    let mut one_column = Block::new(1, 1);
    let mut many_columns = Block::new(1, 1);
    let mut blobs = Block::new(1, 1);
    let mut defines = Block::new(1, 1);
    for i in 0..MAX_RECORDS {
        one_column.push_sample(1, u64::from(i), Value::Bool(true));
        many_columns.push_sample(i, 0, Value::Bool(true));
        blobs.push_sample(1, u64::from(i), Value::Blob(vec![1; 8]));
        defines.defines.push(Define {
            local_id: i,
            stable_key: 0,
            path: String::new(),
            source: 0,
            value_type: ValueType::Bool,
            unit: String::new(),
            kind: Kind::Linear,
        });
    }
    [
        ("one column", one_column),
        ("a column per sample", many_columns),
        ("blobs", blobs),
        ("defines", defines),
    ]
    .into_iter()
    .map(|(name, block)| {
        let mut raw = Vec::new();
        block.encode(&mut raw);
        assert!(raw.len() <= MAX_BLOCK_BYTES);
        (name, raw)
    })
    .collect()
}

fn check(what: &str, input: &[u8]) {
    let block = peak_during(|| drop(Block::decode(input)));
    assert!(
        block <= LIMIT,
        "{what}: Block::decode allocated {block} bytes"
    );
    let zstd = peak_during(|| drop(decompress(Compression::Zstd, input, MAX_BLOCK_BYTES)));
    assert!(zstd <= LIMIT, "{what}: decompress allocated {zstd} bytes");
    let env = peak_during(|| drop(Envelope::decode(input)));
    assert!(
        env <= LIMIT,
        "{what}: Envelope::decode allocated {env} bytes"
    );
}

#[test]
fn no_decode_allocates_beyond_its_bound() {
    // Lengths that claim far more than the input holds.
    let mut lying = vec![1u8];
    for _ in 0..3 {
        put_u64(&mut lying, 1);
    }
    put_u64(&mut lying, u64::MAX / 2);
    check("block claiming 2^63 defines", &lying);
    let mut columns = vec![1u8];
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

    // ADV-002. A valid block just under the size limit: one Bool column of half a million
    // samples. Decoded without a limit it costs some forty times its size. Against the
    // record limit it is given up on at the column's count.
    let n = (MAX_BLOCK_BYTES - 32) / 2;
    let mut wide = vec![1u8];
    for _ in 0..5 {
        put_u64(&mut wide, 0);
    }
    put_u64(&mut wide, 1);
    put_u64(&mut wide, 1);
    wide.push(4);
    put_u64(&mut wide, n as u64);
    wide.extend(std::iter::repeat_n(0u8, 2 * n));
    for limit in [0, 1, MAX_RECORDS] {
        let peak = peak_during(|| assert!(Block::decode_bounded(&wide, limit).is_err()));
        assert!(
            peak <= 1024,
            "a block over a limit of {limit} records allocated {peak} bytes"
        );
    }
    assert_eq!(Block::decode(&wide).map(|b| b.record_count()), Ok(n as u32));
    // A block that holds exactly as many records as the limit allows is decoded, and what
    // that costs is set by the limit, whatever the size of the block.
    for (name, raw) in fullest_blocks() {
        let peak = peak_during(|| assert!(Block::decode_bounded(&raw, MAX_RECORDS).is_ok()));
        let bound = PER_RECORD * MAX_RECORDS as usize;
        assert!(
            peak <= bound,
            "{name}: decoding {MAX_RECORDS} records allocated {peak} bytes, bound {bound}"
        );
    }

    let mut raw = Vec::new();
    let mut b = Block::new(1, 1);
    for i in 0..200 {
        b.push_sample(1, i * 1000, Value::F64(i as f64));
    }
    b.encode(&mut raw);
    let packed = compress(Compression::Zstd, &raw).unwrap();
    let mut rng = SmallRng::seed_from_u64(1);
    for case in 0..2000 {
        let base = if case % 2 == 0 { &raw } else { &packed };
        let mut input = base.clone();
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
