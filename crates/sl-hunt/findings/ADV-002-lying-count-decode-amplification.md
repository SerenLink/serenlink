# ADV-002: A batch that understates its record count makes the server allocate ~33 MiB from 62 bytes

- **Class:** bug
- **Severity:** panic (memory exhaustion: an allocation failure aborts the process)
- **Signature:** none (hand-built hostile-device batch against `RefServer`)
- **Found with:** reading `sl-sim/src/refserver.rs::decode` and `sl-proto/src/block.rs::decode` (the v1 codec, since removed), confirmed with a counting allocator
- **Test:** `tests/findings_adversary.rs::adv_002_a_lying_record_count_lets_a_small_frame_allocate_40x_its_blocks` (rebuilt with format 2, where a frame takes the place of a batch)
- **Fixed:** the block is decoded against the count its batch claims (`Block::decode_bounded`)

## Reproduction

An authenticated device sends one P0 `Batch`, `count: 1`, `format_version: 1`, zstd, with the
correct hash of a valid block just under `MAX_BLOCK_BYTES`: one Bool column of 524 272 samples
(two bytes each, all zero). Packed, the block is 62 bytes.

The server decodes it, sees `record_count() != count`, alerts `Quarantined` and moves on — but
peak heap during that one `on_message` is **34 601 984 bytes**, against the harness design's
bound of 4 x `MAX_BLOCK_BYTES` = 4 194 304.

## What happens

1. `refserver.rs:508` checks `batch.count > MAX_RECORDS` against the batch's **claim** (1).
2. `refserver.rs:512` decompresses 62 bytes to 1 MiB (allowed: within `MAX_BLOCK_BYTES`).
3. `refserver.rs:513` the hash matches (the device computed it).
4. `refserver.rs:516` `Block::decode` builds, for one column of `n` samples: a `Vec<u64>` of
   times (`block.rs:195`, 8n bytes), a `Vec<Value>` (`block.rs:319`, 32n bytes) and the zipped
   `Vec<(u64, Value)>` (`block.rs:202`, 40n bytes). With n ~ 512k that is ~40 MiB.
5. Only then, `refserver.rs:517`, is the actual record count compared with the claim.

So `MAX_RECORDS` bounds nothing for a device willing to lie, and the decode cost of a block is
~40x its decoded size and ~500 000x its wire size. A handful of sessions sending this in a loop
is a cheap memory-exhaustion attack on whatever implements this (the gateway is meant to match
`RefServer`).

The same amplification applies to a truncated or otherwise invalid block: the allocations in
step 4 happen before the reader runs out (`count()` only checks that `n` does not exceed the
remaining bytes, and each sample costs as little as one byte to claim).

## Suspected cause (hypothesis)

`crates/sl-sim/src/refserver.rs:508-517`: the record limit is applied to the claimed count, not
to what the block itself declares while decoding. `crates/sl-proto/src/block.rs:191-207` (v1) has no
cap on records per block and pre-allocates `n` per-sample structures. A fix would bound records
inside `Block::decode` (e.g. a `decode_with_limit(max_records)` that fails once the running total
exceeds the claim / `MAX_RECORDS`), so the check really happens before the work.

## Spec reference

Two rules: at most 65 536 records per batch, checked before anything is decompressed; and no call
may allocate more than 4 x `MAX_BLOCK_BYTES` for hostile bytes. For the second, `decode_alloc.rs`
only exercises lengths that exceed the input, never a block that is valid and wide.

## Variants

- `Block::decode` alone on the same 1 MiB raw block: same allocation, same cause.
