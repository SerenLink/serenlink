# STOR-007: In a store barely larger than the reserve, rot leaves a declaration that can never be written: the device declares nothing and stores nothing more

- **Class:** bug (rot invisible to eviction) and spec-gap (an owed declaration's eviction must free
  more than the store holds)
- **Severity:** data-loss (owed gaps live in RAM and die with the next restart); wedge (every block
  after it is dropped, and its declaration owed too)
- **Signature:** `SilentLoss:Heal`, `PrematureTrim:Corrupt`, `PrematureTrim:Record` at small
  capacity
- **Found with:** `sl-hunt run --profile storage --capacity 600 --seeds 0..300`: 250 of 300 seeds
  fail (`SilentLoss:Heal` 153, `PrematureTrim:Corrupt` 72, `PrematureTrim:Record` 25). At
  `--capacity 700`: 48 of 300. With `--without Corrupt` both are clean, and so are capacities from
  1000 up once STOR-005 and residual 2 are set aside (below).
- **Test:** `tests/findings_storage.rs::stor_007_the_smallest_store_declares_what_rots` (format 2: a store must hold twice the reserve of 1536 bytes, and in one that does it does not happen)
- **Accepted:** 2026-11-14, as residual 4 of declare before destroy (`README.md`): no real store is under 1 KiB, and a shell refuses to open one that small.

## Reproduction

```rust
Scenario { profile: Storage, devices: 1, capacity: 600, zstd: false, ops: vec![
    Record { dev: 0, seconds: 6 },
    Corrupt { dev: 0, class: 0, at: 0 },
] }
```
```
SilentLoss after op 2 (Heal): class 0: block 9e113c2e (seq 3..4) made by device 0 is on neither the
server nor any device, and no gap declares it
```

600 bytes is the reserve (512) plus 88, room for one 84-byte P0 frame: the "store barely larger
than 512 + one frame" of the playbook.

## What happens

1. At 600 bytes, data blocks are dropped (they do not fit beside the reserve) and each drop is
   declared. Declarations evict older declarations, carrying their gaps forward. After `Record 6`
   the store holds one frame, P0 declaration 11..12 (76 bytes, offsets 152..228), which carries
   everything this boot lost.
2. Its magic byte rots.
3. The next dropped block's declaration (or the rot's, once the upload scan finds it) is larger than
   `capacity − DECLARATION_MAX` leaves (`recorder.rs:459-460`: 76 + ~120 > 148), so `declare` sends
   it through `make_room(class, 0)` (`recorder.rs:461-469`).
4. `make_room` plans with `front_frames`, which sees only frames whose header parses
   (`log.rs:623-634`). P0 holds nothing else, P1 and P2 are empty: `freed` is 0, and `make_room`
   returns `Ok(false)` (`recorder.rs:336-337`). The declaration is owed.
5. This repeats for every later block: each is dropped, its gap added to `owed`. Five rounds of
   `flush` + `Record 3` after the rot leave `used` at 76 and the ledger at 3 entries: nothing written.
   The upload finds no sound frame to send, so the server never hears of any loss. A restart drops
   `owed`, and the summary with it.

Two things stand in the way, and in the scratch builds used to sort seeds both had to change before
capacity 600 passed:

- **(a) Rotted bytes cannot be evicted.** `plan_eviction` frees only through the end of a frame
  `front_frames` found. Bytes that are no longer a frame are freed only when a sound frame after
  them is evicted; at the tail of a class, never. The design covers a rotted front
  frame for the *gap* (`front_seq`), not for the bytes.
- **(b) An eviction must free its own declaration.** `make_room` stops only when `freed ≥ shortfall
  + declaration size` (`recorder.rs:342-350`). A declaration carrying a P0 rot repeats the per-boot
  summary, so it is larger than the 76 bytes the whole store holds; even evicting everything cannot
  pay for it, although the reserve has room for it. The design says an eviction "hands the reserve
  back whole, and the next eviction can always be declared"; with less evictable data than one
  declaration, that is not so, and owed becomes permanent.

## Suspected cause (hypothesis)

- `crates/sl-core/src/recorder.rs:373-393` (`plan_eviction`) with `crates/sl-core/src/log.rs:623-634`
  (`front_frames`): unparseable bytes at the front or tail of a class are not a plannable victim.
- `crates/sl-core/src/recorder.rs:333-351` (`make_room`): the progress rule requires freeing the
  declaration's own bytes, with no fallback when the store cannot hold that much evictable data.

## Spec reference

Declare before destroy: a declaration that cannot be written is owed, which is meant to be
transient (it goes out with the next declaration, an eviction's included), and eviction makes
progress at the smallest capacity that holds one frame and one declaration. With rot in that smallest store, it does not.

## Variants

Seeds were sorted on scratch builds (never committed) with candidate changes for each cause, plus
STOR-005's and residual 2's:

| capacity | base | with (a) and (b) changed, and STOR-005, residual 2 |
|---|---|---|
| 600 | 250 of 300 | 0 |
| 700 | 48 | 0 |
| 800 | 8 | 0 |
| 1000, 1300 | 23, 61 | 0 (all STOR-005 / residual 2) |

Changing only (a), or only (b), leaves capacity 600 and 700 failing (600: 244 and 240 seeds).
Shrinking on those scratch builds produced scenarios that fail only because of the scratch
change, so no single-cause test is given; the test above fails until both are dealt with.
