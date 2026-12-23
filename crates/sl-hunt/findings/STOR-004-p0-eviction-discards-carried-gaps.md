# STOR-004: When P0 evicts its own frames, the gap records they carried are discarded, so earlier P1/P2 (and P0) evictions become undeclared

- **Class:** bug
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Record` (shared with STOR-003); `SilentLoss:Heal` when the
  evicted blocks were sealed and lost within one op
- **Found with:** `sl-hunt run --profile baseline --capacity 16384 --without PowerCut --seeds
  0..200`: 197 of 200 seeds (98.5%) `PrematureTrim:Record`, 3 `SilentLoss:Heal`. In `storage
  --without Corrupt` it is most of the 523 `PrematureTrim:Record` seeds. Lead 3 of `HUNTING.md`.
- **Test:** `tests/findings_storage.rs::stor_004_prematuretrim`
- **Fixed:** declare before destroy (`README.md`, "Declare before destroy")

## Reproduction

No fault, no connection: a device that stays offline long enough to fill its store.

```rust
Scenario { profile: Storage, devices: 1, capacity: 4096, zstd: true,
    ops: (0..10).map(|_| Record { dev: 0, seconds: 10 }).collect() }
```
```
PrematureTrim after op 5 (Record): class 1: block 481d7893 (seq 0..14) made by device 0 left
device 0's readable log before any backup held it, and no gap declares it
```

Op 5 is where the P1 block was evicted (correctly, with a gap). The gap itself is lost at op 9.
`Record { seconds: 400 }` at capacity 16384 fails the same way as `SilentLoss:Heal`.

## What happens

Decoding every P0 frame the log holds after each op:

| after op | P0 held from | P1 held from | gaps carried by held P0 frames |
|---|---|---|---|
| 5 | 0 | 62 | `P2 0..6`, `P1 0..14`, `P1 14..38` |
| 7 | 19 | 164 | … plus `P0 0..17` |
| 9 | 63 | 206 | `P1 14..206`, `P2 6..14`, `P0 0..61` — **`P1 0..14` and `P2 0..6` are gone** |

1. P2 and P1 fill the store and are evicted; each eviction is declared in P0, as the
   design says.
2. With P1 and P2 empty, sealing P0 evicts the oldest P0 frame. `note_lost` writes a gap for
   that frame's own sequence range, and nothing else.
3. The evicted P0 frame was the one carrying `P1 0..14` and `P2 0..6`. Those declarations are
   gone, and no later gap names those ranges.

The same happens to P0's own eviction gaps once the frames carrying them are evicted in turn
(`Record 600` at 16 KiB: `class 0: block 7f90e764 (seq 0..3)`).

## Suspected cause (hypothesis)

- `crates/sl-core/src/recorder.rs:245-253` (`make_room`) with `crates/sl-core/src/log.rs:408-426`
  (`evict_oldest`): a P0 frame is evicted by header alone; the `Gap` records in its payload are
  never carried forward.
- `crates/sl-core/src/recorder.rs:266-288` (`note_lost`): the replacement gap names only the
  evicted range. Merging happens only with the last gap of the open block, so it cannot absorb
  older declarations either.

The design's premise, "P0 is evicted last, so the report outlives the data", fails exactly when
P0 is evicted, which a long enough offline stretch always reaches.

## Spec reference

The rule: gaps are explicit, and written into P0, the class evicted last, so that the report
outlives the data it describes.

## Variants

- `baseline --capacity 16384 --without PowerCut`: 98.5% of seeds.
- `SilentLoss:Heal` seeds in `baseline --capacity 16384` and `storage` (blocks sealed and evicted
  inside one long `Record`).
- Capacities of one to a few blocks (swept 60..1200 bytes in steps of 20, both compressions,
  `Record 30` with and without `Flush`, and with an upload in between): from 140 bytes upward
  every capacity fails `SilentLoss:Heal`, typically `class 0: block 7f90e764 (seq 0..3)`. With
  room for one P0 frame, each P0 seal evicts the previous frame, and with it the gap for the
  one before.
- Same shape on the drop path, from reading the code: `drop_block` (`recorder.rs:220-236`)
  discards a P0 block whole, including any gap records in it, and writes a gap only for the
  dropped block's own range.
