# STOR-003: An eviction is durable at once while its gap waits in RAM, so a restart or power cut, even a clean stop after `flush`, loses the declaration

- **Class:** bug
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Flush`, `PrematureTrim:Record` (the latter shared with STOR-004);
  `SilentLoss:Heal` when the evicted block was sealed in the same op
- **Found with:** `sl-hunt run --profile storage --seeds 0..1000 --without Corrupt`: 17 seeds
  `PrematureTrim:Flush`, part of 523 `PrematureTrim:Record`. Leads 2 and 4 of `HUNTING.md`,
  folded together: they are one cause.
- **Test:** `tests/findings_storage.rs::stor_003_prematuretrim` (clean stop),
  `tests/findings_storage.rs::stor_003_power_cut`
- **Fixed:** declare before destroy (`README.md`, "Declare before destroy")

## Reproduction

A clean stop, the way `Recorder::flush` documents it ("Call before a clean stop"):

```rust
Scenario { profile: Storage, devices: 1, capacity: 4096, zstd: true, ops: vec![
    Record { dev: 0, seconds: 49 },
    Flush { dev: 0 },
    Reboot { dev: 0 },
]}
```
```
PrematureTrim after op 1 (Flush): class 2: block 99d532a6 (seq 0..2) made by device 0 left
device 0's readable log before any backup held it, and no gap declares it
```

A power cut:

```rust
    Record { dev: 0, seconds: 51 },
    PowerCut { dev: 0, after_bytes: 0 },
    Record { dev: 0, seconds: 1 },
```
```
PrematureTrim after op 2 (Record): class 2: block 99d532a6 (seq 0..2) ...
```

`Record 49; Flush` alone, and `Record 51` alone, pass: the heal's next flush seals the gap.
A sweep of `Record n` (n = 1..400, capacity 4096) followed by `Flush; Reboot`, by `Reboot`, or
by `PowerCut 0; Record 1` fails for most n from 49 on, while `Record n` alone passes.

## What happens

1. The store is full. Sealing a P1 or P2 block gets `Full`; `make_room` calls
   `log.evict_oldest(P2)`, which trims the front of P2 at once: durable.
2. `note_lost` then pushes a `BufferEvicted` gap into the *open* P0 block, in RAM.
3. Clean stop: `flush` seals P0 first, then P1, then P2 (`Class::ALL` order). The eviction
   happens while sealing P1/P2, after P0 was sealed, so the gap is left in a new open P0 block.
   The restart drops open blocks. Power cut: the gap is in the open P0 block until the next
   P0 seal, up to 1 s later; the cut lands in between (in the second reproduction the eviction
   even happens in the op of the cut: `MemStorage::append` refuses with `Full` before the cut
   is charged, the trim goes through, and the retried append is the write that dies).
4. After reboot the evicted range is gone from the log and no gap anywhere names it.

## Suspected cause (hypothesis)

- `crates/sl-core/src/recorder.rs:249-251`: `evict_oldest` (durable) runs before `note_lost`
  (RAM only), and nothing makes the declaration durable before, or together with, the trim.
- `crates/sl-core/src/recorder.rs:266-288`: `note_lost` writes into `open[P0]`, which is lost by
  any restart.
- `crates/sl-core/src/recorder.rs:148-150`: `flush` seals classes once each in P0, P1, P2 order,
  so a gap created while sealing P1 or P2 is never sealed by the flush meant to precede a clean
  stop.

## Spec reference

The rule: gaps are explicit, and written into P0, the class evicted last, so that the report
outlives the data it describes. Eviction goes lowest class first, and is marked.

## Variants

- `Record n; Reboot` for many n at capacity 4096: `SilentLoss:Heal` (the evicted block was
  sealed and evicted inside one op, so I3 never saw it held).
- Lead 2 (`Record…; Flush; PowerCut 0; Record 2s`) and lead 4 (`PrematureTrim:Flush`, 2% of
  storage seeds).
- `drop_block` (`recorder.rs:220-236`) has the same shape: `log.skip` persists the skipped
  sequence range while the gap naming it is in RAM. Not visible to the oracle, because a dropped
  block was never durable.
