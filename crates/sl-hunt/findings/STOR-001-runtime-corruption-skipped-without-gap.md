# STOR-001: A frame that rots while the device runs is skipped, acknowledged past and trimmed, and no gap ever declares it

- **Class:** bug
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Corrupt` (shared with STOR-002)
- **Found with:** `sl-hunt run --profile storage --seeds 0..1000`: 408 of 1000 seeds carry
  `PrematureTrim:Corrupt` (STOR-001 and STOR-002 together). Lead 1 of `HUNTING.md`.
- **Test:** `tests/findings_storage.rs::stor_001_prematuretrim`
- **Fixed:** declare before destroy (`README.md`, "Declare before destroy")

## Reproduction

```rust
Scenario { profile: Storage, devices: 1, capacity: 65536, zstd: true, ops: vec![
    Record { dev: 0, seconds: 4 },
    Corrupt { dev: 0, class: 0, at: 70 },   // payload of the oldest P0 frame
]}
```

```
PrematureTrim after op 1 (Corrupt): class 0: block 7f90e764 (seq 0..3) made by device 0 left
device 0's readable log before any backup held it, and no gap declares it
```

The same scenario with a `Reboot { dev: 0 }` after the `Corrupt` passes: `DurableLog::open` sees
the hole between two valid frames and the recorder writes a `Corrupt` gap. The generator's own
shrink of seed 0 (`Record 14; Record 1; Corrupt class 2 at 0`) also hits STOR-002, because there
the rotted frame is the only one in its class.

## What happens

1. P0 holds frames `0..3`, `3..5`, … The payload of `0..3` flips a bit; its header still parses.
2. In the heal the device connects. `peek_unsent` uses `Scan::next_frame`, which finds the header,
   fails the payload CRC, steps one byte on and resynchronises on the next frame: `3..5` is sent
   first. The server takes it as a gap ("eviction or corruption on the device") and commits to 5.
3. Backup. The Ack trims every frame whose `end_seq <= 5`. `ack` scans with `next_header`, which
   does not read payloads, so the rotted frame is trimmed along with the good one.
4. The device never reboots, so `DurableLog::open` never runs over the hole, and nothing else
   reports corruption. Records `0..3` are gone with no `Gap`.

The same happens for a rotted header (the scan skips it byte by byte) and for any class.

## Suspected cause (hypothesis)

- `crates/sl-core/src/log.rs:159-170`: `Scan::next_frame` silently steps past a frame whose payload
  fails its CRC; `log.rs:128-136` silently steps past bytes that are not a header. Neither
  reports what it skipped.
- `crates/sl-core/src/log.rs:204-221`: the only place that turns skipped sequence ranges into a
  `LostRange` is `DurableLog::open`, and `recorder.rs:105` (`report_recovery`) is the only path
  from there to a `Gap`. A device that stays up for weeks never declares rot it reads past.
- `crates/sl-core/src/log.rs:359-367`: the trim in `ack` judges frames by header alone, so the
  rotted frame is removed as soon as the mark passes it, closing the window in which a later
  reboot could still have reported it.

## Spec reference

The rule: corruption in the middle is skipped and recorded as a gap, and gaps are explicit.
Nothing said "at boot only"; the design discussed only rot of the newest frame after upload.

## Variants

- Header rot of a middle frame at runtime (any class): same path through `next_header`.
- Seeds in `identity` and `everything` that fail `PrematureTrim:Corrupt` (35–50% per the lead).
