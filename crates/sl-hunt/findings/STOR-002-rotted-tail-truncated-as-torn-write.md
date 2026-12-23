# STOR-002: A sealed frame that rots at the end of its class is truncated at boot as a torn write, and no gap declares it

- **Class:** spec-gap
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Corrupt` (shared with STOR-001)
- **Found with:** `sl-hunt run --profile storage --seeds 0..1000`: the shrink of seed 0 lands on
  a class holding a single frame (`Record 14; Record 1; Corrupt class 2 at 0`). Lead 1 of
  `HUNTING.md`, second half.
- **Test:** `tests/findings_storage.rs::stor_002_prematuretrim`
- **Fixed:** declare before destroy (`README.md`, "Declare before destroy")

## Reproduction

```rust
Scenario { profile: Storage, devices: 1, capacity: 65536, zstd: true, ops: vec![
    Record { dev: 0, seconds: 15 },          // one sealed P2 frame, seq 0..2
    Corrupt { dev: 0, class: 2, at: 0 },     // its header's magic byte
    Reboot { dev: 0 },
]}
```

```
PrematureTrim after op 1 (Corrupt): class 2: block 99d532a6 (seq 0..2) made by device 0 left
device 0's readable log before any backup held it, and no gap declares it
```

Unlike STOR-001 a reboot does not help: the loss is made silent by `open` itself. With two P0
frames and the older one rotted, the same reboot reports a `Corrupt` gap and the run passes.

## What happens

1. P2 holds one frame, `0..2`, sealed long ago (a `Sealed` was reported; the append returned
   `Ok`). Its header rots.
2. On reboot `DurableLog::open` scans P2, finds no valid frame, and sets `valid_end = start`.
3. Everything from `valid_end` to the end is counted in `truncated_bytes` and truncated, exactly
   like the half-written frame of a power cut. `recovery.corrupt` only ever names ranges
   *before* a valid frame, so nothing is reported.
4. The recorder ignores `truncated_bytes`. No `Gap` of any reason is written. If the metadata's
   `next_seq` is behind, the sequence numbers are even handed out again.

Any run of rotted frames at the end of a class (header or payload) behaves the same way: the
newest durable data of a class is exactly what has most likely not been uploaded yet.

## Suspected cause (hypothesis)

- `crates/sl-core/src/log.rs:222-226`: every byte after the last valid frame is treated as a torn
  tail. A torn append can only ever be the *last* frame, and only one frame's worth of bytes, but
  the code truncates any number of complete-length frames without saying so.
- `crates/sl-core/src/recorder.rs:105-120`: `report_recovery` reads only `recovery.corrupt`;
  `truncated_bytes` never becomes a gap. The `power_off` gap a power cut should leave is not
  implemented either, so even a genuine torn tail is silent.
- `crates/sl-core/src/log.rs:230-235`: when the metadata is ahead of the newest readable frame the
  sequence is kept from the metadata, so the loss is detectable (`meta.next_seq` >
  newest end) but not reported.

## Spec reference

The rule: at boot, only trailing frames that fail their CRC at the write head are truncated. That
permits the truncation but is silent on reporting it, and does not distinguish a torn write
(never sealed, never `Sealed`) from a whole sealed frame that rotted later. A power cut was also
to leave a `power_off` gap: no such gap is written. Rot of the newest frame was accepted only
*after upload*.

## Variants

- Payload rot of the last frame of any class, then reboot.
- Several trailing frames rotted: all truncated, none reported.
