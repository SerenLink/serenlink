# STOR-005: The backup mark is persisted above an undeclared rotted frame, so after a restart `open` takes the rot for trimmed data and it is never declared

- **Class:** bug
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Corrupt`
- **Found with:** `sl-hunt run --profile storage --seeds 0..2000`: 10 of 2000 seeds
  `PrematureTrim:Corrupt`, first 319 (the README's "Lead (seed 319)"). Six of the ten are this
  cause: 319, 595, 609, 621, 1039, 1522. The other four are not (see Variants).
- **Test:** `tests/findings_storage.rs::stor_005_prematuretrim` (a crash),
  `tests/findings_storage.rs::stor_005_power_cut` (the shrunk seed 319, with a power cut)
- **Fixed:** `ack` keeps the lower of the server's backup mark and the first undeclared loss (`README.md`, "Declare before destroy")

## Reproduction

```rust
Scenario { profile: Storage, devices: 1, capacity: 65536, zstd: false, ops: vec![
    Record { dev: 0, seconds: 29 },              // P0 frames 0..3, 3..5, ..., 27..29
    Corrupt { dev: 0, class: 0, at: 423879 },    // P0 byte 375: the version byte of frame 9..11's header
    Connect { dev: 0 },
    Pump { dev: 0 },                             // uploads P0 without 9..11; server commits 29
    Backup,
    Pump { dev: 0 },                             // Ack backed 29 for every class
    Reboot { dev: 0 },                           // a crash: no flush, no tick in between
] }
```
```
PrematureTrim after op 1 (Corrupt): class 0: block c5fe6254 (seq 9..11) made by device 0 left
device 0's readable log before any backup held it, and no gap declares it
```

`sl-hunt shrink --profile storage --seed 319` gives the same shape with a `PowerCut { after_bytes:
237 }` before the `Backup` in place of the `Reboot`: 237 bytes let the P1 metadata write (153 bytes)
land and tear the P2 one, and the device reboots.

## What happens

1. The header of P0 frame 9..11 rots. The upload scan steps over it and notes `[9, 11)` as an
   undeclared loss in the log's RAM `rot` list (`peek_unsent`). The server commits past the hole,
   as sequence jumps allow, up to 29.
2. The backup Ack arrives with `backed_up_next = 29` for P0. `ack` correctly trims only the frames
   below the undeclared range (0..9) and keeps the rotted frame. But it first sets
   `meta.backed_up_next[P0] = 29` (`log.rs:563`), unconditionally.
3. The P1 Ack trims all of P1, which empties the class, so `persist` writes the metadata, now
   carrying `backed_up_next[P0] = 29`.
4. The device restarts before any `tick` or `flush` declares the rot. The RAM `rot` list is gone.
5. `DurableLog::open` scans P0 with `reporting_from(meta.backed_up_next)` (`log.rs:336`). The rotted
   frame is now the first thing in the class: bytes skipped before the first sound frame (11..13)
   are reported only from 29 up, on the assumption that everything below the mark was trimmed
   because the server holds it. 11 < 29, so nothing is reported. `Recovery::corrupt` is empty.
6. Nothing ever declares 9..11. The next `ack` trims the rotted bytes along with the frames after
   them. The server never held it.

The same reference poisons eviction after the restart: `front_seq` is initialised from the same
persisted mark (`log.rs:371`), and `eviction_gaps` declares each victim class from
`front_seq.min(frames[0].first_seq)` (`recorder.rs:407`), which is 11 here. An eviction of these
frames would not cover 9..11 either.

## Suspected cause (hypothesis)

- `crates/sl-core/src/log.rs:563`: `ack` stores the server's `backed_up_next` in the metadata even
  when an undeclared loss lies below it. The trim honours the `rot` list (`log.rs:565-571`); the
  persisted mark does not.
- `crates/sl-core/src/log.rs:336` (`open`) and `log.rs:371` (`front_seq`): both take that persisted
  mark as the point below which nothing undeclared can exist. That holds for the server's copy only
  when the server actually received everything below its mark, which a sequence jump over rot
  breaks.

The README's suggested fix fits: never let the persisted reference for front losses pass the
first undeclared loss of the class, for instance by persisting `min(backed_up_next, lowest
undeclared first_seq)`.

## Spec reference

Declare before destroy: the log never destroys a record that no durable gap declares. The design
held that the RAM rot list is safe across a restart because "after a reboot the rot is still on
disk, so `open` finds it again". Here `open` does not find it: the persisted mark tells it not to
look.

## Variants

Every `storage 0..2000` failure, and each shrunk form, was replayed on a scratch build carrying a
candidate fix (in `ack`, persist `min(server mark, lowest undeclared first_seq)` as
`backed_up_next`), and separately on one that carries the per-boot summary across a restart
(residual 2 made moot). Neither was committed; they only sort seeds by cause.

- **This cause**: seeds 319, 595, 609, 621, 1039 and 1522 pass with the candidate fix, all
  `PrematureTrim:Corrupt`. Shrunk, 319, 609, 621 and 1039 keep this cause: 7–10 ops, each a header
  `Corrupt` (P0, or P1 at its magic byte in 621), an upload past it, Acks carrying a backup mark,
  and a power cut or reboot before the next `tick`. 595 and 1522 shrink to residual 2 instead
  (their shrunk forms pass only with the summary carried): the shrinker keeps the signature, not
  the cause, and both share `PrematureTrim:Corrupt`. 609 also passes with the residual-2 build.
- **Not this cause**, although the README counted them under the lead: 1052, 1495 and 1993 pass
  only with the residual-2 build (residual 2), shrunk or not; 872 passes with neither (a P2 newest
  header rotted in two bits, the run-time face of residual 1).
