# ID-001: A rotted newest frame is truncated as a torn write, and its records are never declared lost

- **Class:** bug
- **Severity:** data-loss
- **Signature:** `PrematureTrim:Corrupt` (collides with the storage lead of the same signature; the cause is different, see below)
- **Found with:** hand-built scenarios (playbook item "rotted newest frame"); the identity profile cannot show it because `PrematureTrim:Corrupt` is skipped there
- **Test:** `tests/findings_identity.rs::id_001_rotted_newest_record_is_truncated_without_a_gap`, `tests/findings_identity.rs::id_001_rotted_newest_record_after_upload_then_restore`
- **Fixed:** declare before destroy (`README.md`, "Declare before destroy")

## Reproduction

```rust
Record { dev: 0, seconds: 20 },
Flush { dev: 0 },
Corrupt { dev: 0, class: 1, at: <last byte of P1> },   // the newest P1 frame's payload
Reboot { dev: 0 },
// heal
```

```
PrematureTrim after op 2 (Corrupt): class 1: block 05575b8c (seq 38..42) made by device 0
left device 0's readable log before any backup held it, and no gap declares it
```

The control is the same scenario with the corruption in the middle of P1 (`at: 100`): it
passes. `DurableLog::open` reports the hole as a `LostRange`, the recorder writes a `Corrupt`
gap, and the server stores it. Only the newest frame of a class goes undeclared.

## What happens

1. The device seals P1 blocks up to seq 42. The newest frame (38..42) gets a flipped payload
   byte.
2. On reboot `DurableLog::open` scans P1. The last frame's header parses and its length lies
   inside the log, but its body CRC fails, so `Scan::next_frame` skips it. The scan ends with
   `valid_end` at the end of the previous frame.
3. `open` treats everything after `valid_end` as a torn tail: it records the byte count in
   `Recovery::truncated_bytes` and truncates. Nothing goes into `Recovery::corrupt`, so
   `Recorder::report_recovery` writes no gap.
4. `next_seq` falls back to the metadata's value (or the previous frame's end), so the lost
   sequence numbers are handed out again (an accepted reuse). Records 38..42 are
   gone and nothing tells the server.

Unlike the storage lead (runtime corruption skipped without a gap, reported only by `open`),
a reboot does not repair this one: `open` itself drops the declaration.

### Variant: "nothing lost" does not survive a restore

A newest frame that rots *after upload* was meant to cost one alert and nothing else, because the
server holds it. If the server's copy is newer than its last backup and the
server is restored, both copies are gone and no gap declares the loss:

```rust
Record 10s; Flush; Connect; Pump; Backup; Pump;     // older frames backed up and trimmed
Record 10s; Flush; Pump; Cut;                        // newest frames committed, not backed up
Corrupt { class: 1, at: <last byte of P1> }; Reboot; Connect; Pump; Restore
```

```
PrematureTrim after op 10 (Corrupt): class 1: block 15fa3837 (seq 34..42) ...
```

The device reuses 34..42 (`CursorBelowMark` and a fresh epoch, as designed), the
restore rolls the server back to the backup, and the rotted block is on neither side.

## Suspected cause (hypothesis)

`crates/sl-core/src/log.rs:223-225` (`DurableLog::open`): any bytes after the last intact frame
are counted as a torn write. A torn write leaves an incomplete frame (a header that does not
parse, or a length that runs past the end of the log). A frame whose header parses and whose
full length is present, but whose body CRC fails (`log.rs:168`), is corruption, and its
`first_seq..end_seq` range belongs in `Recovery::corrupt` like a hole between frames.

## Spec reference

The design said that a newest frame that rots after upload costs one alert and loses nothing.
Before upload, or after upload followed by a restore, the records are lost, and the rule is that
every loss is declared by a `Gap` (over-reporting allowed).

## Variants

None from generated seeds: the identity profile skips `PrematureTrim:Corrupt`.
