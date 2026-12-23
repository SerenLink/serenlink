# STOR-008: When the only record a log ever held rots in its header, the outage after it is never declared

- **Class:** spec-gap
- **Severity:** data-loss (time missing without a word; the lost record itself is declared)
- **Signature:** `HiddenOutage:Heal`
- **Found with:** `sl-hunt run --profile storage --seeds 0..3000`: 1 of 3000 seeds, 1071, on the
  first weights of the format 2 faults
- **Test:** `tests/findings_storage.rs::stor_008_hiddenoutage`

## Reproduction

```rust
// one device, 64 KiB, no compression
Connect { dev: 0 },
Pump { dev: 0 },
Flush { dev: 0 },     // one P0 record, and nothing in the other classes
RotEdge { device: 0, class: 0, part: Header, bits: 2 },
Reboot { dev: 0 },
```
```
HiddenOutage after op 5 (Heal): device 0 was off from (1, 0) to (2, 0) (boot, ms), and no gap on
the server says so
```

## What happens

1. The device's first block ever is sealed. The metadata does not name it: it takes the newest
   record's boot and time only when it is next written, and nothing has been trimmed or skipped yet.
2. Two bits of the record's header rot, so the one-bit repair does not apply.
3. At the next boot `DurableLog::open` finds the trailer and declares the range lost to corruption.
   A trailer holds no boot id and no time, no other header reads, and the metadata names no record:
   `last_boot()` is `None`.
4. `Recorder::measure_outage` reads `None` as "nothing was ever recorded, so nothing was missed",
   and declares no outage. The loss gap covers no time either: its start and end are both now.

With any other readable header, or once the metadata names a record, the outage is declared from
there, which is too early but never too late.

## Suspected cause (hypothesis)

`crates/sl-core/src/recorder.rs`, `measure_outage`: `last_boot()` cannot tell a log that never held
a record from one that held some and lost every boot and time.

## Spec reference

Section 4.2 of the device engine design: the first durable block of a boot declares the time from
the newest record's boot and time, and "with no earlier record there is no gap". Here there was an
earlier record, so a gap is due, but no section says from when. Section 4.1 accepts silence only for
a newest record rotted in its header and its trailer.

## Variants

None known.
