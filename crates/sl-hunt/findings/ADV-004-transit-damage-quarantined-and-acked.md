# ADV-004: A batch damaged in flight is quarantined and acknowledged, so the device trims its intact copy

- **Class:** byzantine
- **Severity:** data-loss (alerted as `Quarantined`, but the good copy is gone)
- **Signature:** `PrematureTrim:Deliver`, `PrematureTrim:Heal` (and `PrematureTrim:Pump`)
- **Found with:** `sl-hunt run --profile byzantine --seeds 0..3000 --stop-after 99`: seeds 743, 122 shrunk (byzantine failures total 27 of 3000, 0.9%, shared with ADV-003)
- **Test:** `tests/findings_adversary.rs::adv_004_a_frame_damaged_in_flight_is_acked_and_the_intact_copy_trimmed`, `adv_004_variant_lost_at_heal` (rebuilt with format 2, where a frame takes the place of a batch)
- **Fixed:** a batch that fails its hash closes the session and is neither kept nor acknowledged

## Reproduction

```
Connect 2; Pump 2; Record 2 6s; Deliver 2 Up 1; BitFlip 2 Up at 292; Pump 2; Backup; Deliver 2 Down 1
```
Server alerts `Quarantined(dev 2, P0, 3)`; then
`PrematureTrim after op 7 (Deliver): class 0: block 4009fd77 (seq 3..5) ... no gap declares it`.

## What happens

1. Batch `[3,5)` has one bit flipped inside its compressed block while queued (it still decodes
   as an `Envelope`, so the connection survives).
2. `refserver.rs:443` `decode` fails: zstd errors or `block_hash(raw) != hash` (`refserver.rs:513`).
3. `refserver.rs:454-462` quarantines the damaged bytes, alerts, and **still** advances
   `committed_next` to 5 and records the batch's chain — as the rule "a cursor can never
   wedge" intends for a block the server cannot read.
4. The Ack says committed 5; after `Backup` it says backed 5. The device trims its frame, whose
   payload was intact (its frame CRC passed when `peek_unsent` read it).

The server ends up holding only the corrupted bytes, and the device has dropped the good ones.

## Suspected cause (hypothesis)

`crates/sl-sim/src/refserver.rs:454-462` treats "the bytes do not match the hash the device sent
with them" the same as "the device sent a block in a format we cannot read". The first can only
mean damage after the device hashed it (the device checks its frame CRC before sending, and the
frame header carries the hash written at seal time), so the device still holds a good copy and a
resend would recover it. Quarantine-and-advance is right for the second (an unknown format, a
block that decodes badly but hashes correctly), where resending cannot help and would wedge.

## Spec reference

The rule: a cursor can never wedge, so a block the server cannot decode is quarantined and the
mark still advances. It did not separate a hash mismatch from an undecodable
block. Under TLS a payload cannot change in flight, which is why this is `byzantine`; it matters
for a shell, proxy or storage path between TLS termination and the gateway that can damage bytes.

## Variants

- seed 122 (`PrematureTrim:Heal`, P1), shrunk to 7 ops: `adv_004_variant_lost_at_heal`.
- Found while fixing: one bit flipped in `format_version`, or in its field tag, in flight. The
  batch reads as a frame format the server does not know and is quarantined and acknowledged.
  Fixed with the header check (`Batch.check`); test
  `tests/explore_adversary_r2.rs::adv_003_adv_004_variant_one_bit_flipped_anywhere_in_a_frame_loses_nothing`.
