# ADV-005: An Ack damaged in flight makes the device trim a frame no backup holds

- **Class:** byzantine
- **Severity:** data-loss (silent until a restore; no alert)
- **Signature:** `PrematureTrim:Pump`
- **Found with:** `sl-hunt run --profile byzantine --seeds 5000..30000 --stop-after 99` after the ADV-001 to ADV-004 fixes: seed 8117, 1 of 25 000 (0..5000 is clean)
- **Test:** `tests/findings_adversary.rs::adv_005_an_ack_damaged_in_flight_trims_records_not_backed_up`, `tests/explore_adversary_r2.rs::adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing`
- **Fixed:** `Welcome`, `Ack` and `Rewind` carry a check over their fields and the device acts on none that fails it

## Reproduction

```
Connect 0; Record 0 11s (x3); Pump 0; Backup; Pump 0; Record 0 1s; Deliver 0 Up 1;
BitFlip 0 Down at 3569; Pump 0; Restore
```
`PrematureTrim after op 10 (Pump): class 0: block 61cf2a8f (seq 33..35) ... left device 0's readable log before any backup held it, and no gap declares it`.

## What happens

1. Everything up to sequence 33 is committed and backed up. The device records one more
   second and sends `[33,35)`; the server commits it and answers `Ack { committed 35, backed 33 }`.
2. The Ack is six bytes on the wire. The flip changes its last byte, `backed_up_next`, from
   33 to 35.
3. The device's checks pass: `backed_up_next <= committed_next <= sent_next`
   (`crates/sl-core/src/session.rs`, the `Ack` arm). It trims `[33,35)`.
4. No backup holds that frame. The restore drops it from the server, and it is on neither side.

## Suspected cause (hypothesis)

Nothing covers the fields of a message from the server. ADV-003 and ADV-004 were the same
weakness in the other direction, and a batch now carries a check over its header
(`Batch::header_check`). An `Ack`, and the marks of a `Welcome`, are believed as they arrive,
within the bounds the device holds them to. The same kind of check on `Ack` and `Mark` would close it.

## Spec reference

A server may claim no more committed than the session sent, and no more backed up than committed;
a flipped bit can stay inside those bounds.
Under TLS a message cannot change in flight, which is why this is `byzantine`.

## Variants

- A flip in `Mark.backed_up_next` of a Welcome does the same. Reproduced while fixing, by the
  sweep below with the device's Welcome check taken out: the reconnect's Welcome, a bit of its
  P0 mark, `[33,35)` lost after the restore. A mark travels only inside a Welcome, so the check
  sits on the Welcome and covers its epoch and every mark.
- The sweep `adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing` flips every bit
  of each of the 102 messages a server sends in a session that has a Challenge, two Welcomes,
  Credits, batch and backup Acks, an Ack with its backup mark below its commit mark, and a
  hand-built Rewind, then restores and heals. With the Ack check taken out it fails on this
  finding at once (message 54, `[33,35)`). With only the Rewind check taken out it passes: the
  cursor bound (ADV-001) and the server's cursor rule (ADV-003) already catch a damaged
  Rewind. The check is on it all the same, so that nothing the device moves its cursor on is
  believed unchecked.
- With the check in it the Ack is 16 bytes, and the test's `at` of 3569 now lands on the check.
  `BitFlip` flips bit `i % 8` of byte `i` in a message whose length is a multiple of 8, so it
  cannot reach the bit of `backed_up_next` this finding flipped; the sweep makes its flips
  directly for that reason.
