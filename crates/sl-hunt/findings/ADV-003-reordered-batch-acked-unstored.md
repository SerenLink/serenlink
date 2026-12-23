# ADV-003: Two batches swapped in flight: the earlier one is acknowledged but never stored

- **Class:** byzantine
- **Severity:** data-loss (silent: no gap, no alert)
- **Signature:** `PrematureTrim:Pump` (also `PrematureTrim:Heal`; variant `OutOfOrder:Pump`)
- **Found with:** `sl-hunt run --profile byzantine --seeds 0..3000 --stop-after 99`: seeds 724, 372 shrunk (byzantine failures total 27 of 3000, 0.9%, shared with ADV-004)
- **Test:** `tests/findings_adversary.rs::adv_003_reordered_frames_ack_the_earlier_one_unstored`, `adv_003_variant_out_of_order_after_fresh_epoch` (rebuilt with format 2, where a frame takes the place of a batch)
- **Fixed:** a batch states where the upload cursor stood (`Batch.cursor_seq`) and the server takes a batch that is not a resend only from its own mark

## Reproduction

```
Connect 1; Pump 1; Record 1 6s; Deliver 1 Up 1; Reorder 1 Up; Pump 1; Backup; Pump 1
```
`PrematureTrim after op 7 (Pump): class 0: block 4009fd77 (seq 3..5) ... left device 1's readable log before any backup held it, and no gap declares it`. No alert is raised.

## What happens

1. The device sends P0 batches `A = [0,3)`, `B = [3,5)`, `C = [5,7)`. A arrives; committed 3.
2. `Reorder` swaps B and C. C arrives first: `first_seq 5 > committed_next 3`, which the server
   reads as "a gap left by eviction or corruption on the device" (`refserver.rs:432-434`). Its
   chain is taken as given, it is stored, and committed jumps to 7.
3. B arrives: `end 5 <= committed_next 7`, so it is a "resend" (`refserver.rs:422-424`). Only the
   last commit (C) can be compared, so it is re-acknowledged with committed 7 — and not stored.
4. Backup acknowledges `backed_up_next = 7`; the device trims B. B is on neither side, and
   nothing records that it is missing.

Variant (seed 372): the same swap, then a bit flip in the next Hello's epoch causes a fresh epoch
(`StaleEpoch`), the device uploads everything again, and B is stored after C (`OutOfOrder`).

## Suspected cause (hypothesis)

`crates/sl-sim/src/refserver.rs:422-435`: within one session the server cannot tell "the device
skipped these sequences" from "the batch carrying them has not arrived yet", and it settles it
as a gap. It then has no record of which sequences below `committed_next` it actually holds, so
the late batch is treated as a duplicate. The device side has no check either: an Ack is bounded
only by `sent_next` (`session.rs:195`).

Possible directions (not for the hunter to pick): within a session, a batch that does not start
at `committed_next` while the session's previous batch of that class ended exactly there is not
an eviction gap and can close the session; or the device declares its skipped ranges (the gap
record) before the server accepts a jump.

## Spec reference

The server's rule was: `first_seq > committed_next` is a gap left by eviction or corruption on the
device, with nothing to check. Reordering cannot happen under TLS; this matters only if the transport assumption breaks (a buggy shell or proxy, or a
gateway with concurrent writers, which must order commits per session).

## Variants

- seed 372 (`OutOfOrder:Pump`), shrunk to 11 ops, test `adv_003_variant_out_of_order_after_fresh_epoch`.
- Found while fixing: one bit flipped in `first_seq` in flight (3 becomes 11). The batch's stated
  cursor still equals the mark, so it is taken as a jump the device made, and the batches behind
  it are acknowledged as resends. Fixed with the header check (`Batch.check`); test
  `tests/explore_adversary_r2.rs::adv_003_adv_004_variant_one_bit_flipped_anywhere_in_a_frame_loses_nothing`.
