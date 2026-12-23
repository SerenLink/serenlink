# STOR-006: A frame whose header rots at the server's mark makes the device answer the Welcome with a Resync: a false divergence alert and a new epoch

- **Class:** spec-gap
- **Severity:** alert-noise (plus a needless new epoch: the whole log is uploaded again)
- **Signature:** none of its own. The oracle allows alerts in any scenario with `Corrupt`; it showed
  up inside seed 378 (`OutOfOrder:Pump`, see HARNESS-001)
- **Found with:** `sl-hunt run --profile storage --seeds 0..2000`, seed 378, while investigating it
- **Test:** `tests/findings_storage.rs::stor_006_rot_at_the_mark_costs_one_alert_and_no_data`
  (hand-built; asserts what was accepted: one `Diverged` alert, and nothing lost)
- **Accepted:** 2026-11-14, as residual 5 of declare before destroy (`README.md`).

## Reproduction

```rust
// one device, 64 KiB, no compression
Record { dev: 0, seconds: 29 },   // P0 frames 0..3, ..., 27..29 (at bytes 1139..1224)
Connect { dev: 0 },
Pump { dev: 0 },                  // server commits P0 to 29
Record { dev: 0, seconds: 5 },    // P0 frames after 29
Corrupt { dev: 0, class: 0, at: 1140 },   // header of 27..29, the frame at the mark
Connect { dev: 0 },
Pump { dev: 0 },
```
```
dev 0 <- Welcome(epoch [d8, 6e, 81, 12] marks [(0, 29, 0), (1, 50, 0), (2, 3, 0)])
dev 0 -> Resync(Resync)
dev 0 <- Welcome(epoch [f1, 3e, e6, ed] marks [(0, 0, 0), (1, 0, 0), (2, 0, 0)])
```
The server raises `Alert::Diverged` and starts a new epoch; the device uploads everything it holds
again. The oracle passes the run, because a scenario with `Corrupt` may raise alerts.

## What happens

`Session` checks each Welcome mark with `DurableLog::lineage` and sends `Resync` on `Diverged`
(`crates/sl-core/src/session.rs:168-169`). `lineage` walks headers with `Scan`, which steps over the
rotted header of 27..29. The first frame it finds is 29..31: its end is past the mark, its first
sequence is not inside the mark, and older frames were held, so the mark "falls in a hole with
older frames still held" and the answer is `Diverged` (`crates/sl-core/src/log.rs:476-485`).

The hole is rot, which `Scan` knows: it skipped bytes to get there. Nothing about the server's
history is wrong.

A payload rot at the mark does not do this: the header still parses, its chain matches, and the
answer is `Matches`. Only a header hit, any of its 60 bytes, does.

## Suspected cause (hypothesis)

`crates/sl-core/src/log.rs:472-488` (`lineage`): the hole rule does not ask whether the scan skipped
bytes before the frame past the mark. When it did, the frame that ended at the mark may be exactly
those bytes, and the honest answer is `Unknown`, not `Diverged`.

## Spec reference

`lineage` answers `Diverged` when the mark falls in a hole with older frames still held. That was
written before runtime rot was declared, and does not say whether a hole made by rot counts.
Declare before destroy makes a rotted *newest* frame no longer cost an epoch, but says nothing about the frame at the mark.
`Alert::Diverged` is the server's sign of a clone or a restored device image (identity profile), so
rot producing it is noise in exactly the alert operators are meant to act on.

## Variants

Seed 378 (op 42: the P2 frame 9..11 at the P2 mark 11 rots in its header).
