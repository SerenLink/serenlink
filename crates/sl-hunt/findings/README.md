# Findings

One file per finding, `<ID>-<slug>.md`, in the format given in `../HUNTING.md`. Each finding has
a test in `../tests/findings_<hunter>.rs` marked `#[ignore = "<ID>"]`. So
`cargo test -p sl-hunt -- --ignored` fails on every open finding and on nothing else.

The index below is written after a hunt round, by severity, with duplicates folded.

These findings were made before this code moved to this repository, on an earlier layout of it.
Line numbers, here and in the finding files, are those of the code at the time; so are the seed
counts of each round, except under "Current status". Runs with a store other than the in-memory
one are left out.

## Current status

Five known failing seeds, all STOR-008: `storage` 1071 and `everything` 3982, 4081, 5507 and 5651.
Last run wide on 2026-12-23, with format 2, protocol 2 and their own faults in the hunt
(`HUNTING.md`): `everything` 0..10000 on each server, 0..2000 of it compared, `storage` 0..3000, `byzantine` and `gateway` 0..2000 on the gateway, `identity`
0..1000, `control` 0..500 and `credit` 0..500 on the gateway.

One finding is open, STOR-008 (`HiddenOutage:Heal`): the only record a log ever held rots in its
header, and the outage after it is not declared. The spec does not say from when it should be. It
takes a rot before the metadata is first written, so a wide enough run with rot can meet it. Its
test is the only one ignored.

Residual 1's four seeds (`storage` 872, 917 and 1139, `everything` 11) are kept as shrunk
scenarios in `tests/findings_storage.rs`, for the seeds themselves have come to mean other
scenarios. The two accepted findings' tests hold what was accepted: STOR-006 costs one alert and
no data, and STOR-007 does not happen in the smallest store allowed.

`cargo mutants -p sl-server-core`, last run 2026-11-23: 451 mutants, 13 survivors, each recorded
equivalent below; the killing tests are in `sl-server-core/tests/mutants.rs`.

## Declare before destroy

The rule the device's log has kept since round 1: it never destroys a record that no durable gap
declares. An eviction first writes its declaration, with the gaps the evicted P0 frames carried,
and only then trims; rot found while the device runs is declared as well. Part of the store is a
reserve that only declarations may use. What the rule does not cover, its residuals, by the
numbers used below and in the finding files:

- **Residual 1** (fixed by format 2, whose record ends in a trailer that names its range): the
  header of the newest frame rots in more than one bit while the metadata's `next_seq` is behind
  it. Its range could not be known, so it was truncated as a torn write. What is left is a newest
  record rotted in both its header and its trailer.
- **Residual 2** (fixed, last section): a P0 frame that carried declarations rots, and that is
  found after a reboot or in a device restored from an image.
- **Residual 4**: STOR-007, a store under twice the declaration reserve (3 KiB since format 2).
- **Residual 5**: STOR-006, a frame whose header rots at the server's mark.

## Index

Round 1, 2026-11-13. Ten findings, which come to eight root causes. ID-001 and STOR-002 are one
root cause, a rotted newest frame truncated as a torn write, found by two hunters. They are
listed together and both kept, because each test covers a different path.

| ID | Severity | Class | Signature | Statement |
|---|---|---|---|---|
| STOR-003 | data-loss | bug | `PrematureTrim:Flush`, `PrematureTrim:Record` | An eviction is durable at once while its gap waits in RAM. A restart or power cut, or even a clean stop after `flush`, loses the declaration. |
| STOR-004 | data-loss | bug | `PrematureTrim:Record`, `SilentLoss:Heal` | When P0 evicts its own frames, the gap records they carried are discarded. Earlier evictions then become undeclared. An offline device that fills its store is enough to trigger it. |
| STOR-001 | data-loss | bug | `PrematureTrim:Corrupt` | A frame that rots while the device runs is skipped, acked past and trimmed. No gap is written, because corruption is reported only from `open`. |
| STOR-002 / ID-001 | data-loss | spec-gap / bug | `PrematureTrim:Corrupt` | A sealed frame that rots at the end of its class is truncated at boot as a torn write. Nothing declares it, even after a reboot, and a restore then loses the server's copy too. |
| ADV-001 | data-loss | bug | hand-built | A hostile server can Rewind forward past unsent frames and then Ack them: the device trims data it never sent. |
| ADV-003 | data-loss | byzantine | `PrematureTrim:Pump`, `OutOfOrder:Pump` | Two batches swapped in flight: the later one is taken as an eviction gap, and the earlier one is acked but never stored. |
| ADV-004 | data-loss | byzantine | `PrematureTrim:Deliver`, `PrematureTrim:Heal` | A batch damaged in flight fails its hash and is quarantined, the mark advances anyway, and the device trims its intact copy. |
| ADV-002 | panic | bug | hand-built | A 62-byte batch that understates its record count makes `RefServer` allocate about 33 MiB. The `MAX_RECORDS` limit checks the claimed count, not the real one. |

With the faults of protocol 2, 2026-12-23:

| ID | Severity | Class | Signature | Statement |
|---|---|---|---|---|
| STOR-008 | data-loss | spec-gap | `HiddenOutage:Heal` | The only record a log ever held rots in its header before the metadata names one. The record is declared lost, but not the time the device was off after it. Open. |
| HARNESS-002 | none | harness | `OutOfOrder:Heal`, `OutOfOrder:Pump` | A block quarantined because the driver damaged its frame was judged by when its second copy was stored. Fixed. |

Masking: STOR-003 and STOR-004 fail every run at small capacity, so eviction in every class order
has not been judged. STOR-001 and STOR-002 trip 41% of `storage` seeds. Fix these first, then
run a second storage round.

## Round 2 (storage), after declare-before-destroy

Round 2, 2026-11-13, run on the declare-before-destroy code, and run again on 2026-11-14 after the
final review's fixes. The numbers below are from the rerun.
STOR-001 to STOR-004 and ID-001 are fixed, and their tests pass. Without corruption the storage
profile is clean:

| Run | Seeds | Failing |
|---|---|---|
| `storage --without Corrupt` | 0..2000 | none |
| `baseline --capacity 16384` | 0..1000 | none (98% in round 1) |
| `baseline` and `storage --without Corrupt`, at capacities 1024, 1536, 2048, 3072 and 4096 | 0..500 each | none |
| `storage` | 0..2000 | 41 (2.1%), all involving `Corrupt` (117 before the review fixes) |
| `identity` | 0..1000 | 1 (`PrematureTrim:Corrupt`; 2 before) |
| `everything` | 0..1000 | 11 (`PrematureTrim:Record` 8, `PrematureTrim:Corrupt` 2, `SilentLoss:Heal` 1; 16 before) |

The capacity sweep is the playbook item that round 1 could not reach: eviction in every class
order, down to a store that holds a single frame beside the declaration reserve.

What still fails in `storage` (0..2000), by signature, with the first seed shrunk:

| Signature | Seeds | First | Shrunk to | Cause |
|---|---|---|---|---|
| `PrematureTrim:Record` | 27 (1.4%) | 13 | a P2 rot and a reboot, then a power cut and a P0 rot (11 ops) | Residual 2: the rotted P0 frame was a declaration, and the rot is found after a reboot, when the per-boot summary that would declare it again is gone. |
| `PrematureTrim:Corrupt` | 10 (0.5%) | 319 | one `Corrupt` in a P0 header, an upload past it, a power cut, a backup (7 ops) | Lead, below: front rot hidden by the backup mark. |
| `SilentLoss:Heal` | 2 (0.1%) | 26 | 49 ops; passes without its P0 `Corrupt` ops, and without its reboots | Residual 2, as above. |
| `PrematureTrim:Flush` | 1 | 742 | 69 ops; passes without its P0 `Corrupt` ops, and without its reboots | Residual 2, as above. |
| `OutOfOrder:Pump` | 1 | 378 | not shrunk (60 ops) | Lead, below. |

Against the code before the review fixes, 103 of the 117 failing seeds pass and 27 new ones fail.
Every one of the 27 was shrunk, and each passes once its P0 `Corrupt` ops are removed, and again
once its reboots and power cuts are removed: all residual 2. They fail now because the review
fixes change what P0 holds, so a `Corrupt` op lands on a different frame. Seed 64, the first
residual 1 seed before, now passes, for the same reason; residual 1 is unchanged.

Only the first seed of each signature was shrunk. The other seeds are counted under the same
cause because they share the signature and need `Corrupt`; a round 3 hunter should confirm them
with `--skip` and `shrink` before relying on that.

**Lead (seed 319, `PrematureTrim:Corrupt`): front rot hidden by the backup mark.** It was there
before the review fixes too. A P0 frame's header rots, and the upload skips it; the server
commits past the hole, as sequence jumps allow. `ack` keeps the frame, because nothing declares
it yet, but it persists the server's backup mark, which is now above it. Power is cut before a
`tick` declares it. At `open` the rotted frame is the first thing in the class, and bytes skipped
before the first frame are reported only from the backup mark up, on the assumption that the
server holds everything below it. So the loss is never found again. Likely fix: do not let the
reference for front losses pass the first undeclared loss, for example by persisting the lower
of the two. Not yet a finding file.

**Lead (seed 378, `OutOfOrder:Pump`).** P0 seq 103..105 is stored after 119..121. The frame was
skipped as rotted and declared lost; later in the run it reads again and is uploaded out of order.
The likely cause is a second `Corrupt` op flipping the same bit back. Real flash does not heal, so
this may be a harness artefact (`MemStorage::corrupt` toggles), but it is not confirmed.

## Round 2 (all hunters), 2026-11-14

Run on the declare-before-destroy code with the final review's fixes, by five hunters in
parallel. Four new findings, three in the device and one
in the harness. Link, adversary, identity and mutants filed nothing new.

| ID | Severity | Class | Signature | Statement |
|---|---|---|---|---|
| STOR-005 | data-loss | bug | `PrematureTrim:Corrupt` | `ack` persists the server's backup mark above a rotted frame nothing has declared yet. After a restart, `open` looks for front losses only from that mark up, so the rot is never declared. A plain reboot is enough. This is the seed 319 lead above. |
| STOR-007 | data-loss, wedge | bug, spec-gap | `SilentLoss:Heal`, `PrematureTrim:{Corrupt,Record}` at capacity < 1 KiB | In a store of the reserve plus about one frame, rot leaves a declaration that can never be written: eviction cannot plan over bytes that are no longer a frame, and `make_room` asks to free more than the store holds. The gaps stay owed in RAM and every later block is dropped. `storage --capacity 600` fails 250 of 300 seeds. |
| STOR-006 | alert-noise | spec-gap | none (alerts are allowed with `Corrupt`) | A header that rots at the server's mark makes `lineage` report `Diverged`: a false divergence alert, a Resync and a new epoch that re-uploads the whole log. |
| HARNESS-001 | (false findings) | harness | `OutOfOrder:Pump` | `MemStorage::corrupt` flips a bit with XOR, so a second `Corrupt` on the same byte heals the flash. This is the seed 378 lead above: the healed frame was uploaded again after STOR-006's resync. |

**Attribution of the storage failures above, corrected.** The storage hunter replayed every
failure in `storage` 0..2000 with candidate fixes switched on one at a time. The 27
`PrematureTrim:Record`, 2 `SilentLoss:Heal` and 1 `PrematureTrim:Flush` seeds are residual 2, as
stated. The 10 `PrematureTrim:Corrupt` seeds are 6 STOR-005, 3 residual 2 (1052, 1495, 1993) and
1 residual 1 (872). In 2000..6000, 94 of 100 failures have the same causes; the other six are
residual 1 or HARNESS-001, three of them not shrunk.

**Decision needed (residual 2 scope).** The identity hunter found residual 2 in a device restored
from an image whose original never runs again: the gaps of a rotted pre-image declaration are lost
in the restored device's *first* boot, whether the rot is found by the upload scan, by eviction or
at `open`. The spec scopes residual 2 to "found after a reboot". Either widen the residual to
"or in a device restored from an image", or treat it as a finding. Hand-built only: the harness
cannot retire the original, whose intact copy masks the loss.

**Residual 1 at run time (cheap narrowing).** Seed 872: a rotted tail frame found while the device
runs is reported only once another frame of that class is written. The running log knows
`next_seq`, so this case could be declared without waiting.

Coverage with nothing new:

- **storage**: power cuts at every byte offset across eviction and its metadata writes (153,600);
  every capacity from 520 to 1700 bytes without rot (9,440 runs); single-bit corruption at every
  byte of every class, declaration frames and reserve included (268,560: only STOR-005 and
  residual 2). Compression `None` and `Zstd` behave the same in every sweep.
- **identity**: `identity` 0..2000, at 4, 8 and 16 KiB (900 seeds), strict per-copy sweeps (1,800).
  The server's `HashConflict` path was reached for the first time (an evicting clone whose first P0
  frame starts at the original's mark); 1,200 continuations from there are clean. 3,600
  clone-and-evict and 2,400 image-restore scenarios are clean without corruption.
- **link**: the round 1 exhaustive suite (about 145,000) on the new code; `link` 0..10000; `link`
  at 1.5, 2, 4 and 16 KiB (6,000); new `explore_link_r2.rs` (46,024 cases): ack held back by rot
  in each class with every interrupt at every boundary, rot with Backup/Restore, declarations in
  the upload stream, grants of 1 B to 4 KiB with eviction and rot.
- **adversary**: `decode_fuzz`/`decode_alloc` at 20,000 cases; `byzantine` 0..5000 (50 failing,
  all ADV-003/ADV-004; seed 3785 is an ADV-003 variant through Restore and replay); new
  `explore_adversary_r2.rs`, a hostile server (forged Acks, backward Rewinds, Welcomes with real,
  fake and empty chains) against rot, power cuts, reboots and four capacities: 60,000 cases clean.
  A hostile server cannot exhaust the reserve or owed gaps.
- **mutants**: `cargo mutants -p sl-core` with and without zstd: 511 mutants, 38 missed before,
  about 7 after `crates/sl-core/tests/hunt_declare.rs` (19 tests), all judged equivalent. The full
  set was not rerun after the last test edit; `sl-proto` was not rerun (unchanged).

Harness follow-ups from round 2 (not findings):

- `decode_fuzz.rs` hardcodes `cases: 512`, so `PROPTEST_CASES` as `HUNTING.md` suggests has no
  effect.
- `sl-hunt run --skip` keeps only the last flag when repeated; pass one comma-separated list.
- The oracle matches a vanished block by hash only, and devices make identical blocks, so a
  failure can name the wrong device and op.
- The shrinker keeps the signature, not the cause: seeds 595 and 1522 shrink from STOR-005 to
  residual 2.
- The `storage` profile never picks a capacity under 1 KiB, the only range where STOR-007 shows.
- No op retires a device (needed for the image-restore residual); the heal never ticks or
  records, so declarations owed under clone churn are never written.

## Close-out, 2026-11-14

The device and the reference server stop being hunted here, and the gateway is built next. Six
findings were fixed, two accepted, and one new one filed. Run with every fix merged.

| ID | Status | What changed |
|---|---|---|
| ADV-001 | fixed | A `Rewind` may only move the upload cursor back; a forward one closes the connection (`BadRewind`). |
| ADV-002 | fixed | A block is decoded against the record count its batch claims, so every count is held to the limit before anything is allocated. |
| ADV-003 | fixed | A batch states where the upload cursor stood (`Batch.cursor_seq`). The server takes a jump only when the device declares it; otherwise it closes the session. |
| ADV-004 | fixed | A batch that fails its hash or does not decompress is damage in flight: nothing is stored or acknowledged and the session closes. Quarantine stays for a block that hashes correctly and cannot be read. |
| ADV-003, ADV-004 variant | fixed | One flipped bit in a batch's header gave both losses again (804 cases in a sweep of every bit). A batch now carries a check over its header (`Batch.check`). |
| STOR-005 | fixed | The backup mark the device keeps never passes the first undeclared loss of its class. |
| HARNESS-001 | fixed | A repeat `Corrupt` lands on a byte that has not rotted yet. |
| STOR-006 | accepted | Residual 5: one false alert and a re-upload, nothing lost. |
| STOR-007 | accepted | Residual 4: only a store under 1 KiB. A shell must refuse one that small. |
| ADV-005 | fixed (2026-11-17) | One bit flipped in an `Ack` on its way to the device raised `backed_up_next` inside the bounds the device holds an Ack to, and the device trimmed a frame no backup held (`byzantine` seed 8117). `Welcome`, `Ack` and `Rewind` now carry a check over their fields, the Welcome's covering its epoch and every mark, and the device acts on none that fails it (`BadCheck`). A sweep of every bit of every server message guards it. |

Residual 2 is widened to cover a device restored from an image whose original never runs again
(the "Decision needed" above).

| Run | Seeds | Failing |
|---|---|---|
| `baseline` | 0..1000 | none |
| `link` | 0..2000 | none |
| `byzantine` | 0..5000 | none (50 before) |
| `identity` | 0..1000 | none (1 before) |
| `storage` | 0..2000 | 35 (41 before): `PrematureTrim:Record` 27, `PrematureTrim:Corrupt` 5, `SilentLoss:Heal` 2, `PrematureTrim:Flush` 1 |
| `everything` | 0..1000 | 11 (unchanged): `PrematureTrim:Record` 8, `PrematureTrim:Corrupt` 2, `SilentLoss:Heal` 1 |

`byzantine` 5000..30000 was run before the last merge: one failure, seed 8117
(ADV-005).

After the ADV-005 fix (2026-11-17), with the release build: `byzantine` 0..30000 clean, seed 8117
included; `baseline` 0..1000, `link` 0..2000 and `identity` 0..1000 clean; `storage` 0..2000
unchanged at 35 (`PrematureTrim:Record` 27, `PrematureTrim:Corrupt` 5, `SilentLoss:Heal` 2,
`PrematureTrim:Flush` 1).

What still fails needs `Corrupt`, and is counted as residual 1 or residual 2. The seven
`PrematureTrim:Corrupt` seeds were each shrunk and traced: `storage` 872 and 917 and `everything`
11 are residual 1 (two hits in the header of a newest frame); `storage` 1052, 1495, 1993 and
`everything` 66 are residual 2. The other 39 seeds keep the round 2 attribution to residual 2 by
signature and were not traced again.

`cargo test -p sl-hunt -- --ignored` now fails on STOR-006 and STOR-007, the two accepted
findings, and on nothing else: ADV-005 is fixed and its test is no longer ignored.

Owed to the gateway, from the protocol fixes:

- A frame sealed with a wrong hash, or with a compression the server does not know, stops its
  class. New compressions reach the server first.
- A server that sends `Rewind` will see batches already in flight that state a cursor above
  `from_seq`; closing the session is always safe.

## Round 1 coverage with no findings

- **link**: about 145,000 hand-built scenarios. They cover an interrupt at every message
  boundary, every pair of interrupts across two sessions, backup and restore at every point, and
  grants from 1 byte to 64 KiB. On top of those, 18,000 profile seeds. Nothing failed.
- **identity**: clones at every life-cycle point (about 2,900 scenarios), up to four interleaved
  clones over 6,000 seeds, and 11,000 `identity` seeds without corruption. The device's own
  lineage check always caught the clone first, so the server's `HashConflict` path was never
  reached.
- **adversary**: decoder fuzzing at 200,000 cases. A hostile server got 20,000 cases and a
  hostile device 20,000. No panics, no double storage, and no device affected another's records.
- **mutants**: 22 tests added. Untested mutants fell from 32 to 8 in `sl-core` and from 26 to 6
  in `sl-proto`. The 8 left in `sl-core` are equivalent. The 6 left in `sl-proto` exist only in
  the build without zstd, and a run without it catches them. No bugs.

## Harness follow-ups (not findings)

- **Gaps are matched to a device id only, not to the copy or epoch that wrote them.** With
  clones, one copy's gap can hide another's real loss: 22 of 150 seeds at 16 KiB. Every case
  shrunk so far came back to STOR-003.
- **No op corrupts the metadata slots.** `HuntDevice` exposes no mutable storage for them.
- **The device never seals a frame larger than the 64 KiB grant**, so the link hunter covered
  that case by shrinking the grant instead.

## The gateway, 2026-11-18

`sl-server-core` (the core, `SyncGateway<MemStore>`) was run against the same hunt and compared
with `RefServer`.

| Run | Seeds | Result |
|---|---|---|
| `--differential` `everything` | 0..10000 | 10000 seeds run, 0 skipped as known; no divergence |
| `--differential` `baseline`, `link`, `byzantine`, `storage`, `identity` | as the close-out | 1000, 2000, 5000, 2000 and 1000 seeds run, 0 skipped as known; no divergence |
| `--server gateway`, every shared profile | as the close-out | same failing seeds as `--server ref` |
| `--server gateway` `gateway` | 0..5000 | 5000 seeds run, 0 skipped as known; no failing seed |

Every run used `--stop-after 99` and the release build, split into chunks of 250
(differential) or 500 seeds. No differential run printed a `Diverged` line or a "not compared"
line. On both servers `baseline`, `link`, `byzantine` and `identity` failed no seed; `storage`
0..2000 failed the same 35 (`PrematureTrim:Record` 27, `PrematureTrim:Corrupt` 5,
`SilentLoss:Heal` 2, `PrematureTrim:Flush` 1) and `everything` 0..1000 the same 11
(`PrematureTrim:Record` 8, `PrematureTrim:Corrupt` 2, `SilentLoss:Heal` 1), seed for seed and
signature for signature: residuals 1 and 2, as at the close-out. `cargo test -p sl-hunt
-- --ignored` fails on STOR-006 and STOR-007 only.

`cargo mutants -p sl-server-core`: 356 mutants, 36 unviable, none timed out; 272 caught, 48
missed before; tests added in `sl-server-core/tests/mutants.rs`: 32; 312 caught, 8 missed after.
Seventeen of the 32 put a store broken in one way through `check_store` and see the check named
for that fault catch it; before them, removing any one check of the contract went unnoticed.
Equivalent survivors, each with why (lines as in the code after the final review's fixes, three
later than the run saw from `machine.rs:469` on):

- `contract.rs:82`, `first_seq + i` to `first_seq * i` in the test rows: only sample times
  change, and no store method's contract reads a sample, only a block's hash and record count.
- `machine.rs:110`, `<` to `<=` in `ClassState::loaded`: the extra unbacked entry ends at
  `backed_up_next`, so it never raises the mark, and its commit position is older than any
  commit after the load, so it never holds one back.
- `machine.rs:469`, `>` to `>=` in `on_archived`: within an epoch each commit continues the mark,
  so no two unbacked entries share an end and none equals `backed_up_next` when it is reached.
  This holds only while the executor, whatever runs the core's commits, keeps the ordering rule
  below (answers per device in commit order): answers out of order push entries out of order.
- `machine.rs:830`, `>` to `>=` in `on_batch`: `check_batch` never passes a batch of no records,
  so with `first_seq >= accepted_next` its end is always past `accepted_next`.
- `machine.rs:1035`, the `awaiting_epoch` guard to `true`, and its `&&` to `||`: a device has at
  most one fresh epoch in flight, and only its current session can be waiting on it. This rests
  on the executor's ordering rule below (answers per device in commit order, so one fresh epoch in
  flight per device is answered before the next is emitted).
- `sync_gateway.rs:195` and `:196`, the `route` guards to `false`: what is deferred for the
  current session is taken back out, in order and with its close, at the end of the same call.

2026-11-23, after admission, eviction, the negative cache and the commit-id stride were added,
again `cargo mutants -p sl-server-core --timeout 300 -j 4`: 451 mutants, 39 unviable, none timed
out; 390 caught, 22 missed before; 399 caught, 13 missed after. Tests added in
`sl-server-core/tests/mutants.rs`: 9. Two put new faults through `check_store`: a restore that
also takes back a registry change, and one that leaves the batch archive alone; until then
`NoRestore` was caught by both the restore and the archive checks, so removing either went
unnoticed. Four pin the negative cache and the sweep (an id stops being unknown at its expiry,
ids are remembered and expire with eviction off, the sweep runs a quarter of the idle time
apart, a device challenged and gone before its Auth is evicted at once in reference); two pin
what a load whose only waiter left keeps (a re-registration still keeps the old record out, a
state change still applies) with records kept; one holds `test_identity::challenge` and
`trust()` to what the core sends. Triage also found two places where reference let a quiet
record stay cached until the next tick: a load answered after its last waiter left, and a
registry state change ending the session. Both now evict at once (`on_loaded`,
`on_state_changed`), with tests in `core_cache.rs`; `core_handshake.rs`'s state-change test
runs with records kept and with eviction at zero. Equivalent survivors, the eight above
carried over with their lines updated, and five new:

- `contract.rs:83`, `first_seq + i` to `first_seq * i` (was `:82`), as above.
- `machine.rs:137`, `<` to `<=` in `ClassState::loaded` (was `:110`), as above.
- `machine.rs:575`, `>` to `>=` in `on_archived` (was `:469`), as above.
- `machine.rs:1058`, `>` to `>=` in `on_batch` (was `:830`), as above.
- `machine.rs:1268`, the `awaiting_epoch` guard to `true`, and its `&&` to `||` (was `:1035`),
  as above.
- `sync_gateway.rs:198` and `:199`, the `route` guards to `false` (were `:195`, `:196`), as above.
- `machine.rs:589`, `popped && …` to `popped || …` in `on_archived`: it only asks
  `evict_if_quiet` about more devices. That is a no-op unless eviction is at zero, and at zero
  every place a record can turn quiet evicts it there (`on_loaded`, `on_committed`,
  `on_archived` after a pop, `on_state_changed`, `dispatch` after an answered Auth, `forget`;
  `on_reregistered` and `on_auth` leave it unquiet), so no quiet record is left for it to find.
- `machine.rs:1412`, `idle > 0` to `idle >= 0` in `sweep`: it rate-limits the sweep to once a
  second at eviction zero only. There the sweep finds no quiet record (as for `:589`), and an
  expired unknown id it leaves in place is already not unknown to `is_known_unknown`, and is
  the first a full cache drops, as below.
- `machine.rs:1408` and `:1416`, `*at > now` to `*at >= now` in the sweep's `retain` (with
  eviction off, and on): an entry is kept through the tick at its exact expiry.
  `is_known_unknown` already reports it expired (`*at > now_ms`), a Hello then loads, and
  `remember_unknown` replaces it; when the cache is full, its expiry is the earliest (any tie
  is expired too), so it is the entry dropped. No live entry is lost.
- `machine.rs:1316`, `assert_load_invariants` to `()`: a `#[doc(hidden)]` test oracle that
  panics only on a state the core never reaches. Killing it would take a core broken from
  outside, which the public API cannot make.

Known and left, from the reviews of the gateway:

- **Store and executor.** The executor answers each device's commits in commit order: the core's
  quiesce rule needs it, and an epoch answered before its `SetState` would let a Welcome say
  `Active` (`activate`'s "Nothing is in flight here" is then false). The contract does not yet say
  what a group holding `Failed` beside `Committed` means, nor test an unknown device beside a
  known one, nor the order of `stored`.
- **Core.** Answers out of order push unbacked entries that can delay a backup; a failed
  retirement can raise `HashConflict` again; `on_auth`'s reload branch is untested. Under
  `AtCommit` a crash that keeps its commits never reports them archived, and `advance_backup`
  snapshots under `AtCommit` for nothing. A restart after a failed backup ends sessions without
  a close (test API only).
- **Code and docs.** `CounterEntropy`'s counter would panic on overflow in a debug build
  (unreachable); `Alert::gateway_only` is a `matches!` a new variant can miss; `check_batch` has
  no doc comment on its order of checks and `read_body` shadows `compression`; the check tests
  neither prove an oversize count skips decompression nor try a compression above 255;
  `RefServer`'s `Unreadable` doc comment wraps oddly and a wildcard arm in its unread match would
  absorb a new variant; `contract.rs` asserts `committed_next == 3` twice.
- **Simulator and hunt.** Reads of an unknown device panic in `RefServer` and return nothing in
  `MemStore`; `both_servers!` hard-codes `SimGateway` (now `every_server!`); a
  `World` default parameter is unused in expression position, `inject` is always true, and there
  are two copies of `stored_hashes`. Transcripts accumulate on runs without `--differential`,
  `compare_transcripts` rescans the whole transcript every op, and `record` skips an unmapped
  session silently.

## Residual 2 fixed (2026-11-22)

The recorder's summary of declared gaps is kept in meta slots 4 and 5, written before each
declaration (`sl_core::summary`), so a P0 declaration that rots after a restart, or rots before
one and is found after it, is declared again. Test: `tests/findings_storage.rs::residual_2_declaration_rots_after_a_restart`
(`everything` seed 203, shrunk). Against the code before it: `storage` 0..2000 went from 38 failing seeds
to 3 (872, 917, 1139), and `everything` 0..2000 from 31 to 1 (11). Every remaining seed shrinks to
two `Corrupt` ops in the newest frame's header, residual 1. The `everything` result is the same
on `--server gateway`, and `--differential` 0..2000 is clean.
