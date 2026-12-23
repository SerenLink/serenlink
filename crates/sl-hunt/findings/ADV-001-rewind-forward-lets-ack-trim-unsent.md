# ADV-001: A Rewind forward lets an Ack trim frames the device never sent

- **Class:** bug
- **Severity:** data-loss
- **Signature:** none (hand-built hostile-server scenario; the harness's RefServer never sends `Rewind`)
- **Found with:** reading `sl-core/src/session.rs` against the rule quoted below, confirmed by a direct `Session` + `DurableLog<MemStorage>` test
- **Test:** `tests/findings_adversary.rs::adv_001_rewind_forward_then_ack_trims_frames_never_sent`
- **Fixed:** a Rewind above the upload cursor is refused (`SessionError::BadRewind`). The test now expects the refusal, and checks that nothing unsent leaves the log if the server carries on.

## Reproduction

1. P0 holds four frames, `[0,2) [2,6) [6,12) [12,20)`. The session goes Active under a fresh
   epoch, so `sent_next[P0] = 0` and nothing has been sent.
2. Server sends `Rewind { class: P0, from_seq: 12 }`, then `Credit { P0, 1 MiB }`.
3. `poll` sends only `[12,20)`; `sent_next[P0]` becomes 20.
4. Server sends `Ack { P0, committed_next: 20, backed_up_next: 20 }`. The device accepts it.

Result: `read_all(P0)` is empty. `[0,2) [2,6) [6,12)` were never sent in any session and are
gone, with no gap record.

## What happens

`Session::on_message` honours any `Rewind`, including one that moves the upload cursor
**forward** past unsent frames (`session.rs:201-205` -> `log.rs:380-394`). `poll` then raises
`sent_next` to the end of the next frame it sends (`session.rs:235`). `sent_next` is a high-water
mark, not "everything below here was sent", so the Ack check at `session.rs:195`
(`committed_next <= sent_next`) passes, and `DurableLog::ack` trims every frame wholly below
`backed_up_next` (`log.rs:361-375`), including the skipped ones.

A Rewind to any sequence at or past `next_seq` (for example `u64::MAX`) does the same: the
cursor goes to the end of the log, the next frame recorded is the first one sent, and an Ack to
its end trims everything that was held.

## Suspected cause (hypothesis)

`crates/sl-core/src/session.rs:201-205` accepts a `Rewind` with no bound, and
`crates/sl-core/src/session.rs:235` treats `sent_next` as contiguous coverage. Either a Rewind
should not be allowed to move the cursor past the first unsent frame (`from_seq` above the
current cursor / `committed_next`), or `sent_next` should only advance over a contiguous run
from the last acknowledged mark.

## Spec reference

The rule it broke: an Ack may not name more than the session has sent, so that a server, or
whoever sits in its place, can make a device discard only what it has actually been sent. The
device still honours a `Rewind`, so the message is live in the protocol, and the honest reference
server simply never exercises it.

## Variants

- `Rewind { from_seq: u64::MAX }`, record and seal a new frame, poll, Ack to its end: same cause.
