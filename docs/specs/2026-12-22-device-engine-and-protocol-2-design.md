# Device engine and protocol 2: design (M2, slice A)

Date: 2026-12-22. Status: implemented.

M2 is cut into three slices. This is slice A: the device engine on format 2, protocol 2 on the
wire, the sans-IO server, the reference server, the simulator and the hunt, all in memory. Slice B
(storage, gateway, staging) and slice C (plugin, website) get their own specs.

The format contract is `docs/specs/2026-12-04-format-and-trust-v2-design.md` ("the format spec").
This spec says how a device and a server use those formats. Where the two disagree, the format
spec wins; the corrections it needed are listed in section 9. "v2" below means the previous
product, whose code is ported; "protocol 1" is what it speaks.

## 1. Goals and scope

1. A simulated boat records, seals, frames, signs and uploads under protocol 2 to the sans-IO
   server and to the reference server, and the two send the same bytes.
2. Nothing recorded is silently lost: every loss is declared by a gap, and a device trims only
   what the server reports as backed up. The in-memory hunt holds both under faults. One device
   means one copy of its log and key: section 5.4 says what does not hold for two.
3. One generation of code: when the slice ends, this repository holds no protocol 1 and no v1
   format.

Out of scope:
- PostgreSQL, TLS and sockets, the decoder, and the decoder's hunt profile (slice B);
- the recording policy (which paths, what rates) and the plugin shell (slice C);
- the key ceremony (M3);
- the transparency log, receipts, and the leaf index and registration time in an Ack (M5).

## 2. Decisions

| # | Decision | Reason |
|---|---|---|
| E1 | No urgent class. Every class seals every 5 s and frames every 60 s | ADR 0019 |
| E2 | A frame is built and signed when it is sent, from the log's sealed blocks. It is never stored on the device | ADR 0020 |
| E3 | A frame that arrives intact and cannot be accepted is kept in quarantine, then acknowledged. A class whose quarantine is full gets no credit | ADR 0021 |
| E4 | `Hold` pauses uploads of every class. Being over quota does not change the state | ADR 0022 |
| E5 | Upload order is oldest first within a class, and P0 before P1 before P2 | one contiguous mark per class is what trimming, the chain and resync rest on |
| E6 | The V3 servers speak protocol 2 only. `sl-core` moves to format 2 in place, and the v1 modules are deleted at the end of this slice | the v2 server keeps serving protocol 1 until the boat moves (M3) |
| E7 | A listed identity revocation carries a time (#138), and a zstd window is at most 8 MiB (#153) | carried out by those issues, format spec change included |

## 3. Units

| Crate | What it holds after this slice | Depends on |
|---|---|---|
| `sl-proto` | format 2 at the crate root (the `v2` module moves up when v1 goes), and the protocol 2 messages | none |
| `sl-core` | log, recorder, framer, session, control lane, trust anchor, `Device` | `sl-proto` |
| `sl-server-core` (new, from v2's `sl-gateway-core`) | the server state machine, upload checks, limits, the store trait and its contract tests, `MemStore` | `sl-proto` |
| `sl-sim` (new) | the reference server, the simulated boat, the world | the three above |
| `sl-hunt` (new) | seeded scenarios, the oracle, the differential, the shrinker | `sl-sim` |

`sl-proto` and `sl-core` stay `no_std`; the other three use `std`. `sl-core` gains one module,
`framer`: given the log, a class and a start sequence, it returns the next signed frame. It holds
no state and knows nothing of sessions, so it can be tested alone.

The port runs in two steps, because a protocol rule changes in the device, the server core and the
reference server in one PR. First the server crates arrive speaking protocol 1, with their tests,
as mechanical PRs. Then protocol 2 lands across all of them together. Everything that can be built
beforehand without changing the wire (messages, log, recorder, framer) is built first.

## 4. The device engine

### 4.1 Local log

The log is the queue. It stores sealed blocks, one record each, as `DurableLog` does today, with
these changes.

**Record.** Header, block, trailer:

| Part | Fields |
|---|---|
| Header | magic, version 2, boot id, sealed-at (monotonic ms), first sequence, record count, block length, chain before the block (32 bytes), block hash (32 bytes), CRC of the block, CRC of the header |
| Block | the encoded block, uncompressed |
| Trailer | magic, first sequence, record count, block length, chain after the block (32 bytes), CRC of the trailer |

- Hashes are the format spec's full SHA-256. The chain after a block is computed from the header.
- Blocks are stored uncompressed: codec v2 already packs them, and a frame compresses all its
  blocks together, which works better than one at a time. An appliance short of flash may
  compress records later, under a new version byte.
- The boot id and the sealed-at time let the framer list a frame's boots, and the recorder find
  when the last boot ended, without decoding a block.

**A rotted newest record is declared.** Today a newest record whose header rots in one bit is
repaired and declared, but one that rots in more reads as a torn write and is dropped in silence
(hunt residual 1). The one-bit repair stays, and the trailer settles the rest. After the last
readable record:

- a complete record whose block fails its CRC is corruption, as today;
- otherwise the log looks for the last valid trailer in the bytes that remain, one whose sequence
  does not go back and whose length fits. If there is one, everything from the end of the last
  readable record to the end that trailer names is declared lost to corruption, whatever lies
  between. The next record takes its sequence and its chain from that trailer;
- with no such trailer, the bytes are a torn write, which was never reported as sealed, and are
  cut. Bytes after the last valid trailer are cut in the same way.

A torn write that happens to leave its trailer intact is declared as lost, though it was never
sealed. Declaring too much is allowed; declaring too little is not. What still reads as torn is the
newest record rotted in its header *and* its trailer; this is accepted.

**Metadata** keeps its two alternating copies, with 32-byte chains, and gains the boot id and
sealed-at time of the newest record, for when the log is empty. A log or metadata of another
version is an error at `open`, never an empty log. There is no migration from v1: the boat starts a
new log at cutover. The M3 cutover plan must drain the old log to the v2 server first, or record
what was left in it.

The declaration reserve, eviction order, declare-before-destroy and the persisted summary of
declared losses stay, with one change: a gap that names no lost records, as `power_off` does, is
carried through eviction and kept in the summary like any other. Today both drop it. The reserve is recomputed for the new record size.

### 4.2 Recorder

- **Seals** happen every 5 s in every class, or earlier when a block reaches its size or record
  limit (section 4.3).
- **Record on change** (format spec 3.2). For each signal and class the recorder keeps the last
  recorded value and its time. A sample is recorded when any of these holds:
  - it is the signal's first since boot;
  - its value or value type differs, compared bit for bit;
  - `heartbeat_ms` has passed since the last recorded sample;
  - it is a position.
- **A heartbeat needs a sample.** The recorder never repeats a value by itself on a timer: a source
  that stops talking goes silent, and silence longer than the heartbeat means "no data".
- **A lost block forgets.** When a block is lost before upload, the last value of each signal in it
  is forgotten, so the next sample is recorded whatever its value. A signal that a newer block in
  memory also holds is not forgotten.
- **Blocks wait while the storage refuses.** Each class keeps at most 360 finished blocks, and 1 MiB
  of them, in memory. Past that its oldest is dropped and declared like any other lost block. Its
  definitions, and its newest time anchor, go on to the blocks in memory that still need them, and
  are not lost. A tick writes the blocks finished since the last one and at most 4 that waited
  before it, the oldest first over all classes. What it leaves is dated with that tick, so that the
  newest record is never dated later than what still waits. The price of that order is that a new
  P0 block waits behind older blocks of the other classes: under 5 minutes at a tick a second, if
  all three classes are full.
- **One define and one value type per signal and block.** A sample whose define differs from the
  one in force, value type included, seals the open block first; the new define goes in the next
  one. The encoder would otherwise refuse the whole block.
- **Defines** are written the first time a class uses the signal in a boot, again when the define
  changes, and again when the block that carried it is lost before upload. The server keeps them for each device and boot.
- **Logbook entries** go in through `Device::entry`, in class P0. One that breaks the format's
  limits is refused to the caller and never reaches a block.
- **`power_off` gap.** `open` reads the boot id and sealed-at time of the newest record before
  anything is written. The new boot's first durable block, in P0, declares the time from 10 s before
  that record was sealed, but not from before that boot's 0 ms, to the moment the block is written;
  any loss found at `open` goes in the same block. The 10 s cover the samples that any class still
  held in memory: a block is sealed at the first tick after it has been open for 5 s, and the shell
  ticks at least every 5 s. If more than 5 s pass between two times the recorder sees, it first
  seals what is open as of the earlier one, so the 10 s hold across a suspend too. This relies on
  the caller's stamps, which the recorder trusts. The gap may therefore cover samples that were stored, in any class, and
  those stay valid. Nothing in any class is sealed before it. So a second power cut cannot hide the
  first outage: either the block is durable, or the next boot measures from the same record. The
  reason is `update_reboot` when the shell says the restart was for an update. A clean stop makes
  the same gap, since the device was off all the same. With no earlier record there is no gap. But
  when the log has used a sequence number and neither a record nor the metadata names a boot, the
  gap starts at boot 0, 0 ms: that may be too early, never too late.
- **Time anchors** carry the validity flag and leap indicator the shell gives. A server anchor is
  always marked valid; its quality is the round trip, as today.

### 4.3 Framer

A frame holds consecutive records of one class, from a start sequence. It ends before the first
record that would:
- take its body over 256 KiB (or the device's own lower limit, for small devices), counting each
  block's own count and length fields, as `frame::seal` does, or its records over 65,536;
- bring in a 17th boot;
- not follow on, because sequences between are missing (evicted, dropped or rotted).

A single record must always fit, or it would block its class for ever. The format's block limit
(1 MiB) is above a frame's 256 KiB, so the recorder holds itself to less: it seals before a sample
would take the block past its size limit (32 KiB by default) or past 65,536 records. A blob is at
most 16 KiB, so a sealed block is always well under a frame. The log refuses a larger one, and the
recorder declares it lost, as it does any block it cannot store. The blocks are compressed
as one zstd frame when the device has zstd and that is smaller, else left as they are. The header's
`chain_before` is the first record's, the epoch is the current one, and the device key signs.

Whatever the log holds, if a class has an unsent record, the framer returns a frame that `seal`
accepts. This is a property test: a framer that failed here would block the class for ever.

### 4.4 When a frame goes

A class is **due** when it has unsent records and any of these holds:
- its oldest unsent record was sealed 60 s ago or more, or in an earlier boot, whose clock does not
  compare with this one's;
- the next frame would be cut short by a size limit, the boot limit or missing sequences, so
  waiting would add nothing to it;
- the class has not sent since the session became active, or has not yet sent everything its log
  held at that moment.

So a live device sends one frame per class a minute, and one that reconnects sends its backlog in
full frames, then what is newest, without waiting. The session sends due classes in class order.
A class that is due, out of credit and waiting for an Ack holds back the classes below it. One with
no credit and nothing in flight does not: the server is taking nothing from it (section 5.3), and
the other classes must not wait for it. A frame is built
only when there is credit to send it, which any balance above zero is; it costs what section 5.3
says, so the balance can go below zero.

Before a clean stop the shell flushes the recorder and may ask the session to send at once
whatever is unsent.

### 4.5 Session, control lane and trust

The session keeps today's state machine and checks: identity proof before the device signs
anything, marks bounded by what was sent, lineage by chain, `Resync` on divergence. Changes:

- Certificates, manifests and the trust store are format 2 objects. The identity certificate must
  cover the hostname and the device's hardware id.
- `UpdateRequired` puts the session in a new phase, `UpdateOnly`. The control lane works; nothing
  is uploaded, and the recorder goes on recording.
- **Retry.** In an update-only session an update that failed is fetched again after 5 minutes. Each
  further failure of the same kind and version doubles the delay, up to 24 hours. The delay runs on
  the device's monotonic clock. A refused update is not tried again, and in an active session
  neither is a failed one. A dropped link forgets the failures: the next session tries at once.
- Once a session is active or update-only, an unknown message, field or enum value is skipped and
  counted, never an error. An unknown device state is treated as `Hold`.
- **Install check.** The control lane refuses a firmware manifest when none of its protocol
  versions is one the server speaks. The device knows those from `Welcome` or `UpdateRequired`.
- **Freshness.** A manifest's `fresh_until` is checked against the latest valid GNSS anchor, never
  against server time. With no such anchor it is not checked. It is checked against the time as it
  is then: at the offer, before a download starts and before an artifact is applied, a deferred
  one included, and one found stale is refused as `Stale`. A stale trust store is reported and
  goes on being used: a device must not go dark because it was laid up.
- **Configuration is a release kind.** In v2 the online identity key signed a configuration for one
  device. Format 2 gives configuration a release-key role and no device id, so the server offers a
  device the fleet's default or a pinned version, like firmware and tables.

## 5. Protocol 2 on the wire

**Transport.** A session is one WebSocket connection (RFC 6455) over TLS 1.3 on TCP.

- Each binary message holds exactly one `Envelope`. A text message closes the connection. No
  message is larger than an `Envelope` with the largest `Frame`, and either side may close on one
  that is, before reading all of it. WebSocket compression is not used.
- `Auth` and the server's proof cover the connection's RFC 9266 `tls-exporter` value, so nothing
  between the device and the server may end the TLS connection.
- The server sends a WebSocket ping every 30 s and closes a connection it has heard nothing on for
  90 s. A device answers pings and need send none. It treats a connection it has heard nothing on
  for 90 s as dead, and connects again.

Session messages stay protobuf in one `Envelope`. A tag is never reused. The first session of
protocol 2 runs:

```
device                          server
Hello              ------->
                   <-------     Challenge     (identity certificate, proof, nonce)
Auth               ------->
                   <-------     Welcome, Credit, Offer
Frame ...          ------->
                   <-------     Ack, Credit
```

### 5.1 Envelope

| Tag | Message | Direction | Protocol 2 |
|---|---|---|---|
| 1 | `Hello` | up | floor; fields added |
| 2 | `Challenge` | down | floor; unchanged on the wire, the certificate is format 2 |
| 3 | `Auth` | up | floor; unchanged |
| 4 | `Welcome` | down | chains are 32 bytes |
| 5 | `Batch` | up | **retired** |
| 6 | `Ack` | down | unchanged; tags 5 and 6 reserved for the leaf index and registration time (M5) |
| 7 | `Rewind` | down | unchanged |
| 8 | `Credit` | down | unchanged; bytes of signed frames, each charged as section 5.3 says |
| 9 | `Resync` | up | unchanged |
| 10 | `Offer` | down | floor; tag 1 retired; tag 2, repeated bytes: signed manifests |
| 11, 12, 13 | `Fetch`, `Chunk`, `Report` | up, down, up | floor; unchanged |
| 14 | `Frame` | up | new |
| 15 | `UpdateRequired` | down | floor; new |

`Hello` keeps tags 1 to 8 and gains:
- tag 9, `hardware_id`, string of 1 to 64 bytes;
- tag 10, `capabilities`: tag 1, repeated compression ids; tag 2, repeated block codec versions.
  The server sends nothing a device did not declare. Signed frames are not a capability: protocol 2
  has no other kind.

`Frame`:

| Tag | Field | Notes |
|---|---|---|
| 1 | `class` | |
| 2 | `first_seq` | |
| 3 | `end_seq` | exclusive |
| 4 | `cursor_seq` | optional in the encoding, required: where the upload cursor stood, as in v2's `Batch` |
| 5 | `chain_after` | 32 bytes |
| 6 | `frame` | the signed frame, at most 264 KiB |
| 7 | `check` | over tags 1 to 6, as below |

Fields 1 to 3 and 5 repeat the signed header. They let the server place a frame it cannot open, so
that quarantine can move the mark. In a frame it can open, they must equal the header's.

`UpdateRequired`: tag 1, repeated protocol versions the server speaks. An `Offer` follows it, with
whatever trust store and firmware the device should have. A plugin is offered no firmware, since it
updates through its App Store, and reports that an update is needed. `Welcome` gains the same
version list at tag 7.

**Checks.** `Welcome`, `Ack`, `Rewind` and `Frame` each carry a check: the first 8 bytes of SHA-256
over a context string and then the message's fields, in ascending tag order. Integers are written
little-endian at their declared width (an enum as `int32`), a byte string after its length as a
`u32`, a list after its count as a `u32`, and a `Mark` as its own fields in tag order. The contexts
are `serenlink-p2-welcome`, `serenlink-p2-ack`, `serenlink-p2-rewind` and `serenlink-p2-frame`.

A check covers exactly the fields this spec lists for its message, so a device can still check a
message that a later server has added a field to. A field added later is outside the check; if
damage to it could do harm, it brings a check of its own. The strings the device and the server
sign in `Auth` and `Challenge` do not change.

### 5.2 Opening a session

Each table is worked through in order, and the first answer applies.

`Hello`:

| Finding | Answer |
|---|---|
| Device id not 16 bytes; hardware id not 1 to 64 bytes; more than 3 cursors, or more than 8 protocol versions | close |
| Otherwise, a device the server does not know included | `Challenge` |

`Auth`:

| Finding | Answer |
|---|---|
| Unknown device | close |
| Bad signature | alert, close |
| Device is `Revoked` | alert, close |
| Hardware id is not the device certificate's | alert, close |
| No protocol version in common, or the highest is below the trust store's `min_full_version` | `UpdateRequired`, then `Offer`; the session is update-only |
| Otherwise | the epoch is settled as in v2, then `Welcome`, a `Credit` for each class that gets one, in class order, and `Offer` if there is anything to offer |

Nothing about a device is revealed, and no alert names it, before its signature has verified, a bad
signature apart.

An update-only session takes `Fetch` and `Report`, and sends `Offer` and `Chunk`. In an active or
update-only session the server skips and counts an unknown message, and a `Report` of an unknown
kind or outcome. Before that, anything but the message expected closes the session.

The floor's messages are marked as such in `wire.rs` and pinned by committed byte vectors in this
slice. They may still change until M6, as every format may; from M6 they are frozen.

An old device can only follow the floor if its trust store still vouches for the server. When
release keys rotate, the server's identity certificate and the next trust store must keep a
signature from a key that devices in the field already hold. That is a rule for the key ceremony,
and goes to its spec (M3).

### 5.3 Accepting a frame

The server checks each `Frame` in this order. The first answer applies.

| Finding | Answer |
|---|---|
| Unknown class; missing check or cursor; wrong field size; `end_seq` not above `first_seq`, or more than 65,536 above it | close |
| The check does not match | damaged in transit: alert, close, no Ack. Repeats make the device wait, as in v2 |
| No credit outstanding, or the device's state takes no data | close |
| New (`end_seq` above the mark), and `cursor_seq` is not the mark | out of order: alert, close |
| `end_seq` at or below the mark | a resend: Ack. If it ends where the last frame ended with another chain, a conflict |
| `first_seq` below the mark, `end_seq` above it | a conflict |
| Does not open under the device's key, or its header disagrees with fields 1 to 3 or 5, or names another device or epoch | quarantine |
| `first_seq` at the mark, and the signed `chain_before` is not the mark's chain | a conflict |
| Otherwise | store |

- A **conflict** retires the epoch, as in v2: the device gets a fresh one and uploads again what it
  still holds.
- Resends are compared by chain, not by bytes: the same records may be grouped or compressed
  differently the second time (E2).
- An unknown class closes the session, though unknown values are skipped elsewhere: the server can
  neither store such a frame nor acknowledge it.
- A `first_seq` above the mark, with the right cursor, is a jump the device made over records it no
  longer holds. It is stored. The device has already declared the loss, in a gap made durable before
  the records went.
- An honest device never overlaps the mark: a session starts at the mark, and frames hold whole
  records.
- Opening a frame is the costly step. It needs only the device's public key, so the check function
  is pure, and a shell may run it off the core's thread, as v2's does.

**Credit.** A frame costs its class's credit the length of its signed bytes, and no less than 4,096
bytes: each frame has a fixed cost to handle, however short it is, and credit counts it. The device
spends that amount when it sends the frame, the server takes it when it accepts the frame, and it
is what the server gives back once the frame is committed, or withholds. All of them use the same
function of the length, or credit would be lost. A frame of a live minute is usually under the
minimum, and a backlog's full frames are far above it. A grant below the minimum still works: any
balance above zero lets one frame go, and the whole charge comes back.

**Quarantine.** The bytes are kept exactly as received, with the refusal's reason and an alert;
the mark moves to `end_seq`, and the class's chain to `chain_after`.

The quota is 8 MiB per device and class, counted over what is kept *now*, so it falls when kept
frames are released. It is held by credit, not by refusing a frame: while less than one whole frame
(264 KiB) of it is left, the server grants the class no credit, neither at the start of a session
nor in return for a frame. It grants what it withheld once kept frames are released. Frames already
covered by credit are still kept, so the quota can be passed by at most the grant and one frame.
Nothing is discarded, the device keeps what it has not sent, and the other classes go on.

A frame whose signature is bad but whose outer fields are right leaves the chain right, so the next
frame follows on. A device that also states a wrong `chain_after` gets a conflict and a fresh epoch
at its next frame, and if it goes on, reaches the epoch limit and `Hold`. Only a faulty device does
this, and it keeps its data.

**Rewind.** Nothing in this slice makes a server send one. The device still honours it.

### 5.4 Device states

| State | Session | Credit |
|---|---|---|
| Unclaimed | yes, control lane only | none |
| Active | yes | every class |
| Hold | yes, control lane only | none |
| Revoked | refused at `Auth` | none |
| Stolen | yes | every class |

`Hold` is for non-payment and for two copies of a device fighting over its epoch. The device goes
on recording into its own log. Quota is accounted outside the protocol and never changes a state by
itself.

**Two running copies of one device are not supported** (the owner, 2026-12-26). A copied disk has
the same key and the same log, and the server takes both for one device. Their histories part as
soon as both record, which the server usually notices: it raises an alert, and `Hold` ends a fight.
Until then each copy trusts marks that the other brought about. So the promise of section 1, that
every loss is declared, holds for a device that runs once. If one of two copies has a damaged
record, that record can be lost although the other copy held it whole, and declared only if the
first one connects again. A disk copied as a backup is safe as long as only one of the two runs.

## 6. The server core

`sl-server-core` is v2's state machine with the rules of section 5: sans-IO, no clock and no
randomness of its own, answering messages with outputs an executor carries out. It keeps v2's
separation of *accepted* from *committed*, and acknowledges only what has committed.

What changes at its edges:
- A stored row holds the signed frame as received, its class, sequences, cursor, `chain_after`,
  boot ids, status, refusal reason and time of arrival. Nothing is re-encoded.
- A device record holds its public key, hardware id and device certificate. The certificate is
  issued and kept by the server and goes to a verifier with the evidence; the device is not sent
  it, since nothing on the device uses it.
- Artifacts are kept by kind, hardware id and version. The fleet's default is per kind and hardware
  id; a device may have pins.
- The store contract tests ship with the crate, so slice B runs them on PostgreSQL.

The trait stays synchronous. Slice B decides the archive and queue tables, commit groups and
savepoints behind it; nothing here assumes them.

## 7. Simulator, reference server and hunt

- **The reference server** is a second, plain implementation of section 5. The rule stands: under
  the reference configuration it and `sl-server-core` send the same bytes.
- **The simulated boat** is `Device` over in-memory storage, with test keys and a test trust store,
  sending signed frames.
- **Test trust objects** are generated from fixed seeds that say they are for tests. SLH-DSA
  signing is slow (over a second), and the test runner gives each test its own process, so a signed
  object is made once and kept on disk under `target/`, by its content, never committed. Staging
  (slice B) gets its own test keys; no test key is ever used in production.
- **The hunt** is ported with every profile except those that need the decoder or PostgreSQL.
  Additions:
  - an oracle check that every stored frame opens under its device's key and holds the blocks that
    device sealed;
  - faults inside a frame: a damaged envelope, a bad signature under an intact check, an unknown
    codec, outer fields that disagree with the header;
  - rot of a newest record's header or trailer. v2's known failing seeds for residual 1 must pass;
  - a second power cut straight after a boot, before its first block;
  - ops for `Hold`, `UpdateRequired`, a full quarantine and its release.
- **v2's findings** come across as regression tests. One that no longer applies is dropped, and the
  PR says why.

## 8. Errors and testing

A device closes the connection on a message that breaks a rule, keeps its log, and tries again.
Only a storage fault is reported to the shell. No server message can make a device trim what the
server has not said is backed up, or skip records it has not sent.

| Level | What |
|---|---|
| Unit and property | the log (any single damaged region is declared or was never sealed, unless it takes the newest record's header and trailer both), record on change against a model, the framer against `frame::open` |
| Vectors | every protocol 2 message, the floor's marked; committed, owner-gated |
| Totality | arbitrary bytes into `Envelope`, `Frame` and the log's `open` never panic; fuzz targets for the first two |
| Contract | the store tests on `MemStore`; the protocol suite on both servers |
| Hunt | a differential run and a run of each profile in CI, bounded to 10 minutes; longer runs by hand before the slice closes |
| `no_std` | `sl-proto` and `sl-core`, as today |

**The slice is done when** a simulated boat's day (with outages, power cuts and a week's backlog)
is stored on both servers with identical bytes sent, the hunt is green in CI, 10,000 seeds of the
`everything` profile pass on both servers, and no v1 code is left.

## 9. Changes to other documents

Made with this spec:
- **Format spec 2:** capabilities name compression ids and codec versions; signed frames are not
  one of them. An unknown class in an upload closes the session.
- **Format spec 3.3:** the 256 KiB includes each block's count and length; blocks are framed when
  they are sent.
- **Format spec 4.2:** `UpdateRequired` names the server's versions, and the offer that follows names
  the manifests.
- **Format spec 3.5:** the leaf index and registration time join the Ack in M5.
- **Format spec 7:** a quarantined frame is acknowledged once kept (E3). The old text said both
  "as today" and "does not acknowledge", and v2 acknowledged.
- **Architecture:** upload is oldest first by class; `Hold`; the framing step.
- **ADRs 0019 to 0022.**

Made by their own issues, code and verifier included: format spec 1.5 for #138, 3.3 for #153.

## 10. v2 behaviour dropped

| Dropped | Why |
|---|---|
| Protocol 1 and the v1 formats | E6 |
| One upload message per block; its per-block format version and compression | frames carry both |
| `Hold` accepting P0 | E4 |
| P0 sealing every second | E1 |
| Compression of each block in the log | 4.1 |
| Configuration signed by the identity key for one device | 4.5 |
| Comparing resends by block hash | 5.3 |
| Discarding a bad frame's bytes past the quarantine quota | 5.3 |
| Closing at `Hello` when no protocol version is shared | 5.2 |
