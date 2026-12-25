# SerenLink architecture (public side)

Status: accepted, 2026-12-14. Owner-gated: changes need the owner's approval.

SerenLink records a boat's instrument and position data on board, uploads it reliably, and keeps
it so that a third party (an insurer, a surveyor, a court) can check it without trusting the
SerenLink server. This document covers the parts that run on a device or in a verifier, which are
all public. The production server builds on the crates here and is private; only its contract with
this repository is described.

## Context (C4 level 1)

```mermaid
flowchart LR
  bus[NMEA 2000 / NMEA 0183 bus] --> sk[SignalK server]
  sk --> plugin[SerenLink plugin<br/>on the boat's Pi]
  bus --> appliance[SerenLink appliance<br/>ESP32-S3, from 2027]
  plugin -- protocol 2 over TLS 1.3 --> cloud[(SerenLink server<br/>private)]
  appliance -- protocol 2 over TLS 1.3 --> cloud
  cloud --> site[Website: logbook, tracks, instruments]
  cloud -- evidence bundle --> verifier[Independent verifier<br/>insurer, surveyor]
  cloud -- daily checkpoint --> tsa[Two RFC 3161 time-stamping authorities]
  cloud -- daily checkpoint --> pub[Public checkpoint repository]
  pub --> verifier
```

## Containers in this repository (C4 level 2)

| Crate | Runs on | Purpose | Status |
| --- | --- | --- | --- |
| `sl-proto` | everywhere (`no_std`) | session messages (protobuf), signed objects (COSE over deterministic CBOR), block codec, frames, Merkle log and receipt verification | here: format 2 and protocol 2 |
| `sl-core` | device (`no_std`) | durable log (the queue), recorder (5 s seals, record on change with heartbeat), framer (60 s frames), upload session, control lane, trust store | here, on in-memory storage; storage on disk comes with its shell |
| `sl-server-core` | server (sans-IO) | the server half of the protocol as a pure state machine over a storage trait, with the store's contract tests and an in-memory store | here |
| `sl-sim` | CI | reference server, a second statement of the protocol, and the simulated boat | here |
| `sl-hunt` | CI | seeded fault-finding against both servers, with invariants, a differential and a shrinker | here |
| `sl-plugin` | the boat's Pi, inside SignalK | `wasm32-wasip1` shell around `sl-core`: SignalK deltas in, TLS upload out | M2 |
| `sl-verify` + Python verifier | anywhere | check evidence from a pinned trust root; the Python one shares no code with Rust | Python here (`tools/verify_evidence.py`); Rust CLI M5 |
| `sl-firmware` | appliance | ESP32-S3 shell around `sl-core` | M7 |

Hardware is reached only through traits (`Storage`, clock, entropy, transport), so a shell is
glue: `sl-core` compiles unchanged for Linux, WASI and the ESP32.

## The record's journey

1. **Record.** SignalK deltas (or bus frames on the appliance) become samples: every position,
   and any other value when it changes or its heartbeat passes, so silence longer than the
   heartbeat always means "no data".
2. **Seal.** Every 5 s each class seals a block: columnar, scaled integers, bit packed, with time
   anchors (GNSS when present) and gap records. It is written and synced to the durable log with a
   CRC and a chain hash. A power cut loses at most 5 s.
3. **Frame.** Every 60 s each class's sealed blocks (up to 256 KiB) become one frame, built from
   the log when it is sent, compressed and signed by the device key (COSE_Sign1). A backlog goes in
   full frames, without waiting. The chain hashes in the header bind content, order and
   continuity under one signature.
4. **Upload.** The session sends frames within a byte credit the server grants. Each class goes
   oldest first, and P0 goes ahead of P1, and P1 ahead of P2.
5. **Acknowledge.** The server acknowledges a frame only after it has committed it. One that
   arrives intact but cannot be accepted is kept in quarantine, with an alert, and then
   acknowledged. From M5 the server also registers a frame in the transparency log first, and the
   acknowledgement returns the log index and registration time.
6. **Trim.** The device trims only what the server reports as backed up. Until then the log is the
   queue: a weeks-long outage is a backlog, not a loss. When the log is full it evicts its oldest
   records, the lowest class first, and declares them in a gap before they go.

## Trust

- **Release keys** are hybrid pairs (Ed25519 + SLH-DSA-SHA2-128s); both halves must verify. They
  sign the trust store, release manifests and the server identity certificate, with roles and
  thresholds carried in the format (threshold 1 today).
- **The trust store** names the keys, their roles, revocations, the oldest fully supported protocol
  and `fresh_until`, checked against time the gateway does not supply.
- **The server identity key** issues **device certificates** at pairing. A certificate binds a
  device, not a boat; ownership history is the server's business.
- **The log key** signs checkpoints of the transparency log; receipts prove a frame's inclusion.
- A verifier starts from a **pinned root**, the hash of the first trust store, published out of
  band; never from the evidence.

The reasons for each choice are in `docs/adr/`.

## Evolution

- Signed objects: a device refuses anything it does not fully understand (`crit`, payload keys
  below 1000). Informational fields use keys from 1000 and are ignored when unknown.
- Session messages: once a session is open, unknown messages, fields and enum values are skipped.
  An unknown device state counts as `Hold`. An upload of an unknown class closes the session: the
  server can neither store nor acknowledge it.
- An **update-me floor** (minimal hello, identity proof, update required, artifact download),
  frozen from milestone M6, stays byte-for-byte on every later server, so any device can always
  update.
- A protocol version keeps full service for 3 years after its successor ships.
- Until the first device outside the owner's control exists, formats may break; from milestone M6
  on, every change is backward compatible and tested in the old × new matrix.

## Contract with the private server

- The server depends on these crates by **git tag**. It never forks a protocol rule.
- A protocol change is one PR here that changes `sl-core`, `sl-server-core` and the reference
  server together; it is tagged, then the server takes the tag in a bump PR.
- The server's CI will run this repository's hunt profiles against its PostgreSQL store, so that
  the real store is checked against the same invariants as the in-memory one. It does not yet.

## Design principles

P1 every key and signature names its algorithm. P2 every persisted format has a version and room to
extend. P3 signed objects carry type, scope, hardware and freshness. P4 capabilities are advertised,
never assumed. P5 a protocol floor that is never retired. P6 trim lazily. P7 per-device and global
bounds on every shared queue. P8 every copy of the data has a retention rule. P9 no recorded reason,
no decision. P10 revisits fire on measurable triggers. P11 fail to a smaller safe mode, never to
dark. P12 simulate each change of circumstance in the hunt before it happens.
