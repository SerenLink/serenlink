# Format and trust v2: design

Date: 2026-12-04, amended 2026-12-10 (transparency log and receipts, evidence grades, logbook
entries, executable format definition; then the fixes of that day's review by Copilot CLI and a
Claude reviewer). Status: agreed with the owner.

> **V3 (2026-12-14).** This spec moved, unchanged in substance, from the private v2 monorepo to this
> public repository as the format contract of SerenLink V3. References to `docs/reviews/…`,
> `memory: …` and the `2026-11-*` specs point at private v2 notes: they record where a decision
> came from, and are not needed to implement it. Section 6 (migration) is carried out by V3
> milestone M3: the v2 server keeps serving protocol 1 until the boat moves to the plugin.


Everything a device and the server exchange, and everything a device will carry in firmware for
years: signed objects, session messages, the block codec, upload frames, and the rules for
changing them later. It is items A1–A8 and A10 of the rationale review's synthesis
(`docs/reviews/2026-12-03-rationale-review/0-synthesis.md`), with the owner's decisions of
2026-12-03, 2026-12-04 and 2026-12-10. The reasons for each decision are in `docs/adr/0001`–`0015`.

The only deployed device is the owner's own boat, so every change here may break today's formats
(memory: breaking changes allowed until the first outside device). The hard deadline is the first
device outside the owner's control.

## Goals

1. **A third party can verify the record.** An insurer can check, without trusting SerenLink's
   server, that a stretch of track, instrument data and logbook entries came unaltered from a
   given boat's device, with its timeline, and that it existed by a given time. No UK yacht
   policy read requires a logbook (`MARINE/D77`–`D79`), and the navigation-record duty does not
   apply below 150 GT (`MARINE/D73_UK-SI-2020-673-Navigation-Regulations.pdf` reg 5(3)(i)); what
   policies ask for is documented servicing, staying within the cruising area and laid-up
   period, and proofs for a claim (`MARINE/D79` p8, p17–18; `MARINE/D78` p5, p19). The record is
   evidence for those, usable in a dispute between policyholder and insurer (section 3.5). A
   "black box" role is a distant possibility.
2. **Old devices never silently skip new rules.** A device refuses any signed object it does not
   fully understand.
3. **Crypto agility.** Keys and signatures name their algorithm; caps fit post-quantum keys.
4. **Long-lived devices stay reachable.** A device on any retired protocol can still update.
5. **Fewer, larger uploads.** 60 s frames instead of a frame per 1 s or 5 s block.

Non-goals: the SignalK plugin shell, server storage (one row per frame, the daily usage
roll-up, `boat_key` at ack, the log's storage, the time-stamping authorities and the checkpoint
repository), NAND durability on the appliance. Each gets its own spec and uses these formats.

## Decisions

| # | Decision | ADR |
|---|---|---|
| D1 | Signed objects are COSE (RFC 9052) over deterministic CBOR; session messages stay protobuf; blocks stay a custom codec | 0001 |
| D2 | Release keys are hybrid: Ed25519 + SLH-DSA-SHA2-128s, both required | 0002 |
| D3 | Threshold and roles are in the format; today one release key holds every role, threshold 1 | 0003 |
| D4 | The device signs every upload frame (COSE_Sign1) with its own key; the server certifies device keys | 0004 |
| D5 | Blocks seal every 5 s; a frame carries up to 60 s of one class | 0005 |
| D6 | Signals are recorded on change, with a per-signal heartbeat | 0006 |
| D7 | Block codec v2 is part of this format | 0007 |
| D8 | A frozen update-me floor and a 3-year full-support window | 0008 |
| D9 | The appliance uses an ECDSA P-256 TLS chain | 0009 |
| D10 | Appliance firmware needs both the ESP32 RSA boot signature and the release-key manifest | 0010 |
| D11 | Certificates do not expire; freshness comes from the trust store | 0011 |
| D12 | The gateway registers every frame in an append-only Merkle log and issues COSE Receipts, anchored daily outside SerenLink | 0012 |
| D13 | Evidence is graded by key protection and upload lag; the policyholder is an adversary | 0013 |
| D14 | Formats are defined executably: CDDL, committed vectors, fuzzing, an independent verifier | 0014 |
| D15 | Blocks carry logbook entries (service, crew, laid-up, incident, note) | 0015 |

## 1. Signed objects

### 1.1 Envelope

Every signed object is a COSE structure (`SEC/D49_RFC-9052-COSE-Structures.md`):

- **COSE_Sign** (one or more signers) for objects a release key signs: the trust store, release
  manifests, server identity certificates.
- **COSE_Sign1** (one signer) for device certificates (signed by the server identity key),
  upload frames (signed by the device key, section 3.3) and the log's checkpoints, from which
  receipts are built (each signed by one half of the log key, section 3.5).

The payload is a CBOR map with small integer keys, encoded with CBOR's core deterministic encoding
requirements of RFC 8949 §4.2.1, as RFC 9052 §9 applies them to its own signed structures (`SEC/D49_RFC-9052-COSE-Structures.md §34`). Signatures are computed and checked over the bytes as
received. Nothing is decoded and re-encoded before verifying; an object, or a protected header,
whose deterministic re-encoding differs from its bytes is refused, so each object has exactly one
encoding. Objects are always tagged (COSE_Sign 98, COSE_Sign1 18).

### 1.2 Headers

Body-level protected header:

| Label | Content |
|---|---|
| 3 (content type) | `application/x.serenlink.<kind>+cbor`, kind one of `trust-store`, `release-manifest`, `identity-cert`, `device-cert`, `frame`, `receipt` |
| `crit` (2) | the labels a verifier must understand |
| private-use label | `format`: the object's format version, starting at 2 |

A COSE_Sign1 body (device certificate, frame, receipt) also carries its one signer's `alg` (1)
and `kid` (4), and a receipt's checkpoint carries `vds` (395), its tree size and its time
(section 3.5). A body's protected header holds these labels and no other, for every kind: a
verifier refuses any other label, critical or not. It checks `format` before the other labels,
so an object of another format version is refused for its format, not for labels that version
may list. `crit` lists no label twice, and its labels are in deterministic order (their encodings
strictly ascending, bytewise); a verifier refuses a `crit` that repeats a label or is in another
order.

Per-signer protected header: `alg` (1) and `kid` (4). `kid` is the first 16 bytes of SHA-256
over the key's public bytes; for a release key it is computed over the pair (Ed25519 public key,
then SLH-DSA public key), so both halves of one release key carry the same `kid` and `alg`
tells them apart. A signer's header carries nothing else: no `crit`, and its unprotected header is
empty. A verifier checks this of every signer of a COSE_Sign, one whose key it does not know
included: its header holds exactly a known `alg` and a 16-byte `kid`, or the object is refused.
Only then is a signer whose key the verifier does not know ignored.

**One encoding.** Every protected header, the body's and each signer's, is deterministic CBOR as
received (section 1.1): its labels in the bytewise order of their encodings, every label
included. A COSE_Sign's signatures are in strictly ascending order by `kid` (bytewise), then by
`alg` in the bytewise order of its CBOR label (Ed25519, `-19`, before SLH-DSA, `-65_537`), so no
signature appears twice; a verifier refuses any other order. Nobody can reorder a header or reorder or repeat a signature without the object
being refused.

**Must understand.** A verifier refuses a body whose protected header lists in `crit` any
label it does not understand (RFC 9052 §3.1, `SEC/D49_RFC-9052-COSE-Structures.md §11`); the critical labels are
`format` and, on receipts, the checkpoint's tree size and time. Inside the payload the same rule
is carried by the key range: a payload key below 1000 must be understood, and a verifier refuses
an object carrying one it does not know; keys from 1000 are optional and ignored when unknown. So
a rule that changes what a device must do (a threshold, `fresh_until`, a hardware id, a protocol
floor) can never be silently skipped by old firmware (the fix for A1), while an informational
field can be added freely.

**Ignored values.** A value under a key from 1000 may be any CBOR item that is well-formed
(RFC 8949 §5.3, `SEC/D54_RFC-8949-CBOR.md §21`), in deterministic encoding like the rest of the
payload, and of CBOR's generic data model but for `undefined` and the simple values other than
`false`, `true` and `null`, which a verifier refuses as malformed. A tag other than 2 and 3 is
opaque: it is kept as read, and its content is checked as any other item, not against the tag,
so a date tag over an integer, or tag 55799 over anything, is accepted. A bignum (tag 2 or 3)
holds a byte string (RFC 8949 §3.4.3, `SEC/D54_RFC-8949-CBOR.md §15`): a verifier refuses a tag 2
or 3 over anything else as malformed. A bignum's size is not limited beyond the payload's own
cap: a negative bignum of 16 bytes is accepted whatever its magnitude, 2^127 and more included.
A NaN has one encoding, `f97e00` (RFC 8949 §4.2.2): a verifier refuses any other, with a
payload, a sign bit or in more bytes, as not in deterministic encoding.

**Nesting.** A payload nests at most 16 levels deep. Its depth is the largest number of arrays,
maps and tags held one inside another, on any path down from the payload's own map, which counts,
through map keys as well as values: `{1000: [[0]]}` is 3 deep. A bignum (tag 2 or 3 over a byte
string of at most 16 bytes) is an integer, not a level. A verifier refuses a deeper payload as
malformed, whether the depth is under a known key or an ignored one, so an optional field from
key 1000 must fit within the bound; the deepest payload this format defines, the trust store, is
3 deep. The daily anchor (section 3.5) is held to the same bound, and so is everything else a
verifier decodes, each counted from its own outermost item: a whole COSE object (its tag is a
level), each protected header and an inclusion proof. The bound keeps decoding within a small
device's stack.

The unprotected header of every signed object is empty as signed. The one exception is a frame
or device certificate presented as evidence, which carries its receipts and registration time
there (section 3.5),
as RFC 9943 does for a transparent statement (`SEC/D64_RFC-9943-SCITT-Architecture.md §7`).

Private-use labels: `-65_537` the SLH-DSA algorithm, `-65_538` `format`, `-65_539` a
checkpoint's tree size, `-65_540` a checkpoint's time (ms), `-65_541` the registration time (ms)
of a frame or device certificate.

### 1.3 Algorithms

| Key | Algorithm | COSE id |
|---|---|---|
| Release key, classical half | Ed25519 | the fully specified Ed25519 id, replacing the polymorphic EdDSA id (`SEC/D51_RFC-9864-Fully-Specified-Algorithms.md §9`) |
| Release key, post-quantum half | SLH-DSA-SHA2-128s (FIPS 205) | a private-use id until draft-ietf-cose-sphincs-plus becomes an RFC (`SEC/D53_Draft-COSE-SLH-DSA-11.md`); moving to the assigned id is a `format` bump |
| Server identity key | Ed25519 | as above |
| Log key | Ed25519 + SLH-DSA-SHA2-128s, like a release key | as above |
| Device key | Ed25519 | as above |
| Appliance TLS chain | ECDSA P-256 | X.509, outside COSE (section 5.2) |

An SLH-DSA public key is carried as its raw 32 bytes, a byte string, in the trust store (section 1.5), not as a COSE_Key; the Algorithm Key Pair (AKP) COSE_Key that RFC 9964 defines for ML-DSA and the SLH-DSA draft reuses (`SEC/D53_Draft-COSE-SLH-DSA-11.md §9`, `SEC/D52_RFC-9964-ML-DSA-For-COSE.md §7`) is not used in format 2.

Sizes: SLH-DSA-SHA2-128s public key 32 B, signature 7,856 B (`SEC/D19_FIPS-205-SLH-DSA.pdf p.53`).
Measured in `docs/reviews/2026-12-03-rationale-review/11-pq-signatures.md`: verify 0.1 ms native,
0.4 ms under Node WASI; signing 0.1–0.5 s, offline only.

**SLH-DSA signing variant.** Release keys and the log key sign with FIPS 205's hedged variant
(fresh `addrnd` from the platform's random generator), which FIPS 205 makes the default and
recommends where side-channel or fault attacks are a concern (`SEC/D19_FIPS-205-SLH-DSA.pdf p.46`).
That covers the log key above all, which signs online many times a day. Test keys sign with the
deterministic variant so that committed vectors are byte-stable; a key is used with one variant
only (`SEC/D19_FIPS-205-SLH-DSA.pdf p.44`), and test keys are never release keys. Both variants
verify the same way (`SEC/D53_Draft-COSE-SLH-DSA-11.md §15`), so verifiers do not change.

### 1.4 Hybrid rule and threshold

A release key is a pair of public keys (Ed25519, SLH-DSA). It counts towards a threshold only if
**both** of its signatures on the object verify. The threshold counts distinct release keys.
The shape follows the composite-signature draft's intent (`SEC/D24_Draft-Composite-ML-DSA-19.md
§2`): a break of either algorithm alone forges nothing. Because COSE_Sign lists signers
separately, a third party with only Ed25519 support can still check the classical half.

Today: one release key, holding every role, threshold 1 (D3). Raising the threshold or splitting
roles is a signed trust-store update, not a format change.

### 1.5 Objects

**Trust store** (cap 34 KiB, was 12 KiB, then 32 KiB until both floors had 32 timed steps (ADR 0018), then 33 KiB until a listed identity revocation had a time (ADR 0023); three hybrid signatures of about 7.9 KB each and a full
payload must fit):

| Field | Notes |
|---|---|
| `version` | strictly increasing |
| `fresh_until` | UTC; a device treats the store as stale after it, and checks against time not supplied by the gateway (GNSS anchors), section 3.1 |
| `release_keys` | `[{ed25519_pub, slhdsa_pub, roles, valid_from?, valid_until?}]`, up to 6; roles: `trust`, `firmware`, `tables`, `config`, `identity`, `log`. A key holding `log` holds no other role: it is the online log key (section 3.5), never a release key. Only a log key carries a validity window (UTC ms), which bounds the checkpoints it may sign; a window on any other key is refused, since nothing would hold it. The window is optional: a log key with no `valid_from` starts at 0, one with no `valid_until` never ends, and a log key with neither is unbounded. A `valid_from` of 0 is written by leaving the field out. A `valid_until` below the `valid_from` (a window that ends before it starts) is refused as malformed. `roles` is a bit set that is never 0 and sets no bit other than the six roles'. No two keys share a half (the Ed25519 half, or the SLH-DSA half, of another entry), refused as malformed |
| `thresholds` | per role, between 1 and the number of keys holding that role, so every one of the five roles must be held by at least one key; a threshold of 0, or above the keys holding the role, is refused as malformed; 1 today |
| `min_identity_serial`, `identity_floor`, `revoked_identity_serials` | identity certificate revocation. `revoked_identity_serials` is `[[serial, from_ms]]`, up to 64, strictly ascending by serial, each revocation effective from `from_ms` (ADR 0023). `identity_floor`, optional, is a list of 1 to 32 steps `[serial, from_ms]` above `min_identity_serial`, and the two read as one floor, `[[min_identity_serial, 0]] ++ identity_floor`, under the rules of `device_floor` below: an identity serial is revoked from the `from_ms` of the first step whose serial is above it, so below `min_identity_serial` whatever the time, and above the last step the floor does not revoke it. The time compared, with a step's `from_ms` or a listed revocation's, is the receipted registration time of the device certificate the identity signed: device certificates registered before it keep their standing, and so do their devices' later frames; without a proven time the identity is refused (ADR 0018) |
| `revoked_devices`, `device_floor` | device certificate revocation. `revoked_devices` is `[[serial, from_ms]]`, up to 256, strictly ascending by serial, each revocation effective from `from_ms`. `device_floor`, optional, is a list of 1 to 32 steps `[serial, from_ms]`, strictly ascending in serial and in `from_ms`, the first serial at least 1: a device serial is revoked from the `from_ms` of the first step whose serial is above it, as if it were listed with that time, and above the last step the floor does not revoke it; absent, there is no floor. Frames registered before a revocation's or the floor's `from_ms` keep their standing, which only a receipted registration time can show; without one the device is refused. 32 steps, one a year, compact revocations for 32 years before two steps must merge |
| `min_full_version` | the oldest protocol version given full service (section 4.3) |
| `appliance_tls_root` | DER, ECDSA P-256 (section 5.2); absent until the appliance exists; 1 to 2,048 bytes (empty is malformed, longer is over a size cap). The store checks the length, not the DER |

A store has one encoding: the same keys and the same listed revocations are written one way only. An
explicit `valid_from` of 0, an empty `device_floor` or one with a step at serial 0 (which revokes
nothing), an empty `identity_floor` or one whose first step is not above `min_identity_serial`
(which revokes nothing more) or is from 0 (which is `min_identity_serial` written another way), floor steps not strictly ascending in both serial and `from_ms` (a lower step whose
`from_ms` is not earlier than a higher step's would make the floor revoke lower serials later than
higher ones, and only on ascending steps does "the first step above a serial" give the same time as
"any step above it"), a revocation list out of order or repeating a serial, or a listed revocation
the store already makes (one that the floor of its kind covers, revoking that serial from the
revocation's `from_ms` or earlier: for an identity the identity floor, so any listed serial below
`min_identity_serial`; for a device the `device_floor`) is refused
as non-canonical (section 7), so a store decoded and encoded again gives back the bytes received,
extension keys aside. Revocations that are listed one by one stay legal even where a floor would
make the same ones: the rule is about how a list is written, not which revocations a store chooses
to compact.

A successor store is accepted only if it meets the current store's `trust` threshold **and** its
own, as TUF requires of a new root, so a store cannot name keys that never signed it. Revocation
only grows: a successor's `min_identity_serial` is never below the current store's.
Every identity serial the current identity floor revokes (`[[min_identity_serial, 0]] ++
identity_floor`), and every device serial the current `device_floor` revokes, the successor's
floor revokes from the same time or earlier, so raising `min_identity_serial` over a step is
growth; since the time a floor revokes a serial from never falls as the serial rises, it
is enough that for each current step `[s, t]` the successor revokes serial `s − 1` from `t` or
earlier. A listed revocation's `from_ms`, an identity's or a device's, never moves later, and the
revocation leaves `revoked_identity_serials` or `revoked_devices` only once the successor's
identity floor or `device_floor` covers it. Moving a `from_ms` earlier
is growth. So the lists' caps bound one store, not a fleet's lifetime: a new step compacts the
revocations below its serial, and revokes every certificate below it and at or above the step
before's serial, revoked before or not, from its own `from_ms`, so frames registered before that
keep their standing (ADR 0013, ADR 0017). Two adjacent steps `[s1, t1]` and `[s2, t2]` may merge
into `[s2, t1]`, which is growth; an operator does so when the floor is full, and accepts that
serials from `s1` to below `s2` lose the standing of frames registered from `t1` to before `t2`. For an identity step, read
"device certificates registered" for "frames registered" in both: those registered before the time
keep their standing, all their devices' later frames included, and a merge loses those registered
from `t1` to before `t2` (ADR 0018).

A device starts from the store in its firmware. A third party starts from a **pinned root**: the
SHA-256 of SerenLink's first trust store, published out of band (on the public edge repository
and the website, and given to insurers with the verifier), never taken from the evidence; it then
follows each successor in turn.

**Lists that act as sets.** A server identity certificate's hostnames and its scope, a release
manifest's protocol versions and a frame's boot ids (section 3.3) are sets, so each has one
encoding: the list is strictly ascending, numbers by value and text bytewise over its UTF-8, with
no length-first rule (`aa` comes before `b`). One out of order, or repeating an entry, is refused
as non-canonical (section 7), by the decoder and the encoder alike: the encoder does not sort it.

**Release manifest** (cap 32 KiB, was 10 KiB; a threshold above 1 needs several hybrid signatures of about 7.9 KB each): kind, version, hardware id, size, SHA-256 of the body, the
protocol versions the firmware speaks (1 to 16, each below 2^32, strictly ascending), `fresh_until` for tables and config. The hardware id is 1 to 64 bytes, and the size at least 1. A version not above
the installed one is refused (anti-rollback). A trust-store artifact is capped at the trust
store's 34 KiB.

**Server identity certificate** (cap 32 KiB, was 10 KiB, and 1 KiB before; the same reason as the manifest's): identity public key, hostnames (up to
8, each 1 to 253 bytes, and at least one), serial, scope (the hardware ids it may serve, up to 16, each 1 to 64 bytes; none means any). The hostnames and the scope are each strictly ascending. A scoped identity cannot
vouch for a device certificate whose hardware id is outside its scope. Fleets are not part of the
scope in format 2; if they come, it is as an optional payload key omitted when empty, so
certificates without fleets stay valid on every device.

**Device certificate** (cap 1 KiB, new): device public key, device id, hardware id (1 to 64 bytes), serial,
issued by the server identity key at pairing. Serials are assigned in ascending order at pairing
and are unique across every identity under the trust store chain, so a lower serial is an older
certificate: the `device_floor` relies on it. It binds a device, not a boat: resale changes the
owner, never the certificate. Ownership history lives on the server (server spec).

### 1.6 Library

`coset` for COSE structures, over a CBOR crate that builds `no_std` with `alloc` (the edge's
`sl-proto` and `sl-core` must stay `no_std`). The choice is confirmed by a build of
`cargo check --no-default-features -p sl-proto -p sl-core` before the plan is written.

## 2. Session messages

Session messages stay protobuf (`sl-proto/src/wire.rs`); field tags remain the contract
(`DIST/B10_Kleppmann-Ch5-Encoding-And-Evolution.pdf p.195`). Changes:

- `Hello` gains `hardware_id` (string, section 5.1) and `capabilities` (frame compression ids and
  codec versions). It keeps `protocol_versions`. Signed frames are not a capability: protocol 2 has
  no other kind. The messages are laid out in
  `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md` section 5.
- `Welcome` states the chosen protocol version. Protocol 2 is this design.
- Frames replace per-block batches in the upload and ack messages (section 3.3).
- **Unknown values are skipped.** An unknown enum value or field in a session message is logged
  and ignored, never a session error. One exception: an upload of an unknown class closes the
  session, since the server can neither store nor acknowledge it. (Signed objects are the opposite: section 1.2.)

## 3. Data

### 3.1 Blocks: codec v2, sealed every 5 s per class

A block holds, as today: boot id, table version, defines, time anchors, gaps and columns, plus a
base time (monotonic ms) and logbook entries. Its bytes are laid out under "Layout" below.
Encoding:

| Value type | Encoding |
|---|---|
| Timestamps | offset from the block base, as a series |
| F64, F32 | as the column's own scale flag says: scaled to integers at the column's scale, as a series, or raw (XOR with the previous value) |
| I64, counters | a series |
| Bool | bitmap: a bit-packed run of 0 (false) and 1 (true) |
| Enum | a bit-packed run |
| Position | lat and lon e7: a series of every latitude, then one of every longitude |
| Blob | length-prefixed, at most 16 KiB (the size of an artifact chunk, `MAX_CHUNK`); a longer one is refused, by the encoder and the decoder |

A **varint** is an unsigned LEB128: seven bits a byte, least significant group first, the top bit
set on every byte but the last. It must be in its shortest form; one of more than 64 bits, or longer
than ten bytes, is no number and is malformed. **Zigzag** makes a signed 64-bit integer unsigned:
`v` becomes `(v << 1) ^ (v >> 63)`, the second shift arithmetic, so 0, -1, 1, -2 become 0, 1, 2, 3.

A **series** of signed 64-bit integers is the first value as a zigzag varint, then the deltas
between neighbours, each less the one before, zigzagged, as one bit-packed run; an empty one writes
nothing, and one value is followed by an empty run. Deltas and their sums wrap modulo 2^64, as
two's complement. Writing the first value apart keeps a position far from zero from widening every
delta.

A **bit-packed** run is one width byte, then the values least significant bit first at that
width, zero-padded to a whole byte. The width must be the smallest that holds the largest value
(0 when every value is 0, and so for an empty run), so a run has exactly one encoding; a wider
width, or padding that is not zero, is refused as non-canonical (section 7), and a width over 64
as malformed. The first value starts at the least significant bit of the first byte, and a run at
width 0 is its width byte alone.

A **column** holds samples of one signal (its `local_id`) of one value type, written at one scale
or raw. A column with the same value type and scale, as written, as its signal's previous column
(the last column before it with that `local_id`, adjacent or not) is refused: the encoder always
merges it into that column, so samples of one signal written alike, with no column of that signal
between them written otherwise, have one encoding. Raw counts as a scale here: two raw columns of
one signal and value type are written alike. A column of a signal that differs in value type or
scale from that signal's previous column stays apart, even when an earlier column of the signal is
written like it: scale −2, raw, scale −2 is three columns.

A block's columns appear in non-decreasing `local_id`, so a block has one encoding whatever order
different signals' columns were given in. A signal's own columns keep the order they were written
in: that order carries meaning. A column whose `local_id` is lower than the previous column's is
refused; the encoder writes the columns stably sorted by `local_id`, then merges a column written
like its signal's previous column into it, as above. A signal's previous column, if it has one, is
therefore always the one just before it.

A column's samples are in non-decreasing time, compared as the absolute times they decode to, not
as offsets from the base; samples of one time keep the order they were given in. A column out of
order is refused as non-canonical. The encoder stably sorts each column's samples by time, after
merging columns, so one late sample never makes a block of live data impossible to write. Two
columns are not compared, even of one signal.

A block does not contradict itself. Each of these is malformed, and the encoder refuses it too:
- two defines of one `local_id`, identical or not;
- a column whose value type is not that of its signal's define in the same block. A define may be
  in an earlier block, out of a block decoder's reach: a column with none in its own block is not
  compared;
- a gap whose lost class is not a class id (0 to 2), whether or not it lost records;
- a gap from the block's own boot whose start is later than its end. A start in another boot is on
  that boot's clock, which does not compare with the block's, so such a gap may have either order.

**Layout.** A block is these fields, one after the other, with nothing between or after them
(the CDDL's `frame`, key 10, says how a frame puts its blocks one after the other):

| Field | Written as |
|---|---|
| version | one byte, 2; any other is an unknown codec (section 7) |
| boot id, table version | u32 each |
| base | u64, monotonic ms |
| defines, anchors, gaps, entries, columns | five sections in this order, each a count, then that many of the items below; an empty section is its count, 0 |

In these tables **u64** is a varint, **u32** a varint below 2^32 (malformed otherwise), **byte** one
byte, and **text** a length in bytes as a u64, then that many bytes of UTF-8 (malformed otherwise). A
**count** is a u64. A count of columns, or a length, over the bytes left in the block is malformed.
Defines, anchors, gaps, entries and samples are the block's **records**: their counts, added up as
they are read, may not pass the count the frame gives the block (section 3.3; malformed).

| Item | Its fields, in order |
|---|---|
| Define | `local_id` u32; `stable_key` u64, 0 for none; path, text; source NAME u64, 0 for unknown; value type, byte; unit, text; signal kind, byte; `scale`, byte; `heartbeat_ms` u32 |
| Anchor | monotonic ms u64; UTC ms u64; source, byte; quality, byte, any value; flags, byte |
| Gap | reason, byte; lost class, byte; `from_boot` u32; `from_mono_ms` u64, on that boot's clock; `to_mono_ms` u64, on the block's; first lost sequence number u64; lost records u64 |
| Entry | monotonic ms u64; UTC ms u64; entry kind, byte; text of at most 1,024 bytes; number of attachments u64, at most 8; each attachment, 32 bytes |
| Column | `local_id` u32; value type, byte; count of samples; scale flag, byte; if the flag is 1, scale, byte; the times; the values |

| Enum | Its values; any other is malformed |
|---|---|
| Value type | 1 F32, 2 F64, 3 I64, 4 Bool, 5 Enum, 6 Position, 7 Blob |
| Signal kind | 0 linear, 1 wrapping angle, 2 signed angle, 3 enum, 4 bitfield, 5 counter |
| Anchor source | 1 GNSS, 2 NMEA 2000, 3 NMEA 0183, 4 NTP, 5 server, 6 RTC |
| Gap reason | 1 power off, 2 buffer evicted, 3 source silent, 4 over-quota drop, 5 update reboot, 6 corrupt, 7 quarantined, 8 hardware swap |
| Lost class | 0 to 2, as a frame's class |
| Entry kind | 1 note, 2 service, 3 crew, 4 laid-up start, 5 laid-up end, 6 incident |

- **Anchor flags.** Bit 0 (the least significant): the anchor is valid. Bits 1 and 2: the leap
  second, 0 none, 1 inserted, 2 deleted; 3 is malformed, and so is any higher bit set.
- **Scale bytes.** A scale is a signed byte in two's complement. A define's is always there: `0x80`
  is no scale. A column's is there only when its scale flag is 1; the flag is 0 for a column written
  raw, and any other flag is malformed. A column's scale is malformed where a define's would be, on
  a value type other than F32 or F64 or beyond ±18, and there `0x80` is no exception.
- **Times.** One series of the samples' times, each as its offset from the base: a time is the base
  plus its offset, modulo 2^64, as an unsigned 64-bit number.
- **Values.** As many as the times, by value type as in the first table. A raw F32 or F64 is its
  IEEE 754 bit pattern XORed with that of the column's previous sample (zero for the first), in 4 or
  8 bytes, little-endian. A Bool value over 1, or an Enum value of 2^32 or more, is malformed.
  Positions are degrees times 10^7; a coordinate outside a signed 32-bit integer is malformed. A
  Blob is its length as a u64, then its bytes. In a column of no samples only Bool and Enum write
  anything: an empty run.

**A column's scale and its signal's.** Each float column carries its own scale flag and scale byte,
which say how that column is written. The define holds the signal's scale, its resolution. A column
of a signal with a scale is written at it, unless a value is not finite or does not fit (below):
then the whole column is raw, its values exact, and decodes with no scale, while the signal's scale
stays in its define. The decoder does not compare a column's scale with its define's, which may
differ or be in an earlier block.

**Scaling.** At scale `s`, with `p` = 10^|s|, a value `x` is `q` = `x · p` units when `s` ≤ 0 and
`x / p` when `s` > 0, rounded to an integer, halves away from zero. Units `u` stand for `u / p`
when `s` ≤ 0 and `u · p` when `s` > 0. Each is one IEEE 754 binary64 operation, rounded to nearest,
ties to even (`p` is exact); an F32 is widened to binary64 first, and rounded back to the nearest F32
(ties to even) last. A value fits when it and `q` are finite, `q` before rounding is within ±9·10^15
(where every integer is a binary64), and its units encode back to themselves: what they stand for, as a
value of the column's type, gives the same units again. A decoder refuses units that do not as
non-canonical, since the encoder writes such a column raw: an F32 may not hold units above 2^24
exactly, and no units beyond ±9·10^15 pass.

**Which refusal.** A decoder reads a block front to back, and the first rule broken, each checked as
soon as what it is about has been read, gives the refusal. A varint is held to its shortest form
before its range. A bit-packed run cut short is malformed before its width and padding are looked
at, but an empty run's width byte is enough to refuse it. A column's `local_id` is held to the order
of columns, and its value type to the define, before the next field is read; its scale completes the
comparison with the previous column. Its times are read whole and held to their order before its
values are read. Its values are read whole before their range or their units are checked, both
series of a Position included; a Blob's length is checked as it is read.

The codec study (`8-codec-study.md`) measured decimal scaling at −12 % on P1; delta-of-delta was
not worth it and is not used.

Define gains:
- `scale`: decimal exponent of the signal's resolution, or none; how a column is written is the
  column's own, above. Only an F32 or F64 signal has one, and it lies within ±18 (10^18 is the
  largest power of ten an i64 holds); a define with a scale on any other signal, or beyond ±18, is
  refused, by the encoder and the decoder;
- `heartbeat_ms`: section 3.2, default 60,000.

Time anchors gain a validity flag, a leap-second indicator, and the source's quality as today.
The server fits each boot's offset **and rate** from the anchors (A10). GNSS time from SignalK
(`navigation.datetime`) is an anchor source on the agent and the plugin.

Gap records hold the same fields as today, and the `power_off` gap the specs promise is emitted (synthesis C22).

**Logbook entries** (ADR 0015) are a block section of their own: kind (note, service, crew,
laid-up start, laid-up end, incident), the monotonic time of entry and the UTC time the user gave,
up to 1 KiB of text, and up to 8 SHA-256 hashes of attachments (invoices, photos) stored
elsewhere. They are signed and receipted like instrument data. Engine run time
(`propulsion.*.runTime`) is already recorded, so hours between services are evidenced.

Signals whose values may carry legal weight (position, heading, speed, depth) have no `scale`,
so they are stored at full sensor precision.

Signals keep their identity as `stable_key` (PGN and field) plus source NAME, so a boat moving
from the agent to the appliance keeps one history.

### 3.2 Record on change, with a heartbeat

A sample is recorded when its value changes, or when `heartbeat_ms` has passed since the signal's
last sample. Silence longer than the heartbeat (plus a tolerance) means "no data", never
"unchanged": outages stay visible. Positions are recorded at their rate limit regardless. This
removes most of the 37 % repeated rows seen in `sl` (memory: sl dedup later).

### 3.3 Frames: upload, acknowledgement and signature

A **frame** carries one class's sealed blocks: up to 60 s of them, plus any backlog, up to
256 KiB before compression (each block's count and length included) and 65,536 records in all; the signed frame, whole, is at most 264 KiB (the 256 KiB plus 8 KiB for the header and signature). It is a COSE_Sign1 signed by the device key:

- protected header: `alg`, `kid`, content type `frame`;
- payload: a CBOR header, then the blocks.

Frame header fields: device id, epoch, class, first and end sequence, the chain hash before the
first block and after the last, compression id, the boot ids covered (1 to 16, each below 2^32, strictly ascending).

- **Compression** is applied to the concatenated blocks: zstd on Linux and in the plugin; none on
  the appliance until ruzstd is measured on the board. Compressed blocks are exactly one zstd frame
  (RFC 8878, magic number `0xFD2FB528`): a second frame, an empty one included, a skippable frame,
  or any byte before or after the frame is refused as malformed. Its window (`Window_Size`) is at
  most 8 MiB (8,388,608 bytes), the size RFC 8878 recommends every decoder support: a larger one
  is refused as over a size cap, whatever the content size. The frame's own content is not
  held to one encoding, since a compressor's level and version may change it.
- **Durability does not wait for the frame.** Each block is written and synced to the durable log
  when it seals, every 5 s, with its CRC and chain hash, as now. A power cut loses at most 5 s.
  Blocks are framed and signed when they are sent, those of an earlier boot included (ADR 0020);
  the time anchors inside carry the timeline, whenever the signature was made.
- **Acknowledgement is per frame.** The committed and backed-up marks stay per sequence number.
- **Signature binds the record.** Because the header carries the chain hashes and the blocks
  carry the anchors, a verifier checks content, order, continuity and time with one signature
  per frame.
- **Header against blocks.** A verifier decodes every block: its record count must equal the
  count the frame gives it, and its boot must be one the header lists. A block the frame gives a
  record count of 0, or of 2^32 or more, is refused as malformed. Every boot id the header
  lists must be the boot of at least one block: one that no block uses is refused as malformed,
  like a block whose boot is not listed.
- **Record cap.** The counts the frame gives its blocks sum to at most 65,536, and a verifier
  refuses a frame over it before decoding a block. Bytes alone cannot bound a frame: a packed
  run of equal values takes about a byte for any number of samples.
- **Hashes.** Block and chain hashes in v2 are full SHA-256 with a domain prefix
  (`serenlink/v2/block\0`, `serenlink/v2/chain\0`), not v1's truncated hashes, because the
  device's owner chooses what is hashed and continuity must not rest on a 128-bit collision bound.
- **Cost:** at most 1,440 frames a day per class, each ~64 B of signature plus about 83 B of COSE
  and header overhead.

The server keeps each frame as received, for as long as the data it produced: the signed
originals are the evidence (server spec). A frame's unprotected header is empty as the device
sends it; the gateway refuses one that is not.

### 3.4 Device key

One Ed25519 device key, generated with `getrandom` (WASI `random_get` in the plugin; the current
`/dev/urandom` read fails under WASI, `13-agent-on-wasm.md`). It signs session authentication
and frames, in separate contexts (COSE content type versus the auth message's own context), so
one kind of signature can never stand for the other.

**Risk for the appliance:** Ed25519 is deterministic, and a single induced fault can leak the key
(`@PracticalFaultAttack`); 1,440+ signatures a day give a physical attacker many attempts. The
appliance spec must decide on hedged signing or verify-after-sign.

### 3.5 Transparency log and receipts

The gateway is a transparency service in the shape of RFC 9943: a frame is a signed statement,
and registering it yields a receipt (`SEC/D64_RFC-9943-SCITT-Architecture.md §5.1`, §7). This
makes the record evidence of *when*, not only *who*. It holds against a policyholder once
receipted, and against SerenLink only once anchored and the anchor's time-stamps are verified
(ADR 0012): until then the registration time is SerenLink's claim, and a verifier says so.

- **Log.** An RFC 9162 Merkle tree over SHA-256, the verifiable data structure
  `RFC9162_SHA256`, id 1 (`SEC/D65_RFC-9942-COSE-Receipts.md §5.1`;
  `SEC/D63_RFC-9162-Certificate-Transparency-2.md` 2.1). Leaf hash `SHA-256(0x00 || entry)`,
  node hash `SHA-256(0x01 || left || right)`.
- **Entry.** A deterministic CBOR array `[kind, object_hash, registered_ms, subject…]`: SHA-256
  of the object's bytes as signed, the server's UTC time when it was durably committed, and what
  it is about, so a monitor holding the log can find two frames for one range or two
  certificates for one device:
  - kind 1, a frame: `[1, hash, ms, device_id, epoch, class, first_seq, end_seq]`;
  - kind 2, a device certificate: `[2, hash, ms, device_id, serial]`, registered at pairing,
    as Certificate Transparency logs certificates, so a certificate the server issued in secret
    cannot back evidence;
  - kind 0, genesis, index 0: `[0, 32 zero bytes, start time]`, so every inclusion path is
    non-empty, as RFC 9942's inclusion proof requires. Index 0 is genesis's only: a verifier
    refuses, as malformed, a receipt for a frame or device certificate whose leaf index is 0.

  The gateway refuses to register a second frame for a sequence range already registered, or a
  second certificate for a device (protocol 2, plan 3).
- **Registration** happens at commit, before the acknowledgement; the acknowledgement carries the
  leaf index and `registered_ms` (protocol 2, from the milestone that starts the log, M5; until
  then the two fields are absent).
- **Checkpoints.** The log signs its root (a COSE_Sign1 whose protected header carries `vds` 395 =
  1, the tree size and the checkpoint time; `crit` lists `format`, the tree size and the time,
  not `vds`, which RFC 9942 defines): every 10 s while it grows, with the Ed25519 half of the log key; every hour, with
  both halves. One signature serves every entry at that size.
- **Receipts** are COSE Receipts of inclusion (`SEC/D65_RFC-9942-COSE-Receipts.md §5.2.1`): the
  checkpoint with its payload detached and an inclusion proof `[tree_size, leaf_index, path]`
  under `vdp` 396. They are built on demand, never stored per frame.
- **Evidence.** A frame presented as evidence carries in its unprotected header two receipts
  (label 394), one per half of the same log key from one hourly checkpoint, the Ed25519 half first and the SLH-DSA half second (the other order is refused as not in deterministic encoding), and its
  `registered_ms` (label `-65_541`). Both must verify (the hybrid rule of 1.4). The device
  certificate comes the same way, receipted under the same checkpoint and registered no later
  than the frame; with them come the identity certificate, the trust store chain from the
  pinned root and, once anchored, the **anchor**: the daily checkpoint signed by both halves, Ed25519 first and SLH-DSA second (as in a receipt), a
  consistency proof from the evidence's checkpoint to it, and two to four RFC 3161 tokens over
  SHA-256 of `[tree_size, checkpoint_ms, root]`.
- **Sizes.** A receipt, or a signed checkpoint, is at most 16 KiB; a frame or device certificate
  with its receipts and time in its unprotected header at most 303,184 bytes (a 264 KiB frame, two
  receipts of 16 KiB with 8 bytes each around them, and 64 bytes); an anchor at most 64 KiB. A
  verifier refuses a larger one as over a size cap.
- **Time ordering.** `registered_ms` is no later than the checkpoint's time, and the checkpoint
  no later than the anchor's. A checkpoint outside its log key's validity window is refused.
- **Continuity.** Frames of one class verify as a run when each frame's `chain_before` is the
  previous frame's `chain_after`; a verifier given several reports the breaks as gaps.
- **Consistency.** The device keeps its newest Ed25519 checkpoint. On each session the server
  proves consistency from it to the current one (RFC 9162 2.1.4); a failure is reported on the
  control lane and in the device's own log, and the device keeps uploading.
- **Anchoring.** Once a day the hourly checkpoint is timestamped by two independent RFC 3161
  time-stamping authorities (`SEC/D61_RFC-3161-Time-Stamp-Protocol.md`) and appended to a public
  repository of checkpoints. After that, rewriting the past contradicts a published, independently
  timed checkpoint.
- **Log key.** A hybrid pair like a release key, held online by the gateway, listed in the trust
  store with the `log` role only and, as a rule, a validity window (optional: a log key without one is unbounded, section 1.5), so it is rotated by a signed store
  update. A retired log key stays listed, with its window closed, while its receipts may be
  presented: a stolen retired key cannot sign a checkpoint dated after its window.
- **Privacy.** Published checkpoints reveal the log's size over time and nothing else
  (`SEC/D65_RFC-9942-COSE-Receipts.md` 6.1). Entries are hashes; they stay for the log's lifetime
  even when the frame they hash is deleted under quota (server spec).

**What a verifier reports** with each verified frame (ADR 0013): the device id and hardware id;
how its key is protected, which is "software-held" for every device until verified attestation
exists (a hardware id is the device's claim, not proof); the data's UTC range from its valid
time anchors, and how many samples have no UTC time; `registered_ms` and the lag between them; whether
the record is anchored, with the checkpoint and the tokens (the server's claim of time versus
independent time); the gaps and the logbook entries. Receipts prevent after-the-fact fabrication; nothing prevents a live
false feed into a software-key device, and the report says so.

**The data's UTC range and the lag** follow one rule, so two verifiers report the same numbers:

- **Which anchors.** Only the frame's own time anchors whose valid flag is set, and for a sample
  only those of its boot: the anchors of every block of that boot in the frame, wherever the block
  stands.
- **Which one.** The latest of them, by monotonic time, at or before the sample's; if there is
  none, the earliest after it. Of anchors tied on that monotonic time, the last in the frame's
  order when they are at or before the sample, the first when they are after it. The frame's order
  is its blocks in order, and each block's anchors in order.
- **The sample's UTC time** is the anchor's UTC time plus the sample's monotonic time minus the
  anchor's, in milliseconds, with no rate and nothing fitted between anchors. The server's offset
  and rate (section 3.1) are for display, not for this report.
- **No UTC time.** A sample whose boot has no valid anchor in the frame has none; nor has one whose
  result is below 0, or 2^64 or more (no other anchor is tried). The report counts these samples,
  and they are outside the range.
- **The range** is the lowest and the highest UTC time of the frame's samples. Gaps, logbook entries
  and the anchors themselves do not widen it. If no sample has a UTC time there is no range, and the
  report says so.
- **The lag** is `registered_ms` minus the highest UTC time, in milliseconds, and signed: it is
  negative when the last sample's time is later than the registration, which a wrong clock or a
  false anchor gives. A verifier reports a negative lag as it is and does not refuse the frame for
  it. There is no lag, and the report says so, when there is no range or when the difference does
  not fit a signed 64-bit integer: anchors are the device's word, and can say any time.

## 4. Evolution

### 4.1 Negotiation

The device lists the versions it speaks in `Hello`; the server picks the highest common one and
states it in `Welcome`. Protocol 1 is retired at the switch (section 6).

### 4.2 The update-me floor

Frozen forever, byte for byte, on every future server:

- a minimal `Hello` (device id, protocol versions, hardware id, current versions);
- the server identity proof (`2026-11-21-server-identity-proof-design.md`);
- `UpdateRequired`, naming the protocol versions the server speaks;
- artifact download (offer and chunks, `MAX_CHUNK` 16 KiB).

Their field tags are frozen and marked so in `wire.rs`. A device on any retired version can
connect, check the server's identity, and fetch firmware; it cannot upload. A release manifest
lists the protocol versions the firmware speaks (at least one: an empty list is refused as
malformed, and one not strictly ascending as non-canonical (section 1.5), by the decoder and the
encoder alike), so a device never installs firmware that cannot
reach the server. The comparison against the versions the server speaks is the device's install
step (`sl-core`, plan 2), not the decoder's: the format does not know which versions the server
speaks.

### 4.3 Support window

A protocol version keeps full service for at least **3 years after its successor ships**, then
drops to update-only. The trust store's `min_full_version` announces retirements from a signed
source.

### 4.4 Capabilities

The server sends only what the device declared in `capabilities` (compression ids, codec
versions).

## 5. Hardware and appliance keys

### 5.1 Hardware id

A registered string of 1 to 64 bytes: `pi-linux-arm64`, `pi-linux-armv7`, `signalk-wasm`, `esp32s3-v1`, …. It is
in `Hello`, the device certificate, release manifests and the server's registry. Releases are
versioned per (kind, hardware); a device refuses a manifest for another hardware id.

### 5.2 Appliance TLS chain

Mbed TLS on the appliance has no EdDSA, so the appliance gets an ECDSA P-256 CA and server leaf
beside today's Ed25519 chain; the trust store carries its root. The RFC 9266 exporter exists in
the appliance's Mbed TLS 4.1.1 but is off by default; the firmware build must enable
`CONFIG_MBEDTLS_SSL_KEYING_MATERIAL_EXPORT` (`MARINE/D47_Mbed-TLS-ESP-Exporter-And-Time.md`), and
boot self-tests it. The appliance has no post-quantum key exchange yet (`SEC/D44`); its
ClientHello buffer is sized for a 1,216-byte `X25519MLKEM768` share regardless.

### 5.3 Appliance boot

ESP32-S3 secure boot v2 accepts only RSA-3072 signatures (`MARINE/D14_ESP-IDF-Secure-Boot-V2.md
§2`). Firmware must pass **both**: the ROM's RSA check, so the chip boots it, and the release-key
manifest, which decides what the device should run. The RSA key is held with the release key,
same custody, 1-of-1 (D10).

## 6. Migration

Pre-launch, as a breaking change in one planned window:

1. Key ceremony: generate the hybrid release key; re-issue the server identity certificate and
   the trust store in the v2 formats.
2. The server serves protocols 1 and 2 for the window.
3. The owner's boat is rebuilt for v2, with a new device key and a device certificate
   issued at re-pairing.
4. Protocol 1 is removed from the server.

Data recorded under v1 stays as it is. Only data recorded under v2 is device-signed; the
verification tools say so for older data.

## 7. Errors

**Signed objects.** Each refusal has a reason code, reported on the control lane; the device keeps
its current trust and artifacts:

- bad or missing signature (either half of a hybrid pair);
- threshold not met;
- unknown critical label;
- unknown algorithm id;
- wrong hardware id;
- stale `fresh_until`;
- over a size cap;
- a validity window on a trust store key without the `log` role (section 1.5), refused as
  malformed; so is a window that ends before it starts (`valid_until` below `valid_from`);
- a trust store with a key half shared between two entries, a `roles` of 0 or with an unknown
  bit, a `log` key holding another role, no release key, or a threshold of 0 or above the number
  of keys holding its role (so a role no key holds), all refused as malformed (section 1.5);
  more than 6 keys, more than 64 revoked identities, more than 256 revoked devices, more than 32
  steps in a floor, or an appliance TLS root over 2,048 bytes, refused as over a size cap;
- a trust store successor that revokes less than the current store: a lower
  `min_identity_serial`, a successor's identity floor or `device_floor` that revokes some serial
  later than the current store's does (dropped, lowered or moved later), or a
  listed identity or device revocation moved later, or dropped where the successor's identity
  floor or `device_floor` does not cover it (section 1.5), refused as
  malformed;
- a payload, COSE object, protected header or inclusion proof nested more than 16 levels deep
  (section 1.2), refused as malformed;
- a tag 2 or 3 (a bignum) over anything but a byte string (section 1.2), refused as malformed;
- `undefined`, or a simple value other than `false`, `true` and `null` (section 1.2), refused
  as malformed;
- a block define with a `scale` on a signal that is not F32 or F64, or beyond ±18 (section 3.1),
  refused as malformed;
- a block with two defines of one `local_id`, a column of another value type than its signal's
  define in that block, a gap whose lost class is not 0 to 2, or a gap from the block's own boot
  that ends before it starts (section 3.1), refused as malformed;
- a release manifest with an empty `protocol_versions` (section 4.2), refused as malformed;
- version not newer;
- non-empty unprotected header, the body's or a signer's (except an evidence statement's
  receipts and time);
- a protected header or payload not in deterministic encoding (a NaN other than `f97e00`
  included, section 1.2), or a varint not in its shortest form,
  or a bit-packed run not at its smallest width or not padded with zeros, or a trust store not in
  its one encoding (section 1.5), or a list that acts as a set (hostnames, scope, protocol
  versions, boot ids) not strictly ascending (section 1.5), or a block column written like its
  signal's previous column, or with a lower `local_id` than the column before it, or with its
  samples out of time order (section 3.1);
- a trust store chain that does not start at the pinned root.

**Receipts.** Inclusion proof that does not reach the signed root, leaf index not below tree
size, a frame or device certificate at leaf index 0 (reserved for genesis, section 3.5), tree size or time not matching the checkpoint's protected header, a log key not in the
trust store or holding another role, a checkpoint outside its log key's window, only one half of
a hybrid log key, a receipt pair or an anchor's checkpoints with the SLH-DSA half before the Ed25519 half (section 3.5), a registration after its checkpoint, a device certificate not receipted under
the same checkpoint before the frame, an identity revoked (listed, or by the identity floor) at or
before the device certificate's registration, a device revoked (listed, or below the store's
`device_floor`) at or before the registration, a receipt, checkpoint, statement or anchor over its
size cap (section 3.5), or an anchor that is not a later checkpoint
consistent with the evidence's: the evidence is refused, with the reason.

**Frames.** Bad device signature, broken chain, a block whose record count or boot does not match
the header, a boot id in the header that no block uses, compressed blocks that are not exactly one
zstd frame (section 3.3), refused as malformed, a zstd window over 8 MiB (section 3.3), refused as
over a size cap, unknown codec or compression id: the server
keeps the frame in quarantine exactly as received, raises an alert, and then acknowledges it, so
that one bad frame never blocks the ones behind it (ADR 0021). A frame damaged on the way, which the upload message's own check
shows, is neither kept nor acknowledged. A class whose quarantine is full is granted no credit. The server never guesses at a format it does not know. A block, or its framing, that is not in its one encoding is refused with the
reason of the list above (not in deterministic encoding); a block version other than 2 is an
unknown codec, refused as unsupported, like an unknown compression id; any other block that does
not decode is malformed.

## 8. Testing

The formats are defined executably (ADR 0014):

- **CDDL** (`SEC/D59_RFC-8610-CDDL.md`, `SEC/D60_RFC-9682-CDDL-Grammar-Updates.md`): every payload
  has a rule in `crates/sl-proto/cddl/serenlink-v2.cddl`.
- **Vectors**: every object kind, a block with every value type and an entry, a frame, and an
  evidence frame with receipts, generated from fixed seeds into `crates/sl-proto/vectors/`,
  committed, compared byte for byte by a test, and validated against the CDDL by the reference
  `cddl` tool.
- **Independent verifier**: `tools/verify_evidence.py` (cbor2, `cryptography` Ed25519,
  pure-Python SLH-DSA, zstandard) verifies the evidence vector from scratch, from the pin. Its
  `cryptography` Ed25519 check is not strict, so it may accept a signature Rust refuses, never the
  reverse; it lists RFC 3161 tokens without verifying them.
- **Decoders never panic**: property tests on arbitrary bytes, and cargo-fuzz targets
  (`RUST/D12_Rust-Fuzz-Book-Cargo-Fuzz.md`, `RUST/D14_Proptest-Book.md`).
- **Merkle proofs**: every leaf of every tree up to 70 entries proves inclusion, every pair of
  sizes proves consistency, and any change to a proof fails.

- Codec v2: property tests (round trip for every value type; bit-exact deterministic CBOR).
- COSE: RFC 8032's Ed25519 test vector 1; hybrid pairs with each half broken in turn.
- Signed-object mutation: every single-byte change to a signed object is refused (for evidence,
  every byte of the headers and Ed25519 receipt and a sample of the SLH-DSA receipt, which a full
  sweep makes too slow).
- Old × new matrix: each shipped protocol version's device code is kept as a frozen `sl-sim` boat
  built from its release tag; CI runs every one against the current server.
  `sl-hunt run --differential` covers the floor messages.
- The hunt's corruption and replay playbooks run against signed frames.
- `refserver` and `sl-gateway-core` change together (`.claude/rules/gateway-protocol.md`).

## 9. Open, needing hardware or upstream

| Item | Waits on | Affects |
|---|---|---|
| SLH-DSA verify time on an ESP32-S3 | boards | appliance boot and update time |
| ruzstd RAM and speed on the ESP32 | boards | whether the appliance compresses frames |
| Plugin CPU and sync stalls on a Pi 3, SD cards, Cerbo eMMC | boards | seal interval on slow storage |
| SLH-DSA COSE algorithm id | draft-ietf-cose-sphincs-plus becoming an RFC | a `format` bump |
| SignalK `_initialize` fix in a release shipped in Venus OS | PR #3421 merged; a release | shipping the plugin |
| How the appliance protects its key (secure boot, flash encryption, hedged signing) | appliance spec | evidence grade of the appliance |
| Which time-stamping authorities and where checkpoints are published | server spec | anchoring |
| RFC 3161 token verification in the verifiers (CMS, the authorities' certificates) | plan 3, with the authorities chosen | evidence holding against SerenLink |
| Device attestation, so a verifier can grade a key above software-held | appliance spec | evidence grade |
| Signal naming against ISO 19848 (`MARINE/D70`, preview only) | the full standard | stable keys |

## References

- Rationale review: `docs/reviews/2026-12-03-rationale-review/` (0 synthesis, 8 codec study,
  10 freshness, 11 post-quantum signatures, 13 agent on WASM).
- Specs: `2026-11-12-serenlink-v2-architecture-design.md`,
  `2026-11-21-server-identity-proof-design.md`, `2026-11-23-control-lane-design.md`.
- Library: `SEC/D49`–`D58` (COSE, CBOR, SUIT), `SEC/D59`–`D67` (CDDL, RFC 3161, CT, SCITT, COSE
  Receipts, RATS, EAT), `SEC/D18`, `SEC/D19`, `SEC/D24`, `SEC/D44`, `MARINE/D14`, `MARINE/D47`,
  `MARINE/D65`–`D79` (IMO, VDR, UK regulations, RYA, insurers' policy wordings), `RUST/D12`–`D14`,
  `DIST/B10`, `@PracticalFaultAttack`.
