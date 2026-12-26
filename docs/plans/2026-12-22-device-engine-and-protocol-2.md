# Device engine and protocol 2 (M2 slice A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task is one issue on the SerenLink V3 Project, taken with the `next-task` skill.

**Goal:** A simulated boat records, frames, signs and uploads under protocol 2 to the sans-IO server and to the reference server, which send the same bytes; nothing recorded is lost in silence; no protocol 1 or v1 format is left.

**Architecture:** v2's server crates are ported first, still on protocol 1, so that every later change is tested against a server and the hunt. The new log, recorder and framer are built in `sl_core::v2`, beside the live ones. Then the device, `sl-server-core` and the reference server switch together in three PRs: signed objects, frames, handshake. Last, the hunt learns the new faults and v1 is deleted.

**Tech Stack:** Rust 2024 (1.88), `prost` 0.13, `coset` 0.4, `slh-dsa` 0.2, `ed25519-dalek` 2, `sha2` 0.10, `crc32fast` 1, `rand` 0.8 (`small_rng`), `proptest` 1, optional `zstd` 0.13.

**Spec:** `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md` ("the spec"; section numbers below are its own). The format contract is `docs/specs/2026-12-04-format-and-trust-v2-design.md` ("the format spec").

**Source of the ports:** v2's source is private. The exact copy steps for Tasks 1 to 3 (paths, files left out, what to strip) are in the private server repository, `docs/m2a-port-notes.md`. Below, "the port notes" means that file. This plan says what each port must result in.

## Global Constraints

- **This repository is public, history included.** No hostnames, IPs, names, ops detail, production data or keys, in code, comments, tests or commit messages. `scripts/check-public.sh origin/main` before every push.
- `sl-proto` and `sl-core` stay `no_std` (+ `alloc`). `sl-server-core`, `sl-sim` and `sl-hunt` use `std` and are `publish = false`.
- A protocol rule changes in the device, `sl-server-core` and the reference server in **one PR**. Under `Config::reference` the two servers send the same bytes.
- The two servers stay independent statements of the protocol: they share data types, never a decision. The reference server must not call `sl_server_core::check` or `limits`.
- Committed vectors never change to make code pass. Files under `crates/sl-proto/vectors/` that exist today keep their bytes throughout this plan.
- A signature is checked over the bytes as received. Nothing is decoded and re-encoded before it is verified or stored.
- Every decoder is total: arbitrary bytes give an error, never a panic.
- No `cargo` on PATH: run everything as `nix develop -c <command>` from the worktree's root. Before each commit run `nix develop -c scripts/ci-checks.sh rust`; steps below name only the narrower run.
- Commits: `<crate or area>: <what>`, one logical change each, **no Claude co-author or session trailers**, the noreply email.
- If the plan and the spec disagree, stop and ask the owner on the issue. If the work departs from the plan for another reason, amend the task here in the same PR.
- Exact values: frame blocks 256 KiB and 65,536 records; signed frame 264 KiB; 16 boots; blob 16 KiB; recorder block limit 32 KiB by default; seal every 5,000 ms; frame after 60,000 ms; quarantine quota 8 MiB per device and class; test baseline trust store version 1.
- Code marked **(compiled)** was built and its tests run while this plan was written. Other code shows the intended shape: names and types are binding, bodies may be improved.

## Decisions the spec leaves open

| # | Decision | Why |
|---|---|---|
| P1 | Boot ids go up. `Device::open` refuses a boot id not above the newest one in the log, and the shell can read that one first | the `power_off` gap needs the last boot, and a frame lists its boots in ascending order |
| P2 | A re-declared outage is written in a block of the boot it ended in, not of the boot that re-declares it | a gap's end is on its own block's clock, so moving it to another boot's block would change what it says |
| P3 | The summary keeps, for each gap, the sequence of the P0 record that carries it, and holds up to 32. When a P0 record rots, only the gaps it carried are declared again | today everything in the summary is declared again; with outages in it, one rotted record would restate months of them |
| P4 | `Report.reason` is a `Refusal` code when the outcome is `Refused`, and today's `Reason` (hash, apply, storage) when it is `Failed`. A manifest for no protocol the server speaks is refused as `Unsupported` | format spec 7: each refusal has a reason code, reported on the control lane. The field itself does not change |
| P5 | A class is catching up until its cursor passes the end its log had when the session became active, or until its first frame | decided by the owner on 2026-12-22, and corrected in spec 4.4: a reconnecting boat sends everything it held without waiting |
| P6 | A trust store version above `u32::MAX` is stated as `u32::MAX` in `Hello`, and cannot be offered | the format holds 64 bits, `Hello` and manifests 32 |
| P7 | Test signatures are cached on disk under `target/`, by content, and checked when read | a hybrid signature takes 1.6 s (measured 2026-12-22) and nextest runs each test in its own process, so a cache in memory would sign again for every test. Decided by the owner on 2026-12-22, and corrected in spec 7 |
| P8 | The version number on the wire becomes 2 in Task 10, the last of the switch. Between Tasks 8 and 10 `main` speaks a mix that is neither protocol | nothing is deployed from it, and one PR would be too large to review |

## Files

| File | After this plan |
|---|---|
| `crates/sl-proto/src/wire.rs` | protocol 2 messages and their checks |
| `crates/sl-proto/vectors/wire/` | one vector per message, the floor's named `floor-*` |
| `crates/sl-core/src/record.rs` | one log record: header, block, trailer |
| `crates/sl-core/src/log.rs`, `meta.rs` | the durable log on those records |
| `crates/sl-core/src/gaps.rs`, `summary.rs` | merging gaps; the losses declared and not yet backed up |
| `crates/sl-core/src/changes.rs` | record on change: what each signal last recorded |
| `crates/sl-core/src/recorder.rs` | open blocks, seals, declarations, eviction |
| `crates/sl-core/src/framer.rs` | what goes in the next frame, when, and building it |
| `crates/sl-core/src/{session,control,trust,device}.rs` | as today, on protocol 2 |
| `crates/sl-server-core/` | the server state machine, on protocol 2 |
| `crates/sl-sim/` | reference server, boat, world |
| `crates/sl-hunt/` | hunt, oracle, differential, findings |
| `scripts/ci-checks.sh`, `.github/workflows/ci.yml` | a `hunt` job |

Until Task 9 the new `sl-core` modules live in `src/v2/`; Task 9 moves them up as it deletes the ones they replace.

**Order:** 1, 2, 3 in a row. 4 to 7 can be taken at any time, 5 before 6 and 7. 8 needs 3 and #147, #138, #153. 9 needs 4 to 8. Then 10 to 13 in a row. One agent works at a time.

**Owner-gated:** 3 (CI, AGENTS.md), 4 (vectors), 12 (AGENTS.md, vectors README), 13 (architecture).

---

### Task 1: `sl-server-core`, ported on protocol 1

**Files:**
- Create: `crates/sl-server-core/`, `src/` and `tests/`, by the port notes
- Modify: `Cargo.toml` (members, `sl-server-core` in `[workspace.dependencies]`)

**Interfaces:**
- Consumes: `sl_proto` v1 modules, as they are.
- Produces: `sl_server_core::{admission, check, contract, entropy, limits, machine, mem_store, store, sync_gateway, test_identity, types}` with the public names they have in v2: `machine::{Config, Core, Output}`, `store::{Store, TestStore, DeviceRecord, CommitRequest, ..}`, `mem_store::MemStore`, `sync_gateway::{SyncGateway, Witness, CommitFault}`, `types::{Alert, Reply, Deferred, StoredBlock, DeviceKey, Epoch, SessionId, Lsn}`.

This is a mechanical PR: behaviour does not change, and a reviewer should be able to check it with a diff against v2.

- [ ] **Step 1: Copy, rename, build**

Follow the port notes, Task 1.

`crates/sl-server-core/Cargo.toml`:

```toml
[package]
name = "sl-server-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
description = "SerenLink server: the protocol as a synchronous state machine, the store contract, an in-memory store"
license = "Apache-2.0"
publish = false

[dependencies]
sl-proto = { workspace = true, features = ["std", "zstd"] }
sha2 = "0.10"
```

In the root `Cargo.toml`: `members = ["crates/sl-proto", "crates/sl-core", "crates/sl-server-core"]`, and `sl-server-core = { path = "crates/sl-server-core" }` under `[workspace.dependencies]`.

If Task 4 has landed, add `..Default::default()` to the literals of `Hello`, `Welcome` and `Offer`.

- [ ] **Step 2: Make the text public and self-contained**

The port notes list the terms to search for.

For each hit: if it points at a document that is not in this repository, state the reason itself in the comment, or drop the pointer. A comment may say that a PostgreSQL store exists behind the trait; it may not describe the deployment. Do not touch code.

- [ ] **Step 3: Run the ported tests**

Run: `nix develop -c bash -c 'cargo fmt --all && cargo clippy -p sl-server-core --all-targets -- -D warnings && cargo nextest run -p sl-server-core'`
Expected: every test passes, and the number of tests equals v2's. Put both numbers in the PR.

- [ ] **Step 4: Show that only names, comments and formatting changed**

Compare with v2 by the command in the port notes.

Expected: no output, or only the `..Default::default()` lines. Say in the PR what differed, without paths of the private repository.

> **Amended 2026-12-22 (#160).** Compare file by file, `tests/` too, with both sides formatted at this repository's line width, and fail if `rustfmt` fails. Joined into one stream, the files put `//!` comments after items; `rustfmt` refuses that and prints nothing, so two different crates compare as equal.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/sl-server-core
git commit -m "sl-server-core: the server state machine, ported from v2 on protocol 1"
```

---

### Task 2: `sl-sim`, ported on protocol 1

**Files:**
- Create: `crates/sl-sim/`, by the port notes
- Modify: `Cargo.toml`

**Interfaces:**
- Consumes: Task 1.
- Produces: `sl_sim::{boat::Boat, gateway::SimGateway, refserver::RefServer, server::{ProtocolServer, NewServer, Fault}, world::World, binding, TEST_BINDING, SIM_EPOCH_MS}`; the macro `every_server!`, which makes `on_refserver::<test>` and `on_gateway::<test>`.

- [ ] **Step 1: Copy the in-memory part**

Follow the port notes, Task 2. What comes across is the boat, the world, the reference server, the adapter for `sl-server-core` and the generic tests, on in-memory storage only. The generic tests stay as they are, private functions in `tests/*.rs`.

> **Amended 2026-12-22 (#161, owner's decision).** This step said another crate can reach the generic tests. It cannot yet: they are private functions in `tests/*.rs`. Slice B moves them into a module it can import, so that another store can run them.

Add `crates/sl-sim` to `members` in the root `Cargo.toml`. `crates/sl-sim/Cargo.toml`:

```toml
[package]
name = "sl-sim"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
description = "SerenLink simulated boat and reference server"
license = "Apache-2.0"
publish = false

[dependencies]
sl-proto = { workspace = true, features = ["std", "zstd"] }
sl-core = { path = "../sl-core", features = ["zstd"] }
sl-server-core = { workspace = true }
prost = "0.13"
sha2 = "0.10"

[dev-dependencies]
rand = { version = "0.8", features = ["small_rng"] }
```

- [ ] **Step 2: Comments, as Task 1 Step 2**, over `crates/sl-sim`.

- [ ] **Step 3: Run**

Run: `nix develop -c bash -c 'cargo fmt --all && cargo clippy -p sl-sim --all-targets -- -D warnings && cargo nextest run -p sl-sim'`
Expected: every test passes on both servers. If the run takes over a minute, give the simulator and what it drives some optimisation in the root `Cargo.toml`, and put the times before and after in the PR:

```toml
# The simulator and the hunt run millions of ops. Debug assertions and overflow checks stay on.
[profile.dev.package.sl-core]
opt-level = 1
[profile.dev.package.sl-server-core]
opt-level = 1
[profile.dev.package.sl-sim]
opt-level = 1
```

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml Cargo.lock crates/sl-sim
git commit -m "sl-sim: the reference server and the simulated boat, ported from v2 on protocol 1"
```

---

### Task 3: `sl-hunt`, ported, and its CI job

**Files:**
- Create: `crates/sl-hunt/`, by the port notes
- Modify: `Cargo.toml`, `scripts/ci-checks.sh`, `scripts/local-ci.sh`, `.github/workflows/ci.yml`, `AGENTS.md`, `docs/architecture.md`

**Interfaces:**
- Consumes: Tasks 1 and 2.
- Produces: the `sl-hunt` binary (`run`, `replay`, `shrink`; `--profile`, `--seeds A..B`, `--server ref|gateway`, `--differential`); `sl_hunt::{device::HuntDevice, driver::{Driver, check, run}, op::{Op, Profile, Scenario, generate}, oracle::{Oracle, Invariant, Snapshot}, differential::differential, shrink}`; `scripts/ci-checks.sh hunt`.

- [ ] **Step 1: Copy the in-memory part**

Follow the port notes, Task 3. Every profile comes across except those that need the decoder or PostgreSQL (spec 7).

Add `crates/sl-hunt` to `members` in the root `Cargo.toml`. In its own `Cargo.toml`, name the crates by path as Task 2 does.

The generator must draw exactly the random numbers it draws in v2, or every seed changes: the port notes say how.

- [ ] **Step 2: Check the findings before they become public**

Read every file in `findings/`, `HUNTING.md` and `plants/`. Allowed: what the code did, seeds, shrunk scenarios. Remove or reword: paths of the private repository, names of people or machines, anything about a deployment, and references to documents that are not here. Say in the PR which files were changed, not what was removed.

- [ ] **Step 3: Show that the port is faithful**

Build in release, then run the four in parallel:

```bash
nix develop -c cargo build --release -p sl-hunt
H=target/release/sl-hunt
$H run --profile everything --seeds 0..2000 --stop-after 99 > /tmp/a & $H run --profile storage --seeds 0..2000 --stop-after 99 > /tmp/b &
$H run --profile everything --seeds 0..2000 --differential > /tmp/c & $H run --profile control --seeds 0..300 --server gateway > /tmp/d & wait
tail -n 5 /tmp/[abcd]
```

Expected: `everything` fails seed 11 only; `storage` fails seeds 872, 917 and 1139 only, all `PrematureTrim:Corrupt`; the other two fail none. Any other result is a fault of the port: find it before going on.

- [ ] **Step 4: Run the tests**

Run: `nix develop -c cargo nextest run -p sl-hunt`
Expected: all pass; `#[ignore]`d tests are those ignored in v2.

> **Amended 2026-12-23 (#162).** Three things beyond the copy.
> - A profile's number is part of its seeds, so with the decoder's profile gone `Credit` is numbered 9 by hand: `credit`, `server-identity` and `control` keep the scenarios they had.
> - `plants/`: the patches are made again for this code, two of the four no longer applied in v2 either. `plants/check.sh` copies this workspace, gives the control and the plants a target directory each (sharing one, cargo ran one tree's build for another's, and a planted bug hid another), and takes `PrematureTrim` too for `resume-from-sent`, which is how that bug shows since a batch states its cursor.
> - The root `Cargo.toml` optimises, in dev, the crates the hunt's tests drive, as Task 2 Step 3 planned if the simulator's tests were slow: they were not, the hunt's are.
> - The root `Cargo.toml` no longer sets `panic = "abort"` for release builds. The hunt catches a panic and reports it as the seed's failure; built to abort, it stopped at the first one without saying which seed or why. Only the hunt is built for release here, and it now refuses to compile with `abort`. A crate that needs `abort` later gets a profile of its own.

- [ ] **Step 5: The CI job**

In `scripts/ci-checks.sh`, after `verifier()`:

```bash
# Seeded faults against both servers. A seed that fails here fails on every machine: replay it
# with `sl-hunt replay --profile <p> --seed <n> --trace`. crates/sl-hunt/HUNTING.md says how.
hunt() {
  echo "[1/3] build"; cargo build --release -p sl-hunt
  local h=target/release/sl-hunt pids=() rc=0
  echo "[2/3] differential"
  "$h" run --profile everything --seeds 0..300 --differential
  echo "[3/3] each profile"
  # Seeds 11 (everything) and 872 (storage) are known to fail until the new log lands.
  "$h" run --profile everything      --seeds 12..300 & pids+=($!)
  "$h" run --profile storage         --seeds 0..500  & pids+=($!)
  "$h" run --profile byzantine       --seeds 0..500 --server gateway & pids+=($!)
  "$h" run --profile gateway         --seeds 0..500 --server gateway & pids+=($!)
  "$h" run --profile gateway-quiet   --seeds 0..500 --server gateway & pids+=($!)
  "$h" run --profile credit          --seeds 0..300 --server gateway & pids+=($!)
  "$h" run --profile server-identity --seeds 0..300 --server gateway & pids+=($!)
  "$h" run --profile control         --seeds 0..300 --server gateway & pids+=($!)
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  return "$rc"
}
```

Add `hunt) hunt ;;` to the `case`, and `hunt` to the usage line. In `ci.yml` add a job `hunt`: the `rust` job copied, attestation steps included, with the last step `nix develop -c scripts/ci-checks.sh hunt` and `timeout-minutes: 15`. In `scripts/local-ci.sh`, run `hunt` where it runs `rust` and `verifier`, since its signature lets CI skip all three.

Run: `time nix develop -c scripts/ci-checks.sh hunt`
Expected: exit 0. On GitHub's runner the job must stay under 10 minutes; if it does not, lower the seed counts evenly and say so in the PR.

- [ ] **Step 6: Documents**

`AGENTS.md`: move the three crates from "Coming" into the map, and add `nix develop -c scripts/ci-checks.sh hunt` to the commands. `docs/architecture.md`: the same crates, one line each. Run `python3 scripts/check-agent-docs.py`; expected: `0 problem(s)`.

- [ ] **Step 7: Commit, and tell the owner about the required check**

```bash
git add -A crates/sl-hunt && git commit -m "sl-hunt: the fault hunt, ported from v2 on protocol 1"
git add scripts .github && git commit -m "ci: run the hunt on every PR"
git add AGENTS.md docs/architecture.md && git commit -m "docs: the server core, the simulator and the hunt are here"
```

Only the owner can make `hunt` a required check of `main`: list it under **Needs you**.

---

### Task 4: Protocol 2 messages, checks and vectors

**Files:**
- Modify: `crates/sl-proto/src/wire.rs`
- Modify: every `Hello`, `Welcome` and `Offer` literal in the workspace (`..Default::default()`)
- Create: `crates/sl-proto/tests/wire_v2.rs`, `crates/sl-proto/tests/wire_vectors.rs`, `crates/sl-proto/vectors/wire/*.bin`
- Create: `crates/sl-proto/fuzz/fuzz_targets/envelope.rs`; modify `fuzz/Cargo.toml`
- Modify: `crates/sl-proto/vectors/README.md`

**Interfaces:**
- Produces: `wire::{Frame, UpdateRequired, Capabilities}`; `Body::{Frame, UpdateRequired}`; `Offer.signed: Vec<Vec<u8>>` (tag 2); `Hello.hardware_id: String` (9), `Hello.capabilities: Option<Capabilities>` (10); `Welcome.protocol_versions: Vec<u32>` (7); `check_v2() -> [u8; 8]` on `Welcome`, `Ack`, `Rewind`, `Frame`; `Frame::{with_check, is_intact}`.

Nothing live changes: a field left empty is not written, and `with_check`/`is_intact` of the three existing messages keep the protocol 1 check until Task 9.

- [ ] **Step 1: Write the failing tests** — `crates/sl-proto/tests/wire_v2.rs` **(compiled)**

```rust
use prost::Message;
use sl_proto::wire::{Ack, Body, Envelope, Frame, Mark, Rewind, UpdateRequired, Welcome};

fn frame() -> Frame {
    Frame {
        class: 1,
        first_seq: 10,
        end_seq: 14,
        cursor_seq: Some(10),
        chain_after: vec![7; 32],
        frame: vec![1, 2, 3],
        check: vec![],
    }
    .with_check()
}

#[test]
fn a_frame_and_an_update_required_travel_under_their_tags() {
    let bytes = Envelope::of(Body::Frame(frame())).encode_to_vec();
    assert_eq!(bytes[0], 14 << 3 | 2);
    assert_eq!(
        Envelope::decode(&bytes[..]).unwrap().body,
        Some(Body::Frame(frame()))
    );
    let u = Envelope::of(Body::UpdateRequired(UpdateRequired {
        protocol_versions: vec![2],
    }));
    assert_eq!(u.encode_to_vec(), [15 << 3 | 2, 3, 0x0A, 1, 2]);
}

#[test]
fn every_field_of_a_frame_is_under_its_check() {
    let changes: [fn(&mut Frame); 6] = [
        |f| f.class ^= 1,
        |f| f.first_seq ^= 1,
        |f| f.end_seq ^= 1,
        |f| f.cursor_seq = Some(11),
        |f| f.chain_after[31] ^= 1,
        |f| f.frame[2] ^= 1,
    ];
    assert!(frame().is_intact());
    for change in changes {
        let mut f = frame();
        change(&mut f);
        assert!(!f.is_intact(), "{f:?}");
    }
}

/// The construction, written out again from the spec: a context, then fixed-width
/// little-endian integers, and lengths before bytes and lists.
#[test]
fn the_checks_are_the_spec_s_bytes() {
    use sha2::{Digest, Sha256};
    let first8 = |parts: &[&[u8]]| Sha256::digest(parts.concat())[..8].to_vec();
    let ack = Ack {
        class: 2,
        committed_next: 9,
        backed_up_next: 4,
        check: vec![],
    };
    let want = first8(&[
        b"serenlink-p2-ack",
        &2u32.to_le_bytes(),
        &9u64.to_le_bytes(),
        &4u64.to_le_bytes(),
    ]);
    assert_eq!(ack.check_v2().to_vec(), want);
    let rewind = Rewind {
        class: 2,
        from_seq: 9,
        check: vec![],
    };
    let want = first8(&[
        b"serenlink-p2-rewind",
        &2u32.to_le_bytes(),
        &9u64.to_le_bytes(),
    ]);
    assert_eq!(rewind.check_v2().to_vec(), want);
    let welcome = Welcome {
        protocol_version: 2,
        state: 1,
        server_time_ms: 5,
        epoch: vec![6; 16],
        marks: vec![Mark {
            class: 0,
            committed_next: 3,
            backed_up_next: 1,
            chain: vec![8; 32],
        }],
        check: vec![],
        protocol_versions: vec![2, 3],
    };
    let want = first8(&[
        b"serenlink-p2-welcome",
        &2u32.to_le_bytes(),
        &1i32.to_le_bytes(),
        &5u64.to_le_bytes(),
        &16u32.to_le_bytes(),
        &[6; 16],
        &1u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &3u64.to_le_bytes(),
        &1u64.to_le_bytes(),
        &32u32.to_le_bytes(),
        &[8; 32],
        &2u32.to_le_bytes(),
        &2u32.to_le_bytes(),
        &3u32.to_le_bytes(),
    ]);
    assert_eq!(welcome.check_v2().to_vec(), want);
}
```

- [ ] **Step 2: Run them**

Run: `nix develop -c cargo test -p sl-proto --test wire_v2`
Expected: does not compile, `unresolved import sl_proto::wire::Frame`.

- [ ] **Step 3: The messages** **(compiled)**

```diff
@@ -1,4 +1,5 @@
 //! Protobuf messages. Field tags are the contract: never reuse or renumber one.
+use alloc::string::String;
 use alloc::vec::Vec;
 
 use crate::artifact::Manifest;
@@ -8,7 +9,10 @@ pub const PROTOCOL_VERSION: u32 = 1;
 
 #[derive(Clone, PartialEq, prost::Message)]
 pub struct Envelope {
-    #[prost(oneof = "Body", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13")]
+    #[prost(
+        oneof = "Body",
+        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"
+    )]
     pub body: Option<Body>,
 }
 
@@ -46,6 +50,10 @@ pub enum Body {
     Chunk(Chunk),
     #[prost(message, tag = "13")]
     Report(Report),
+    #[prost(message, tag = "14")]
+    Frame(Frame),
+    #[prost(message, tag = "15")]
+    UpdateRequired(UpdateRequired),
 }
 
 /// Server → device: the artifacts the device should have, each newer than what its Hello
@@ -54,6 +62,9 @@ pub enum Body {
 pub struct Offer {
     #[prost(message, repeated, tag = "1")]
     pub manifests: Vec<Manifest>,
+    /// Signed release manifests (`v2::manifest`), as their COSE bytes.
+    #[prost(bytes = "vec", repeated, tag = "2")]
+    pub signed: Vec<Vec<u8>>,
 }
 
 /// Device → server: the next chunk of an offered artifact, from `offset`.
@@ -114,6 +125,20 @@ pub struct Hello {
     pub table_version: u32,
     #[prost(uint32, tag = "8")]
     pub trust_version: u32,
+    /// 1 to 64 bytes; what the device certificate and every manifest name.
+    #[prost(string, tag = "9")]
+    pub hardware_id: String,
+    #[prost(message, optional, tag = "10")]
+    pub capabilities: Option<Capabilities>,
+}
+
+/// What a device can read. The server sends nothing a device did not declare.
+#[derive(Clone, PartialEq, prost::Message)]
+pub struct Capabilities {
+    #[prost(uint32, repeated, tag = "1")]
+    pub compressions: Vec<u32>,
+    #[prost(uint32, repeated, tag = "2")]
+    pub block_versions: Vec<u32>,
 }
 
 /// What the device still holds for one class.
@@ -179,9 +204,33 @@ pub struct Welcome {
     /// frame no backup holds. A Welcome without it is malformed.
     #[prost(bytes = "vec", tag = "6")]
     pub check: Vec<u8>,
+    /// Every protocol version the server speaks.
+    #[prost(uint32, repeated, tag = "7")]
+    pub protocol_versions: Vec<u32>,
 }
 
 impl Welcome {
+    /// The protocol 2 check: tags 1 to 5, then 7.
+    pub fn check_v2(&self) -> [u8; 8] {
+        checked(b"serenlink-p2-welcome", |h| {
+            h.update(self.protocol_version.to_le_bytes());
+            h.update(self.state.to_le_bytes());
+            h.update(self.server_time_ms.to_le_bytes());
+            update_bytes(h, &self.epoch);
+            h.update((self.marks.len() as u32).to_le_bytes());
+            for mark in &self.marks {
+                h.update(mark.class.to_le_bytes());
+                h.update(mark.committed_next.to_le_bytes());
+                h.update(mark.backed_up_next.to_le_bytes());
+                update_bytes(h, &mark.chain);
+            }
+            h.update((self.protocol_versions.len() as u32).to_le_bytes());
+            for v in &self.protocol_versions {
+                h.update(v.to_le_bytes());
+            }
+        })
+    }
+
     /// First 8 bytes of SHA-256 over every field except `check`, the marks included, under a
     /// context of its own. Like every check on a message, it guards against damage on the
     /// way and not against the sender, who can take it over whatever it likes to claim.
@@ -329,6 +378,15 @@ pub struct Ack {
 }
 
 impl Ack {
+    /// The protocol 2 check: tags 1 to 3. Tags 5 and 6 (M5) are outside it.
+    pub fn check_v2(&self) -> [u8; 8] {
+        checked(b"serenlink-p2-ack", |h| {
+            h.update(self.class.to_le_bytes());
+            h.update(self.committed_next.to_le_bytes());
+            h.update(self.backed_up_next.to_le_bytes());
+        })
+    }
+
     /// First 8 bytes of SHA-256 over every field except `check`, under a context of its own.
     /// Integrity against damage on the way, not authentication.
     pub fn fields_check(&self) -> [u8; 8] {
@@ -365,6 +423,14 @@ pub struct Rewind {
 }
 
 impl Rewind {
+    /// The protocol 2 check: tags 1 and 2.
+    pub fn check_v2(&self) -> [u8; 8] {
+        checked(b"serenlink-p2-rewind", |h| {
+            h.update(self.class.to_le_bytes());
+            h.update(self.from_seq.to_le_bytes());
+        })
+    }
+
     /// First 8 bytes of SHA-256 over every field except `check`, under a context of its own.
     /// Integrity against damage on the way, not authentication.
     pub fn fields_check(&self) -> [u8; 8] {
@@ -403,3 +469,57 @@ pub struct Credit {
 /// a fresh epoch and sends a new Welcome.
 #[derive(Clone, PartialEq, prost::Message)]
 pub struct Resync {}
+
+/// Device → server: one signed frame (`v2::frame`). Fields 1 to 3 and 5 repeat its signed
+/// header, so that the server can place a frame it cannot open.
+#[derive(Clone, PartialEq, prost::Message)]
+pub struct Frame {
+    #[prost(uint32, tag = "1")]
+    pub class: u32,
+    #[prost(uint64, tag = "2")]
+    pub first_seq: u64,
+    /// Exclusive.
+    #[prost(uint64, tag = "3")]
+    pub end_seq: u64,
+    /// Where the upload cursor of the class stood just before this frame. Required.
+    #[prost(uint64, optional, tag = "4")]
+    pub cursor_seq: Option<u64>,
+    /// 32 bytes.
+    #[prost(bytes = "vec", tag = "5")]
+    pub chain_after: Vec<u8>,
+    #[prost(bytes = "vec", tag = "6")]
+    pub frame: Vec<u8>,
+    #[prost(bytes = "vec", tag = "7")]
+    pub check: Vec<u8>,
+}
+
+impl Frame {
+    /// The check over tags 1 to 6. A frame without a cursor is malformed whatever its check;
+    /// it is hashed here as 0.
+    pub fn check_v2(&self) -> [u8; 8] {
+        checked(b"serenlink-p2-frame", |h| {
+            h.update(self.class.to_le_bytes());
+            h.update(self.first_seq.to_le_bytes());
+            h.update(self.end_seq.to_le_bytes());
+            h.update(self.cursor_seq.unwrap_or(0).to_le_bytes());
+            update_bytes(h, &self.chain_after);
+            update_bytes(h, &self.frame);
+        })
+    }
+
+    pub fn with_check(mut self) -> Self {
+        self.check = self.check_v2().to_vec();
+        self
+    }
+
+    pub fn is_intact(&self) -> bool {
+        self.check == self.check_v2()
+    }
+}
+
+/// Server → device: no protocol version in common. An `Offer` follows.
+#[derive(Clone, PartialEq, prost::Message)]
+pub struct UpdateRequired {
+    #[prost(uint32, repeated, tag = "1")]
+    pub protocol_versions: Vec<u32>,
+}
```

Document on `Hello`, `Challenge`, `Auth`, `Offer`, `Fetch`, `Chunk`, `Report` and `UpdateRequired`, each with the same line: `/// **Floor** (spec 5.1): frozen from M6; an old device must always be able to read it.`

Add `..Default::default()` to each literal the compiler names (`crates/sl-core/src/session.rs`, `tests/session.rs`, `tests/control.rs`, and the ported crates).

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test wire_v2 && cargo test -p sl-core --features zstd'`
Expected: PASS.

- [ ] **Step 4: The vectors, test first** — `crates/sl-proto/tests/wire_vectors.rs`

One message of each kind, every field set to a value that differs from its default and from its neighbours', so that a swapped tag shows. `floor-` marks the floor.

```rust
//! The committed protocol 2 messages (spec 5.1). `SL_REGEN_VECTORS=1` rewrites them after an
//! intended change; the diff is then part of the review.
use std::path::PathBuf;

use prost::Message;
use sl_proto::wire::*;

fn vectors() -> Vec<(&'static str, Body)> {
    let mut welcome = Welcome {
        protocol_version: 2,
        state: DeviceState::Active as i32,
        server_time_ms: 1_796_000_000_000,
        epoch: vec![0xE0; 16],
        marks: vec![Mark { class: 1, committed_next: 300, backed_up_next: 200, chain: vec![0xC1; 32] }],
        check: vec![],
        protocol_versions: vec![2],
    };
    welcome.check = welcome.check_v2().to_vec();
    let mut ack = Ack { class: 1, committed_next: 300, backed_up_next: 200, check: vec![] };
    ack.check = ack.check_v2().to_vec();
    let mut rewind = Rewind { class: 2, from_seq: 77, check: vec![] };
    rewind.check = rewind.check_v2().to_vec();
    vec![
        ("floor-hello", Body::Hello(Hello {
            protocol_versions: vec![2, 3],
            device_id: vec![0xD0; 16],
            epoch: vec![0xE0; 16],
            cursors: vec![Cursor { class: 1, first_retained_seq: 100, next_seq: 400 }],
            firmware_version: 5,
            config_version: 6,
            table_version: 7,
            trust_version: 8,
            hardware_id: "sl-test".into(),
            capabilities: Some(Capabilities { compressions: vec![0, 1], block_versions: vec![2] }),
        })),
        ("floor-challenge", Body::Challenge(Challenge {
            nonce: vec![0xA1; 32], identity_cert: vec![0xA2; 5], identity_sig: vec![0xA3; 64],
        })),
        ("floor-auth", Body::Auth(Auth { signature: vec![0xB1; 64] })),
        ("floor-offer", Body::Offer(Offer { signed: vec![vec![1, 2], vec![3]], ..Default::default() })),
        ("floor-fetch", Body::Fetch(Fetch { kind: 3, version: 9, offset: 16_384 })),
        ("floor-chunk", Body::Chunk(Chunk { kind: 3, version: 9, offset: 16_384, bytes: vec![9; 4] })),
        ("floor-report", Body::Report(Report { kind: 3, version: 9, outcome: 2, reason: 10 })),
        ("floor-update-required", Body::UpdateRequired(UpdateRequired { protocol_versions: vec![3, 4] })),
        ("welcome", Body::Welcome(welcome)),
        ("ack", Body::Ack(ack)),
        ("rewind", Body::Rewind(rewind)),
        ("credit", Body::Credit(Credit { class: 1, bytes: 65_536 })),
        ("resync", Body::Resync(Resync {})),
        ("frame", Body::Frame(Frame {
            class: 1, first_seq: 300, end_seq: 312, cursor_seq: Some(300),
            chain_after: vec![0xC2; 32], frame: vec![0xF0; 7], check: vec![],
        }.with_check())),
    ]
}

#[test]
fn every_message_has_its_committed_bytes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/wire");
    let regen = std::env::var("SL_REGEN_VECTORS").as_deref() == Ok("1");
    for (name, body) in vectors() {
        let bytes = Envelope::of(body.clone()).encode_to_vec();
        let path = dir.join(format!("{name}.bin"));
        if regen {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
        assert_eq!(Envelope::decode(&bytes[..]).unwrap().body, Some(body), "{name}");
    }
}

/// A device must be able to read a message a later server has added a field to.
#[test]
fn an_unknown_field_is_skipped() {
    for (name, body) in vectors() {
        let mut inner = Envelope::of(body.clone()).encode_to_vec();
        inner.extend_from_slice(&[0xF8, 0x07, 1]); // tag 127, varint 1, beside the body
        assert_eq!(Envelope::decode(&inner[..]).unwrap().body, Some(body), "{name}");
    }
}
```

Run without the variable first; expected: FAIL, no such file. Then `SL_REGEN_VECTORS=1 nix develop -c cargo test -p sl-proto --test wire_vectors`, then again without it; expected: PASS. Check two files by hand against the tags in spec 5.1 (`xxd crates/sl-proto/vectors/wire/ack.bin`) and paste them in the PR.

- [ ] **Step 5: Totality**

`fuzz_targets/envelope.rs`, with a `[[bin]]` entry like the others:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use prost::Message;
use sl_proto::wire::{Body, Envelope};

fuzz_target!(|data: &[u8]| {
    let Ok(e) = Envelope::decode(data) else { return };
    match &e.body {
        Some(Body::Frame(f)) => {
            let _ = (f.is_intact(), sl_proto::v2::frame::open(&f.frame, &[1; 32]));
        }
        Some(Body::Welcome(w)) => {
            let _ = w.check_v2();
        }
        _ => {}
    }
});
```

Add to `wire_v2.rs`:

```rust
proptest::proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
        if let Ok(Envelope { body: Some(Body::Frame(f)) }) = Envelope::decode(&data[..]) {
            let _ = f.is_intact();
        }
    }
}
```

- [ ] **Step 6: Commit** (owner gate: vectors)

```bash
git add crates && git commit -m "sl-proto: the protocol 2 messages, their checks and vectors"
```

> **Amended 2026-12-23 (#163).** Six departures.
> - "Nothing live changes" needed a line in `Session::on_message`. A message kind the build does not know is skipped once the session is active; with tags 14 and 15 known, `Frame` and `UpdateRequired` would have closed it instead. An active session ignores both, and `tests/session.rs` holds it to that. Tasks 9 and 10 replace the line.
> - `an_unknown_field_is_skipped` put the unknown field beside the message, in the envelope, and not in the message, which is what its comment promises. It now tries both places.
> - The fuzz crate takes `prost` as a dependency of its own, for `Envelope::decode`. The target is run with the committed messages as seeds.
> - `UpdateRequired` is documented as spec 5.2 has it: also sent when the versions in common are all below `min_full_version`.
> - `tools/test_verify_evidence.py` copied every entry of `vectors/` as a file and failed on the new directory. It copies the files only; the verifier itself does not change.
> - `Frame` had `first_seq` and `cursor_seq` equal in the vector and in `wire_v2.rs`, so nothing told the two apart. Both now hold a jump (the vector: records 300 to 312, cursor 288), and `the_checks_are_the_spec_s_bytes` writes out the check of a `Frame` too.

---

### Task 5: The local log on format 2

**Files:**
- Create: `crates/sl-core/src/v2/{mod,record,meta,log}.rs`
- Modify: `crates/sl-core/src/lib.rs` (`pub mod v2;`)
- Create: `crates/sl-core/tests/v2_record.rs`, `v2_log.rs`, `v2_log_props.rs`

**Interfaces:**
- Consumes: `storage::{Storage, StorageError}`, `sl_proto::v2::frame::{ChainHash, block_hash, chain_hash, SealedBlock}`.
- Produces:

```rust
pub enum OpenError { Storage(StorageError), /** A log or metadata another version wrote. */ Version(u8) }
pub struct Recovery { pub truncated_bytes: [u64; 3], pub corrupt: Vec<LostRange> }          // as v1
pub struct RecordRef { pub offset: u64, pub next_offset: u64, pub header: Header }

impl<S: Storage> DurableLog<S> {
    pub fn open(storage: S) -> Result<(Self, Recovery), OpenError>;
    pub fn append(&mut self, class: Class, boot_id: u32, sealed_at_ms: u64, count: u32, block: &[u8]) -> Result<Header, StorageError>;
    pub fn append_declaration(&mut self, boot_id: u32, sealed_at_ms: u64, count: u32, block: &[u8]) -> Result<Header, StorageError>;
    /// The boot and seal time of the newest record ever written, read at `open` and kept so.
    pub fn last_boot(&self) -> Option<(u32, u64)>;
    pub fn unsent(&mut self, class: Class) -> Result<Vec<Header>, StorageError>;             // headers from the cursor, at most one frame's worth
    pub fn read_blocks(&mut self, class: Class, records: &[Header]) -> Result<Vec<SealedBlock>, StorageError>; // the intact prefix; rot is noted
    pub fn mark_sent(&mut self, class: Class, end_seq: u64);
    // As v1, with 32-byte chains: skip, lineage, undeclared, release, ack, rewind, set_epoch,
    // front_records (was front_frames), front_seq, read_block (was read_payload), evict_through,
    // read_all, first_retained_seq, epoch, next_seq, committed_next, backed_up_next, used,
    // storage, storage_mut, into_storage.
}
pub const DECLARATION_RESERVE: u64 = 1536;
```

Start from the live `log.rs` and `meta.rs`: `Scan`, `Lineage`, the rot list, `ack`'s hold at an undeclared loss, `trim` and `persist_for_trim` keep their logic and their comments. What changes is below.

- [ ] **Step 1: The record, test first** — `crates/sl-core/tests/v2_record.rs` **(compiled)**

```rust
use proptest::prelude::*;
use sl_core::v2::record::{
    HEADER_LEN, Header, MAX_RECORD_BLOCK, OVERHEAD, TRAILER_LEN, Trailer, build, last_trailer,
};
use sl_proto::v2::frame::{block_hash, chain_hash};

fn rec(first_seq: u64, count: u32, block: &[u8]) -> (Header, Vec<u8>) {
    build(
        7,
        5_000,
        first_seq,
        count,
        [3; 32],
        block_hash(block),
        block,
    )
}

#[test]
fn a_record_reads_back_and_its_trailer_carries_the_chain() {
    let (h, bytes) = rec(40, 3, b"block");
    assert_eq!(bytes.len(), OVERHEAD + 5);
    let raw: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
    assert_eq!(Header::parse(&raw), Some(h));
    let t = Trailer::parse(&bytes[bytes.len() - TRAILER_LEN..]).unwrap();
    assert_eq!((t.first_seq, t.end_seq()), (40, 43));
    assert_eq!(
        t.chain_after,
        chain_hash(&[3; 32], 40, 3, &block_hash(b"block"))
    );
}

#[test]
fn a_header_no_append_could_write_is_not_a_header() {
    for (count, len) in [(0, 5), (65_537, 5), (1, MAX_RECORD_BLOCK as u32 + 1)] {
        let (mut h, _) = rec(0, 1, b"x");
        (h.count, h.len) = (count, len);
        assert_eq!(Header::parse(&h.encode()), None);
    }
}

#[test]
fn the_last_trailer_is_found_past_a_rotted_record_and_before_a_torn_one() {
    let mut tail = rec(40, 3, b"one").1;
    tail[2] ^= 0xFF; // more than one bit of the header
    let end = tail.len();
    let torn = rec(43, 1, b"two").1;
    tail.extend_from_slice(&torn[..torn.len() - 1]);
    let (t, at) = last_trailer(&tail, 40).unwrap();
    assert_eq!((t.end_seq(), at), (43, end));
    assert_eq!(last_trailer(&tail, 41), None, "a sequence never goes back");
    assert_eq!(
        last_trailer(&tail[HEADER_LEN..], 40),
        None,
        "its record must fit"
    );
}

proptest! {
    #[test]
    fn no_damaged_header_or_trailer_parses(at in 0usize..OVERHEAD, flip in 1u8..) {
        let (_, mut bytes) = rec(40, 3, b"");
        bytes[at] ^= flip;
        if at < HEADER_LEN {
            let raw: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
            prop_assert_eq!(Header::parse(&raw), None);
        } else {
            prop_assert_eq!(Trailer::parse(&bytes[HEADER_LEN..]), None);
        }
    }

    #[test]
    fn looking_for_a_trailer_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..400), floor: u64) {
        let _ = last_trailer(&tail, floor);
    }
}
```

Run: `nix develop -c cargo test -p sl-core --test v2_record`; expected: does not compile.

- [ ] **Step 2: `crates/sl-core/src/v2/record.rs`** **(compiled)**

```rust
//! One log record: header, block, trailer (spec 4.1). The header places and describes the
//! block; the trailer repeats what is needed to go on after a record whose header rotted.
use alloc::vec::Vec;

use sl_proto::v2::frame::{ChainHash, MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS, chain_hash};

/// Not v1's 0xA5, so a v1 log is told apart from a rotted one.
pub const MAGIC: u8 = 0xA6;
pub const TRAILER_MAGIC: u8 = 0x6A;
pub const VERSION: u8 = 2;
pub const HEADER_LEN: usize = 102;
pub const TRAILER_LEN: usize = 53;
pub const OVERHEAD: usize = HEADER_LEN + TRAILER_LEN;
/// A frame writes each block's count and length before it, as varints of at most 3 bytes here.
/// So one record always fits in a frame.
pub const MAX_RECORD_BLOCK: usize = MAX_FRAME_BLOCKS_BYTES - 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub boot_id: u32,
    /// Monotonic ms of that boot.
    pub sealed_at_ms: u64,
    pub first_seq: u64,
    pub count: u32,
    pub len: u32,
    pub chain_before: ChainHash,
    pub hash: ChainHash,
    pub block_crc: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer {
    pub first_seq: u64,
    pub count: u32,
    pub len: u32,
    pub chain_after: ChainHash,
}

fn array<const N: usize>(raw: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&raw[at..at + N]);
    out
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(raw, at))
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(raw, at))
}

/// Whether a record may state these: what `append` accepts, so what a sound one holds.
fn plausible(first_seq: u64, count: u32, len: u32) -> bool {
    (1..=MAX_FRAME_RECORDS).contains(&count)
        && len as usize <= MAX_RECORD_BLOCK
        && first_seq.checked_add(u64::from(count)).is_some()
}

impl Header {
    pub fn end_seq(&self) -> u64 {
        self.first_seq + u64::from(self.count)
    }

    pub fn chain_after(&self) -> ChainHash {
        chain_hash(&self.chain_before, self.first_seq, self.count, &self.hash)
    }

    /// Bytes of the whole record.
    pub fn record_len(&self) -> u64 {
        OVERHEAD as u64 + u64::from(self.len)
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut raw = [0u8; HEADER_LEN];
        raw[0] = MAGIC;
        raw[1] = self.version;
        raw[2..6].copy_from_slice(&self.boot_id.to_le_bytes());
        raw[6..14].copy_from_slice(&self.sealed_at_ms.to_le_bytes());
        raw[14..22].copy_from_slice(&self.first_seq.to_le_bytes());
        raw[22..26].copy_from_slice(&self.count.to_le_bytes());
        raw[26..30].copy_from_slice(&self.len.to_le_bytes());
        raw[30..62].copy_from_slice(&self.chain_before);
        raw[62..94].copy_from_slice(&self.hash);
        raw[94..98].copy_from_slice(&self.block_crc.to_le_bytes());
        let crc = crc32fast::hash(&raw[..98]);
        raw[98..].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    /// `None` unless the bytes are a sound header, of any version: the caller refuses a
    /// version it does not read.
    pub fn parse(raw: &[u8; HEADER_LEN]) -> Option<Header> {
        if raw[0] != MAGIC || crc32fast::hash(&raw[..98]) != u32_at(raw, 98) {
            return None;
        }
        let h = Header {
            version: raw[1],
            boot_id: u32_at(raw, 2),
            sealed_at_ms: u64_at(raw, 6),
            first_seq: u64_at(raw, 14),
            count: u32_at(raw, 22),
            len: u32_at(raw, 26),
            chain_before: array(raw, 30),
            hash: array(raw, 62),
            block_crc: u32_at(raw, 94),
        };
        plausible(h.first_seq, h.count, h.len).then_some(h)
    }
}

impl Trailer {
    pub fn of(h: &Header) -> Trailer {
        Trailer {
            first_seq: h.first_seq,
            count: h.count,
            len: h.len,
            chain_after: h.chain_after(),
        }
    }

    pub fn end_seq(&self) -> u64 {
        self.first_seq + u64::from(self.count)
    }

    pub fn encode(&self) -> [u8; TRAILER_LEN] {
        let mut raw = [0u8; TRAILER_LEN];
        raw[0] = TRAILER_MAGIC;
        raw[1..9].copy_from_slice(&self.first_seq.to_le_bytes());
        raw[9..13].copy_from_slice(&self.count.to_le_bytes());
        raw[13..17].copy_from_slice(&self.len.to_le_bytes());
        raw[17..49].copy_from_slice(&self.chain_after);
        let crc = crc32fast::hash(&raw[..49]);
        raw[49..].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn parse(raw: &[u8]) -> Option<Trailer> {
        if raw.len() != TRAILER_LEN
            || raw[0] != TRAILER_MAGIC
            || crc32fast::hash(&raw[..49]) != u32_at(raw, 49)
        {
            return None;
        }
        let t = Trailer {
            first_seq: u64_at(raw, 1),
            count: u32_at(raw, 9),
            len: u32_at(raw, 13),
            chain_after: array(raw, 17),
        };
        plausible(t.first_seq, t.count, t.len).then_some(t)
    }
}

/// The last sound trailer in `tail`, the bytes after the last readable record, whose sequence
/// does not go back below `floor` and whose record fits in `tail`; and where it ends.
pub fn last_trailer(tail: &[u8], floor: u64) -> Option<(Trailer, usize)> {
    (TRAILER_LEN..=tail.len()).rev().find_map(|end| {
        let t = Trailer::parse(&tail[end - TRAILER_LEN..end])?;
        (t.first_seq >= floor && OVERHEAD + t.len as usize <= end).then_some((t, end))
    })
}

/// The whole record, and its header.
pub fn build(
    boot_id: u32,
    sealed_at_ms: u64,
    first_seq: u64,
    count: u32,
    chain_before: ChainHash,
    hash: ChainHash,
    block: &[u8],
) -> (Header, Vec<u8>) {
    let header = Header {
        version: VERSION,
        boot_id,
        sealed_at_ms,
        first_seq,
        count,
        len: block.len() as u32,
        chain_before,
        hash,
        block_crc: crc32fast::hash(block),
    };
    let mut out = Vec::with_capacity(OVERHEAD + block.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(block);
    out.extend_from_slice(&Trailer::of(&header).encode());
    (header, out)
}
```

Run the same command; expected: 5 passed (3 tests, 2 properties). Commit: `sl-core: the format 2 log record`.

- [ ] **Step 3: The log's tests** — `crates/sl-core/tests/v2_log.rs`

Port `tests/log_recovery.rs`, `tests/hunt_log.rs` and `tests/storage.rs` to the new API (a port, not a copy: `append` takes the boot and the time, and no hash or compression). Then add what is new:

```rust
use sl_core::mem_storage::MemStorage;
use sl_core::storage::Storage;
use sl_core::v2::log::{DurableLog, LostRange, OpenError};
use sl_core::v2::record::{HEADER_LEN, OVERHEAD, TRAILER_LEN};
use sl_proto::ids::Class;

const BLOCK: &[u8] = b"a sealed block";
const LEN: u64 = (OVERHEAD + BLOCK.len()) as u64;

/// Records of three each in P1, sealed 5 s apart by boot 4.
fn log_of(n: u64) -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for i in 0..n {
        log.append(Class::P1, 4, 5_000 * (i + 1), 3, BLOCK).unwrap();
    }
    log
}

fn reopen(storage: MemStorage) -> (DurableLog<MemStorage>, Vec<LostRange>) {
    let (log, recovery) = DurableLog::open(storage).unwrap();
    (log, recovery.corrupt)
}

fn lost(first_seq: u64, count: u64) -> LostRange {
    LostRange { class: Class::P1, first_seq, count }
}

#[test]
fn a_newest_record_with_a_rotted_header_is_declared_and_the_chain_goes_on() {
    let mut whole = log_of(3);
    let next = whole.append(Class::P1, 4, 20_000, 1, b"next").unwrap();

    let mut storage = log_of(3).into_storage();
    for at in [1, 9, 40] {
        storage.corrupt(Class::P1, 2 * LEN + at); // three bits of the third header
    }
    let (mut log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(6, 3)]);
    assert_eq!(log.next_seq(Class::P1), 9);
    assert_eq!(log.append(Class::P1, 4, 20_000, 1, b"next").unwrap(), next, "same sequence, same chain");
}

#[test]
fn a_rotted_record_before_a_torn_one_is_declared_and_the_torn_one_is_cut() {
    let mut log = log_of(2);
    log.storage_mut().cut_power_after(60);
    log.append(Class::P1, 4, 15_000, 3, BLOCK).unwrap_err();
    let mut storage = log.into_storage();
    storage.power_on();
    for at in [1, 9] {
        storage.corrupt(Class::P1, LEN + at);
    }
    let (log, corrupt) = reopen(storage);
    assert_eq!(corrupt, [lost(3, 3)]);
    assert_eq!(log.next_seq(Class::P1), 6);
    assert_eq!(log.storage().end(Class::P1), 2 * LEN);
}

#[test]
fn a_record_whose_trailer_rotted_is_still_whole() {
    let mut storage = log_of(2).into_storage();
    storage.corrupt(Class::P1, 2 * LEN - TRAILER_LEN as u64 + 3);
    let (log, corrupt) = reopen(storage);
    assert!(corrupt.is_empty());
    assert_eq!(log.read_all(Class::P1).unwrap().len(), 2);
}

#[test]
fn a_torn_write_is_cut_wherever_it_tears() {
    for bytes in 0..LEN {
        let mut log = log_of(1);
        log.storage_mut().cut_power_after(bytes);
        log.append(Class::P1, 4, 10_000, 3, BLOCK).unwrap_err();
        let mut storage = log.into_storage();
        storage.power_on();
        let (log, corrupt) = reopen(storage);
        assert!(corrupt.is_empty(), "torn after {bytes}");
        assert_eq!((log.next_seq(Class::P1), log.storage().end(Class::P1)), (3, LEN), "torn after {bytes}");
    }
}

#[test]
fn the_last_boot_is_known_from_records_and_from_metadata_when_none_are_left() {
    let mut log = log_of(2);
    assert_eq!(log.last_boot(), None, "what this boot wrote is not the last boot's");
    log.ack(Class::P1, 6, 6).unwrap();
    assert_eq!(log.used(), 0);
    let (log, _) = reopen(log.into_storage());
    assert_eq!(log.last_boot(), Some((4, 10_000)));
}

#[test]
fn a_log_of_another_version_is_an_error_and_never_an_empty_log() {
    let mut storage = MemStorage::new(1 << 20);
    let v1 = sl_core::frame::build_frame(1, 0, 0, 1, [1; 16], [2; 16], b"old");
    storage.append(Class::P0, &v1).unwrap();
    assert!(matches!(DurableLog::open(storage), Err(OpenError::Version(1))));

    let mut storage = MemStorage::new(1 << 20);
    storage.write_meta(0, &sl_core::meta::Meta::default().encode()).unwrap();
    assert!(matches!(DurableLog::open(storage), Err(OpenError::Version(1))));
}

#[test]
fn a_block_no_frame_could_hold_is_refused() {
    let mut log = log_of(0);
    let big = vec![0; sl_core::v2::record::MAX_RECORD_BLOCK + 1];
    assert_eq!(log.append(Class::P1, 4, 0, 1, &big), Err(sl_core::storage::StorageError::TooLarge));
    assert_eq!(log.append(Class::P1, 4, 0, 65_537, b"x"), Err(sl_core::storage::StorageError::TooLarge));
}

#[test]
fn blocks_are_read_up_to_the_first_rotted_one_which_is_then_undeclared() {
    let mut log = log_of(3);
    log.storage_mut().corrupt(Class::P1, LEN + HEADER_LEN as u64 + 2);
    let headers = log.unsent(Class::P1).unwrap();
    assert_eq!(headers.len(), 3);
    assert_eq!(log.read_blocks(Class::P1, &headers).unwrap().len(), 1);
    assert_eq!(log.undeclared(), [lost(3, 3)]);
}
```

Task 12 replaces the v1 calls in the version test with committed byte strings, since `frame` and `meta` are gone by then.

- [ ] **Step 4: The property** — `crates/sl-core/tests/v2_log_props.rs`

Port `log_props.rs`, then add:

```rust
proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Spec 8: any one damaged region is declared, or was never sealed, unless it takes the
    /// newest record's header and trailer both.
    #[test]
    fn one_damaged_region_is_never_silent(
        records in 1u64..6,
        at in 0.0f64..1.0,
        len in 1u64..400,
        noise in any::<u8>(),
    ) {
        let mut storage = log_of(records).into_storage();
        let end = storage.end(Class::P1);
        let from = ((end as f64) * at) as u64;
        let to = (from + len).min(end);
        let newest = end - LEN;
        let (header, trailer) = (newest..newest + HEADER_LEN as u64, end - TRAILER_LEN as u64..end);
        prop_assume!(!(from < header.end && to > header.start && from < trailer.end && to > trailer.start));
        for offset in from..to {
            // `corrupt` flips one bit; run it only where the noise says, so regions vary.
            if (offset as u8).wrapping_mul(31) ^ noise != 0 {
                storage.corrupt(Class::P1, offset);
            }
        }
        let (log, recovery) = DurableLog::open(storage).unwrap();
        prop_assert_eq!(log.next_seq(Class::P1), 3 * records);
        let held: Vec<u64> = log.read_all(Class::P1).unwrap().iter().map(|r| r.header.first_seq).collect();
        for i in 0..records {
            let seq = 3 * i;
            let declared = recovery.corrupt.iter().any(|l| l.first_seq <= seq && seq + 3 <= l.end_seq());
            prop_assert!(held.contains(&seq) || declared, "{} is neither held nor declared", seq);
        }
    }

    #[test]
    fn open_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2_000), meta in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut storage = MemStorage::new(1 << 20);
        storage.append(Class::P0, &bytes).unwrap();
        storage.write_meta(0, &meta).unwrap();
        let _ = DurableLog::open(storage);
    }
}
```

- [ ] **Step 5: Metadata**

`v2/meta.rs`: magic `SLM2`; `chain: [ChainHash; 3]`; a new field `newest: Option<(u32, u64)>`, written as one presence byte, `u32`, `u64`. `Meta::load` returns `Result<Meta, OpenError>`: a slot that starts with `SLM` and another digit is `Version` of that digit (`b'1'` gives 1) when no slot holds a valid `SLM2` copy. `persist` writes the newest record of this boot if there is one, else what `open` read.

- [ ] **Step 6: The log**

What is not in v1's:

- `append` hashes the block itself (`block_hash`), builds the record with `record::build` and takes `count` 1 to 65,536 and at most `MAX_RECORD_BLOCK` bytes, else `TooLarge`.
- `placed` uses `Header::record_len()`. A header of another version whose CRC holds makes `open` fail with `Version`. So does a P0, P1 or P2 log whose first byte is `0xA5` and whose bytes 56 to 60 are the CRC-32 of the first 56: a v1 log.
- After the last readable record, `open` first tries `repaired_header_at`, as today, then the trailers:

```rust
/// What lies after the last readable record: damage the last sound trailer accounts for, up to
/// where that trailer ends, or `None` for a torn write, which was never sealed.
fn damaged_tail<S: Storage>(
    storage: &S,
    class: Class,
    from: u64,
    floor: u64,
) -> Result<Option<(LostRange, u64, ChainHash)>, StorageError> {
    let mut tail = vec![0u8; (storage.end(class) - from) as usize];
    storage.read(class, from, &mut tail)?;
    Ok(last_trailer(&tail, floor).map(|(t, end)| {
        let lost = LostRange { class, first_seq: floor, count: t.end_seq() - floor };
        (lost, from + end as u64, t.chain_after)
    }))
}
```

  The next sequence and chain come from the trailer; bytes after it are cut. Without one, everything after the last record is cut. For a class with no readable record the floor is `backed_up_next`, as today.
- `unsent` replaces `peek_unsent`'s header half. It first moves the cursor past every record at the cursor that is noted as rotted, as `peek_unsent` does today when it meets one, so a caller that asks again after a failed read always gets something later. Then, from the cursor, stop after 257 KiB of blocks or 65,536 records. A tail that holds no readable header is examined with `damaged_tail` and noted as undeclared rot.
- `last_boot` is the greatest `(boot_id, sealed_at_ms)` over every record the scan reads and `meta.newest`, taken once in `open`. The newest record of a class is not enough: a re-declared outage is written under an earlier boot's id (P2).

> **Amended 2026-12-23 (#164).** The interface is as above. Where the code of Steps 2, 5 and 6 fell short of spec 4.1, it differs:
>
> 1. *Another version is refused, never cut.* `Header::parse` returns a header of another version whose checksum holds, whatever count and length it states, so that `open` answers `Version` instead of taking it for a torn write. `open` cuts nothing before all three classes are known to be this version's. In the metadata, a slot of another version counts only when no slot holds a valid copy of this one.
> 2. *A sound header over less than its record is a torn write*, and is cut without looking for trailers in the part of the block it left.
> 3. *Repair repeats.* One-bit repair and the trailer search run again from where the last damage ended, in `open` and in `unsent`, until neither finds anything. Once was not enough when the newest records rotted in different ways.
> 4. *A failed append is cut at once, or before the next append.* The storage may go on after an error, and a record appended behind the remains could be hidden inside the length a torn header states: lost without a word at the next start. `unsent` offers no record at or past the next sequence number for the same reason.
> 5. *`unsent` stops once the headers are past 256 KiB of blocks or 65,536 records*, not at them, so the framer sees that the frame is full. It also moves the cursor past a damaged tail it has noted, when nothing before it is unsent.
> 6. *The metadata is written when a trim removes the newest record of all*, also while its class keeps others, and when only unreadable bytes stay behind. An outage declared again is written under an earlier boot, so what stays need not name the last one. A metadata write that failed is tried again over the same slot, so the only good copy is never the one overwritten.
> 7. *Two v1 tests are not ported*: v1 kept and offered records of an unknown version, and stepped over a longer header. Here another version is an error at open, and tests for that take their place. `MemStorage`'s own tests stay where they are.
>
> `v2_log_props.rs` has one property more: through any order of sealing, sending, acking, rot, declaring and reopening, each sealed record is held, with the server or noted as lost.

> **Amended 2026-12-25 (#187).** Intact means more than the checksum: wherever the log reads a block it also holds it to `Header.hash`, in `open`, `read_blocks`, `read_block` and `read_all`, and takes a mismatch for rot. So a block that rot changed behind a right CRC-32 is noted, declared and stepped over, and the chain a frame signs is the one the headers state. `read_blocks` also stops at a record already noted as lost, which the framer needs (Task 7).

> **Amended 2026-12-26 (#250).** `unsent` moves the cursor only past a loss that a durable gap declares, and returns no header from behind one that none declares. A caller that asks again after a failed read gets something later once the recorder has written the gap (Task 7, #250). A loss before the first record is reported from the backup mark or from where the log begins, whichever is later: a new epoch takes the mark back to 0, and the loss would otherwise grow past what its gap declares.

- [ ] **Step 7: Run and commit**

Run: `nix develop -c bash -c 'cargo nextest run -p sl-core && cargo check --no-default-features -p sl-core'`
Expected: PASS.

```bash
git add crates/sl-core && git commit -m "sl-core: a format 2 log that declares a rotted newest record"
```

---

### Task 6: The recorder on format 2

**Files:**
- Create: `crates/sl-core/src/v2/{gaps,summary,changes,recorder}.rs`
- Create: `crates/sl-core/tests/v2_gaps.rs`, `v2_changes.rs`, `v2_recorder.rs`, `v2_declare.rs`

**Interfaces:**
- Consumes: Task 5; `sl_proto::v2::block::{Block, Define, TimeAnchor, Entry}`.
- Produces:

```rust
pub struct RecorderConfig { pub seal_ms: u64 /* 5_000 */, pub max_block_bytes: usize /* 32 KiB */, pub table_version: u32 }
pub enum Restart { PowerCut, Update }                        // chooses GapReason::PowerOff or UpdateReboot
pub struct Sealed { pub class: Class, pub first_seq: u64, pub count: u32, pub hash: ChainHash }
pub enum EntryError { TextTooLong, TooManyAttachments }

impl Recorder {
    pub fn new(cfg: RecorderConfig, boot_id: u32) -> Self;
    /// Before the first `tick`: what `open` found lost, and the time since the last boot.
    pub fn start<S: Storage>(&mut self, recovery: &Recovery, restart: Restart, now_ms: u64, log: &mut DurableLog<S>, sealed: &mut Vec<Sealed>) -> Result<(), StorageError>;
    pub fn sample(&mut self, class: Class, def: &Define, position: bool, mono_ms: u64, value: Value);
    pub fn anchor(&mut self, anchor: TimeAnchor);
    pub fn entry(&mut self, entry: Entry) -> Result<(), EntryError>;
    pub fn tick(..); pub fn flush(..);                       // as v1
}
```

`position` says that spec 4.2's last rule applies: the shell knows which signals are positions, the format does not.

- [ ] **Step 1: Gaps, test first** — `crates/sl-core/tests/v2_gaps.rs` **(compiled)**

```rust
use proptest::prelude::*;
use sl_core::v2::gaps::{Dated, MAX_LOSS_GAPS, MAX_OUTAGES, by_block, merge};
use sl_proto::record::{Gap, GapReason};

fn loss(class: u8, first: u64, n: u64) -> Dated {
    let gap = Gap {
        reason: GapReason::Corrupt,
        lost_class: class,
        from_boot: 3,
        from_mono_ms: 10,
        to_mono_ms: 10,
        lost_first_seq: first,
        lost_records: n,
    };
    Dated { end_boot: 3, gap }
}

fn outage(from: (u32, u64), to: (u32, u64)) -> Dated {
    let gap = Gap {
        reason: GapReason::PowerOff,
        lost_class: 0,
        from_boot: from.0,
        from_mono_ms: from.1,
        to_mono_ms: to.1,
        lost_first_seq: 0,
        lost_records: 0,
    };
    Dated {
        end_boot: to.0,
        gap,
    }
}

#[test]
fn an_outage_survives_a_merge_and_keeps_the_boot_it_ends_in() {
    let off = outage((1, 900), (2, 40));
    let merged = merge([loss(0, 5, 5), off, loss(0, 10, 2), off]);
    assert_eq!(merged, [loss(0, 5, 7), off]);

    let blocks = by_block(&merged, 6, 77);
    assert_eq!(blocks[&2], [off.gap], "its end stays on boot 2's clock");
    assert_eq!(
        (blocks[&6][0].lost_records, blocks[&6][0].to_mono_ms),
        (7, 77)
    );
}

#[test]
fn past_the_bound_only_the_oldest_outages_lose_precision() {
    let offs: Vec<Dated> = (1..=6).map(|b| outage((b, 100), (b + 1, 5))).collect();
    let merged = merge(offs.clone());
    assert_eq!(merged.len(), MAX_OUTAGES);
    assert_eq!(merged[0], outage((1, 100), (4, 5)));
    assert_eq!(merged[1..], offs[3..]);
}

fn any_gap() -> impl Strategy<Value = Dated> {
    prop_oneof![
        (0u8..3, 0u64..200, 1u64..20).prop_map(|(c, f, n)| loss(c, f, n)),
        (0u32..9, 0u64..50, 1u32..3, 0u64..50).prop_map(|(b, t, d, e)| outage((b, t), (b + d, e))),
    ]
}

proptest! {
    #[test]
    fn a_merge_is_bounded_and_never_says_less(gaps in proptest::collection::vec(any_gap(), 0..40)) {
        let merged = merge(gaps.clone());
        let (outages, losses): (Vec<Dated>, Vec<Dated>) = merged.iter().partition(|d| d.is_outage());
        prop_assert!(losses.len() <= MAX_LOSS_GAPS && outages.len() <= MAX_OUTAGES);
        for g in &gaps {
            let covered = if g.is_outage() {
                outages.iter().any(|m| {
                    (m.gap.from_boot, m.gap.from_mono_ms) <= (g.gap.from_boot, g.gap.from_mono_ms)
                        && (m.end_boot, m.gap.to_mono_ms) >= (g.end_boot, g.gap.to_mono_ms)
                })
            } else {
                losses.iter().any(|m| {
                    m.gap.lost_class == g.gap.lost_class
                        && m.gap.lost_first_seq <= g.gap.lost_first_seq
                        && m.gap.lost_first_seq + m.gap.lost_records
                            >= g.gap.lost_first_seq + g.gap.lost_records
                })
            };
            prop_assert!(covered, "{g:?} is not covered by {merged:?}");
        }
    }
}
```

- [ ] **Step 2: `crates/sl-core/src/v2/gaps.rs`** **(compiled)**

```rust
//! Merging and bounding the gaps a declaration carries.
//!
//! A gap ends on the clock of its block's boot. A loss is restated by the boot that declares it,
//! but an outage carried over from an earlier boot must keep its end, so each gap travels with
//! the boot its end is on, and a declaration writes one block per such boot.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use sl_proto::record::{Gap, GapReason};

/// Most gaps naming lost records in one declaration; past it each class collapses to one.
pub const MAX_LOSS_GAPS: usize = 8;
/// Most outages (gaps naming no lost record) in one declaration; past it the two oldest become
/// one that spans both.
pub const MAX_OUTAGES: usize = 4;

/// A gap, and the boot whose clock `gap.to_mono_ms` is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dated {
    pub end_boot: u32,
    pub gap: Gap,
}

impl Dated {
    pub fn is_outage(&self) -> bool {
        self.gap.lost_records == 0
    }

    fn start(&self) -> (u32, u64) {
        (self.gap.from_boot, self.gap.from_mono_ms)
    }

    fn end(&self) -> (u32, u64) {
        (self.end_boot, self.gap.to_mono_ms)
    }

    /// Widen to cover `other` as well, in time and, for losses, in sequence.
    fn absorb(&mut self, other: &Dated) {
        let (start, end) = (self.start().min(other.start()), self.end().max(other.end()));
        if !self.is_outage() {
            let last = (self
                .gap
                .lost_first_seq
                .saturating_add(self.gap.lost_records))
            .max(
                other
                    .gap
                    .lost_first_seq
                    .saturating_add(other.gap.lost_records),
            );
            self.gap.lost_first_seq = self.gap.lost_first_seq.min(other.gap.lost_first_seq);
            self.gap.lost_records = last - self.gap.lost_first_seq;
        }
        (self.gap.from_boot, self.gap.from_mono_ms) = start;
        (self.end_boot, self.gap.to_mono_ms) = end;
    }
}

/// Merge what touches or overlaps, drop repeats, and hold to the bounds. It may say that more
/// was lost, or that an outage was longer, than is true; never less.
pub fn merge(gaps: impl IntoIterator<Item = Dated>) -> Vec<Dated> {
    let (mut outages, mut losses): (Vec<Dated>, Vec<Dated>) =
        gaps.into_iter().partition(Dated::is_outage);

    losses.sort_by_key(|d| (d.gap.lost_class, d.gap.reason as u8, d.gap.lost_first_seq));
    let mut merged: Vec<Dated> = Vec::new();
    for d in losses {
        match merged.last_mut() {
            Some(last)
                if last.gap.lost_class == d.gap.lost_class
                    && last.gap.reason == d.gap.reason
                    && d.gap.lost_first_seq
                        <= last
                            .gap
                            .lost_first_seq
                            .saturating_add(last.gap.lost_records) =>
            {
                last.absorb(&d);
            }
            _ => merged.push(d),
        }
    }
    if merged.len() > MAX_LOSS_GAPS {
        let mut by_class: BTreeMap<u8, Dated> = BTreeMap::new();
        for mut d in merged {
            d.gap.reason = GapReason::BufferEvicted;
            by_class
                .entry(d.gap.lost_class)
                .and_modify(|held| held.absorb(&d))
                .or_insert(d);
        }
        merged = by_class.into_values().collect();
    }

    outages.sort_by_key(|d| (d.start(), d.end()));
    outages.dedup();
    while outages.len() > MAX_OUTAGES {
        let second = outages.remove(1);
        outages[0].absorb(&second);
    }
    merged.extend(outages);
    merged
}

/// The gaps by the boot whose block must carry them: every loss in `this_boot`'s, ending at
/// `now_ms`, and each outage in the block of the boot it ends in.
pub fn by_block(gaps: &[Dated], this_boot: u32, now_ms: u64) -> BTreeMap<u32, Vec<Gap>> {
    let mut blocks: BTreeMap<u32, Vec<Gap>> = BTreeMap::new();
    for d in gaps {
        let (boot, gap) = if d.is_outage() {
            (d.end_boot, d.gap)
        } else {
            (
                this_boot,
                Gap {
                    to_mono_ms: now_ms,
                    ..d.gap
                },
            )
        };
        blocks.entry(boot).or_default().push(gap);
    }
    blocks
}
```

Run: `nix develop -c cargo test -p sl-core --test v2_gaps`; expected: 3 passed. Commit: `sl-core: gaps keep the boot they end in`.

- [ ] **Step 3: The summary**

`v2/summary.rs`: magic `SLG2`, the same two slots and generations. Its content is a list of at most 32:

```rust
pub struct Carried { pub carrier_seq: u64, pub gap: Dated }   // the first sequence of the P0 record that holds it

impl Summary {
    /// Forget what the server has backed up.
    pub fn trim(&mut self, backed_up_next: u64);
    /// What records in `lost` carried, and must be declared again.
    pub fn carried_in(&self, lost: &LostRange) -> Vec<Dated>;
    /// Add a declaration. Past 32 the two oldest outages become one, carried by the later of the two.
    pub fn add(&mut self, carrier_seq: u64, gaps: &[Dated]);
}
```

Encode each entry at a fixed width: `carrier_seq` u64, `end_boot` u32, reason u8, class u8, `from_boot` u32, then the four `u64`s, little-endian. Losses past the bound collapse as in `gaps::merge`. Port `tests/summary.rs`, and test: an entry below the mark goes and one at it stays; `carried_in` returns only what that range carried; 40 outages leave 32 entries that still cover all 40; arbitrary bytes never panic.

- [ ] **Step 4: Record on change, against a model** — `crates/sl-core/tests/v2_changes.rs`

```rust
use proptest::prelude::*;
use sl_core::v2::changes::Changes;
use sl_proto::value::Value;

#[test]
fn values_compare_bit_for_bit() {
    let mut c = Changes::default();
    assert!(c.wants(1, &Value::F64(0.0), 0, 60_000), "the first since boot");
    c.recorded(1, Value::F64(0.0), 0, 10);
    assert!(!c.wants(1, &Value::F64(0.0), 5, 60_000));
    assert!(c.wants(1, &Value::F64(-0.0), 5, 60_000));
    assert!(c.wants(1, &Value::F32(0.0), 5, 60_000), "another type");
    c.recorded(1, Value::F64(f64::NAN), 6, 10);
    assert!(!c.wants(1, &Value::F64(f64::NAN), 7, 60_000));
    assert!(c.wants(1, &Value::F64(f64::NAN), 60_006, 60_000), "the heartbeat");
}

#[test]
fn a_lost_block_forgets_what_it_held_and_nothing_else() {
    let mut c = Changes::default();
    c.recorded(1, Value::I64(5), 0, 10);
    c.recorded(2, Value::I64(6), 0, 20);
    c.forget(10..15);
    assert!(c.wants(1, &Value::I64(5), 1, 60_000));
    assert!(!c.wants(2, &Value::I64(6), 1, 60_000));
}

proptest! {
    #[test]
    fn what_is_recorded_rebuilds_every_sample(values in proptest::collection::vec((0i64..3, 1u64..40_000), 1..200)) {
        let (mut c, mut now, mut last) = (Changes::default(), 0, None);
        for (v, dt) in values {
            now += dt;
            if c.wants(1, &Value::I64(v), now, 60_000) {
                c.recorded(1, Value::I64(v), now, 0);
                last = Some((v, now));
            }
            let (held, at) = last.unwrap();
            prop_assert_eq!(held, v, "the last recorded value is the current one");
            prop_assert!(now - at < 60_000);
        }
    }
}
```

`v2/changes.rs`: `Changes(BTreeMap<u32, Last>)` with `Last { value: Value, at_ms: u64, block: Option<u64> }`, one per class. `wants(local_id, &value, now, heartbeat_ms) -> bool`; `recorded(local_id, value, now, block_seq)`; `forget(Range<u64>)`. Floats compare by `to_bits`. A value recorded into the open block has no sequence until it seals: `sealed(first_seq)` gives every entry without one that sequence, and `dropped()` forgets those entries.

If `Value` has no variant named here, use the one of that type in `crates/sl-proto/src/value.rs`.

- [ ] **Step 5: The recorder's tests** — `crates/sl-core/tests/v2_recorder.rs`, `v2_declare.rs`

Port `recorder.rs`, `hunt_recorder.rs`, `declare.rs` and `hunt_declare.rs`; keep every test name. Then add these, with these helpers in `tests/common/mod.rs`:

| Helper | What it gives |
|---|---|
| `rig(capacity)`, `open_as(storage, boot)`, `restart(log, boot)` | a log and a recorder of boot 1; of `boot` over that storage; of `boot` over that log's storage |
| `blocks(&log, class)`, `gaps_in(&log)` | the decoded blocks of a class; every gap of every P0 block, with its block's boot |
| `speed()`, `note(text)` | a `Define` in m/s with local id 1; an `Entry` of kind note |
| `after_an_outage_with(capacity)`, `after_an_outage()` | boot 1 seals one P1 record at 5,000 ms, then boot 2 opens, `start` not yet called; the second with 1 MiB. The eviction test calls `start` first |
| `after_two_outages()` | boots 1, 2 and 3, each sealing at 5,000 ms and each `start`ed at 40 ms |
| `fill_p0_until_it_evicts(..)` | seals 1 KiB entries in P0 until `first_retained_seq(P0)` is above 0 |
| `fill_p0_until_p2_is_gone(..)` | the same, until P2 holds nothing |
| `rot_the_record_that_carries(&mut log, from_boot)` | flips a byte of the block of the P0 record whose gap starts in that boot, then reads it so that the log notes the rot |
| `largest_declaration_bytes()` | the encoded size of 8 losses and 4 outages of 4 boots, every integer at its maximum |


```rust
#[test]
fn an_outage_is_declared_before_anything_is_sealed() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();

    let (mut log, mut rec) = restart(log, 2);
    let mut sealed = vec![];
    rec.start(&Recovery::default(), Restart::PowerCut, 40, &mut log, &mut sealed).unwrap();
    assert_eq!(sealed[0].class, Class::P0);
    let (boot, gap) = gaps_in(&log)[0];
    assert_eq!((boot, gap.reason, gap.lost_records), (2, GapReason::PowerOff, 0));
    assert_eq!((gap.from_boot, gap.from_mono_ms, gap.to_mono_ms), (1, 5_000, 40));
}

#[test]
fn a_second_power_cut_before_the_first_block_does_not_hide_the_first_outage() {
    let (mut log, mut rec) = rig(1 << 20);
    rec.sample(Class::P1, &speed(), false, 1_000, Value::F64(1.0));
    rec.flush(5_000, &mut log, &mut vec![]).unwrap();

    // Boot 2 dies at every byte of its first writes; boot 3 must account for boot 1's end.
    for bytes in 0..400 {
        let mut storage = log.storage().clone();
        storage.cut_power_after(bytes);
        let (mut l2, mut r2) = open_as(storage, 2);
        let durable = r2.start(&Recovery::default(), Restart::PowerCut, 40, &mut l2, &mut vec![]).is_ok();
        let mut storage = l2.into_storage();
        storage.power_on();
        let (mut l3, mut r3) = open_as(storage, 3);
        r3.start(&Recovery::default(), Restart::PowerCut, 7, &mut l3, &mut vec![]).unwrap();
        let from: Vec<_> = gaps_in(&l3).iter().map(|(_, g)| (g.from_boot, g.from_mono_ms)).collect();
        assert!(from.contains(&(1, 5_000)), "cut after {bytes}, durable {durable}: {from:?}");
    }
}

#[test]
fn nothing_is_sealed_while_the_outage_cannot_be_declared() {
    let (mut log, mut rec) = after_an_outage();
    log.storage_mut().cut_power_after(0);
    rec.start(&Recovery::default(), Restart::PowerCut, 40, &mut log, &mut vec![]).unwrap_err();
    log.storage_mut().power_on();
    rec.sample(Class::P1, &speed(), false, 50, Value::F64(2.0));
    let mut sealed = vec![];
    rec.tick(6_000, &mut log, &mut sealed).unwrap();
    assert_eq!(sealed.iter().map(|s| s.class).collect::<Vec<_>>(), [Class::P0, Class::P1]);
}

#[test]
fn an_evicted_outage_is_declared_again_in_a_block_of_its_own_boot() {
    let (mut log, mut rec) = after_an_outage_with(16_384);
    rec.start(&Recovery::default(), Restart::PowerCut, 40, &mut log, &mut vec![]).unwrap(); // P0's first record
    fill_p0_until_it_evicts(&mut rec, &mut log);
    assert!(gaps_in(&log).iter().any(|(boot, g)| (*boot, g.from_boot, g.from_mono_ms) == (2, 1, 5_000)));
}

#[test]
fn rot_in_one_declaration_restates_only_what_it_carried() {
    let (mut log, mut rec) = after_two_outages();     // boots 1 -> 2 -> 3, each outage in its own P0 record
    rot_the_record_that_carries(&mut log, 1);
    let before = gaps_in(&log).len();
    rec.tick(10_000, &mut log, &mut vec![]).unwrap();
    let new = &gaps_in(&log)[before - 1..];
    assert!(new.iter().any(|(_, g)| g.from_boot == 1 && g.lost_records == 0));
    assert!(!new.iter().any(|(_, g)| g.from_boot == 2 && g.lost_records == 0));
}

#[test]
fn a_changed_define_seals_the_block_first() {
    let (mut log, mut rec) = rig(1 << 20);
    let knots = Define { unit: "kn".into(), ..speed() };
    rec.sample(Class::P1, &speed(), false, 0, Value::F64(1.0));
    rec.sample(Class::P1, &knots, false, 1, Value::F64(1.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    let units: Vec<_> = blocks(&log, Class::P1).iter().map(|b| b.defines[0].unit.clone()).collect();
    assert_eq!(units, ["m/s", "kn"]);
}

#[test]
fn a_lost_block_brings_back_its_define_and_its_value() {
    let (mut log, mut rec) = rig(16_384);
    rec.sample(Class::P2, &speed(), false, 0, Value::F64(1.0));
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    fill_p0_until_p2_is_gone(&mut rec, &mut log);
    rec.sample(Class::P2, &speed(), false, 20, Value::F64(1.0)); // unchanged, well within the heartbeat
    log.ack(Class::P0, log.next_seq(Class::P0), log.next_seq(Class::P0)).unwrap();
    rec.flush(30, &mut log, &mut vec![]).unwrap();
    let last = blocks(&log, Class::P2).pop().unwrap();
    assert_eq!((last.defines.len(), last.record_count()), (1, 2));
}

#[test]
fn an_entry_past_the_format_s_limits_never_reaches_a_block() {
    let (mut log, mut rec) = rig(1 << 20);
    assert_eq!(rec.entry(note(&"x".repeat(1_025))), Err(EntryError::TextTooLong));
    rec.entry(note("engine serviced")).unwrap();
    rec.flush(10, &mut log, &mut vec![]).unwrap();
    assert_eq!(blocks(&log, Class::P0)[0].entries.len(), 1);
}

#[test]
fn the_largest_declaration_fits_the_reserve() {
    // 8 losses and 4 outages, every integer at its widest.
    assert!(largest_declaration_bytes() <= DECLARATION_MAX && DECLARATION_MAX <= DECLARATION_RESERVE);
}
```

- [ ] **Step 6: The recorder**

Start from the live `recorder.rs`. Eviction order, `make_room`'s loop, declare-before-destroy, `owed` and `drop_block` keep their logic. Changes:

- `sample` asks `Changes` first and returns if the sample is not wanted. It holds the define in force per class and local id; a different one seals the class's block before the sample goes in. So does a sample that would take the block past `max_block_bytes` or 65,536 records. Sealing needs the log, which `sample` does not have: move the finished block to a queue, `finished: [VecDeque<Block>; 3]`, which `tick` and `flush` write out before the open block. A finished block is due at once.
- The estimate of a block's size must never be low: 47 bytes a gap, 25 an anchor, the encoded length of each define, 20 plus the text and 32 per attachment an entry, 20 plus the blob a sample. Test it as a property: the encoded block is never longer than the estimate.
- `block.encode` returns a `Result`. A block it refuses is dropped and declared like one that does not fit, with `debug_assert!(false)`, since the recorder never builds one.
- `corrupt_gaps` takes `Summary::carried_in` of each lost P0 range in place of the whole summary; `carried_gaps` returns `Dated { end_boot: block.boot_id, gap }` for every gap, without the `lost_records > 0` filter.
- A declaration is `gaps::by_block`, each entry one record: this boot's first, so that the new boot's first durable block holds the outage and every loss found at `open` (spec 4.2), then the earlier boots', ascending. A power cut between them loses nothing: what was to be evicted is still there, and `open` reports rot again each time until it is trimmed. A record for an earlier boot has that boot's id and `sealed_at_ms` equal to its last gap's end. Nothing is evicted until the last one is durable. `DECLARATION_MAX` is the sum: `(OVERHEAD + 30 + MAX_LOSS_GAPS * 47) + MAX_OUTAGES * (OVERHEAD + 30 + 47)`.
- `start` builds the outage from `log.last_boot()` and declares it with `recovery.corrupt` in one call. Until that has succeeded, `tick` and `flush` retry it and seal nothing.
- Definitions keep today's rule: written at a class's first use in a boot, again when they change, and again when the block that held them is lost before upload (`forget_definitions`, `drop_block`). `Changes::forget` is called in the same places, so the next sample is recorded and its define goes with it.

Run: `nix develop -c bash -c 'cargo nextest run -p sl-core && cargo check --no-default-features -p sl-core'`; expected: PASS.

> **Amended 2026-12-23 (#165).** The interface is as above. Where the code or text of the steps fell short of spec 4.1 and 4.2, it differs:
>
> 1. *What is owed is kept in the summary's metadata.* A dropped block's sequence numbers are skipped and its gap is owed. The gap is stored as `Summary.owed` first, only then are the numbers used up, and nothing is appended before both writes are durable. Otherwise a power cut left numbers that no record holds and no gap names, or handed out again numbers already declared lost. The live recorder declares even when the skip could not be written; the ported test of that expects the declaration at the next try.
> 2. *A used-up reserve recovers.* A declaration that is written, but whose eviction then fails or is cut short, used to be written again at each try until the reserve was gone. The recorder now evicts what held declarations already name, and says nothing again that a readable record says.
> 3. *A declaration that frees nothing stops short of the reserve's last `DECLARATION_MAX` bytes.* Past that it goes out with an eviction, of the classes it names and those below. An outage is of every class.
> 4. *Rot at the end of a class is evicted too*, declared up to the class's next number, when evicting all its readable records does not free enough. A store full of such rot could otherwise never record again. The recorder declares from `front_seq`, as `evict_through` leaves rot at the very front out of what it returns.
> 5. *`Summary::carried_in` takes a sequence range*, as it also serves evicted records, not only a `LostRange`. `Carried` gains `since_seq`, the first carrier when two entries became one. The recorder trims the summary up to the front of P0 too: what lies below was declared again when it was evicted.
> 6. *`Changes::sealed` and `dropped` take the signals of the block.* More than one block can be waiting, so "every entry without a sequence" is too many. A lost define forgets the signal's value as well.
> 7. *The estimates are higher.* A block's fixed fields take 48 bytes, a signal's first sample in a block 36 more, an entry 26 and not 20, a define 48 plus its strings.
> 8. *A blob over the format's 16 KiB* is the one block `encode` can refuse. It goes in a block of its own, so that nothing else is lost with it, and is dropped and declared. The `debug_assert!` lets only that pass.
> 9. *A define's value type and scale follow the value*, since a block whose column and define disagree is refused whole.
> 10. *A loss that names no record is not declared.* It would read as an outage.
> 11. *The store must hold at least twice the declaration reserve.* In a smaller one, evicting everything may not make room for a declaration.
> 12. *Tests.* `rot_in_one_declaration_restates_only_what_it_carried` slices from `before`: the rotted record can no longer be read, so `before - 1` took in an older declaration. The helpers are in `tests/common/rig.rs`. Three v1 tests on compression and on v1's estimate of a gap have nothing to test here and are not ported. New: `v2_summary.rs`, and `v2_accounts.rs`, which runs random sampling, uploads, full stores, failed writes, power cuts and rot, and holds what the server got against everything that was numbered.

> **Amended 2026-12-25 (#206, owner's decision).** The outage does not start at `log.last_boot()`'s time, as Step 6 and its first test have it, but 10 s before that, or at that boot's 0 ms: a class whose block was still open, or came after the newest one in the same tick, lost samples from before it (spec 4.2). In that test the gap starts at 0. It ends when the declaration is written, not when `start` measured it, as samples wait in memory for a declaration that fails. Once this boot's record of a declaration is durable the outage counts as declared, though a later record of it fails: tried again with a later end, no held record would say it. The 10 s are enough for a `seal_ms` of up to 5 s and a tick at least every 5 s.

> **Amended 2026-12-25 (#232, owner's decision).** What the 10 s rely on (spec 4.2):
>
> 1. *A `seal_ms` above 5,000 is refused.* `Recorder::new` returns `Result<Self, ConfigError>`, with the one error `ConfigError::SealTooLong { seal_ms }`. `Device::open` makes the recorder before it opens the log, so that nothing is written, and returns the error as `OpenDeviceError::Recorder`.
> 2. *A jump of the clock seals first.* When `sample`, `anchor`, `entry`, `tick`, `flush` or `start` gives a time more than 5 s after the latest one the recorder saw, every open block is finished, and dated with that latest time. Such blocks are written before all others, oldest first over the classes. A declaration that is due while one waits is dated like it. A device that samples and ticks more slowly than every 5 s so gets a block for each sample.
> 3. *The caller's stamps are trusted.* One in the future, or an older one on a later sample, is taken as it is. The docs of `Recorder::sample` say what that can cost.
>
> The hunt no longer leaves out values from before a `JumpClock`, and the plant `jump-unsealed` shows that it catches a recorder that ignores a jump.

- [ ] **Step 7: Commit**

```bash
git add crates/sl-core && git commit -m "sl-core: a recorder that records on change and declares every outage"
```

---

### Task 7: The framer

**Files:**
- Create: `crates/sl-core/src/v2/framer.rs`, `crates/sl-core/tests/v2_framer.rs`

**Interfaces:**
- Consumes: Task 5.
- Produces: `framer::{Limits, Plan { records, full }, plan, MAX_BOOTS, FRAME_AFTER_MS}`, `Plan::{is_due, boot_ids}`, and

```rust
pub struct Signing<'a> { pub device_id: [u8; 16], pub epoch: [u8; 16], pub compression: Compression, pub signer: &'a dyn Signer }
pub struct Built { pub class: Class, pub first_seq: u64, pub end_seq: u64, pub chain_after: ChainHash, pub signed: Vec<u8> }
/// The next frame of a class from the log's cursor, which it does not move. `None`: nothing unsent.
pub fn next<S: Storage>(log: &mut DurableLog<S>, class: Class, limits: &Limits, s: &Signing) -> Result<Option<Built>, StorageError>;
```

- [ ] **Step 1: The tests** **(compiled)**

```rust
use proptest::prelude::*;
use sl_core::v2::framer::{Limits, MAX_BOOTS, plan};
use sl_core::v2::record::{Header, MAX_RECORD_BLOCK, build};
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{FrameHeader, SealedBlock, block_hash, open, seal};
use sl_proto::value::Value;

/// A log of `(boot, samples, hole before it)`, as headers and blocks.
fn log(shape: &[(u32, usize, bool)]) -> Vec<(Header, Vec<u8>)> {
    let (mut seq, mut chain) = (100, [0; 32]);
    shape
        .iter()
        .map(|&(boot, samples, hole)| {
            let mut b = Block::new(boot, 0, 0);
            for i in 0..samples as u64 {
                b.push_sample(1, None, i, Value::Blob(vec![i as u8; 900]));
            }
            let mut block = Vec::new();
            b.encode(&mut block).unwrap();
            seq += u64::from(hole);
            let (h, _) = build(
                boot,
                0,
                seq,
                b.record_count(),
                chain,
                block_hash(&block),
                &block,
            );
            (seq, chain) = (h.end_seq(), h.chain_after());
            (h, block)
        })
        .collect()
}

fn header(boot_id: u32, first_seq: u64, count: u32, len: usize) -> Header {
    let (mut h, _) = build(boot_id, 1_000, first_seq, count, [0; 32], [0; 32], b"");
    h.len = len as u32;
    h
}

#[test]
fn the_largest_record_fits_a_frame_on_its_own() {
    let p = plan(
        [
            header(1, 0, 65_536, MAX_RECORD_BLOCK),
            header(1, 65_536, 1, 1),
        ],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
}

#[test]
fn a_frame_ends_before_a_seventeenth_boot_and_before_a_hole() {
    let boots: Vec<Header> = (0..20).map(|b| header(b, b.into(), 1, 10)).collect();
    let p = plan(boots, &Limits::default()).unwrap();
    assert_eq!((p.records.len(), p.full), (MAX_BOOTS, true));
    let p = plan(
        [header(1, 0, 1, 10), header(1, 2, 1, 10)],
        &Limits::default(),
    )
    .unwrap();
    assert_eq!((p.records.len(), p.full), (1, true));
}

#[test]
fn a_frame_waits_a_minute_unless_waiting_adds_nothing() {
    let p = plan([header(5, 0, 1, 10)], &Limits::default()).unwrap();
    assert!(!p.is_due(5, 60_999, false));
    assert!(p.is_due(5, 61_000, false));
    assert!(p.is_due(5, 1_000, true), "catching up");
    assert!(
        p.is_due(6, 0, false),
        "another boot's clock does not compare"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn every_log_is_sent_whole_in_frames_that_seal_accepts(
        shape in proptest::collection::vec((0u32..40, 1usize..30, any::<bool>()), 1..60),
    ) {
        let key = KeySigner::from_seed([5; 32]);
        let mut rest = &log(&shape)[..];
        while !rest.is_empty() {
            let p = plan(rest.iter().map(|(h, _)| *h), &Limits::default()).unwrap();
            let (now, later) = rest.split_at(p.records.len());
            let blocks: Vec<SealedBlock> = now
                .iter()
                .map(|(h, b)| SealedBlock { first_seq: h.first_seq, count: h.count, encoded: b.clone() })
                .collect();
            let head = FrameHeader {
                device_id: [7; 16],
                epoch: [8; 16],
                class: Class::P1,
                first_seq: now[0].0.first_seq,
                end_seq: 0,
                chain_before: now[0].0.chain_before,
                chain_after: [0; 32],
                compression: Compression::None,
                boot_ids: p.boot_ids(),
            };
            let frame = open(&seal(&head, &blocks, &key).unwrap(), &key.public_key()).unwrap();
            prop_assert_eq!(frame.header.chain_after, now.last().unwrap().0.chain_after());
            prop_assert_eq!(frame.blocks, blocks);
            rest = later;
        }
    }
}
```

- [ ] **Step 2: Planning a frame** **(compiled)**

```rust
//! Which records go in the next frame, and when it goes (spec 4.3, 4.4). Decided from record
//! headers alone, so asking costs no block reads.
use alloc::vec::Vec;

use sl_proto::v2::frame::{MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_RECORDS};

use super::record::Header;

pub const MAX_BOOTS: usize = 16;
/// A record waits at most this long for company.
pub const FRAME_AFTER_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Blocks with their counts and lengths, before compression.
    pub max_body: usize,
    pub max_records: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body: MAX_FRAME_BLOCKS_BYTES,
            max_records: MAX_FRAME_RECORDS,
        }
    }
}

/// The records of the next frame, by header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub records: Vec<Header>,
    /// The frame ends at a limit or a hole and not at the end of the log: waiting adds nothing.
    pub full: bool,
}

fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// The longest run of `headers`, a class's records in log order, that makes one frame. The
/// first always goes, whatever `limits` says: a record that could not be sent would block its
/// class for ever, and the log takes none that a frame cannot hold. `None`: no records.
pub fn plan(headers: impl IntoIterator<Item = Header>, limits: &Limits) -> Option<Plan> {
    let (mut records, mut boots): (Vec<Header>, Vec<u32>) = (Vec::new(), Vec::new());
    let (mut body, mut count, mut full) = (0usize, 0u32, false);
    for h in headers {
        let size = varint_len(h.count.into()) + varint_len(h.len.into()) + h.len as usize;
        let new_boot = !boots.contains(&h.boot_id);
        if let Some(last) = records.last()
            && (h.first_seq != last.end_seq()
                || body + size > limits.max_body
                || count.saturating_add(h.count) > limits.max_records
                || (new_boot && boots.len() == MAX_BOOTS))
        {
            full = true;
            break;
        }
        if new_boot {
            boots.push(h.boot_id);
        }
        body += size;
        count = count.saturating_add(h.count);
        records.push(h);
    }
    (!records.is_empty()).then_some(Plan { records, full })
}

impl Plan {
    /// Whether the frame goes now. `catching_up`: the class has unsent records from before the
    /// session became active, or has sent nothing in it yet.
    pub fn is_due(&self, boot_id: u32, now_ms: u64, catching_up: bool) -> bool {
        let oldest = &self.records[0];
        catching_up
            || self.full
            || oldest.boot_id != boot_id
            || now_ms.saturating_sub(oldest.sealed_at_ms) >= FRAME_AFTER_MS
    }

    /// The boots of the records, ascending, as a frame header lists them.
    pub fn boot_ids(&self) -> Vec<u32> {
        let mut boots: Vec<u32> = self.records.iter().map(|h| h.boot_id).collect();
        boots.sort_unstable();
        boots.dedup();
        boots
    }
}
```

Run: `nix develop -c cargo test -p sl-core --test v2_framer`; expected: 4 passed.

- [ ] **Step 3: Building it, test first**

Add to `v2_framer.rs`: a property that fills a real `DurableLog` in all three classes with random boots, block sizes up to `MAX_RECORD_BLOCK`, skips and rotted blocks, then for each class calls `next`, opens the result with `frame::open`, calls `mark_sent(class, built.end_seq)` and repeats until `None`. It asserts that every intact record came out once, in order; that each rotted one is in `undeclared()`; and that the loop ends within as many rounds as there are records.

```rust
pub fn next<S: Storage>(
    log: &mut DurableLog<S>,
    class: Class,
    limits: &Limits,
    s: &Signing,
) -> Result<Option<Built>, StorageError> {
    loop {
        let Some(plan) = plan(log.unsent(class)?, limits) else {
            return Ok(None);
        };
        let blocks = log.read_blocks(class, &plan.records)?;
        // The first record rotted: the log has noted it, and its next answer starts after it.
        let Some(last) = blocks.len().checked_sub(1).map(|i| plan.records[i]) else {
            continue;
        };
        let used = Plan { records: plan.records[..blocks.len()].to_vec(), full: true };
        let first = used.records[0];
        let mut header = FrameHeader {
            device_id: s.device_id,
            epoch: s.epoch,
            class,
            first_seq: first.first_seq,
            end_seq: last.end_seq(),
            chain_before: first.chain_before,
            chain_after: last.chain_after(),
            compression: s.compression,
            boot_ids: used.boot_ids(),
        };
        // Compressed only if that is smaller, and never at the cost of the frame.
        let packed = seal(&header, &blocks, s.signer).ok();
        header.compression = Compression::None;
        let plain = seal(&header, &blocks, s.signer).map_err(|_| StorageError::Io)?;
        let signed = packed.filter(|p| p.len() < plain.len()).unwrap_or(plain);
        return Ok(Some(Built {
            class,
            first_seq: first.first_seq,
            end_seq: last.end_seq(),
            chain_after: last.chain_after(),
            signed,
        }));
    }
}
```

`unsent` must step past a first record noted as rotted, or this never ends: the property catches it. With `Compression::None` asked for, seal once.

- [ ] **Step 4: Commit**

```bash
git add crates/sl-core && git commit -m "sl-core: the framer, from log records to a signed frame"
```

> **Amended 2026-12-23 (#166).** The interface is as above. The code of Steps 2 and 3 differs in this:
>
> 1. *`Limits` above the format's count as the format's.* `plan` took them as given, so a device set too high planned frames that `seal` refuses, and its class stuck.
> 2. *The plain frame is sealed first*, and again compressed only when compression is asked for. The frame sent is the same.
> 3. *A block that `seal` refuses though its checksum holds* gives `StorageError::Io`, as in Step 3's code. The recorder writes none, and rot passes a CRC-32 once in 2^32. Until something notes such a record as lost, it holds its class back (#187).
> 4. *Tests.* Beyond the steps: each limit at its edge, a boot that comes back, compression used only when smaller. The property over a real log also rots headers and trailers, rots while the upload runs, reopens the log, and takes limits below and above the format's.

> **Amended 2026-12-25 (#187).** Point 3 above no longer holds. When `seal` refuses a frame, `next` seals each of its records alone, notes the first one refused as an undeclared loss (`DurableLog::lose`) and goes on with what is left. A refusal that no single record explains is still `Io`. The note is in RAM, and `open` does not decode blocks: a restart before its gap is durable can lose it (#226).

> **Amended 2026-12-25 (#226).** The last sentence above no longer holds. The upload does not go past a record that `lose` noted before a durable gap declares it: `unsent` stops there, so `next` gives the records before it and then `None`. The server's mark is then never past such a loss, and after a restart the upload starts at or before it and notes it again. The class waits for the recorder's next `tick` or `flush`; the other classes go on. `next` notes every record of the frame that `seal` refuses alone, not only the first, so that one gap can release them all. Rot does not hold the upload, as `open` finds it again. While a class is held (`DurableLog::is_held`), `Session` keeps a `send_now` in force, as it does for a class short of credit.

> **Amended 2026-12-26 (#250).** "Rot does not hold the upload, as `open` finds it again" no longer holds. A read can go wrong once and then go right, and `open` does not decode blocks, so a restart could forget a loss that the server's mark had passed. Spec 5.3 asks for the declared gap first. So every loss holds its class until a durable gap declares it: a damaged block, a rotted header, and damage at the end of the log. `unsent` notes every header that rotted within a frame's length and `read_blocks` every block, so that one gap can release them.

---

### Task 8: The switch, 1 of 3: signed objects

**Files:**
- Modify: `crates/sl-proto/src/v2/identity.rs` (`ServerIdentity`, `verify_identity`), `crates/sl-proto/src/artifact.rs`
- Modify: `crates/sl-core/src/{trust,control,session,device,sink,mem_sink}.rs` and their tests, `tests/common/keys.rs`
- Modify: `crates/sl-server-core/src/{machine,store,mem_store,contract,sync_gateway,test_identity}.rs`
- Modify: `crates/sl-sim/src/{refserver,server,boat,world}.rs`, `crates/sl-hunt/src/{device,driver,oracle,op}.rs`, and the tests of each

**Interfaces:**
- Consumes: Task 3, Task 4 (`Offer.signed`), #147, #138, #153.
- Produces:

```rust
// sl_proto::v2::identity
impl ServerIdentity { pub fn new(seed: [u8; 32], signed_cert: Vec<u8>) -> Result<Self, Refusal>; pub fn cert(&self) -> &[u8]; pub fn sign_challenge(&self, binding: &[u8; 32], nonce: &[u8; 32], device_id: &[u8], hostname: &str) -> [u8; 64]; }
pub struct Challenged<'a> { pub binding: &'a [u8; 32], pub nonce: &'a [u8; 32], pub device_id: &'a [u8], pub hostname: &'a str, pub hardware_id: &'a str }
pub fn verify_identity(store: &TrustStore, cert: &[u8], sig: &[u8], at: &Challenged) -> Result<(), Refusal>;
// sl_core
TrustAnchor::open(storage, baseline: &[u8]) / offer(storage, next: &[u8]) -> Result<(), OfferError>;  // OfferError::Refused(Refusal)
Control::new(hardware_id: String, running: [u32; 4]);
Control::on_offer(&mut self, offer: Offer, trust: &TrustStore, server_versions: &[u32], now_utc_ms: Option<u64>);
DeviceConfig { hardware_id: String, .. }
// sl_server_core::store
pub struct Published { pub manifest: Manifest, pub signed: Vec<u8> }                       // v2::manifest::Manifest
pub type ArtifactSet = BTreeMap<ArtifactKind, Published>;
pub type Fleet = BTreeMap<(ArtifactKind, String), Published>;                              // by hardware id
pub struct Registration { pub public_key: [u8; 32], pub hardware_id: String, pub certificate: Vec<u8>, pub state: DeviceState }
Store::register(&mut self, device: DeviceKey, reg: Registration);  TestStore::publish(&mut self, signed: &[u8], body: &[u8]);
TestStore::set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>);
// sl_server_core::test_identity
pub const HARDWARE_ID: &str = "sl-test"; pub fn trust_store() -> Vec<u8>; pub fn identity(hostname: &str) -> ServerIdentity;
pub fn device_cert(device: &DeviceKey, public_key: &[u8; 32]) -> Vec<u8>; pub fn manifest(kind: ArtifactKind, version: u32, body: &[u8]) -> Vec<u8>;
pub fn signed_once(kind: &str, signers: &[[u8; 32]], payload: &[u8], sign: impl FnOnce() -> Vec<u8>) -> Vec<u8>;
```

- [ ] **Step 1: The signature cache, test first**

In `test_identity.rs`. The file name covers everything that decides the result: the kind of object, the signers' key ids and the payload. Each file carries a checksum, so a damaged one is made again.

```rust
/// Signing with SLH-DSA takes over a second, and nextest runs each test in a process of its own,
/// so what was signed once is kept under `target/`, by content. Fixed test keys only.
pub fn signed_once(kind: &str, signers: &[[u8; 32]], payload: &[u8], sign: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-signatures");
    let mut h = Sha256::new();
    for part in [kind.as_bytes(), &signers.concat(), payload] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    let name: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(name);
    if let Some(kept) = std::fs::read(&path).ok().and_then(|b| unwrap_checked(&b)) {
        return kept;
    }
    let signed = sign();
    let aside = path.with_extension(std::process::id().to_string());
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&aside, wrap_checked(&signed)).and_then(|()| std::fs::rename(&aside, &path));
    signed
}
```

`wrap_checked` appends the SHA-256 of the bytes; `unwrap_checked` returns them only if it matches. Test: the second call does not run its closure; a file with one flipped bit is made again; two payloads, two kinds and two signers over one payload each give files of their own. `sl-core`'s tests cannot depend on a server crate: give `tests/common/keys.rs` the same function.

- [ ] **Step 2: Identity**

Move `server_message` and its context string from `src/identity.rs` to `v2/identity.rs` unchanged: spec 5.1 keeps what is signed. `verify_identity` opens the certificate with `IdentityCert::open(cert, store, Some(hostname), Some(hardware_id))`, then checks `sig`. Port `tests/identity.rs`; add: a certificate for other hardware is `WrongHardware`, one listing none is accepted for any, an unknown host is `WrongHost`, and each byte of a valid certificate flipped is refused.

- [ ] **Step 3: The anchor**

`TrustAnchor` stores and offers the signed bytes as received. A slot is the bytes and their SHA-256, as today; on reading one back, its payload is parsed without checking signatures again, for the reason in the comment that is there. A slot holding a v1 store does not parse and counts as empty. `Hello.trust_version` is `u32::try_from(version).unwrap_or(u32::MAX)`. Port `tests/trust.rs`.

- [ ] **Step 4: The control lane**

`judge` works on signed bytes. For each, read kind and version without believing them (`signed::payload_unverified`, then `Manifest::from_payload`; what does not parse is skipped and counted, since it names nothing to report). Skip the version that runs. Then:

```rust
fn verify(&self, signed: &[u8], trust: &TrustStore) -> Result<Manifest, Refusal> {
    let m = Manifest::open(signed, trust, &self.hardware_id, None, self.now_utc_ms)?;
    if m.kind == ArtifactKind::Firmware
        && !m.protocol_versions.iter().any(|v| self.server_versions.contains(v))
    {
        return Err(Refusal::Unsupported); // it could never reach this server again
    }
    Ok(m)
}
```

A manifest held back while a trust store is pending is one refused for `BadSignature`, `ThresholdNotMet` or `UnknownAlgorithm`. Reasons on the wire follow P4: `report(kind, version, Outcome::Refused, refusal.code().into())`. `complete_trust` keeps its version check (`u64::from(m.version) == store.version`).

`Device` keeps the latest GNSS anchor marked valid, and gives `now_utc_ms = anchor.utc_ms + (now_ms - anchor.mono_ms)`; `None` before the first. A stale trust store is still used (spec 4.5); `Device::trust_is_stale(now_ms) -> Option<bool>` lets the shell report it.

Tests to add in `tests/control.rs`: each refusal reports its code; firmware for no shared protocol is refused and never fetched; stale tables are refused with a GNSS anchor and taken without one or with only a server anchor; a configuration signed by a release key applies, for this hardware only.

- [ ] **Step 5: Both servers**

- `Challenge` carries the format 2 certificate; `Offer` fills `signed`, in kind order, and leaves tag 1 empty.
- `wanted(pins, fleet, hardware_id, versions)`: for each kind the pin if there is one, else the fleet default for the device's hardware id, when newer than what runs. Configuration follows the same rule as the rest (spec 4.5). A plugin is offered no firmware because none is ever published for its hardware id; no rule of its own.
- `publish` parses the payload, refuses a body that does not match it, version 0, and a (kind, hardware id, version) already published; it does not check the signature, so that a test can publish a forgery.
- The contract tests in `contract.rs` cover hardware ids: a default for one is not offered to another.

Change the generic tests in `sl-sim/tests/control.rs` first, run them on both servers and see them fail. `configuration_reaches_only_its_device` becomes `a_pinned_configuration_reaches_only_its_device`.

- [ ] **Step 6: The hunt**

Forged manifests: a wrong signer (`BadSignature` or `ThresholdNotMet`), other hardware (`WrongHardware`), a version not above what runs, an oversize body; "another device's configuration" is gone. Artifact bodies come from (kind, version) alone, so their signatures are cached across seeds.

Run: `nix develop -c scripts/ci-checks.sh hunt`; expected: exit 0. Then the four runs of Task 3 Step 3: the same failing seeds and no others. Record the hunt's time before and after in the PR: every handshake now verifies a hybrid signature, 1.7 ms in a test build.

- [ ] **Step 7: Delete what nothing uses**

`sl-proto`: `src/trust.rs`, v1 `src/identity.rs`, `Manifest`, `Signer`, `ManifestError`, `verify_manifest` and `body_matches` in `artifact.rs`, `Offer.manifests` (write `#[doc]` on `Offer`: tag 1 is retired and must not be reused), and their tests. `ArtifactKind`, `Outcome`, `Reason` and `MAX_CHUNK` stay.

- [ ] **Step 8: Commit**

```bash
git add -A crates && git commit -m "protocol: trust stores, certificates and manifests are format 2, in the device and both servers"
```

> **Amended 2026-12-23 (#167).** The switch is as above. Where the steps were silent, or their text could not stand as written:
> 1. **The versions a server speaks (Step 4).** `Welcome` gets its list with Task 10. Until then `Device` gives the control lane `[PROTOCOL_VERSION]`, the version the session is on, and test manifests list protocols 1 and 2.
> 2. **"Marked valid" (Step 4).** The live `record::TimeAnchor` has no validity flag: the anchor that has one goes live with Task 9. So every anchor of source `Gnss` counts here, and no other source. **Task 9 must make `Device::anchor` keep only those marked valid.**
> 3. **Refusals of a trust store's body (Step 4).** A body that does not parse, or is no successor, is refused with its own code. One whose version is not its manifest's is refused as `Malformed`: the spec names no code for it. So is a `ServerIdentity::new` whose certificate names another key, as `BadSignature`; that one never crosses the wire.
> 4. **`Control`.** `skipped()` counts what does not parse. A deferred apply keeps its signed bytes, so that it can be judged again when the store changes. `SessionConfig` has a `hardware_id` too.
> 5. **The servers (Step 5).** They keep a report's reason as the number the device sent (`u32`), since its meaning depends on the outcome (P4). The hardware id comes from the registration, not from the Hello, whose field is Task 10's; `DeviceRecord` holds it and the certificate. `Store::register` still returns its `Result`. A pin stays when a device registers again with other hardware: the device refuses the artifact. The reference server does not keep the certificate, which nothing reads before Task 10.
> 6. **The generic `sl-sim` tests (Step 5)** were changed after the servers, so they were seen to fail another way: with both servers made to ignore a default's hardware id and to clamp the reason, the tests of each failed on both.
> 7. **The hunt (Step 6).** `Publish` and `Rotate` lose `size_kb`, and `Publish` its device: a body's size follows from (kind, version), and version 2 of each kind is three chunks. The generator still draws the size and drops it, so that each seed stands for the same ops. A configuration's version now comes from one counter for all devices, and `ConfigSet` pins its device to the newest. A `Manifest` no longer carries its signature, so the oracle checks the signed bytes published under the version that was applied, and that the manifest applied is the one in them.
> 8. **One hunt test flips fewer bits.** `adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing` ran a session for every bit the server sent, and a Challenge is now 8 KiB, nearly all of it one SLH-DSA signature. It flips every bit outside that signature and one in 257 inside it; `sl-proto`'s tests flip every byte of a certificate. It also no longer runs sessions for messages of the heal, which its flips never reached.
> 9. **Deleted beyond Step 7's list:** `ArtifactKind::is_release`, true of every kind now that a configuration is one.
>
> **Amended 2026-12-24 (#198, owner's decision).** `Control` keeps no time of its own. Step 4's `self.now_utc_ms`, set by `on_offer` alone, missed an anchor that came, or a `fresh_until` that passed, after the Offer. `on_offer`, `poll`, `on_chunk`, `finish` and `report_failed` each take `now_utc_ms`, and `Device::finish` takes `now_ms`. What has gone stale is refused at the next `poll` or `Chunk`, or when a deferred apply finishes: `finish(Applied)` then returns `false`. The shell must call `finish` before it makes the artifact active, as the simulated boat and the hunt already did; two comments said after.
>
> **Amended 2026-12-24 (#199, owner's decision).** Step 3's anchor no longer takes a trust slot that cannot be read as empty. `Device::open` still succeeds, on the newest store that can be read, and `Device::take_storage_fault` returns the error (`TrustAnchor::fault`). That slot is not written until a later `open` reads it. A store whose only free slot it is changes nothing: `offer` gives `OfferError::Storage` and the server is told `Failed` with reason `Storage`, as when a write fails. A slot that is read but does not hold an intact store still counts as empty.
>
> **Amended 2026-12-25 (#222, owner's decision on #211).** `finish` is two steps, so that a deferred apply is reported once it is active and not before. This replaces what #198 says above about `finish`.
> - `begin_activation(kind, version, now_utc_ms) -> bool` (`now_ms` on `Device`) comes before the shell makes the artifact active, which it may do only on `true`. It refuses one gone stale (`Stale`) and one older than what now runs (`NotNewer`), drops without a report what already runs, and ignores what is not a deferred apply. It reports nothing as applied and what runs does not change.
> - `finish_activation(kind, version, Result<(), Reason>) -> bool` comes after. `Ok` raises what runs and queues `Applied`; `Err` queues `Failed`, notes the failure for the retry rules (#200) and leaves what runs. `Device` also gives the session what then runs, so its shell no longer calls `set_running` here.
> - A result without a permission is not taken: `false`, and nothing changes. From the permission to the result the artifact is not judged again, by time or by a new trust store; a shell that put the activation off asks again and is judged afresh.
> - What runs never goes down. Something newer offered meanwhile is fetched after the result. Whenever what runs goes up, an offer that is no newer is withdrawn; before, it was fetched and replaced the newer.
>
> Firmware that restarts the device to become active uses `report_applied` and `report_failed` after the restart, as before.
>
> **Amended 2026-12-25 (#234).** `Device` passes both on, since a shell gets its `Control` only as `&Control`: `report_applied(kind, version)` and `report_failed(kind, version, reason, now_ms)`. After `report_applied` the next Hello names what then runs, as after `finish_activation`.

---

### Task 9: The switch, 2 of 3: frames

**Files:**
- Move up in `crates/sl-core/src/`: `v2/{record,meta,log,gaps,summary,changes,recorder,framer}.rs`, replacing the v1 files of the same name; delete `v2/` and v1 `frame.rs`
- Modify: `crates/sl-core/src/{session,device}.rs`, `crates/sl-proto/src/wire.rs`
- Modify: `crates/sl-server-core/src/{check,limits,machine,store,mem_store,contract,sync_gateway,types}.rs`
- Modify: `crates/sl-sim/src/*.rs`, `crates/sl-hunt/src/*.rs`, and all their tests

**Interfaces:**
- Consumes: Tasks 4 to 8.
- Produces:

```rust
// sl_core
Session::poll(&mut self, log: &mut DurableLog<S>, now_ms: u64) -> Result<Vec<Envelope>, StorageError>;
Session::send_now(&mut self);   Device::send_now(&mut self);     // whatever is unsent is due
Device::entry(&mut self, entry: Entry) -> Result<(), EntryError>;
SessionConfig { boot_id: u32, limits: framer::Limits, compression: Compression, max_frames_per_poll: usize, .. }
// sl_server_core::check
pub struct Outer { pub class: Class, pub first_seq: u64, pub end_seq: u64, pub cursor_seq: u64, pub chain_after: ChainHash }
pub enum Verdict { Malformed, Damaged { class: Class, first_seq: u64 }, Intact { outer: Outer, opened: Result<FrameHeader, QuarantineReason>, frame: Vec<u8> } }
pub enum QuarantineReason { Refused(Refusal), OuterMismatch, WrongDevice, WrongEpoch }
pub fn check_frame(frame: wire::Frame, device: &DeviceKey, public_key: &[u8; 32]) -> Verdict;
Core::session_key(&self, sid: SessionId) -> Option<(DeviceKey, [u8; 32])>;   // what a shell needs to call it
Core::on_quarantine_released(&mut self, device: &DeviceKey, kept: [u64; 3]);  // bytes still kept, per class
// sl_server_core::store
pub enum FrameStatus { Stored, Quarantined(QuarantineReason) }
pub struct FrameRow { pub class: Class, pub first_seq: u64, pub end_seq: u64, pub cursor_seq: u64, pub chain_after: ChainHash, pub boot_ids: Vec<u32>, pub status: FrameStatus, pub frame: Vec<u8>, pub received_at_ms: u64 }
CommitKind::Frame { epoch: Epoch, from_next: u64, row: FrameRow }
ClassRecord { committed_next, backed_up_next, chain: Option<ChainHash>, commit_lsn }          // `last` is gone
TestStore::release_quarantined(&mut self, device: &DeviceKey, class: Class);                  // free all of it
TestStore::frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow>;
// sl_sim::server::ProtocolServer
fn release_quarantined(&mut self, device: &DeviceKey, class: Class) -> Vec<(SessionId, Envelope)>;
fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow>;
```

`StoredBlock` and `stored()` stay, now read out of the stored frames: one entry per block, 32-byte hash, each block once.

- [ ] **Step 1: The accept table as tests on both servers** — `crates/sl-sim/tests/accept.rs`

One generic test per row and note of spec 5.3, each under `every_server!`. `Rig<S>` registers a device with the test key, runs the handshake by hand and builds frames with `frame::seal`, so that a test can lie in any field:

```rust
fn a_frame_is_stored_acknowledged_and_its_credit_returned<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let f = r.frame(0, 2);
    let cost = f.frame.len() as u64;
    let reply = r.send(f);
    assert_eq!(r.committed(), 6);
    assert_eq!(kinds(&reply), ["Ack", "Credit"]);
    assert_eq!(credit(&reply), cost, "the whole signed frame, as the device counts it");
}

fn a_malformed_frame_closes_and_leaves_no_trace<S: NewServer>() {
    let lies: [fn(&mut Frame); 7] = [
        |f| f.class = 3,
        |f| f.check.clear(),
        |f| f.cursor_seq = None,
        |f| f.chain_after.pop().map(|_| ()).unwrap(),
        |f| f.end_seq = f.first_seq,
        |f| f.end_seq = f.first_seq + 65_537,
        |f| f.frame = vec![0; MAX_FRAME_BYTES + 1],
    ];
    for (i, lie) in lies.into_iter().enumerate() {
        let mut r = Rig::<S>::active();
        let mut f = r.frame(0, 1);
        lie(&mut f);
        if !f.check.is_empty() {
            f = f.with_check();
        }
        assert!(r.send(f).close, "lie {i}");
        assert_eq!((r.committed(), r.alerts().len()), (0, 0), "lie {i}");
    }
}

fn a_frame_that_cannot_be_opened_is_kept_as_it_came_and_the_next_one_follows<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut bad = r.frame(0, 1);
    *bad.frame.last_mut().unwrap() ^= 1; // the signature; the check is taken over it as it is
    let bad = bad.with_check();
    let reply = r.send(bad.clone());
    assert_eq!(kinds(&reply), ["Ack", "Credit"]);
    let kept = &r.frames()[0];
    assert_eq!(kept.frame, bad.frame);
    assert!(matches!(kept.status, FrameStatus::Quarantined(QuarantineReason::Refused(Refusal::BadSignature))));
    assert!(!r.send(r.frame(1, 1)).close, "its outer chain was right");
    assert_eq!(r.committed(), 6);
}

fn a_full_quarantine_costs_the_class_its_credit_and_nothing_else<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut credits = 0;
    while credits < 200 {
        let reply = r.send(r.unsigned_frame_of(200 * 1024));
        assert!(!reply.close, "covered by credit, so it is kept");
        if !kinds(&reply).contains(&"Credit") {
            break;
        }
        credits += 1;
    }
    assert!((30..45).contains(&credits), "8 MiB of 200 KiB frames: {credits}");
    r.reconnect();
    assert_eq!(r.credited_classes(), [Class::P0, Class::P2], "P1 is full; the others go on");
    let released = r.release();
    assert_eq!(credit_of(&released, Class::P1), GRANT, "what the session was not granted");
}
```

And, each a test of the same form: `damage_in_transit_closes_without_an_ack`; `a_frame_without_credit_closes`; `a_frame_that_overtook_another_closes` (cursor above the mark); `a_jump_with_the_right_cursor_is_stored`; `a_resend_is_acknowledged_and_not_stored_twice`; `a_resend_grouped_differently_is_not_a_conflict` (blocks 0 to 4 sent as one frame, then 0 to 2 again); `a_resend_ending_at_the_mark_with_another_chain_is_a_conflict`; `a_frame_across_the_mark_is_a_conflict`; `a_continuation_that_does_not_chain_is_a_conflict`; `each_outer_field_that_disagrees_with_the_header_is_quarantined`; `a_frame_of_another_device_or_epoch_is_quarantined`; `an_unknown_codec_is_quarantined`; `a_quarantined_frame_with_a_wrong_chain_brings_a_fresh_epoch_at_the_next`.

Run: `nix develop -c cargo nextest run -p sl-sim --test accept`; expected: does not compile, then fails, until Steps 3 to 5.

- [ ] **Step 2: The wire**

`Batch`, `Body::Batch` and the protocol 1 checks go. `Welcome`, `Ack` and `Rewind` have one check, `check_v2` renamed `fields_check`; so has `Frame`. Above `Body` write: tag 5 (`Batch`) is retired and must not be reused.

- [ ] **Step 3: The session**

Chains are 32 bytes, checks the new ones. New state per class: `acked` (the server's `committed_next`), `sent_since` (a frame has gone since the session became active), `catch_up_to` (`log.next_seq` at the Welcome); and `send_all`.

```rust
pub fn poll<S: Storage>(&mut self, log: &mut DurableLog<S>, now_ms: u64) -> Result<Vec<Envelope>, StorageError> {
    let mut out = Vec::new();
    if self.phase != Phase::Active {
        return Ok(out);
    }
    let Some(epoch) = log.epoch() else { return Ok(out) };
    for class in Class::ALL {
        let i = class.index();
        while let Some(plan) = plan(log.unsent(class)?, &self.cfg.limits) {
            let catching_up = self.send_all || !self.sent_since[i] || self.cursor[i] < self.catch_up_to[i];
            if !plan.is_due(self.cfg.boot_id, now_ms, catching_up) {
                break;
            }
            if out.len() >= self.cfg.max_frames_per_poll {
                return Ok(out);
            }
            if self.credit[i] <= 0 {
                // Waiting for an Ack: what is below it waits too. With nothing in flight the
                // server is taking nothing of this class, and the rest must not wait for that.
                if self.sent_next[i] > self.acked[i] {
                    return Ok(out);
                }
                break;
            }
            let signing = Signing { device_id: self.cfg.device_id, epoch, compression: self.cfg.compression, signer: &self.signer };
            let Some(built) = framer::next(log, class, &self.cfg.limits, &signing)? else { break };
            self.credit[i] = self.credit[i].saturating_sub(i64::try_from(built.signed.len()).unwrap_or(i64::MAX));
            let cursor_seq = core::mem::replace(&mut self.cursor[i], built.end_seq);
            self.sent_next[i] = self.sent_next[i].max(built.end_seq);
            self.sent_since[i] = true;
            log.mark_sent(class, built.end_seq);
            out.push(Envelope::of(Body::Frame(wire::Frame {
                class: class as u32,
                first_seq: built.first_seq,
                end_seq: built.end_seq,
                cursor_seq: Some(cursor_seq),
                chain_after: built.chain_after.to_vec(),
                frame: built.signed,
                check: Vec::new(),
            }.with_check())));
        }
    }
    Ok(out)
}
```

Port `tests/session.rs`. Add: a live class sends once a minute; a backlog of three frames and a tail all goes in the first polls; P1 waits for P0's Ack, but not for a P0 that is given no credit; a P0 record of an earlier boot goes at once; after `send_now` everything goes; a record sealed after the catch-up waits its minute; a Rewind is honoured.

- [ ] **Step 4: The server core**

`check_frame` works through the rows of spec 5.3 that need no state, in order: class, check and cursor present, `chain_after` of 32 bytes, frame at most `MAX_FRAME_BYTES`, `1..=65_536` sequences; the check; then it opens the frame. The rows that need state are one function, over what was *accepted*:

```rust
pub enum Place { OutOfOrder, Resend, Conflict, New }

/// Where a frame falls against the class's mark (spec 5.3, rows 4 to 6).
pub fn place(mark: u64, chain: Option<&ChainHash>, o: &Outer) -> Place {
    if o.end_seq <= mark {
        let other = o.end_seq == mark && chain.is_some_and(|c| *c != o.chain_after);
        return if other { Place::Conflict } else { Place::Resend };
    }
    if o.cursor_seq != mark {
        return Place::OutOfOrder;
    }
    if o.first_seq < mark { Place::Conflict } else { Place::New }
}
```

For `New`: a frame opened, with the current epoch, whose `first_seq` is the mark and whose `chain_before` is not the accepted chain, is a conflict; opened otherwise, it is stored; not opened, or of another epoch, it is quarantined. Either way the mark goes to `end_seq` and the chain to `chain_after`, and the Ack follows the commit as today.

Quarantine by credit. `quarantined_bytes` counts from acceptance, falls back if the commit fails, and is set by `on_quarantine_released`:

```rust
/// Whether the class may be given credit: one more whole frame still fits (spec 5.3).
fn has_room(&self, class: Class, quota: u64) -> bool {
    self.quarantined_bytes[class.index()] + MAX_FRAME_BYTES as u64 <= quota
}
```

`ActiveSession` gains `withheld: [u64; 3]`. At the start of a session a class without room gets no Credit and its grant is withheld; a Credit due with an Ack is withheld the same way, and the Ack still goes. On release, each class that has room and something withheld is sent one Credit for it, in class order. Drop `Alert::UnknownFormat`; `Alert::Quarantined` carries the `QuarantineReason`. `Limits.quarantine_quota` stays.

- [ ] **Step 5: The reference server**

Write the same rules again, from the spec and not from Step 4's code, as one plain function in table order. It has its own constants and opens frames with `frame::open` itself. It keeps `withheld` in its `Active`.

- [ ] **Step 6: Boat, world and hunt**

`Boat` and `HuntDevice` pass `now_ms` to `poll`, give boot ids that go up, and call `Recorder::start` through `Device::open` (which now returns a device ready to record; `report_recovery` goes). `World::settle` and the hunt's heal call `send_now` first. `after_an_outage_the_track_uploads_before_everything_else` keeps its meaning; `a_block_that_does_not_match_its_hash_is_never_acknowledged` becomes a frame damaged under an intact check, which is quarantined, and says so in the PR. The byzantine ops damage and reorder `Frame`s. The oracle compares 32-byte block hashes.

Capacities: a record now costs 155 bytes and the reserve is 1.5 KiB, so the hunt's smallest stores (1,024 to 4,096 bytes) hold nothing. Add 2,048 to every generated capacity below 8,192.

- [ ] **Step 7: Run everything**

Run in parallel: `nix develop -c scripts/ci-checks.sh rust` and `nix develop -c scripts/ci-checks.sh hunt`.
Expected: both pass. The seeds no longer mean what they meant in v2, so its list of failing seeds is void: **any** failing seed in `everything` or `storage` over `0..2000` is a bug to find in this task. Remove the note and the `12..300` range from `ci-checks.sh`.

- [ ] **Step 8: Commit** — move the files in a commit of their own, so that the diff of the second can be read.

```bash
git commit -m "sl-core: the format 2 log, recorder and framer replace the v1 ones"
git commit -m "protocol: signed frames replace batches, in the device and both servers"
```

> **Amended 2026-12-23 (#168).** The switch is as above. What was added, moved or could not stand as written:
> 1. **A minimum charge per frame (added, owner's decision).** A frame costs its class's credit the larger of its signed length and 4,096 bytes: each frame has a fixed cost to handle, so credit counts it (spec 4.4, 5.1, 5.3). The device and the core use `wire::frame_charge`; the reference server has its own constant and line. So `cost` in Step 1 is the charge, and `poll` in Step 3 spends it. Why 4,096: a live minute of one class is some hundreds of bytes to 2 KB, so it is at the minimum and costs one round trip a minute; the reference grant of 64 KiB a class still lets 16 small frames go before the first Ack, and a full frame, up to 264 KiB, is charged its length as before.
> 2. **`scripts/ci-checks.sh` (Step 7) is not touched here.** Task 11 removes the note and the `12..300` range. Both `everything` and `storage` were run over `0..2000` by hand, and no seed fails.
> 3. **Known: missing sequences at the very end of the log.** `Plan.full` comes from headers only, so a hole behind the last record does not count as cutting the frame short. The frame waits for the next record or its 60 s. It is late, not stuck.
> 4. **`Device::open`** returns `(Device, Recovery, Vec<Sealed>)` and takes `restart` in its config. It refuses a log of another version and a `boot_id` not above the newest in the log (P1), each with its own error. `Device::anchor` keeps only GNSS anchors marked valid, as Task 8's amendment asks.
> 5. **`send_now`** holds until the next Welcome. What is sealed by then goes anyway, since the class is catching up.
> 6. **A block is its first sequence and its hash.** Two declarations of the same losses can be the same bytes. `stored()` and the hunt's oracle told blocks apart by hash alone, and took the second one for a duplicate or out of order.
> 7. **The hunt's oracle counts what quarantine holds as delivered (Task 11, Step 2, taken early).** `byzantine` seed 169 replays a whole frame of an earlier epoch. The server quarantines it as `WrongEpoch`, as the spec says, the mark moves, and the device trims what the server's quarantine now holds. What counts is the blocks a kept frame really opens to, if it was signed for another epoch than the server's current one, and only in the check after the heal. A frame of the current epoch that opens should have been stored: counted too, it would hide a server that quarantines good frames. A row does not say which epoch it arrived under, so a good frame set aside before the epoch last changed is not told apart. No such replay can happen inside one TLS connection.
> 8. **Other changes to the hunt.** A clone's image starts with its power on: one taken from a storage that a cut had killed panicked. The credit profile's grant is 6 KiB, one and a half times the minimum. `SlowRead` has the device seal and send a block per class in its first rounds: with one frame a minute there was never enough in flight for a fault in the accounting to show. Capacities are 2,048 larger, as Step 6 says.
> 9. **Findings whose scenario depended on v1's sizes** (Task 11, Step 3, in part): they are set up again for the format 2 layout, over every length or offset where one number stood for many. `stor_007` still happens, in a store under twice the reserve. Residual 1's scenarios stay with Task 11.
> 10. **Names.** `batch_no` is `frame_no`, `core_batches.rs` is `core_frames.rs`, and `wire_v2.rs` is merged into `wire.rs`. What `accept.rs` and `refserver.rs` share is in `crates/sl-sim/tests/common/mod.rs`.
> 11. **A failed read in `Session::poll` (Step 3) costs no frame already built.** With `?` alone the frames were dropped after their credit was spent and the cursor had moved, and a class out of credit waited for an Ack that could not come. They are returned, and the next poll returns the error. `mark_sent` returns a `Result` for the same reason; the cursor moves either way.

---

### Task 10: The switch, 3 of 3: opening a session, and `Hold`

**Files:**
- Modify: `crates/sl-proto/src/wire.rs` (`PROTOCOL_VERSION`), `crates/sl-core/src/{session,device,control}.rs`
- Modify: `crates/sl-server-core/src/{machine,types,limits}.rs`, `crates/sl-sim/src/{refserver,boat,world}.rs`
- Create: `crates/sl-sim/tests/opening.rs`; modify the tests of `sl-core`, `sl-sim` and `sl-server-core`

**Interfaces:**
- Produces: `PROTOCOL_VERSION = 2`; `Phase::UpdateOnly` on the device; `Session::server_versions(&self) -> &[u32]`; `Session::skipped(&self) -> u64` and `Core::skipped(&self) -> u64` (unknown messages); `Config { protocol_versions: Vec<u32>, min_full_version: u32, .. }`; `Alert::{RevokedDevice(DeviceKey), WrongHardware(DeviceKey)}`.

- [ ] **Step 1: The tables of spec 5.2 as tests on both servers** — `crates/sl-sim/tests/opening.rs`

```rust
fn an_unknown_device_is_challenged_and_refused_only_at_auth<S: NewServer>() {
    let mut r = Opening::<S>::with_unknown_device();
    assert_eq!(kinds(&r.hello()), ["Challenge"]);
    assert!(r.auth().close);
    assert!(r.alerts().is_empty(), "nothing says whether the device exists");
}

fn a_revoked_device_is_named_only_after_its_signature_holds<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Revoked);
    r.hello();
    assert!(r.auth_signed_by_another_key().close);
    assert_eq!(r.alerts(), [Alert::BadSignature(r.id())]);
    let mut r = Opening::<S>::in_state(DeviceState::Revoked);
    r.hello();
    assert!(r.auth().close);
    assert_eq!(r.alerts(), [Alert::RevokedDevice(r.id())]);
}

fn a_device_with_no_version_in_common_can_still_update<S: NewServer>() {
    let mut r = Opening::<S>::speaking(&[1]);
    r.publish_firmware_default(9, &[2]);
    r.hello();
    assert_eq!(kinds(&r.auth()), ["UpdateRequired", "Offer"]);
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
    assert!(!r.report_applied(ArtifactKind::Firmware, 9).close);
    assert!(r.frame().close, "nothing is uploaded in an update-only session");
}

fn on_hold_nothing_is_uploaded_and_the_control_lane_works<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Hold);
    r.publish_firmware_default(9, &[2]);
    r.hello();
    assert_eq!(kinds(&r.auth()), ["Welcome", "Offer"], "no Credit for any class");
    assert!(r.frame().close);
}
```

And, of the same form: each malformed `Hello` closes (device id of 15 bytes, empty hardware id, one of 65 bytes, 4 cursors, 9 versions); a wrong hardware id is alerted and closed; a highest shared version below `min_full_version` gives `UpdateRequired`; with nothing to offer, `UpdateRequired` is followed by an empty `Offer`; the Welcome lists the server's versions; an unknown message is skipped and counted when active or update-only, and closes before; a `Report` of unknown kind or outcome is skipped and counted; an unclaimed device gets a Welcome and no credit.

Run: `nix develop -c cargo nextest run -p sl-sim --test opening`; expected: FAIL.

- [ ] **Step 2: Both servers**

Follow the two tables in order. In `sl-server-core`, admission, eviction of the older session and the wait for commits in flight stay where they are in `on_auth`, after the hardware check and before the epoch; an update-only session takes the device's session slot like any other but waits for no commit and settles no epoch. `accepts(state, class)` becomes `takes_data(state)`: `Active` and `Stolen`. A `Hold` set by `EpochFight` shows in the Welcome, as today.

- [ ] **Step 3: The device**

- `Hello` names its hardware id, `compressions` (0, and 1 with the `zstd` feature) and `block_versions: [2]`.
- `UpdateRequired` while waiting for the Welcome: phase `UpdateOnly`, server versions kept, `poll` uploads nothing. The control lane runs in both phases.
- In `Active` and `UpdateOnly` an envelope with no body the build knows is counted and skipped; so is any message that does not belong in `UpdateOnly`.
- `Welcome.state` that this build does not know is `Hold` (`DeviceState::try_from(w.state).unwrap_or(DeviceState::Hold)`), not prost's default.

Test each in `crates/sl-core/tests/session.rs`; the last one as:

```rust
#[test]
fn a_state_from_a_later_server_is_treated_as_hold() {
    let mut s = awaiting_welcome();
    s.on_message(welcome_with_state(9), &mut log).unwrap();
    assert_eq!(s.state(), DeviceState::Hold);
}
```

- [ ] **Step 4: Version 2**

`PROTOCOL_VERSION = 2`, in `wire.rs` only. Rename `on_hold_only_the_first_class_is_accepted_and_the_rest_waits_on_the_boat` to `on_hold_everything_waits_on_the_boat` and make it say so.

- [ ] **Step 5: Run and commit**

Run in parallel: `nix develop -c scripts/ci-checks.sh rust`, `nix develop -c scripts/ci-checks.sh hunt`; expected: both pass.

```bash
git add -A crates && git commit -m "protocol: version 2, with an update-only session and a Hold that pauses every class"
```

> **Amended 2026-12-23 (#169).** Built as above. What was added or had to be settled:
> 1. **Reading a device certificate (added).** The Hello's hardware id is compared with the one in the certificate, as spec 5.2 says, not with the registry's own field. `sl-proto` could read a one-signer object only by verifying it, so it gains `signed::payload_one_unverified` and `DeviceCert::read_unverified`, held to the same form and size. The certificate is the server's own record (spec 6), so neither server checks its signature at `Auth`: checked against today's identity key, every device certified under an earlier one would be refused. A certificate that cannot be read matches no hardware.
> 2. **`min_full_version`** is 0 in both constructors: no version is retired. A server's shell sets it from the trust store it serves.
> 3. **What is skipped.** On a server: a message with no body it knows, and a `Report` of unknown kind or outcome. Each is counted and changes nothing else, so a `Resync` may still follow. A known message that does not belong, such as a `Frame` or a `Resync` in an update-only session, closes. A device skips more: in an active session also a message about a class it does not know, a `Frame` and an `UpdateRequired`; in an update-only session everything but `Offer` and `Chunk`.
> 4. **Entropy and slots.** A revoked device, wrong hardware and an update-only session draw no epoch, in both servers, so they go on drawing alike. An update-only session ends the device's earlier session. It waits for no commit, but closes if the cached record no longer holds (`reload`).
> 5. **The hunt (added).** `SetState` revokes devices, and refusing one now raises `RevokedDevice`. The oracle takes that alert, in every profile, only while the device id it names is revoked.
> 6. **Names.** `Phase::is_open()` is `Active` or `UpdateOnly`, for the shells that route the control lane. `ProtocolServer::skipped` and `NewServer::with_versions` let one test drive both servers. `world.rs` and `limits.rs` needed no change.
> 7. **Open: unknown fields are skipped but not counted.** Spec 4.5 has a device count an unknown message, field or enum value. The protobuf decoder drops an unknown field without a word, before the session sees the message, so `skipped` counts messages and classes only.

> **Amended 2026-12-25 (#200, owner's decision).** In an update-only session a failed update is tried again after a delay; Step 3 left it until the link dropped. `Control::retry_failed(&mut self, now_ms: u64, now_utc_ms: Option<u64>)` is new, and `Device::poll` calls it before `Control::poll` in `Phase::UpdateOnly` only. The delay is 5 minutes, doubled by each further failure of the same kind and version, up to 24 hours (spec 4.5). It runs from the first poll after the failure, and a shell has only to go on polling. A trust store refused once its body is read is not tried again. Neither server changes: `an_update_only_session_is_served_a_failed_update_again` shows that both serve the same artifact again.

---

### Task 11: The hunt learns the new faults

**Files:**
- Modify: `crates/sl-hunt/src/{op,driver,device,oracle}.rs`, `HUNTING.md`, `findings/README.md`, `scripts/ci-checks.sh`
- Create: `crates/sl-hunt/tests/protocol2.rs`; modify `tests/findings_*.rs`

**Interfaces:**
- Produces: `Invariant::{UnopenedFrame, HiddenOutage}`; ops `Op::{DamageFrame { device, how: FrameDamage }, RotEdge { device, class, part: Edge, bits: u8 }, CutAtBoot { device, bytes }, ReleaseQuarantine { device, class }, OldProtocol { device, on: bool }}`; `enum FrameDamage { Envelope, Signature, Codec, OuterFirst, OuterEnd, OuterChain }`; `enum Edge { Header, Trailer }`.

- [ ] **Step 1: Two invariants, each shown to fail**

- `UnopenedFrame`: every frame a server holds as `Stored` opens under its device's key, and its blocks are, hash for hash, blocks that device sealed.
- `HiddenOutage`: after the heal, for every restart the driver made after something was sealed, some gap naming no lost records (or a declared loss of P0 records that covers it) is on the server and spans it, compared as `(boot, ms)`.

An invariant that cannot fail proves nothing. In `tests/protocol2.rs`, feed the oracle a snapshot with a stored frame whose blocks were never sealed, and one with a restart and no gap, and assert each is reported. Add a plant to `plants/` for the second: a recorder that skips the outage in `start`.

- [ ] **Step 2: The ops**

`Hold` needs no new op: `SetState` already makes it, and Task 10 changed what it means. Add the new ones at the end of the family list, weight 0 in the existing profiles until each works alone, then in `storage`, `byzantine` and `everything`. `DamageFrame` acts on the next `Frame` in the up queue: `Envelope` flips a bit and leaves the check (nothing is kept, the session closes); the others change the frame or an outer field and take the check again, as a faulty device would. `RotEdge` flips 2 to 8 bits in the newest record's header or trailer, never in both in one scenario. `CutAtBoot` reboots with a power cut after `bytes` more bytes, then reboots again. `DamageFrame`, except `Envelope`, may put a scenario in quarantine, so it is not `quiet`; what is quarantined counts as delivered for `Undelivered`, since the server has the bytes.

- [ ] **Step 3: The findings of v2**

Each test in `tests/findings_*.rs` runs or is gone. One that no longer applies (`adv_002`'s lying count is now the frame's own check; `stor_007` depends on v1's record size) is rewritten for the new format if the fault still can happen, else removed, with a line in the PR. Residual 1's three storage seeds and seed 11 are kept as shrunk scenarios, not seeds, in `tests/findings_storage.rs`: `residual_1_a_rotted_newest_header_is_declared` must pass.

- [ ] **Step 4: Run wide, once**

In parallel, in release: `everything 0..2000 --differential`, `storage 0..3000`, `byzantine 0..2000 --server gateway`, `gateway 0..2000 --server gateway`, `identity 0..1000`. Expected: none fails. Fix what does in this task; a finding whose fix needs a change of the spec is a question for the owner.

- [ ] **Step 5: Documents and commit**

`HUNTING.md`: the new ops and invariants. `findings/README.md`: the current status is "no known failing seed".

```bash
git add -A crates/sl-hunt scripts/ci-checks.sh && git commit -m "sl-hunt: damaged frames, rotted record edges, cuts at boot and a full quarantine"
```

> **Amended 2026-12-23 (#170).**
>
> 1. *What counts as delivered from quarantine* (Step 2). Task 9's review had narrowed it to frames of another epoch than the server's current one, since a server that quarantines good frames would otherwise pass unseen. A frame of the current epoch now counts in one case: it is a message `DamageFrame` damaged, matched on its bytes and on every outer field against the driver's own record of what it did, never on the server's word. The outer fields matter, since `OuterFirst`, `OuterEnd` and `OuterChain` leave the frame as good as it was. `a_server_that_quarantines_good_frames_is_caught_where_frames_are_damaged` holds this in the three profiles that damage frames.
> 2. *Released quarantine still counts*, from the driver's record of what was there, and a backup and restore take that record along. The heal releases every quarantine: a full one holds its class's credit until someone does.
> 3. *A small quarantine quota.* The quota is 8 MiB and a scenario's frames are a few hundred bytes, so none would fill and `ReleaseQuarantine` would never have credit to give back. `NewServer::with_quarantine_quota` in `sl-sim` sets it on both servers, and the hunt uses little over one full frame in `storage`, `byzantine` and `everything`. The default is unchanged.
> 4. *`Corrupt` and `RotEdge` never rot both edges of one record*, whichever of the two ops comes first. A newest record rotted in both is the silence section 4.1 of the spec accepts, so the ops avoid it, rather than an invariant allowing it.
> 5. *`HiddenOutage` reads a device's own blocks*: a clone's gap does not declare the original's outage.
> 6. *`stor_006` and `stor_007` run.* Both faults are accepted. `stor_006` now asserts what was accepted, one alert and no loss. `stor_007` cannot happen in a store of at least twice the reserve, and its test is of the smallest such store.
> 7. *`OutOfOrder` leaves out one kind of block*: one whose frame `DamageFrame` damaged, by the driver's record, that the server set aside in an epoch since retired. Quarantine moves the mark on (spec 5.3), so later frames are stored next; when the epoch is retired the device uploads again what it still holds, and the damaged block is stored after blocks it was sent before. In the epoch of the damage, and for every other block, the order is judged as before (HARNESS-002; `byzantine` seed 289, `everything` seed 945).
> 8. *One finding stays open, STOR-008*, with its shrunk scenario as an ignored test: when the only record a log ever held rots in its header before the metadata names one, nothing says when the outage began, and none is declared. Spec 4.2 asks for a gap and does not say from when, so it is a question for the owner.
> 9. *`DamageFrame` waits for a frame.* With none on its way it damages the next good one to come. Taken only from what was on its way, it did something 4 times in 40 `byzantine` seeds.
> 10. *`scripts/ci-checks.sh`* gets the edit moved here from Task 9, Step 7: `everything` starts at seed 0 and the note on failing seeds goes.

> **Amended 2026-12-25 (#206).** `HiddenOutage` also asks, per class, that the gaps cover the time from the oldest value the class had in memory at the restart. The newest record says nothing of the other classes, so a gap that started at it passed. Two gaps may share that time. The driver leaves out values from before a `JumpClock` of over 4 s, since spec 4.2 counts on a tick every 5 s.

---

### Task 12: Delete v1, and format 2 moves to the crate root

**Files:**
- Delete: `crates/sl-proto/src/block.rs` (v1), v1 tests `tests/{block,hunt_primitives}.rs` where they test v1 only
- Move: `crates/sl-proto/src/v2/*.rs` to `crates/sl-proto/src/`
- Modify: `crates/sl-proto/src/{lib,record,compress}.rs`, `fuzz/fuzz_targets/*.rs`, every `sl_proto::v2::` in the workspace, `AGENTS.md`, `crates/sl-proto/vectors/README.md`

**Interfaces:**
- Produces: `sl_proto::{alg, artifact, auth, bitpack, block, cbor, compress, coset, device_cert, error, frame, ids, identity, lp, manifest, merkle, receipt, record, refusal, release, signed, trust, value, varint, wire}`. No `v2` module.

- [ ] **Step 1: Freeze the bytes**

```bash
find crates/sl-proto/vectors -type f ! -name README.md -exec sha256sum {} + | sort -k2 > /tmp/vectors.before
```

- [ ] **Step 2: Delete, then move**

```bash
git rm crates/sl-proto/src/block.rs
for f in crates/sl-proto/src/v2/*.rs; do [ "$(basename $f)" = mod.rs ] || git mv "$f" crates/sl-proto/src/; done
git rm crates/sl-proto/src/v2/mod.rs
grep -rl 'v2::' crates --include=*.rs | xargs sed -i -E 's/sl_proto::v2::/sl_proto::/g; s/crate::v2::/crate::/g'
grep -rn 'super::' crates/sl-proto/src | head
```

`v2/mod.rs` also has `pub use coset;`: move that line to `lib.rs`, with its comment. `MAX_BLOCK_BYTES` was v1's: write it out in `block.rs` as `1024 * 1024`. From `record.rs` remove v1's `Define` and `TimeAnchor`; `Gap`, `GapReason`, `Kind` and `AnchorSource` stay. `lp.rs` stays: it builds the strings signed in `Auth` and `Challenge`, which do not change (spec 5.1). Test files keep their `v2_*` names: the Python verifier's tests refer to them.

> **Amended 2026-12-24 (#211).** `MAX_BLOCK_BYTES` is not kept: nothing enforced it. See the amendment of the same date under Task 9 of the format plan.

- [ ] **Step 3: Show that nothing of v1 is left and no byte moved**

```bash
grep -rnE 'v2::|FORMAT_V1|Batch\b|serenlink-[a-z]+-v1|protocol 1' crates --include=*.rs
find crates/sl-proto/vectors -type f ! -name README.md -exec sha256sum {} + | sort -k2 | diff /tmp/vectors.before - && echo same
```

Expected: the first lists only the `Auth`, `Challenge` and certificate context strings that spec 5.1 keeps, and comments that name what a tag was; the second prints `same`.

- [ ] **Step 4: Run everything**

In parallel: `nix develop -c scripts/ci-checks.sh rust`, `verifier`, `hunt`; `nix shell --inputs-from . nixpkgs#cddl -c crates/sl-proto/cddl/check.sh`; and `cd crates/sl-proto/fuzz && cargo check` in the dev shell. Expected: all pass.

- [ ] **Step 5: Documents and commit** (owner gate)

`AGENTS.md`: "Format v2 lands in `sl_proto::v2`" goes, and the glossary says that v1 is gone. `.claude/rules/protocol.md` if a path in it moved.

```bash
git add -A && git commit -m "sl-proto: v1 is gone and format 2 is the crate"
```

> **Amended 2026-12-23 (#171).** What was built differs from the steps above in these points.
>
> 1. *Tests ported first.* Some rules that format 2 keeps were held only by v1's `tests/block.rs`. `v2_block.rs` now has them: samples of one signal share a column, the record limit counts every kind of record, a column over the limit is refused before its samples are read, a count or length over the bytes left is refused, and so is a Bool over 1. `v2_frame.rs` has what the chain hash depends on. `hunt_primitives.rs` stays, with its block test on format 2's `Block`, and gains `no_compression_is_the_identity`.
> 2. *Deleted with no equivalent*, because the code they tested is gone: `v1_decompression_has_no_window_limit`, `a_block_is_empty_until_it_holds_a_record` (`is_empty`) and `a_column_reports_its_signal` (accessors; format 2's fields are public). *Corrected 2026-12-24 (#207):* v1's `the_block_encoding_and_hashes_are_frozen` went too, and this list missed it. It held raw F32 and F64 values, a signal kind and a gap reason as literal bytes. Format 2 keeps their encoding, and no other test held that of the raw F64 or the gap reason. `v2_block.rs` now has `raw_float_bytes_are_frozen`, and a test for each code of a block (value type, signal kind, anchor source, anchor flags, gap reason, entry kind) with the spec's numbers as literals.
> 3. *`compress.rs`* loses v1's `decompress`, which took several zstd frames and any window. The strict `decompress_one` takes its name and is public, so sl-hunt's decode tests now exercise the path that frames use.
> 4. *Commits.* The move is a commit of its own, renames only. So that it builds, `lib.rs` keeps `v2` as a list of re-exports for that one commit.
> 5. *Step 3's grep* also lists `sl-hunt`'s `OldProtocol` fault (`op.rs`, `driver.rs`: a device that speaks only protocol 1) and a comment in `sl-sim/tests/control.rs` that names `Batch`. Both are right as they stand. Of the signed strings it lists only `Challenge`'s, `serenlink-server-v1`: `Auth`'s ends in `v2`, and format 2's certificates are COSE objects with no such string.
> 6. *Documents.* `crates/sl-proto/vectors/README.md` and `.claude/rules/protocol.md` name no path that moved, so neither changes. The finding ADV-002 says that the `block.rs` it cites is v1's.
> 7. *Comments* that named a section of the old design now name the new one where that is certain: `control.rs` (its first line), `wire.rs` (`Challenge`), `device_cert.rs`.

---

### Task 13: Close the slice

**Files:**
- Create: `crates/sl-sim/tests/a_day.rs`
- Modify: `docs/architecture.md`, `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md` (status only)

- [ ] **Step 1: The slice's own test** — `crates/sl-sim/tests/a_day.rs`

```rust
//! What slice A promises (spec 8): a boat's day, with outages, power cuts and a week's backlog,
//! is stored whole on both servers, and they send the same bytes.
fn day<S: NewServer>() -> (Vec<Vec<u8>>, World<S>) {
    let mut w = World::<S>::new(1, 256 << 20);
    let mut sent = Vec::new();
    w.record_sent(&mut sent);
    w.boats[0].run(7 * 86_400);            // a week without a link
    w.boats[0].reboot();
    w.connect(0);
    w.settle();
    for hour in 0..24u64 {
        w.boats[0].run(3_000);
        match hour % 6 {
            1 => w.disconnect(0),
            2 => w.connect(0),
            3 => { w.boats[0].cut_power_after(37 * hour); w.boats[0].run(60); w.boats[0].reboot(); w.connect(0) }
            4 => w.backup(),
            _ => {}
        }
        w.pump_all();
    }
    w.boats[0].flush();
    w.settle();
    w.backup();
    (sent, w)
}

#[test]
fn a_day_is_stored_whole_and_both_servers_say_the_same() {
    let (from_ref, a) = day::<RefServer>();
    let (from_core, b) = day::<SimGateway>();
    assert!(from_ref == from_core, "first difference at message {:?}", from_ref.iter().zip(&from_core).position(|(x, y)| x != y));
    for w in [&a as &dyn Checked, &b] {
        w.assert_every_sealed_block_is_stored_or_declared();
        w.assert_every_stored_frame_opens();
        w.assert_outages(5);               // the week's reboot, and hours 3, 9, 15 and 21
        w.assert_nothing_left_on_the_boat();
    }
}
```

`World` gains `record_sent`; `Checked` is a small trait of this test over `World<S>`. If a week at the boat's usual rate takes over a minute in a test build, have the boat change fewer values a second, not run a shorter week.

Run: `nix develop -c cargo nextest run -p sl-sim --test a_day`; expected: PASS.

- [ ] **Step 2: The long hunt, by hand**

```bash
nix develop -c cargo build --release -p sl-hunt
for r in 0..2500 2500..5000 5000..7500 7500..10000; do target/release/sl-hunt run --profile everything --seeds $r --server gateway --stop-after 99 > /tmp/gw-$r & done; wait
for r in 0..2500 2500..5000 5000..7500 7500..10000; do target/release/sl-hunt run --profile everything --seeds $r --server ref --stop-after 99 > /tmp/ref-$r & done; wait
tail -qn 1 /tmp/gw-* /tmp/ref-*
```

Expected: 20,000 seeds run, none failed. Also five minutes of each fuzz target (`envelope` and `frame_payload` at the least); expected: no crash. Put the output in the PR.

- [ ] **Step 3: Mutants on what is new**

`cargo mutants` on `sl-core`'s `record.rs`, `log.rs`, `gaps.rs`, `framer.rs` and `sl-server-core`'s `check.rs`. Kill each survivor with a test, or record in the PR why it is equivalent.

- [ ] **Step 4: Documents, epic and commit** (owner gate)

The spec's status becomes "implemented"; `docs/architecture.md` describes what is there. Comment on the M2 epic that slice A is done and slice B's spec can start, with the points B inherits: the store contract, `release_quarantined`, and `check_frame` for the connection task.

```bash
git add -A && git commit -m "sim: a boat's day on both servers closes M2 slice A"
```

> **Amended 2026-12-23 (#172).** What was done differs from the steps above in these points.
>
> 1. *The spec's status stays "proposed".* Section 8 asks that 10,000 seeds of `everything` pass on both servers. 9,996 do. 3982, 4081, 5507 and 5651 fail on each, with `HiddenOutage:Heal`: they are STOR-008, which the owner has decided to fix in #196. The rest of section 8 is shown. For the same reason the commit does not say that it closes the slice, and the comment on the epic waits.
> 2. *Nine outages, not five.* In hours 3, 9, 15 and 21 the power cut falls inside `run(60)`, and `Boat::run` restarts the boat there; the plan's `reboot()` after it is a second restart. With the week's that makes 1 + 4 × 2. The day itself is the plan's.
> 3. *`World::record_sent()`* takes no argument, and `World::sent()` gives the messages: a borrowed list could not be read while the world is in use. A close is an empty message.
> 4. *The test asks for more.* `assert_nothing_was_lost`: the log has room for the week, so the day declares no loss. More than 200 messages are sent, so an empty day does not pass. The blocks stored are exactly the blocks sealed. Every outage covers the time in which no class recorded anything; samples of one class lost in a power cut before they were sealed do not show. The two days run in two threads, about 15 s in a test build.
> 5. *Fuzzing has no address sanitizer.* nixpkgs' rustc comes without its runtime, so the targets were built with `cargo fuzz build -s none`. Debug assertions and overflow checks were on; a bad read in zstd's C code would not be seen.
> 6. *Mutants.* 418 in `sl-core`: 328 caught, 24 timed out, 50 do not build, 16 missed. New tests kill 12 of the 16. The other four are equivalent, all in `log.rs`:
>    - `next_header`, `<` to `<=` at the end of the log: one more turn finds no header there and marks a skip of no bytes.
>    - `lineage`, `>` to `>=`: equality has returned on the line before.
>    - `cut_torn`, `>` to `>=`: it cuts the log at the end it has.
>    - `trim`, `<` to `<=`: a cursor at that offset has passed the trimmed records, so its floor is no lower than theirs.
>
>    20 in `sl-server-core`'s `check.rs`: 17 caught, 3 do not build.

> **Amended 2026-12-24 (#196).** STOR-008 is fixed, and point 1 above is settled.
>
> 1. *The rule.* When the log has used a sequence number and neither a record nor the metadata names a boot, the outage is declared from boot 0, 0 ms. Spec 4.2 has one new sentence that says so. A log that has used no number still declares nothing.
> 2. *Where.* `Recorder::measure_outage` asks `next_seq` of each class, after the numbers that owed gaps name are used up and before this boot appends anything. `a_declaration_with_no_room_is_owed_not_an_error` wrote to the log before it started its recorder, which no device does; it now starts the recorder first.
> 3. *The spec's status is "implemented".* `everything` 0..10000 passes on both servers, 3982, 4081, 5507 and 5651 included, and so does `storage` 1071. No oracle or seed was changed. With the fix taken out, all five fail again with `HiddenOutage`.
> 4. *`docs/architecture.md`* said that the private server's CI runs the hunt profiles. It does not yet, and the text now says so.

---

## Coverage of the spec

| Spec | Task |
|---|---|
| 1, goals; 8, done when | 13 |
| E1, E5 seals, order | 6, 9 |
| E2 frames built when sent | 7, 9 |
| E3 quarantine | 9, 11 |
| E4 `Hold` | 10 |
| E6 one generation | 12 |
| E7 | #138, #153, before Task 8 |
| 3, units | 1, 2, 3, 7 |
| 4.1 log | 5 |
| 4.2 recorder | 6 |
| 4.3 framer | 7 |
| 4.4 when a frame goes | 7 (`is_due`), 9 (`poll`) |
| 4.5 session, control, trust | 8, 9, 10 |
| 5.1 messages, checks, vectors | 4, 9 |
| 5.2 opening a session | 10 |
| 5.3 accepting a frame | 9 |
| 5.4 states | 10 |
| 6 server core | 1, 8, 9 |
| 7 sim, reference server, hunt | 2, 3, 8, 11 |
| 8 testing | every task; fuzz 4, contract 1 and 8, hunt 3 and 11 |
| 10 dropped behaviour | 8, 9, 10, 12 |
