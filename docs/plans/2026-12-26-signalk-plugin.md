# SignalK plugin (M2 slice C) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task is one issue on the SerenLink V3 Project, taken with the `next-task` skill.

**Goal:** A SignalK server with the plugin installed records the boat's data and uploads it over protocol 2. After a cut connection, a killed server and a full disk, everything the plugin made durable has arrived once, and every loss is declared.

**Architecture:** One WASM module holds `sl-core`'s `Device` and gives it files, a clock, a connection and values. SignalK calls it once a second and at each delta; nothing in it waits. All of it except SignalK's own functions and the exports also builds natively, where a fake host joins it to the reference server.

**Tech Stack:** Rust 2024 (1.88) for `wasm32-wasip1`; rustls 0.23 with `ring`, ML-KEM from `ml-kem` 0.3; tungstenite 0.30; `sl-core` and `sl-proto` of this repository; Node 22 and a pinned SignalK for the test in a real server.

**Spec:** `docs/specs/2026-12-25-signalk-plugin-design.md` ("the spec"; section numbers are its own).

## The code exists

The plugin was written and run while planning. It is on the branch `prototype-signalk-plugin`, commit `ac7adf6cf14bd6061f16b2fa2e35dcf22d446631`, in the folders where it will live. **Each task copies its files from that commit** (`git checkout ac7adf6 -- <path>`), reads them against the spec, and finishes what the task names. The branch is never merged, and is deleted once the last task has landed.

| What | How it was tried |
|---|---|
| `src/{delta,policy,signals,intake,settings}.rs` | 17 tests, three of them property tests |
| `src/files.rs` | `sl-core`'s storage contract with segments of 3 bytes, 64 bytes and 1 MiB; a log cut at every byte of its last record; a log with a hole |
| `src/{host,hybrid,net,shell,identity,sink}.rs` | 14 tests over an in-memory connection to an AWS-LC TLS server and the reference server |
| `tests/hunt.rs` | 420 seeds of faults without a finding. Three planted bugs were each found: values dropped while a session opens and boot ids used twice, by each of the 12 default seeds; the loss of the very first start (P5), by 4 of the seeds 100 to 139 |
| `src/exports.rs`, `package.sh` | the package is 1,695,650 bytes of WASM, limit 2,097,152; before `wasm-opt` it was 2,035,189 |
| `signalk/run.mjs` | passes on SignalK `57e9dc50` with Node 22, with 40 signals and with 900. With the log deleted after a kill it fails, as it must |
| on a Raspberry Pi | **not tried**. Task 7 |

A reviewer reads the whole diff of each task as new code. That it ran once is no reason to pass over it.

### What it costs

In a real SignalK on a desktop computer, with an SSD, two kills in each run:

| | 40 signals | 900 signals, 3 minutes of data waiting |
|---|---|---|
| `poll`, median / 99 % / most | 0.1 / 15 / 22 ms | 0.3 / 29 / 76 ms |
| `delta_handler`, median / 99 % / most | 0.2 / 10 / 23 ms | 3 / 18 / 77 ms |
| `plugin_start` | 11 to 37 ms | 21 to 62 ms |
| memory | 1.8 MiB | 5.3 MiB |
| from the server's `accept` to its `Welcome` | 3.0 s | 3.0 s |

The gateway allows 10 s for the last. A session takes five turns to open, one a second at rest and at each delta when they come. In the tests it is 4 s at rest, and 7.3 s with 900 ms of delay each way.

The time goes to disk syncs, one per class and seal, and to signing and compressing a frame. The spec's target is 50 ms on a Pi 4, and only a Pi can tell.

## Global Constraints

- **This repository is public, history included.** No hostnames, IPs, names, ops detail, production data or keys, and no recorded data of a boat, in code, comments, tests or commit messages. `scripts/check-public.sh origin/main` before every push.
- `sl-core` and `sl-proto` do not change for the plugin. If they must, that is a pull request of its own.
- Nothing in the plugin waits: no sleep, no blocking read, no loop on a socket. SignalK stands still for as long as a call lasts.
- `poll` stays under 50 ms on a Pi 4, disk sync included (spec 4).
- The plugin's WASM is at most 2 MiB after `wasm-opt`.
- `aws-lc-rs` traps in WASM: `ring` in the plugin, AWS-LC only in tests.
- The plugin asks for `rawSockets` and nothing else beyond the basics.
- The status never shows the seed, a position or a value.
- A build knows one set of keys. No key is in the repository; `dev_server init` makes the certificates, and the test trust store's keys are public by intent.
- No `cargo` on PATH: `nix develop -c <command>` from the worktree's root, and `nix develop .#plugin -c <command>` for WASM and Node. Before each push `scripts/local-ci.sh`.
- Commits: `<crate or area>: <what>`, one logical change each, **no Claude co-author or session trailers**, the noreply email.
- If the plan and the spec disagree, stop and ask the owner on the issue. If the work departs from the plan for another reason, amend the task here in the same pull request.

## Decisions the spec leaves open

| # | Decision | Why |
|---|---|---|
| P1 | Three more units than the spec's table: `intake` (rates, last values, sources, anchors), `settings`, and `sink` (`sl-core`'s `ArtifactSink`, for the trust store only) | `policy` stays a pure table, and `shell` only joins |
| P2 | `delta` moves the connection too while a session opens, at most every 50 ms | opening takes several turns of one second each, and the server allows 10 s for all of them |
| P3 | Files are read through `std::fs`, with the plugin's folder as a parameter | the same code runs on WASI and in the tests |
| P4 | After `null`, or when a path's type changes, the next value is recorded even if the engine last saw the same one | the engine compares within one signal, and here the signal in force changed |
| P5 | Every start records the plugin's version, as `serenlink.plugin.version` in P0, and seals it at once | the engine finds an outage by the newest record. If the very first start left none, what it lost would be declared nowhere |
| P6 | A restart after a panic counts as a power cut, and so does a change of the settings, though it loses nothing | the engine knows only that and an update. A gap may say more than was lost, never less |
| P7 | The server's certificate is checked against the computer's clock | the plugin has no other before the server speaks. A computer without a clock battery connects once SignalK's host has the time. The status shows the TLS error until then |
| P8 | `server` in the settings is `name` or `name:port`, 443 if none | the staging gateway has its own port |
| P9 | SignalK knows a WASM plugin by its package's name, not by what `plugin_id` returns. The development package is `signalk-serenlink-dev` | so its settings and its data are apart from the later release's |
| P10 | The status is set at the first `poll`, not at the start | SignalK writes "Started" over it after `plugin_start` returns |
| P11 | The tests' numbers come from the seed alone: the host gives the plugin its random numbers, and the test certificates are Ed25519, whose signatures all have one length | a seed that fails must fail again |
| P12 | SignalK's dependencies are fixed by date (`npm install --before 2026-12-25`), and no install script runs | SignalK keeps no lock file, and one of ours would be 390 KB to maintain |
| P13 | `navigation.courseOverGround…` and the distance, bearing, velocity and time to a point are sensors, not states | they never rest. The spec's "route and next point" is where the boat is going |
| P14 | WASM's stack stays at Rust's 1 MiB | it holds the ML-KEM handshake and zstd, and an overflow traps instead of writing over data |

## Files

| File | After this plan |
|---|---|
| `crates/sl-plugin/src/{delta,policy,signals}.rs` | JSON to values; class and rate of a path; local ids and sources |
| `crates/sl-plugin/src/{intake,settings}.rs` | which value is recorded when; the plugin's three settings and their JSON schema |
| `crates/sl-plugin/src/{files,identity,sink}.rs` | the engine's storage; seed, device id and boot id; the trust store |
| `crates/sl-plugin/src/{host,hybrid,net}.rs` | SignalK's functions behind a trait; X25519MLKEM768; TCP, TLS and WebSocket without waiting |
| `crates/sl-plugin/src/{shell,exports,lib}.rs` | the parts joined to the engine, and the restart after a panic; what SignalK calls |
| `crates/sl-plugin/build.rs` | the trust store and the development root, from files named at build time |
| `crates/sl-plugin/tests/world/mod.rs` | the fake host, a TLS server and the reference server in memory, with faults |
| `crates/sl-plugin/tests/{intake,files,net,shell,hunt}.rs` | one file per row of spec 10 |
| `crates/sl-plugin/examples/dev_server.rs` | the reference server on a real port |
| `crates/sl-plugin/{package.sh,package/}` | the npm package and its README |
| `crates/sl-plugin/signalk/{run.mjs,timing.cjs}` | the plugin in a real SignalK, and what its calls cost |
| `flake.nix`, `flake.lock` | the shell `plugin` |
| `.github/workflows/ci.yml` | the job `plugin` |

**Order:** 1 to 7, one after the other: each adds modules to `lib.rs`.

**Owner-gated:** 5 (`flake.nix`), 6 (`.github`). Task 6 is not for a task agent, nor is 7.

---

### Task 1: sl-plugin: which values are recorded

**Files:**
- Create: `crates/sl-plugin/Cargo.toml`, `crates/sl-plugin/src/{lib,delta,policy,signals,intake,settings}.rs`, `crates/sl-plugin/tests/intake.rs`
- Modify: `Cargo.toml` (the member), `Cargo.lock`

**Interfaces:**
- Consumes: `sl_proto::block::{Define, TimeAnchor, AnchorSource}`, `sl_proto::value::{Value, ValueType}`, `sl_proto::ids::Class`.
- Produces:
  - `intake::Out { fn sample(&mut self, class: Class, define: &Define, force: bool, now_ms: u64, value: Value); fn anchor(&mut self, anchor: TimeAnchor); }`, the trait through which values leave; `force` is P4. `shell` implements it on the engine, the tests on a list
  - `Intake::new(own: String, now_ms: u64)`, `Intake::delta(&mut self, text: &str, now_ms: u64, utc_ms: u64, out: &mut impl Out)`, `Intake::tick(&mut self, now_ms: u64, out: &mut impl Out)`, `Intake::counts(&self) -> Counts`, `Intake::take_newly_dropped(&mut self) -> Vec<String>`
  - `Settings { server: Option<(String, u16)>, device_id: Option<[u8; 16]>, log_bytes: u64 }`, `Settings::parse(&str) -> Result<Settings, String>`, `settings::SCHEMA`
  - `signals::MAX_SIGNALS: usize = 2_000`; local ids are 1 to 2,000, and `shell` uses 2,001 for its own (P5)

- [ ] **Step 1: The tests.** `git checkout ac7adf6 -- crates/sl-plugin/tests/intake.rs crates/sl-plugin/Cargo.toml`, and add the member to the root `Cargo.toml`. In the crate's `Cargo.toml` keep only `sl-proto`, `serde_json`, and `proptest` for the tests, and `crate-type = ["rlib"]`: later tasks add the rest with the code that uses it.
- [ ] **Step 2: See them fail.** `nix develop -c cargo nextest run -p sl-plugin --test intake`. Expected: does not compile, `unresolved import sl_plugin::intake`.
- [ ] **Step 3: The code.** `git checkout ac7adf6 -- crates/sl-plugin/src/{delta,policy,signals,intake,settings}.rs`, and a `lib.rs` with those five modules and the crate's `//!`.
- [ ] **Step 4: Run them.** Same command. Expected: 17 passed.
- [ ] **Step 5: Read `policy.rs` against spec 5.2, row by row.** Each pattern must be a path of the SignalK schema or of a common plugin, and none may name one boat's device number. `each_path_has_its_rule` has a line for each pattern: remove a pattern and see it fail, for three of your choice.
- [ ] **Step 6: Commit** (`sl-plugin: which values are recorded, and how often`), pull request.

> **Amended 2026-12-26 (#244).** Read against the spec, the prototype's code changed in these places. The tests are now 19.
>
> - **Rules (spec 5.2).** `…State` is a state as `…Mode` is a mode: the schema's `operatingState` is text, and was dropped as a path nobody named. Engine hours, `navigation.gnss.*`, `navigation.magneticVariation` and `navigation.trip.log` are in no row of their own, so they are "the rest" of their group: P1, 2 s. An estimated time of arrival is a sensor, as P13 has the time to a point. Two patterns that are in neither the schema nor a common plugin are gone. A raw diagnostic is known by a word of its name: `currentDraw` holds "raw", and was dropped without a count.
> - **Bursts.** 20 changes in 10 s pass, not 19. A null counts as a change: an alarm that came and went, always the same, had no limit.
> - **Nulls (spec 5.4).** "Once" is by what was recorded, not by what came. Else a value held back between two nulls let each null through, and a flapping source had no limit.
> - **Anchors (spec 6).** At most one in 10 minutes, whether valid or not. The prototype gave a valid one at once after one that was not.
> - **Units (spec 5.4).** From the metadata or empty, for a position too.
> - `force` is also set for every position: the engine records each one (engine spec 4.2), and takes both through one parameter.
> - `parse_device_id` is in `settings.rs`, its only user. Task 2 leaves it out of `identity.rs`.
> - `AnchorSource` is in `sl_proto::record`. `sl-proto` needs no feature here.

> **Amended 2026-12-26 (#257).** Three decisions of the owner of the same day, which spec 5.2, 5.4 and 6 now hold. The tests are now 23.
>
> - **Anchors.** One that is not valid does not hold back the next valid one. This replaces what #244 says of them above: ten minutes hold at most one valid anchor and one that is not, and none that is not valid comes within ten minutes after a valid one.
> - **Names.** `.name` is a state under `electrical`, `propulsion`, `sails`, `sensors` and `tanks` only. Under `environment` and `navigation` it is "the rest" of its group (P1, 2 s, its text recorded), but `nextPoint.name` and the like are the route's, a state. Under `steering` it is a state, as all of `steering` is. Under any other root its text is dropped and counted.
> - **Kinds.** `signals.rs` gives a number the kind of its path's last part. One exception: under `propulsion`, `pitch` is linear, because the schema's `propulsion.*.drive.propeller.pitch` is a length in metres.

---

### Task 2: sl-plugin: the files

**Files:**
- Create: `crates/sl-plugin/src/{files,identity,sink}.rs`, `crates/sl-plugin/tests/files.rs`
- Modify: `crates/sl-plugin/{Cargo.toml,src/lib.rs}`

**Interfaces:**
- Consumes: `sl_core::storage::{Storage, StorageError, META_SLOTS}`, the contract in `crates/sl-core/tests/storage_contract.rs` (`contract::check_all`, taken in by path), `sl_core`'s `ArtifactSink`.
- Produces:
  - `FileStore::open(dir: &Path, capacity: u64) -> io::Result<FileStore>`, `FileStore::open_with_segment(dir, capacity, segment_bytes)`, `impl Storage for FileStore`
  - `Home::new(dir: impl Into<PathBuf>)`, `Home::seed() -> Result<[u8; 32], IdentityError>`, `Home::device_id() -> Result<Option<[u8; 16]>, IdentityError>`, `Home::set_device_id([u8; 16]) -> Result<(), IdentityError>`, `Home::next_boot(newest: u32) -> Result<u32, IdentityError>`, `Home::log() -> PathBuf`; `identity::hex(&[u8]) -> String`
  - `sink::TrustSink`

- [ ] **Step 1: The tests.** `git checkout ac7adf6 -- crates/sl-plugin/tests/files.rs`; add `sl-core` with `zstd`, `getrandom`, and `tempfile` for the tests.
- [ ] **Step 2: See them fail.** `nix develop -c cargo nextest run -p sl-plugin --test files`. Expected: `unresolved import sl_plugin::files`.
- [ ] **Step 3: The code.** `git checkout ac7adf6 -- crates/sl-plugin/src/{files,identity,sink}.rs`, and the modules in `lib.rs`. The order of the writes is what makes it hold:
  - an append is synced before it returns; a segment file is made only once the one before it is whole on disk, and its folder is synced;
  - a trim writes the new start first, and then deletes; a truncate deletes the newest file first, syncs the folder after each, and shortens the last one at the end;
  - `seed`, `boot`, `device`, `start` and the metadata slots are written to `<name>.tmp`, synced, renamed, and the folder is synced.
- [ ] **Step 4: Run them.** Expected: 4 passed.
- [ ] **Step 5: Plant three bugs, one at a time, and see a test fail for each:** `truncate` leaves the segments after the cut; `open` does not read `start`; `open` accepts a hole between two segments. A missing `sync_all` is seen by no test on a running system: check each one by reading, against the list above, and say so in the pull request.
- [ ] **Step 6: Commit** (`sl-plugin: the engine's storage on files, and the device's identity`), pull request.

> **Amended 2026-12-26 (#245).** Read against the contract of `sl_core::storage`, the prototype's code changed in these places. The tests in `files.rs` are now 14, and `sink.rs` has one of its own.
>
> - **`open` syncs what it finds** before anything relies on it. A killed process can leave a record, a slot or a seed in a file that is not on the disk yet. The next one would use it, and a power cut could then take it back.
> - **`start` holds the offset twice**, the second time with each bit turned over. `open` deletes what is below it, so one bit that rotted could cost the whole log.
> - **More is damage, and refused:** a log whose first segment is not at 0 and that has no `start`, and a segment's name written another way. Damage is known before anything is deleted.
> - **A step that fails** (a full or dying disk) leaves the lane saying what it holds. In the prototype a truncate that failed halfway kept its old end, and the next append could leave a hole. A lane is no longer given up for good: before the next append, the last segment is cut to what was written.
> - **A trim deletes later** what it could not delete at once.
> - **No new seed** if there is a log, a `boot` or a `device`, or if one of them cannot be looked for. The prototype asked only for the log, and took an error for a no. A seed of zeros is damage.
> - **A `device` that is not 16 bytes is an error** (`IdentityError::DeviceDamaged`), not a device without an id: the log could go up under a second one (spec 8).
> - **`next_boot` fails after the last id** (`IdentityError::NoBootLeft`). The prototype gave the last one out again and again.
> - A disk that is full is `StorageError::Io`. `Full` is only the log's own limit: the engine makes room after it, and would delete all it holds while another program fills the disk.
> - `parse_device_id` is not in `identity.rs` (see Task 1). `getrandom` is 0.4, which `Cargo.lock` has already.

> **Amended 2026-12-30 (#263).** On a disk with no room at all, a trim could not write the new `start`, so it freed nothing. `src/spare.rs` now holds back 12 files of 4 KiB in `log/spare`: on a full disk the new file is written over one of them and renamed. `start`, the metadata slots, the device id and the boot id are replaced in this way. The tests are in `tests/full_disk.rs`; the two that need a real full disk are run by hand, with the command at the top of the file.

---

### Task 3: sl-plugin: the connection and the shell

**Files:**
- Create: `crates/sl-plugin/src/{host,hybrid,net,shell}.rs`, `crates/sl-plugin/tests/{world/mod,net,shell}.rs`
- Modify: `crates/sl-plugin/{Cargo.toml,src/lib.rs}`

**Interfaces:**
- Consumes: Tasks 1 and 2; `sl_core::device::{Device, DeviceConfig}`; `sl_sim::refserver::RefServer`; `sl_server_core::test_identity`.
- Produces:
  - `host::Host`, with `random`, `debug`, `status`, `error`, `self_path`, `connect`, `connected`, `send`, `receive`, `close`
  - `Shell::open(host, build: Build, home: Home, settings: &Settings, now_ms) -> Result<Shell, String>`, `Shell::{delta, poll, stop, engine, status_text}`
  - `Slot::start(&self, host, build, home, settings, now_ms) -> Result<(), String>`, `Slot::enter(&self, host, now_ms, call: impl FnOnce(&mut Shell, &mut H)) -> bool`, `Slot::stop(&self, host, now_ms)`: the shell between calls. A call takes it out and puts it back; a call that finds none opens a new boot from disk, at most three times an hour
  - `Build { trust_store: &'static [u8], dev_root: &'static [u8] }`
  - in `tests/world`: `World` with `advance`, `cut`, `backup`, `ping`, and the fields `delay_ms`, `split`, `down`, `silent`, `classic`, `panic_in`

- [ ] **Step 1: The tests.** `git checkout ac7adf6 -- crates/sl-plugin/tests/{world,net.rs,shell.rs} crates/sl-plugin/Cargo.toml`. Leave `crate-type` at `["rlib"]` until Task 5.
- [ ] **Step 2: See them fail.** `nix develop -c cargo nextest run -p sl-plugin --test net --test shell`. Expected: `unresolved import sl_plugin::shell`.
- [ ] **Step 3: The code.** `git checkout ac7adf6 -- crates/sl-plugin/src/{host,hybrid,net,shell}.rs`, and the modules in `lib.rs`.
- [ ] **Step 4: Run them.** Expected: 6 passed in `net`, 8 in `shell`.
- [ ] **Step 5: Read `hybrid.rs` against draft-ietf-tls-ecdhe-mlkem.** The client's share is the ML-KEM key (1,184 bytes) and then the X25519 one; the server's is the ciphertext (1,088) and then its X25519 share; the secret is ML-KEM's and then X25519's. A share of another length is refused. The tests' server is AWS-LC, so a mistake that both sides make alike cannot hide. `it_takes_the_hybrid_key_exchange_and_x25519_where_there_is_none` holds both ways.
- [ ] **Step 6: Plant two bugs, and see a test fail for each:** `MAX_RESTARTS` is 99; `retry_ms` does not grow in `net.rs`.
- [ ] **Step 7: Commit** (`sl-plugin: the connection, and the engine in it`), pull request.

> **Amended 2026-12-26 (#246).** Read against the spec and against what a server or a network can do to it, the prototype's code changed in these places. The tests are now 11 in `net.rs`, 17 in `shell.rs`, and `hybrid.rs` has one of its own.
>
> The connection:
>
> - **The wait starts short again only after a session of 60 s** (`Net::let_in`, which replaces `settled`). In the prototype a server that let the device in and then closed was asked about every 7 s for good.
> - **An attempt has 60 s until the session is open**, not only until TCP is. A server that answers pings and never the Hello held the prototype for good.
> - **No TLS resumption.** A resumed session shows no certificate, so one that has expired since would pass.
> - **Why a connection ended is cut to 200 characters on one line** (`net::clip`). The names in a wrong certificate made a status of 4,554 bytes.
> - **A missing random number is an error of the handshake**, not a panic: `hybrid.rs` makes its ML-KEM key from a seed. `ml-kem` needs no `getrandom` feature.
> - Step 5 was done against draft-ietf-tls-ecdhe-mlkem-05, sections 4.1 to 4.3: sizes, order and the refusals agree.
>
> The shell:
>
> - **A restart that fails, or panics, is tried again after 60 s**, and counts as one of the three an hour. In the prototype it was the end of the plugin, without a word. The last error now says why it gave up.
> - **A restart closes the socket of the call that did not end**, and `Slot::start` stops what runs. Only a socket that was opened in that very call is left to the server's time limit.
> - **A server that is no name is refused before anything is written.**
> - **Nothing is uploaded before the device id is on disk** (spec 8). Writing it is tried at each poll.
> - **A log that cannot be read is a storage fault in the status**, not "the server's answer was refused".
> - **An MMSI that is a number** is the own vessel's too.
>
> The status names up to three paths with more than one source (`Intake::contested_paths`, new), tells a full log from a disk that refuses, and does not count as waiting what the log has evicted.
>
> `World` has more: `mute` (answers pings only), `shown` (which certificate), `handshakes`, `pongs` and `say`. Its server ends a connection without a session after 10 s, as the gateway does.

---

### Task 4: sl-plugin: seeded faults

**Files:**
- Create: `crates/sl-plugin/tests/hunt.rs`
- Modify: `crates/sl-hunt/HUNTING.md` (a section on the plugin's hunt)

**Interfaces:**
- Consumes: `World`, `Slot`; `sl_hunt::oracle::{Oracle, Snapshot, DeviceView, Restart}`.
- Produces: `SEEDS=from..to`, default `0..12`, and `TRACE=1`, which prints each panic's place.

- [ ] **Step 1: The hunt.** `git checkout ac7adf6 -- crates/sl-plugin/tests/hunt.rs`. Each seed runs 300 steps of cut, delayed, split and silent connections, panics inside a call of the host, kills, clean restarts and jumps of the clock, on every fourth seed with a log of 24,000 bytes. `sl-hunt`'s oracle judges each step. At the end each value given is on the server at its time, or a gap covers it.
- [ ] **Step 2: Run it.** `nix develop -c cargo nextest run -p sl-plugin --test hunt`. Expected: 1 passed, in about a minute. Then `SEEDS=5000..5200`, by hand.
- [ ] **Step 3: See that a seed repeats.** Run `SEEDS=4..5` three times with `--no-capture`. Expected: three times the same line.
- [ ] **Step 4: Plant the three bugs of the table above, and see each found:** drop deltas while `net.is_opening()`; let `Home::next_boot` return the last id (`last.max(newest).max(1)`); take `record_start` out of `Shell::open` (`SEEDS=100..140`). Look at `git diff` before each run: a plant that did not apply passes too.
- [ ] **Step 5: `HUNTING.md`:** how to run it, how to replay a seed, and that a finding here may be the plugin's, the engine's or the reference server's.
- [ ] **Step 6: Commit** (`sl-plugin: seeded faults, judged by the hunt's oracle`), pull request.

> **Amended 2026-12-27 (#247).** The prototype's hunt ran on the merged shell without a finding, but it could not see some faults, and it hid the slot's own restart. It was written again on the same frame.
>
> What it does that the prototype did not:
>
> - **The slot restarts by itself.** The prototype called `start` as soon as `enter` returned false. Now `start` is called only after a kill, a clean stop, a start that failed, or the plugin's own word that it has stopped. A slot that neither runs, nor waits for at most a minute, nor says that it has stopped is a failure.
> - **More faults:** a server that answers pings only, files that cannot be written, a computer whose clock starts at 0 again. The server's pings come every 30 s, as the gateway's do.
> - **A stricter account.** A value must be on the server under its own path. A declared number excuses one value, not any number of them, and only one where the value's block would have been. The prototype added up the numbers of all gaps, also of those declared more than once.
> - **All must be well in the end:** each value of a minute late in the heal is on the server, the status is "Up to date", and there is one connection.
> - **Floors:** the default seeds must reach each kind of fault and of loss.
> - Each seed is 500 steps of faults, not 300, and the small log has 8,000 bytes, not 24,000: the server is away for too short a time to fill more.
>
> **One fault found, in the plugin** (seed 125): if a restart failed and the call that told the host so did not end either, the plugin never started again and did not say so. `Slot::restart` now puts back what a restart needs before that call. `a_panic_while_it_says_that_a_restart_failed_is_not_its_end` in `shell.rs`, which now has 18 tests.
>
> **Planted bugs**, each found: the three of Step 4, by 12, 12 of the 12 default seeds and 4 of the 40 seeds 100 to 139; and nothing is uploaded (12 of 12), one value in fifty is dropped (11), a failed restart is the end (5), a restart leaves the old socket open (2).
>
> `World::error` keeps the text also if the call then panics.

---

### Task 5: sl-plugin: the package, in a real SignalK

**Files:**
- Create: `crates/sl-plugin/{build.rs,package.sh}`, `crates/sl-plugin/src/exports.rs`, `crates/sl-plugin/package/{package.json,README.md}`, `crates/sl-plugin/examples/dev_server.rs`, `crates/sl-plugin/signalk/{run.mjs,timing.cjs}`
- Modify: `crates/sl-plugin/{Cargo.toml,src/lib.rs}`, `Cargo.toml` (`[profile.plugin]`), `flake.nix`, `flake.lock`, `AGENTS.md` (the map's row and the command)

**Interfaces:**
- Consumes: Tasks 1 to 3.
- Produces: `package.sh TRUST_STORE DEV_ROOT OUT_DIR`; `dev_server init DIR` and `dev_server serve DIR PORT`; `run.mjs SIGNALK_DIR PACKAGE_DIR DEV_SERVER KEYS_DIR WORK_DIR`, which exits with 1 on a failure.

- [ ] **Step 1: Copy.** `git checkout ac7adf6 -- flake.nix flake.lock crates/sl-plugin/{build.rs,package.sh,package,signalk,examples,Cargo.toml} crates/sl-plugin/src/{exports,lib}.rs`, and `[profile.plugin]` into the root `Cargo.toml`. If `flake.lock` has moved on `main`, take `main`'s and run `nix flake lock`.
- [ ] **Step 2: Keys and package.**

```bash
nix develop -c cargo run -p sl-plugin --example dev_server -- init "$T/keys"
nix develop .#plugin -c crates/sl-plugin/package.sh "$T/keys/trust-store" "$T/keys/root.der" "$T/out"
```

  Expected: `plugin.wasm: … bytes of 2097152`, about 1.7 million, and `signalk-serenlink-dev-0.1.0.tgz`.
- [ ] **Step 3: SignalK, at the pinned commit, in a folder of its own.**

```bash
git clone https://github.com/SignalK/signalk-server "$T/signalk"
git -C "$T/signalk" checkout 57e9dc5058a57449a9b904630bc45685e93e866c
cd "$T/signalk" && npm install --before=2026-12-25 --ignore-scripts --no-audit --no-fund &&
  npm run build:workspaces && npm run build      # in the plugin shell
```

- [ ] **Step 4: Run it.**

```bash
nix develop -c cargo build -p sl-plugin --example dev_server
nix develop .#plugin -c node crates/sl-plugin/signalk/run.mjs "$T/signalk" "$T/out/package" \
  target/debug/examples/dev_server "$T/keys" "$T/work"
```

  Expected, after about 80 s: `given …, on the server …, lost before a kill …`, three gaps, a table of times, `passed`. Then once with `SIGNALS=900 WAIT=180`.
- [ ] **Step 5: See it fail.** In a copy of `run.mjs`, delete `plugin-config-data/<package>/vfs/data/serenlink/log` right after the first kill, and run that. Expected: it exits with 1, since values are missing that no gap covers. Do not commit the copy.
- [ ] **Step 6: Without a trust store** (`SL_PLUGIN_TRUST_STORE` unset, `cargo build` as in `package.sh`): SignalK shows "this build has no trust store", and the server runs on.
- [ ] **Step 7: Commit** (`sl-plugin: the npm package, tried in a real SignalK`), pull request with the table of times.

> **Amended 2026-12-27 (#248).** Tried in SignalK at the pinned commit, all steps with the expected result except the time of Step 4. What differs from the prototype:
>
> - **A run takes about 135 s, not 80.** The last values wait in a frame that is not full, and the engine sends such a frame after 60 s (`FRAME_AFTER_MS`). With `SIGNALS=900 WAIT=180` it is about 5 minutes.
> - **The module is checked before it is packed.** `signalk/check.mjs` is new: `package.sh` runs the module with it, outside SignalK, and refuses one that does not start, that has no trust store, or whose status says "development build" when it should not, or does not when it should.
> - `package.sh` sets both variables always. In the prototype a `SL_PLUGIN_DEV_ROOT` of the caller got into a package without that name. `build.rs` refuses an empty file.
> - **`exports.rs`:** an export whose answer does not fit SignalK's buffer asks for a larger one; the prototype cut the text. The buffers for SignalK are freed with the layout they were made with.
> - **`run.mjs` is stricter.** A value counts under its own path and once. A lost one must lie before a kill and also in the time of a declared outage; the prototype only did the first. The plugin must have started exactly as often as it was made to, so that a restart after a trap shows, and its status must never be an error. It prints the load and the time to the Welcome.
> - **`timing.cjs`** replaces its file whole, since SignalK is killed at any time, and times `plugin_stop` too.
> - **`dev_server.rs`** ends a connection without a session after 10 s and pings every 30 s, as the gateway does.
> - The README says that the plugin cannot close its files to other users (spec 8), and what to do when it stopped.
> - The manifests keep `main`'s versions; the prototype's were older.
>
> `plugin.wasm` has 1,705,383 bytes of 2,097,152.
>
> **Step 5** fails as it should: `lost with no kill to explain it: 160; lost and in no gap: 280`.

---

### Task 6: CI: the plugin's job

> **Amended 2026-12-28 (#249).** As built, the job differs from the text below:
>
> - `actions/upload-artifact@v7` and `actions/cache@v6`, the current major versions.
> - `defaults: { run: { shell: bash } }`, for `pipefail`.
> - A step of its own fails if `aws-lc-rs` is among the plugin's normal dependencies: it traps in WASM. `dev_server` and the tests may have it.
> - After a failure the last lines of SignalK's and the server's logs are shown.
> - The plugin's hunt is not in this job: it is one of the workspace's tests, which the `rust` job runs.

For the main session: `.github` is the owner's to approve.

**Files:**
- Modify: `.github/workflows/ci.yml`

- [ ] **Step 1: The job.** It always runs, as `scripts/local-ci.sh` does not cover it. SignalK's build is cached by its commit and the date.

```yaml
  # The SignalK plugin: its WASM build and size, then a real SignalK server with it installed.
  plugin:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    env:
      SIGNALK: 57e9dc5058a57449a9b904630bc45685e93e866c
      SIGNALK_DEPS: "2026-12-25"
    steps:
      - uses: actions/checkout@v7
      - uses: cachix/install-nix-action@v32
      - uses: Swatinem/rust-cache@v2
        with:
          key: plugin-${{ hashFiles('Cargo.toml') }}
          cmd-format: nix develop .#plugin --ignore-environment --keep HOME -c {0}
      - name: Test keys, and the package made with them
        run: |
          nix develop -c cargo build -p sl-plugin --example dev_server
          target/debug/examples/dev_server init "$RUNNER_TEMP/keys"
          nix develop .#plugin -c crates/sl-plugin/package.sh \
            "$RUNNER_TEMP/keys/trust-store" "$RUNNER_TEMP/keys/root.der" "$RUNNER_TEMP/out"
      - uses: actions/upload-artifact@v4
        with:
          name: signalk-serenlink-dev
          path: ${{ runner.temp }}/out/*.tgz
      - id: signalk
        uses: actions/cache@v4
        with:
          path: ${{ runner.temp }}/signalk
          key: signalk-${{ env.SIGNALK }}-${{ env.SIGNALK_DEPS }}
      - name: Build the pinned SignalK
        if: steps.signalk.outputs.cache-hit != 'true'
        run: |
          git init -q "$RUNNER_TEMP/signalk"
          git -C "$RUNNER_TEMP/signalk" fetch -q --depth 1 \
            https://github.com/SignalK/signalk-server "$SIGNALK"
          git -C "$RUNNER_TEMP/signalk" checkout -q FETCH_HEAD
          nix develop .#plugin -c bash -c 'cd "$RUNNER_TEMP/signalk" &&
            npm install --before="$SIGNALK_DEPS" --ignore-scripts --no-audit --no-fund &&
            npm run build:workspaces && npm run build'
      - name: The plugin in SignalK, killed twice
        run: |
          nix develop .#plugin -c node crates/sl-plugin/signalk/run.mjs "$RUNNER_TEMP/signalk" \
            "$RUNNER_TEMP/out/package" target/debug/examples/dev_server \
            "$RUNNER_TEMP/keys" "$RUNNER_TEMP/work" | tee -a "$GITHUB_STEP_SUMMARY"
```

  `actions/*` at the major versions the file's other jobs use on that day. `run` steps need `set -o pipefail`, which GitHub sets when the job says `defaults: { run: { shell: bash } }`: add that, or the last step passes whatever `node` says.
- [ ] **Step 2: See it fail and pass.** Push once with `limit=1000000` in `package.sh`: red. Then without: green, with the table of times in the summary and the package among the artifacts.
- [ ] **Step 3: Ask the owner** whether `plugin` becomes a required check. Commit (`ci: the SignalK plugin, built and run`), pull request.

---

### Task 7: the plugin against staging

For the main session with the owner. It needs the staging gateway, which the private repository's plan sets up, and is half of M2's exit criterion.

- [ ] **Step 1: A package for staging**, made with staging's trust store. Its certificate is public, so `DEV_ROOT` is only needed if staging's is not.
- [ ] **Step 2: A development SignalK**, on a Raspberry Pi 4 if there is one, with the pinned commit or the first release that has both fixes (spec 3), and made-up data from `run.mjs`'s player. No boat's data.
- [ ] **Step 3: Register it, and let it run for a day.** Pull the network for an hour, kill SignalK twice, and pull the plug once.
- [ ] **Step 4: Compare.** Every value played is in the database, or a gap says why not.
- [ ] **Step 5: `timing.cjs` on the Pi.** Write the times into spec 4. If `poll` takes more than 50 ms at the 99th percentile, one frame per poll instead of four comes first, and sealing less often second.
- [ ] **Step 6: Delete `prototype-signalk-plugin`** (the owner's click), and record the result on the milestone.
