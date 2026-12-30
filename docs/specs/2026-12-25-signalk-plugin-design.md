# SignalK plugin: design (M2, slice C)

Status: **accepted** by the owner on 2026-12-26. Owner-gated. Follows
`docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`, which left the recording policy and
the plugin's shell to this slice.

The device engine (`sl-core`) records, stores, signs and uploads, and does no I/O of its own. This
slice puts it inside a SignalK server: a WASM plugin that feeds it the boat's data, gives it files
and a TLS connection, and calls it once a second.

## 1. Goals and scope

**In scope**

- `crates/sl-plugin`: a SignalK plugin in Rust for `wasm32-wasip1`.
- The recording policy: which paths, how often, in which class.
- Files, keys, time, TLS 1.3 and WebSocket inside the plugin.
- Tests on a real SignalK server, and a package that can be installed by hand.

**Out of scope**

- The App Store release (M6), which waits for a SignalK release with the fixes of section 3.
- Pairing from the website. In M2 an operator registers the device (section 9).
- Moving a boat from the older agent to the plugin (M3).
- Reading the NMEA 2000 bus directly: that is the appliance.

**Exit criterion.** The plugin on a development SignalK server uploads recorded or simulated boat
data to a server that speaks protocol 2. After the connection is cut, SignalK is killed and the
disk fills, every record the plugin made durable has arrived once, and every loss is declared.

## 2. Choices for the owner

The owner accepted all five as recommended: C1 and C2 on 2026-12-25, C3 to C5 on 2026-12-26.

| # | Choice | Recommendation |
| --- | --- | --- |
| C1 | Paths that no rule names | Record numbers and booleans, on change and at most every 10 s. Drop text and structures, and show how many (section 5.3) |
| C2 | Two instruments without a NAME on one path | Follow one until it has been silent for 60 s, then take the other (section 5.5) |
| C3 | Alarms (`notifications.*`) | Record every change, without a rate limit (section 5.2) |
| C4 | Which SignalK M2 is tested on | A pinned commit of SignalK's main branch, until a release has both fixes (section 3) |
| C5 | Post-quantum key exchange in the plugin's TLS | Yes, X25519MLKEM768, as the spike showed (section 7) |

## 3. What SignalK gives, and what it does not

Checked in SignalK's source on 2026-12-25 (main at `57e9dc50`; latest release 2.38.2).

- **Two fixes are not in a release yet.** Without #3421 a reactor module's `_initialize` is not run
  as it must be, and without #3171 the plugin's files at boot are not the real ones. Both are on
  main only. M2 runs on a pinned commit of main (C4).
- `poll` is called every second, on SignalK's main thread. Whatever the plugin does there, a disk
  sync included, stops the whole server for as long.
- `delta_handler` gets every delta, of every vessel, as JSON. When the user has set source
  priorities, it gets what is left after them.
- **A panic is not noticed.** SignalK writes it to its debug log and goes on calling the plugin,
  whose memory may be half changed. Its crash handler is called by nothing.
- On SIGTERM and SIGINT `plugin_stop` runs to its end before the process exits.
- **Sockets hide errors.** A send reports success at once. A receive returns 0 both for "nothing
  yet" and for a socket that is gone. A chunk larger than the buffer is cut, and beyond 1,000
  waiting chunks the oldest is thrown away.
- There is no call for the list of sources. An NMEA 2000 NAME is known only when the delta carries
  it, which needs `useCanName` on the connection.

## 4. Structure

| Unit | What it does | Depends on |
| --- | --- | --- |
| `host` | SignalK's imported functions behind a trait, with a fake for tests | |
| `delta` | JSON to updates of the own vessel: path, source, value, time | |
| `policy` | class and rate for a path; what is dropped | |
| `signals` | local ids and definitions; the source in force on a path | `sl-proto` |
| `intake` | which value is recorded when: rates, last values, time anchors | `delta`, `policy`, `signals` |
| `settings` | the three fields of section 9 | |
| `files` | the engine's `Storage` on WASI files | `sl-core` |
| `identity` | device seed, device id, boot id | |
| `sink` | the trust store the server sends | `sl-core` |
| `net` | TCP, TLS and WebSocket as one state machine without waiting | `host`, rustls |
| `shell` | the plugin's exports; joins the others and the engine | all |

Everything but `host` and the exports builds and is tested natively too. `sl-core` and `sl-proto`
do not change for the plugin. If they must, that is a change of its own, reviewed as such.

**One poll**, in this order: take what the socket has, give it to the engine; tick the recorder, so
that a block open for 5 s is sealed; ask the engine what to send; hand it to the socket; set the
status. Each step has a limit on bytes, so a poll during a long backlog stays short. The target is
under 50 ms on a Pi 4, disk sync included. More than 100 ms on a Pi 3, an SD card or a Cerbo is
the trigger to seal less often, and is measured once the boards are here.

## 5. What is recorded

### 5.1 In general

- Only the own vessel. AIS targets and other contexts are dropped.
- A sample's time is the plugin's monotonic clock when the delta arrives. The delta's own time is
  used for one thing: in the first 10 s after a start, values older than 60 s are dropped, since
  SignalK then repeats what it last knew.
- The engine decides what is a change and when a heartbeat is due (60 s). The policy only limits
  the rate.
- **The last value is kept.** When the rate limit holds a value back, it stays pending and is
  recorded when the window ends, unless a newer one replaced it. The older agent dropped it, so a
  value that changed twice quickly and then rested was wrong until it changed again.

### 5.2 Rules

The first row that matches decides.

| Paths | Class | At most every |
| --- | --- | --- |
| `notifications.*` | P0 | no limit; every change (C3) |
| `navigation.position` | P0 | 1 s |
| `navigation.datetime` | not recorded; a time anchor (section 6) | |
| totals and counters another path repeats, satellite lists, raw diagnostics | dropped | |
| modes, names, states, gear, charge, yields, which route and point is next, steering | P0 | 5 s |
| current, power, voltage, temperature; the rest of `environment`, `navigation`, `propulsion`, `tanks` | P1 | 2 s |
| any other path | P1 | 10 s; numbers and booleans only (C1) |

The table in the code lists the exact patterns, each with a test. No pattern names one boat's
device numbers. A burst of alarms cannot fill the log: beyond 20 changes in 10 s on one path, that
path falls back to one value a second, the last one kept.

"Names" are those of equipment: a path that ends in `.name` under `electrical`, `propulsion`,
`sails`, `sensors` or `tanks`. Under a root that no row names, such a path is one nobody named
(section 5.3), and its text is dropped, because it can be a person's name (the owner, 2026-12-26).

A position with a latitude or longitude of exactly 0 is dropped, because receivers without a fix
send it. Only `navigation.position` is sent as a position. Other paths that hold coordinates are
recorded as structures.

### 5.3 Paths nobody named

The older agent dropped them, so an instrument it had not heard of was never recorded and nobody
knew. Recording everything has two costs: storage, and private text such as crew names, which
SignalK also keeps under paths. So numbers and booleans are recorded slowly, and text and
structures are counted and dropped. The status names how many paths were dropped, and the debug log
says which.

At most 2,000 signals are recorded in one boot. Further ones are dropped and counted.

The plugin adds one signal of its own: each start records the plugin's version, as
`serenlink.plugin.version` in P0, and makes it durable at once. The engine declares an outage from
the newest record it finds. Without this one, what the very first start lost before its first
seal would be declared nowhere.

### 5.4 Values

| SignalK | Recorded as |
| --- | --- |
| number | `F64`; not finite: dropped and counted |
| boolean | `Bool` |
| `navigation.position` | `Position`; out of range: dropped and counted |
| text, structure, list | `Blob`, its JSON text; 4,096 bytes or more: dropped and counted |
| `null` | `Blob` with the text `null`, once, whatever the rate limit |

The unit comes from SignalK's metadata when a delta carries it, and is empty otherwise.

A number's path also decides its signal kind, because the average of 359 and 1 degrees is 0, not
180 (the owner, 2026-12-26):

| Kind | Paths, by their last part |
| --- | --- |
| wrapping angle: a direction | headings, course over ground, bearings, the wind's direction, the current's set, the headings of the other tack |
| signed angle: to either side of a zero | wind angles, rudder angles, roll, pitch, leeway, thrust angle, magnetic variation and deviation |
| linear | every other number |

One path differs from its last part: a propeller's `pitch`, under `propulsion`, is a length in metres,
so it is linear.

The table in the code lists the exact names, each with a test. A structure has no kind of its own,
so an attitude that SignalK sends as one value is recorded as its JSON text, marked linear.

### 5.5 Signals and sources

- A signal is a path, a source and a value type. It gets the next local id when first seen. A local
  id never passes to another signal within a boot.
- The source is the NMEA 2000 NAME when the delta carries it, else 0, "unknown".
- Two instruments without a NAME on one path would both be source 0, and their values would mix
  into one line that jumps. So the plugin follows one of them. When it has been silent for 60 s,
  the next one heard takes over (C2). The status says which paths have more than one. The fix for
  the owner is SignalK's own source priorities, or `useCanName`.

## 6. Time

WASM has no access to the system's NTP state, so the plugin never claims NTP. It gives the engine:

- **GNSS anchors** from `navigation.datetime`, at most every 10 minutes. An anchor is valid only if
  a position arrived in the 10 s before it, and is otherwise given as not valid. One that is not
  valid does not hold back the next valid one, which is given at once if the last valid one is 10
  minutes old or there was none (the owner, 2026-12-26);
- **server anchors**, which the engine makes itself.

`navigation.datetime` can also be the computer's own clock, sent back by another plugin. So values
are taken only from sources that also send `navigation.position`.

A jump of more than 5 s between two polls, as after a suspend, is given to the engine as it is: it
seals what was open as of the earlier time.

## 7. Connection

- TLS 1.3 only, with rustls and the `ring` provider. `aws-lc-rs` traps in WASM. Key exchange is
  X25519MLKEM768 (C5), with ML-KEM from RustCrypto, or X25519 where the server does not offer it.
- The server's certificate is checked against the web's roots, compiled in. The engine then checks
  the server's own identity, bound to this TLS connection by the exporter.
- **Two builds.** The trust store a device starts from is compiled in, so a build knows either
  production's keys or test keys, never both. A development build takes a test trust store and one
  extra root certificate from files named at build time. Its package has another name, and its
  status says "development". M2 makes only this one: production's keys are made in M3.
- WebSocket over it, binary messages only, with the limits of the protocol 2 spec.
- Line buffering of the host's socket is switched off. The receive buffer is 256 KiB, so that no
  chunk is cut. Sent bytes are counted against the engine's credit, never against the host's
  answer, since that says nothing.
- A connection counts as dead when the host says so, or when nothing has come for 90 s although an
  answer or a pong was due. Then: disconnect, and a new attempt after 1 s, doubling to 5 minutes,
  with a random share so that a fleet does not return at once.
- Closing: whatever is unsent stays in the log. Nothing depends on a clean close.

## 8. Files, faults and restarts

- The engine's files are in one directory under the plugin's own `data`. That directory belongs to
  one seed. A device id that changes later than the first registration is refused with an error, as
  the log would otherwise reach the server under two devices. The directory is synced after a file
  is created or renamed.
- **Seed.** 32 bytes from `getrandom`, written once, synced, and read back before first use. WASI
  cannot set file modes, so other users of the computer may read it. The README says so. A missing
  seed beside an existing log is an error to show, never a reason to make a new one: the log's
  frames are signed with the old key.
- **Boot id.** One above the highest the log knows, written before the engine opens.
- **Panic.** Each export sets a flag when it starts and clears it when it ends. An export that finds
  the flag set drops the engine unused, and opens it again from disk with a new boot id. After three
  such restarts within an hour the plugin stops and shows an error. What was in memory is lost, at
  most 5 s, and the new boot declares it. SignalK keeps the plugin's instance, so a call that did
  not end leaves its stack and its memory behind, and turning the plugin off and on does not give
  them back. After 10 such calls in all, the next one stops the plugin until SignalK is restarted,
  and its error says so.
- **Disk full or failing.** The engine declares what it could not store. The status shows it. While
  the disk refuses, about half an hour of each class waits in memory, less if a class is very busy.
  After that the oldest is dropped and declared. Once the disk works again, what waited is written
  over some minutes, a few blocks a poll. The plugin holds back 48 KiB beside the log for the small
  files that a start or a trim has to replace, so on a disk with no room at all it still starts, and
  a trim still frees what the server has backed up. The very first start does need room. The log has
  a size limit, 1 GiB by default, and evicts the oldest data of the lowest class first.
- **Stop.** `plugin_stop` flushes the recorder and closes the files. It does not wait for an upload.

## 9. Setup and status

The configuration has three fields: the server's hostname (with `:port` if it is not 443), the
device id, and the log's size limit. SignalK leaves a new plugin switched off until the user
switches it on. On its first start the plugin makes its seed and shows the public key in the status
line. The operator registers it and gives back the device id. Recording starts at once, before that:
nothing is lost while the device waits to be registered. The log is kept when the device id arrives,
since its blocks do not name a device: only `Hello` and the frames made for sending do.

The hardware id is `signalk-wasm`. The control lane is on, for the trust store. A plugin is offered
no firmware. If the server speaks only newer protocols, the status asks the owner to update the
plugin, and recording goes on.

The status line has one state (waiting for registration, connecting, uploading, up to date, update
needed, error), the age of the oldest unsent record, and the counts of section 5 when they are not
zero. It never shows the seed, a position or a value.

The plugin asks for one capability beyond the basic ones: `rawSockets`.

## 10. Tests

| What | How |
| --- | --- |
| Policy, values, sources | tables and property tests, native |
| `files` keeps the storage contract | `sl-core`'s tests on real files, with writes cut short |
| `net` | against a rustls server that splits, delays and drops bytes at random |
| The whole shell | the fake host, joined to the reference server in `sl-sim`, with seeded faults: a cut connection, a panic, a restart, a full disk. The oracle of `sl-hunt` checks the result |
| In SignalK | the pinned commit in CI, with the plugin installed as a user would. A file of made-up deltas is played, SignalK is killed twice, and the reference server must hold every durable record |
| Cost | time per delta and per poll, in the report of the CI job; no limit on shared runners |

No recorded data of a real boat goes into this repository. The deltas are made by the simulator.

## 11. Building

The flake gains the `wasm32-wasip1` target and a WASI C compiler, for zstd. CI builds the plugin on
every change of the crates it uses, checks its size (limit 2 MiB; the spike was 724 KB), and keeps
the npm package as an artifact. Publishing is M6.

## 12. Alternatives not taken

- **A worker thread or a second process** for the disk syncs: SignalK gives a WASM plugin neither.
- **Deltas over SignalK's WebSocket**, as the older agent did: `delta_handler` has the same data
  without a login.
- **All sources of a path, against the user's priorities:** WASM plugins do not get them, and the
  user's choice is a reasonable one to follow.
- **A source number made from the source's text:** the format says a source is an NMEA 2000 NAME or
  0. Anything else would be a format change.
