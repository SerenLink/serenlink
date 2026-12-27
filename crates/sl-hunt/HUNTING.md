# Hunting with sl-hunt

How a fault-finding agent works: the operating manual. What earlier hunts found is in
`findings/README.md`.

## Rules

- **The code under test is read-only**: `crates/sl-proto/src`, `crates/sl-core/src`,
  `crates/sl-sim/`, `crates/sl-server-core/`. A bug becomes a finding. You never fix it.
- **The harness is read-only**: everything in `crates/sl-hunt/src`. If an invariant is wrong
  (a false positive), file a `HARNESS` finding. If the harness lacks an op you need, write the
  scenario by hand in a test file (below) or file a `HARNESS` finding asking for it.
- **What you add**: `crates/sl-hunt/findings/<ID>-<slug>.md`,
  `crates/sl-hunt/tests/findings_<hunter>.rs` (findings, every test `#[ignore = "<ID>"]`), and
  optionally `crates/sl-hunt/tests/explore_<hunter>.rs` (hand-built scenarios that pass, as a
  record of ground you covered). The mutants hunter also adds `crates/sl-*/tests/hunt_*.rs`.
- Commit as you go, one finding per commit, in your own worktree. Never push.
- `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` stay clean.

## Commands

Everything runs from the repository's root, cargo inside its dev shell. Build once and use the
binary.

```bash
nix develop -c cargo build --release -p sl-hunt
H=target/release/sl-hunt

$H run    --profile link --seeds 0..2000 --stop-after 99
$H run    --profile storage --seeds 0..2000 --skip PrematureTrim:Corrupt --without Corrupt
$H replay --profile link --seed 171            # pass/fail and the signature
$H replay --profile link --seed 171 --trace    # every op, message and oracle event
$H shrink --profile link --seed 171 --id LINK-001   # minimal ops + a ready test
$H run    --profile byzantine --seeds 0..2000 --server gateway   # the same scenarios on the gateway
$H run    --profile gateway --seeds 0..2000 --server gateway     # the gateway's own faults
$H run    --profile gateway-quiet --seeds 0..2000 --server gateway   # held and failed commits, alerts checked
$H run    --profile credit --seeds 0..1000 --server gateway      # Credits in flight behind held commits, CreditClose checked
$H run    --profile server-identity --seeds 0..2000 --differential  # relays and forged servers, ImpostorAccepted checked
$H run    --profile control --seeds 0..2000 --server gateway   # the control lane: BadApply and OfferStuck checked
$H run    --profile everything --seeds 0..10000 --differential  # both servers, compared op by op
$H shrink --profile everything --seed 42 --differential --id DIFF-001
```

- Profiles: `baseline`, `link`, `byzantine`, `storage`, `identity`, `everything`, `gateway`,
  `gateway-quiet`, `credit`, `server-identity`, `control`. `gateway` adds the gateway's own
  faults and means nothing on the reference server. Its restores, clones and crashes make almost every scenario non-quiet, so
  `gateway-quiet` holds delayed and failed commits with nothing that may raise an alert, and
  checks `UnexpectedAlert`.
  `credit` puts Credits in flight. In its `SlowRead` op the device seals a block per class in
  each of the first rounds and sends all its credit allows at once, and reads one server message
  per round, while the gateway holds its commits throughout and applies what it holds every few
  rounds, so Credits queue on the link behind one commit backlog after another. The grant is 6 KiB a class (`CREDIT_GRANT`, one and
  a half times the least a frame is charged; every other profile has 64 KiB), so two small frames
  take a device below zero. Every op in the profile is honest (`driver::honest`): no power cut,
  reboot, corruption, restore, clone, state change, failed commit, crash or byzantine op, so
  nothing may make a frame unacceptable, and `CreditClose` is checked. `SlowRead` holds commits,
  so it is a gateway-only op and the differential skips every seed that holds one. On `ref`,
  which commits at once, it runs the same exchange with no backlog. With a device that spends a
  frame's length where the gateway takes `frame_charge`, every seed of 0..60 fails
  `CreditClose:SlowRead`. A fault that shows only between frames of different charges does not
  show here, since nearly every frame in the hunt costs the minimum.
  `server-identity`: impostors (`Relay`, `ForgedServer`): a device never gets past
  `AwaitChallenge` with a server that has not proved its identity on that channel
  (`ImpostorAccepted`). A `Relay` forwards every message unchanged between two TLS channels
  whose bindings differ; a `ForgedServer` signs a Challenge for the device's own channel with
  a certificate from an untrusted release key, then sends a Welcome claiming everything backed
  up, which `PrematureTrim` would catch if the device believed it. Both are one family,
  `Impostor`, weight zero in every other profile. `Relay` exercises only the device's half of
  the binding check: the device refuses the server's Challenge before it signs anything, so
  the server never sees an Auth from the other channel. The server's half (an Auth signed over
  channel A presented on channel B) is covered by `crates/sl-sim/src/suite/binding.rs`, on every
  server.
  `control`: the control lane. Only this profile's devices route Offers and Chunks to
  `sl_core::control::Control`, with a `MemSink` and a trust anchor over their log's meta slots, and start at configuration
  version 0; every other profile's devices ignore both, as they always did, and say they run
  configuration 1, so their Hellos and every existing seed are unchanged. `Publish` signs the
  next version of a kind (configurations from 1, the rest from 2) with the test release key,
  for the one hardware id every device has, and publishes it; a trust store keeps that key, so
  every later manifest still verifies. The body follows from kind and version alone, so that a
  signature made for one seed serves them all: signing takes over a second, and what was signed
  is kept under `target/test-signatures`. `Fleet`, `Pin` and `ConfigSet` point the
  fleet default, a device's pin or its configuration (a pin too) at the newest published version
  (or drop it). A byzantine server: `ForgeOffer` puts an Offer holding the last genuine offer
  and one bad manifest (signed by a key no store holds, a version older than the device runs, for
  other hardware, or an oversize configuration or trust store) at the head of the
  down queue, and an active device takes it at once; `ForgeChunk` damages the first Chunk in
  the down queue where it stands (corrupt bytes, wrong offset, overrun), or else sends one
  answering the device's last Fetch. The byzantine server keeps each forged manifest's body
  and answers a Fetch for it (one the honest server never offered on that connection) with
  correct chunks of that body; the honest server never sees that Fetch. So a device that
  took a forgery applies the forged body, and `BadApply` catches it. `SinkLoss` makes the sink lose its partials at the
  device's next power cut; `Defer` makes it defer applies; `FinishDeferred` opens the
  device's gates on every deferred apply (it fails if the body is gone); a reboot forgets
  what was deferred, as a real device's RAM would, and the device's control lane starts again
  from what its sink applied. `Rotate` publishes a trust store adding a second release key, then the
  next tables or firmware signed by it, and makes both fleet defaults, the store first;
  every trust store published after it keeps that key. A device must take both in one session:
  refusing the artifact while the store that brings its key is in the same offer is an
  alert nothing explains. A device may rightly refuse, as `ThresholdNotMet`, a genuine manifest
  signed by a key its store lacks when the offer holds no newer store that verifies and has
  not failed (one pinned below the rotation, say). The device shell keeps such manifests as
  it takes an Offer, a Chunk or a trust store's failure, forgets one once its store verifies
  it, and the driver expects a refusal the device sends while it is kept; `OfferStuck`
  excuses what the device cannot verify. A genuine `NotNewer` refusal is never expected:
  the server filters its Offers by the Hello's versions raised by what the device reported applied
  that session. About one manifest in three expires (`fresh_until` in `driver.rs`, by kind and
  version alone), 30 seconds to 4 minutes of recording after a device's clock starts, and a trust
  store with its manifest; the rest never do. Only this profile's devices record GNSS anchors, one
  in the first second they record after each boot and then one a minute, so a device knows the time
  from then until its next reboot. The harness reckons that time itself, from the anchors it gave.
  A device that applies an artifact, makes a deferred one active or takes a trust store from a
  manifest it knew to be stale fails `BadApply`; one that has no time yet may take it (spec 4.5). A
  refusal as `Stale` is explained only once the device knows the time to be past that
  `fresh_until`, and `OfferStuck` excuses what it knows to be stale. A store past its own
  `fresh_until` goes on being used. The oracle checks
  `BadApply` after every op and `OfferStuck` in the heal: there, every device's gates open
  (deferral off, deferred applies finished) before the rounds, and in the last round each
  device is checked right after its own connect and pump: its server's last Offer must be
  exactly what the driver's own ops say it should be offered (fleet defaults, pins and
  configuration set, filtered by what the device ran at its Hello), so a targeting bug both
  servers share is caught too. The differential runs the profile
  but skips `ForgeOffer` and `ForgeChunk` on both servers (the op, not the seed): they are
  the driver's messages, not the server's. Artifact alerts (`Alert::Artifact`) do not count
  against a quiet scenario; instead every one must be explained: a refusal by a forged
  manifest of that kind and version offered to that device id and refused for that reason,
  or by a genuine one it could not verify (above), a failed hash by a forged
  chunk of it, or a failed apply by a deferred apply of it that failed when the gates opened.
  Any other is `UnexpectedAlert`. Nothing explains a storage failure: only a power cut makes a
  write fail here, and the reboot that follows loses the report with the rest of the RAM.
  In every profile `Alert::RevokedDevice` is explained only while a `SetState` has that device
  id revoked.
  `SetState` (`identity`, `everything` and `gateway`) draws all five states. The oracle holds each
  answer of the server, as it is emitted, against the state the registry has then, by the table
  of spec 5.4 (`WrongState`).
  `storage`, `byzantine` and `everything` also hold the faults of protocol 2 (tests in
  `tests/protocol2.rs`). `DamageFrame` takes the next good frame in the up queue, one that waits
  there or else the first to come; several damage as many frames, in order. `Envelope` flips a bit in it and leaves the check, as damage
  on the way would: the server keeps nothing and closes. The others take the check again, as a
  faulty device would, so the server quarantines the frame: `Signature` flips a bit of the
  signature, `Codec` names a compression that does not exist and signs the frame again, and
  `OuterFirst`, `OuterEnd` and `OuterChain` change one field beside the frame. `RotEdge` rots 2
  to 8 bits of the header or the trailer of a class's newest record, and one scenario draws only
  one of the two. No op rots both edges of one record: with both gone nothing says that the
  record existed, and the format accepts that silence. `Corrupt` keeps off the other edge too.
  `Misread` (`storage` and `everything`) is a read that goes wrong for a while: it hits a byte as
  `Corrupt` does, and the byte reads right again once the device restarts. What the device learnt
  from the wrong read, and kept in memory alone, is then gone with nothing left to find it by.
  `CutAtBoot` restarts the device with a power cut after some bytes more, then restarts it again.
  `ReleaseQuarantine` is the operator letting go of what a class has in quarantine, after which
  the credit held back for it goes out. These three profiles have a quota of little over one full
  frame per class (`SMALL_QUARANTINE`; the others have the reference's 8 MiB), or no scenario
  would ever fill it. `OldProtocol` makes the device's next Hellos name protocol 1 alone, so its
  sessions can only update. The heal ends it, and releases every quarantine, first of all, while
  the sessions that wait for the credit are still open.
- `--server ref|gateway` (default `ref`) picks the server for `run`, `replay` and `shrink`. The
  gateway is `SyncGateway<MemStore>` with the reference limits (`sl_sim::gateway::SimGateway`).
- `--differential` (on `run`, `replay` and `shrink`) runs each seed on both servers in lockstep
  and reports the first op after which they differ, as `Diverged:<OpKind>`. It compares, in this
  order: each device's transcript of what the server sent it (every message's encoded bytes as
  the server emitted it, and every server close, including what a cut or a closed session then
  drops; session ids are not compared, no device sees them), then the oracle's verdict, then
  marks, epochs, stored blocks and alerts. If the oracle fails one server after an op it must
  fail the other with the same failure, detail included; the seed then agrees and stops there.
  After the heal, the end-of-run check must give the same result on both. Alerts only the
  gateway raises (`Alert::gateway_only`) are not compared; nothing else is filtered. A seed
  holding a gateway-only op is not compared and is counted apart; `everything` never holds one,
  and `gateway` and `gateway-quiet` always do. `--stop-after` counts whole signatures here.
  `--server` and `--trace` are refused with `--differential`: to see where the servers part,
  `replay --trace` the seed once with `--server ref` and once with `--server gateway`.
  `shrink --differential` keeps the divergence's op kind and prints a test that asserts
  `Comparison::Agree`.
- A divergence is a bug in one of the two servers, never noise: under `Config::reference` the
  gateway sends the reference server's messages byte for byte. Find which one departs from the
  protocol and file it as `DIFF`, against the server at fault.
- Generation flags (`run`, `replay`, `shrink` all take them): `--steps N` (400),
  `--devices N`, `--capacity BYTES`, `--without Family,…`. The families are `Record`, `Flush`,
  `Connect`, `Deliver`, `Pump`, `Cut`, `PowerCut`, `Reboot`, `Corrupt`, `JumpClock`, `Backup`,
  `Restore`, `ServerRestart`, `SetState`, `CloneDevice`, `Byzantine`, `CommitDelay`,
  `CommitFail`, `GatewayCrash`, `SlowRead`, `Impostor` (`Relay` and `ForgedServer`), `Publish`, `Fleet`, `Pin`, `ConfigSet`, `ForgeOffer`, `ForgeChunk`,
  `SinkLoss`, `Defer`, `FinishDeferred`, `DamageFrame`, `RotEdge`, `CutAtBoot`,
  `ReleaseQuarantine`, `OldProtocol` and `Misread`.
- **Replay.** A seed names a scenario only for one set of weights. Families are appended with
  weight zero, which changes no seed; giving one a weight changes every seed of that profile.
  Since `DamageFrame` and the four after it, a seed of `storage`, `byzantine` or `everything` in
  an older finding or run no longer gives the scenario it did. Check out the commit it was found
  on, or use the shrunk scenario; that is why a finding keeps its scenario and not its seed.
  `Misread` did the same to every seed of `storage` and `everything` before it.
  `SetState` drew `Active` twice as often before it drew `Stolen`. The two take data alike, so an
  older seed of `identity`, `everything` or `gateway` keeps its ops but for that state, and its
  uploads. An older seed of `control` keeps its ops, and runs them with anchors and artifacts that
  expire. Older seeds of these profiles keep their ops, which now do more: `SlowRead` goes on
  holding commits after its first release (`credit`), a `DamageFrame` no longer replaces one that
  still waits for its frame (`storage`, `byzantine`, `everything`), and the heal releases the
  quarantines before it sets the states (all).
- `run` prints one line per failing seed and a summary: each signature, its seed count and
  share, and its first seed. A signature is `<Invariant>:<OpKind>`, where OpKind is the op after
  which the failure showed (`Heal` for the end-of-run check).
- `--skip` takes signatures. Skipped seeds are counted, not shown.

## The SignalK plugin

`crates/sl-plugin/tests/hunt.rs` hunts the whole plugin: its files, its TLS connection and the
engine, against the reference server in `tests/world`. The binary above does not know it. It is a
test, and CI runs its default seeds.

```bash
nix develop -c cargo nextest run -p sl-plugin --test hunt                              # seeds 0..12
SEEDS=5000..5200 nix develop -c cargo nextest run -p sl-plugin --test hunt --no-capture
SEEDS=125..126 TRACE=1 nix develop -c cargo nextest run -p sl-plugin --test hunt --no-capture
```

- **A run** is 500 s of values with faults, then 900 s without. The faults: a connection that is
  cut, delayed, split or silent, a server that is down or answers pings only, a panic in any call
  of the host, a kill of the process or of the computer, a clean restart, a jump of the clock,
  files that cannot be written. Every fourth seed has a log so small that it evicts.
- **The judges.** The oracle, with the invariants below. An account of every value: it is on the
  server at its time and under its path, or a gap there covers it. The values of the last minute
  must all be there. The plugin runs, or waits at most a minute for its next restart, or has said
  that it stopped: only then does the test start it again. In the end the status is "Up to date"
  over one connection.
- **Floors.** The default seeds must reach each kind of fault and of loss so many times. A change
  that lets a floor fail has made the hunt weaker: mend the hunt, do not lower the floor.
- **Replay.** A seed prints the same line each time. `TRACE=1` prints each fault with its step and
  time, each start and restart, and the place of each panic. A change to the faults, or to the
  calls the plugin makes of its host, gives a seed another scenario: name the commit in a finding.
  There is no shrinker.
- **Whose fault it is.** A finding here may be the plugin's, the engine's, the reference server's or
  the test's own. If the oracle's signature is one that the binary finds too, it is the engine's or
  the server's: file it as above. If the account says that a value is lost, look first for the gap
  that should cover it in the text of the failure, and at what ran at that time in the trace.

## Invariants

| Name | Meaning |
|---|---|
| `Phantom` | the server stores a block no device made |
| `Duplicate` | the server stores a block twice. A block is told by its first sequence and its hash: two boots can seal the same bytes |
| `OutOfOrder` | the server stores one device's blocks out of order (identities without clones). A block whose frame `DamageFrame` damaged is not judged once the epoch of that frame is retired: it arrived in its turn, was quarantined, and the device uploads it again in the new epoch. Nor is a block whose record `Misread` hit: once declared lost it was passed, and after a restart it reads again |
| `StoreShrank` | stored blocks disappeared without a restore |
| `MarkRegressed` | `committed_next` fell within one epoch, without a restore. The epoch is the server's: a gateway can commit one whose Welcome never went out |
| `PrematureTrim` | a block left a device's readable log while no backup held it, and no gap ever declared it; the op kind is where it vanished |
| `SilentLoss` | after the heal, a block is on neither server nor device and no gap declares it |
| `Undelivered` | after the heal, a block is still on a device and not on the server. Two kinds of quarantined frame count as delivered here and in `SilentLoss`, for the server has the bytes, and still count once released: one of an earlier epoch, and one `DamageFrame` damaged, by the driver's own record of what it did. Any other frame of the current epoch does not: it should have been stored |
| `UnopenedFrame` | a frame the server holds as `Stored` does not open under its device's key, or holds a block that device never sealed in that class |
| `HiddenOutage` | after the heal, a device was off for some time after sealing something, and no gap in its own P0 blocks on the server, of time missing or of lost P0 records, spans it, compared as `(boot, ms)`; or those gaps together leave out some of the time from the oldest value a class lost with the memory. |
| `UnexpectedAlert` | alerts in a scenario with no clone, corruption, misread, restore, byzantine op or gateway crash. `Relay` and `ForgedServer` are deliberately not on that list: a scenario holding them stays quiet, so any alert they cause surfaces. In every profile, a device refused as revoked while it was not. In the control profile, also an artifact alert that no forged op, unverifiable offer or failed deferred apply explains |
| `Diverged` | (`--differential` only) the two servers sent a device different bytes, or disagree about the oracle's verdict, marks, epochs, stored blocks or alerts |
| `Panic` | something panicked; the detail is the message |
| `Livelock` | one pump exchanged messages 10 000 times without going quiet |
| `ImpostorAccepted` | a device whose current connection is an impostor's (`Relay`, `ForgedServer`) is past `AwaitChallenge`: it took a server that never proved its identity on that channel |
| `BadApply` | a device's sink applied something that does not verify under the trust store it held before or after the op (a forged signature, another device's configuration), is not newer than the last apply of its kind, was never published, or has another body than the one published; or its trust anchor holds a store that is neither the baseline nor one published, or older than the one it held; or it installed something it knew to be past its `fresh_until` |
| `OfferStuck` | in the heal's last round, a device connected and active was last offered something other than the driver's ops say, or does not run, of some kind, the version that Offer holds, and has not deferred that apply and does not know it to be stale |
| `WrongState` | the server did not treat a device as its state asks (spec 5.4). It told a revoked device more than its Challenge; closed the session of another at a good Auth, with no alert that says why (not judged once `CommitFail` or `GatewayCrash` has run: a gateway may then load the device again); named another state in its Welcome (but `Hold` for an `Active` device after an `EpochFight` alert); gave credit to, or did not close on a frame from, a device whose state or session takes no data; or welcomed one whose state does without credit for a class that has nothing in quarantine |
| `WrongCredit` | the server did not keep the credit of spec 5.3. The oracle counts, per session and class, what the server owes: the grant, and what each frame cost. The server gave more than it owed; gave some while the bytes it keeps in quarantine left no room for a whole frame; or, with no commit held back, still owed some though there was room, after an answer to that session or after a release. Judged where the scenario says how the server is configured (`Driver::expect`) |
| `SilentDrop` | after the heal, a device was given a value that is in no block it sealed, and it used up fewer sequence numbers there than the values that are missing; or it used up a number that is in no block of its own and in no gap on the server. What followed the last sealed block of a boot that has ended is not judged: it may have been in memory when the device stopped. Nor is a log under twice the declaration reserve, the least the recorder supports |
| `CreditClose` | in an honest scenario (`driver::honest`: only `Record`, `Flush`, `Connect`, `Deliver`, `Pump`, `Cut`, `JumpClock`, `Backup`, `CommitDelay`, `SlowRead`), the server closed a session in answer to a frame: it lost count of a device's credit |

"Declared" means a `Gap` record stored on the server, from that device id, names the class and a
sequence range covering the block. Gap ranges carry no epoch, so in a scenario that crosses an
epoch a gap can cover a block it does not describe. Keep that in mind when a loss goes unflagged.

## Working a playbook item

1. Run the profile (or a directed scenario) over a wide seed range.
2. Group the failures by signature. For each signature you have not filed:
   1. `shrink` the first seed.
   2. `replay --trace` the shrunk scenario (paste its ops into a scratch test if that is easier
      to iterate on).
   3. Find the cause in the code, with `file:line`.
   4. Classify it:
      - `bug`: the spec is violated.
      - `spec-gap`: the spec is silent or contradicts itself.
      - `harness`: the oracle is wrong.
      - `byzantine`: only reachable outside the TLS model.
3. File it. Write the findings file, and add the shrunk test to `tests/findings_<hunter>.rs`
   with `#[ignore = "<ID>"]`.
4. Confirm the test fails for the stated reason:
   `cargo test -p sl-hunt --test findings_<hunter> -- --ignored <name>`.
5. Rerun with `--skip <signature>` to see what the finding was hiding.

A new seed with the same invariant and the same suspected cause is a **variant**. Append it to
the existing file instead of filing again.

## Stopping rule

There is no cap on findings. You stop on **masking**: hunters do not fix bugs, so a common bug
that trips most seeds hides everything behind it.

- Stop when your playbook is exhausted.
- If one signature trips more than **20%** of the seeds in a profile, file it, then
  `--skip` it (and if that is not enough, step around it with `--without`). If a profile is
  still dominated, move on to the next playbook item.
- If dominating findings block your whole playbook, stop and report: they get fixed first, and
  a second round follows.

## Finding file

`crates/sl-hunt/findings/<ID>-<slug>.md`, where the ID prefix is the hunter's: `LINK`, `STOR`,
`ADV`, `ID`, `MUT`, `GW` (gateway), `DIFF` (differential) or `HARNESS`, numbered from 001.

```markdown
# <ID>: <one-line statement of the defect>

- **Class:** bug | spec-gap | harness | byzantine
- **Severity:** data-loss | duplicate | wedge | panic | alert-noise
- **Signature:** `<Invariant>:<OpKind>` (for `--skip`)
- **Found with:** `sl-hunt run --profile <p> --seeds <range> [flags]`: <n> of <m> seeds
- **Test:** `tests/findings_<hunter>.rs::<name>`

## Reproduction
The shrunk ops, and what the oracle said.

## What happens
The sequence of events, from the trace.

## Suspected cause (hypothesis)
`path/file.rs:line`, and why.

## Spec reference
The section it contradicts, or the silence it falls into.

## Variants
Other seeds and signatures with the same cause.
```

Severity order: `data-loss` > `duplicate` > `wedge` (delivery stops) > `panic` > `alert-noise`.

## Playbooks

**link**
- The `link` profile at volume.
- Targeted cuts at every message boundary of a handshake plus a three-frame upload, both
  directions, combined with `Backup` and `Restore`.
- Credit edge cases: a frame larger than the grant, a credit of exactly one frame.

**storage**
- A power cut at every byte offset across seal, ack, trim and metadata write.
- Corruption of every field of a record's header and trailer.
- Capacities from twice the declaration reserve, the least a store may have, to a few records
  more, forcing eviction in every class order.
- Compression `None` against `Zstd`.

**adversary**
- `decode_fuzz` with many more cases (`PROPTEST_CASES=20000`).
- A hostile server: forged Acks (over-claim, backed above committed, marks inside holes),
  Welcomes with wrong chains, Rewinds to odd places.
- A hostile device against `RefServer`: oversized claims, bad versions, a Resync at the wrong
  time, frames without credit.
- The `byzantine` profile.

**identity**
- Clones at every point in the life cycle: before the first upload, after it, mid-session,
  after a restore.
- Two clones alternating sessions.
- Epoch churn combined with restore and a rotted newest record.

**gateway**
- `--differential` over every profile but `gateway` and `gateway-quiet`, at the close-out seed
  ranges.
- The `gateway` and `gateway-quiet` profiles at volume on `--server gateway`.
- Hand-built scenarios: a crash at every op boundary of a handshake plus a three-frame upload,
  with commits held, kept and lost; a failed commit at each of those boundaries.
- `cargo mutants -p sl-server-core`, survivors killed or judged.

**mutants**
- `nix develop -c nix shell --inputs-from . nixpkgs#cargo-mutants -c cargo mutants -p sl-core`,
  then `-p sl-proto`.
- Triage the survivors and kill them with tests in `crates/sl-*/tests/hunt_*.rs`. File the ones
  that turn out to be bugs.

## Leads from building the harness

These failures showed up while the harness was being built. They date from format 1, and
speak of its batches. The first four were filed in round 1
(STOR-001 to STOR-004) and are fixed. The last was filed as ADV-003 and ADV-004 and is fixed too.
They stay listed so their signatures are recognised if they return.

| Signature | Where it shows | Shrunk to | Likely cause |
|---|---|---|---|
| `PrematureTrim:Corrupt` | storage, identity, everything (35–50% of seeds) | `Record 2s; Corrupt P0 at 0` | The log skips a frame that fails its CRC at runtime, and reports corruption only from `DurableLog::open`. Without a reboot, the block never gets a `Gap`. |
| `PrematureTrim:Record` with `PowerCut` | storage | `Record…; Flush; PowerCut 0; Record 2s` | An eviction's gap waits in the open P0 block; a power cut before that block is sealed loses the declaration, while the eviction itself is durable. |
| `PrematureTrim:Record` without `PowerCut` | `baseline --capacity 16384 --without PowerCut` (98%) | 20 × `Record` | When P0 itself is evicted, the gap records inside the evicted block go with it. The new gap names only the P0 range. |
| `PrematureTrim:Flush` | storage (2%) | — | `Recorder::flush` seals P0 before P2. If sealing P2 evicts, the gap lands in a new P0 block that this flush does not seal. |
| `OutOfOrder:Pump`, `PrematureTrim:{Pump,Deliver,Heal}` | byzantine (1% of seeds) | 7 to 11 ops | ADV-003: two batches swapped in flight, the later one taken as a jump and the earlier one acknowledged as a resend. ADV-004: a batch damaged in flight quarantined and acknowledged. |
