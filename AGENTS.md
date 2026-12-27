# SerenLink (public)

Boat data, recorded on board and uploaded reliably, kept so a third party can verify it. This
repository holds everything a device and a verifier need: the wire and signed-object formats, the
device engine, the server half of the protocol (sans-IO), the reference server and simulator, the
SignalK plugin and the independent verifier. The production server is private and builds on these
crates by git tag.

**This repository is public, history included.** Nothing private, ever: no hostnames, private
IPs, personal names, ops detail, production data, keys. CI's public guard checks every PR
(`scripts/check-public.sh`).

## Map

| Path | What |
| --- | --- |
| `crates/sl-proto` | wire types, codecs, signed objects, frames (`no_std`) |
| `crates/sl-core` | device engine: durable log, recorder, session, control lane, trust (`no_std`) |
| `crates/sl-server-core` | the server half of the protocol as a sans-IO state machine, the store contract, an in-memory store |
| `crates/sl-sim` | the reference server and the simulated boat, for tests |
| `crates/sl-plugin` | the SignalK plugin (`wasm32-wasip1`): a shell around `sl-core`, its npm package, and a run of it in a real SignalK |
| `crates/sl-hunt` | seeded faults against both servers, an oracle, a shrinker; `crates/sl-hunt/HUNTING.md` is its manual |
| `docs/specs/` | designs. `2026-12-04-format-and-trust-v2-design.md` is the format contract |
| `docs/plans/` | implementation plans; each task is one Project issue |
| `docs/adr/` | decisions on formats, trust and protocol (MADR short form) |
| `docs/architecture.md` | how the units fit, and how this repo relates to the private server |
| `scripts/` | `scripts/check-public.sh`, `scripts/check-agent-docs.py`, `scripts/project.py` (the Project from the CLI), `scripts/local-ci.sh` (CI's slow checks, run here) |

Coming, as their milestone starts: `sl-verify` and the independent
Python verifier under tools/.

## Commands

No `cargo` on PATH: everything runs in the flake's dev shell, from the repo root.

```bash
nix develop -c cargo fmt --all --check
nix develop -c cargo clippy --workspace --all-targets -- -D warnings
nix develop -c cargo nextest run --workspace --features sl-core/zstd
nix develop -c cargo test --doc --workspace --features sl-core/zstd   # nextest skips doctests
nix develop -c cargo check --no-default-features -p sl-proto -p sl-core   # must stay no_std
nix develop -c scripts/ci-checks.sh verifier   # the independent verifier on the vectors
nix develop -c scripts/ci-checks.sh hunt       # seeded faults against both servers
nix shell --inputs-from . nixpkgs#cddl -c crates/sl-proto/cddl/check.sh   # the vectors against the CDDL
# the plugin's npm package; then crates/sl-plugin/signalk/run.mjs tries it in a real SignalK
nix develop .#plugin -c crates/sl-plugin/package.sh TRUST_STORE DEV_ROOT OUT_DIR
scripts/local-ci.sh   # before each push: all the slow checks on HEAD, then signs it so CI skips them
scripts/check-public.sh            # set PUBLIC_GUARD_PATTERNS for the private patterns
python3 scripts/check-agent-docs.py
```

## How work flows

- Work state lives on the **SerenLink V3** Project (org `serenlink`). Take work with the
  `next-task` skill; it covers picking, worktrees, review and the owner gate.
- Specs and plans say what and why; issues only link to them. If they disagree, the spec wins:
  ask on the issue.
- Owner-gated paths (`.github/CODEOWNERS`): the format contract (spec, ADRs, committed vectors,
  CDDL, the Python verifier), CI and agent config. Others auto-merge on green CI after review.

## Hard rules

- `sl-proto` and `sl-core` stay `no_std` (+ `alloc`).
- **A protocol rule changes in the device side, the sans-IO server and the reference server
  together, in one PR.** Under the reference config the two servers send the same bytes.
- A device refuses any signed object it does not fully understand. Signatures are checked over
  bytes as received; never decode and re-encode before verifying.
- Committed test vectors change only with a `format` change and the owner's approval.
- Commits carry no Claude co-author or session trailers. Commit email is a GitHub noreply address.
- Outages stay visible: gaps are recorded, never smoothed over.
- The local CI key signs only through `scripts/local-ci.sh`, unedited: its signature tells CI the
  checks passed. Never change that script, `scripts/ci-checks.sh` or the key in a task branch.

## Where knowledge lives

- Design invariants: `//!` module docs of the code they govern, then `docs/specs/`.
- Why a format is the way it is: `docs/adr/`.
- Glossary: product **V3** speaks **format 2 / protocol 2** (the first COSE formats; v1, the
  protobuf generation, is gone from the code). The numbers are in committed vectors: do not renumber.
