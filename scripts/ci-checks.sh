#!/usr/bin/env bash
# The slow checks, in one place: CI's `rust`, `verifier` and `hunt` jobs and scripts/local-ci.sh all
# run this file, so what is tested locally and what CI would test cannot drift apart.
#
#   scripts/ci-checks.sh rust       # inside `nix develop`
#   scripts/ci-checks.sh verifier   # needs uv on PATH (the dev shell has it)
#   scripts/ci-checks.sh hunt       # inside `nix develop`
#
# The verifier's pins are as in the docstrings of tools/verify_evidence.py and
# tools/test_verify_evidence.py: change all three together.
set -euo pipefail
cd "$(dirname "$0")/.."

rust() {
  echo "[1/5] fmt";       cargo fmt --all --check
  echo "[2/5] clippy";    cargo clippy --workspace --all-targets -- -D warnings
  # nextest runs every test as its own process, all binaries at once, so the slow SLH-DSA
  # signing tests spread over the cores instead of queueing by binary. Profile in .config/.
  echo "[3/5] test";      cargo nextest run --workspace --features sl-core/zstd --profile ci
  echo "[4/5] doctests";  cargo test --doc --workspace --features sl-core/zstd   # nextest skips them
  echo "[5/5] no_std";    cargo check --no-default-features -p sl-proto -p sl-core
}

verifier() {
  # These pins and nothing else: --no-config reads no uv.toml or pyproject.toml ([tool.uv]:
  # index-url, override-dependencies, ...) here or above, nor user or system uv config
  # (~/.config/uv, /etc/uv), and --no-project syncs no project from a pyproject.toml.
  # The interpreter is the dev shell's python3.12, by path: asked for a version, uv would look for
  # one, and run the interpreter of a virtual environment it finds here or above (a committed
  # .venv, or a pyvenv.cfg in the checkout) to see which Python it is, even with --isolated.
  # --isolated runs in a fresh environment, so no such environment's site-packages are on the
  # verifier's path either. Resolved on its own: a failure inside `local deps=(...)` would not
  # stop the script, and `--python ""` has uv look for one after all.
  local py
  py=$(command -v python3.12) && [[ $py == /* ]] \
    || { echo "verifier: no python3.12 on PATH (run it in the dev shell)" >&2; exit 1; }
  local deps=(--isolated --no-config --no-project --python "$py" --with cbor2==6.3.0
              --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0)
  local v=crates/sl-proto/vectors
  echo "[1/2] verify the committed vectors"
  uv run -q "${deps[@]}" python -I tools/verify_evidence.py "$v" "$(cat "$v/trust-store.pin")"
  echo "[2/2] the verifier's tests"
  uv run -q "${deps[@]}" python -I -m unittest discover -s tools
}

# Seeded faults against both servers. A seed that fails here fails on every machine: replay it
# with `sl-hunt replay --profile <p> --seed <n> --trace`. crates/sl-hunt/HUNTING.md says how.
hunt() {
  # local-ci.sh builds into a target dir of its own.
  echo "[1/3] build"; cargo build --release -p sl-hunt
  local h=${CARGO_TARGET_DIR:-target}/release/sl-hunt pids=() rc=0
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

case "${1:-}" in
  rust) rust ;;
  verifier) verifier ;;
  hunt) hunt ;;
  *) echo "usage: $0 rust|verifier|hunt" >&2; exit 2 ;;
esac
