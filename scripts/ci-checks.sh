#!/usr/bin/env bash
# The slow checks, in one place: CI's `rust` and `verifier` jobs and scripts/local-ci.sh both run
# this file, so what is tested locally and what CI would test cannot drift apart.
#
#   scripts/ci-checks.sh rust       # inside `nix develop`
#   scripts/ci-checks.sh verifier   # needs uv on PATH (the dev shell has it)
#
# The verifier's pins are as in the docstrings of tools/verify_evidence.py and
# tools/test_verify_evidence.py: change all three together.
set -euo pipefail
cd "$(dirname "$0")/.."

rust() {
  echo "[1/4] fmt";     cargo fmt --all --check
  echo "[2/4] clippy";  cargo clippy --workspace --all-targets -- -D warnings
  echo "[3/4] test";    cargo test --workspace --features sl-core/zstd
  echo "[4/4] no_std";  cargo check --no-default-features -p sl-proto -p sl-core
}

verifier() {
  local deps=(--python 3.12 --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5
              --with zstandard==0.25.0)
  local v=crates/sl-proto/vectors
  echo "[1/2] verify the committed vectors"
  uv run -q "${deps[@]}" python -I tools/verify_evidence.py "$v" "$(cat "$v/trust-store.pin")"
  echo "[2/2] the verifier's tests"
  uv run -q "${deps[@]}" python -I -m unittest discover -s tools
}

case "${1:-}" in
  rust) rust ;;
  verifier) verifier ;;
  *) echo "usage: $0 rust|verifier" >&2; exit 2 ;;
esac
