#!/usr/bin/env bash
# Validate each committed CBOR vector against its rule in serenlink-v2.cddl with the reference
# `cddl` tool (RFC 8610), from the flake's pinned nixpkgs. Run it as CI does, from the repo root:
#   nix shell --inputs-from . nixpkgs#cddl -c crates/sl-proto/cddl/check.sh
# Every vectors/*.cbor file needs a line in `checks` below; one without fails the run.
set -euo pipefail
shopt -s nullglob
here="$(cd "$(dirname "$0")" && pwd)"
vectors="$here/../vectors"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# "<rule> <vector file>"
checks=(
  "trust-store trust-store.payload.cbor"
  "release-manifest release-manifest.payload.cbor"
  "identity-cert identity-cert.payload.cbor"
  "device-cert device-cert.payload.cbor"
  "frame frame.payload.cbor"
  "log-entry log-entry.frame.cbor"
  "log-entry log-entry.device-cert.cbor"
  "inclusion-proof inclusion-proof.cbor"
  "checkpoint-protected checkpoint.protected.cbor"
  "anchor anchor.cbor"
)

# Coverage first: a vector without a check, or a check without its vector, fails the run before
# anything is validated.
uncovered=0
for path in "$vectors"/*.cbor; do
  file="${path##*/}" covered=0
  for entry in "${checks[@]}"; do
    read -r _ listed <<< "$entry"
    if [[ $listed == "$file" ]]; then covered=1; fi
  done
  if [[ $covered == 0 ]]; then
    echo "FAIL  $file has no check: add it to \`checks\` in $0"; uncovered=1
  fi
done
for entry in "${checks[@]}"; do
  read -r _ file <<< "$entry"
  if [[ ! -f "$vectors/$file" ]]; then
    echo "FAIL  $file is in \`checks\` but not in vectors/"; uncovered=1
  fi
done
[[ $uncovered == 0 ]] || exit 1

# On failure the tool's output is shown without what does not describe the vector: the "Unused
# rule" list (each run picks one root, so every other rule is unused; CDDL_UNUSED_OK is the
# tool's own switch for it) and Ruby's and Bundler's warnings about the gem environment.
# Everything the tool says about the vector stays, its parse errors included.
export CDDL_UNUSED_OK=1
check() {
  local rule=$1 file=$2
  { printf 'root = %s\n\n' "$rule"; cat "$here/serenlink-v2.cddl"; } > "$tmp/schema.cddl"
  if cddl "$tmp/schema.cddl" validate "$vectors/$file" > "$tmp/out" 2>&1; then
    echo "ok    $file ($rule)"
  else
    echo "FAIL  $file ($rule)"
    sed -e '/^Source locally installed gems is ignoring #<Bundler::StubSpecification /d' \
        -e '/: warning: base64 was loaded from the standard library, /d' \
        -e '/^You can add base64 to your Gemfile or gemspec to silence this warning\.$/d' \
        "$tmp/out"
    exit 1
  fi
}

for entry in "${checks[@]}"; do
  read -r rule file <<< "$entry"
  check "$rule" "$file"
done
