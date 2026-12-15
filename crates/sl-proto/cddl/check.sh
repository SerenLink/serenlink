#!/usr/bin/env bash
# Validate each committed payload vector against its rule in serenlink-v2.cddl with the
# reference `cddl` tool (RFC 8610). Run: nix-shell -p cddl --run crates/sl-proto/cddl/check.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
vectors="$here/../vectors"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

check() {
  local rule=$1 file=$2
  { printf 'root = %s\n\n' "$rule"; cat "$here/serenlink-v2.cddl"; } > "$tmp/schema.cddl"
  if cddl "$tmp/schema.cddl" validate "$vectors/$file" > "$tmp/out" 2>&1; then
    echo "ok    $file ($rule)"
  else
    echo "FAIL  $file ($rule)"; cat "$tmp/out"; exit 1
  fi
}

check trust-store trust-store.payload.cbor
check release-manifest release-manifest.payload.cbor
check identity-cert identity-cert.payload.cbor
check device-cert device-cert.payload.cbor
check frame frame.payload.cbor
check log-entry log-entry.frame.cbor
check log-entry log-entry.device-cert.cbor
check inclusion-proof inclusion-proof.cbor
check checkpoint-protected checkpoint.protected.cbor
check anchor anchor.cbor
