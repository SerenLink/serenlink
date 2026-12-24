#!/usr/bin/env bash
# Validate each committed CBOR vector against its rule in serenlink-v2.cddl with the reference
# `cddl` tool (RFC 8610), from the flake's pinned nixpkgs. Run it as CI does, from the repo root:
#   nix shell --inputs-from . nixpkgs#cddl -c crates/sl-proto/cddl/check.sh
# Everything in vectors/ needs a line in `checks` below, or in `not_cbor` if it is not one CBOR
# item; one without fails the run. Then instances built here by hand, never committed, check the
# rules for headers and envelopes, a log key's roles and a log entry's kind both ways: each one
# broken in a single place is refused.
set -euo pipefail
shopt -s nullglob
here="$(cd "$(dirname "$0")" && pwd)"
vectors="$here/../vectors"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# "<rule> <vector file>"
checks=(
  "signed-trust-store trust-store.cose"
  "signed-release-manifest release-manifest.cose"
  "signed-identity-cert identity-cert.cose"
  "signed-device-cert device-cert.cose"
  "signed-frame frame.cose"
  "checkpoint checkpoint.cose"
  "device-cert-evidence device-cert.evidence.cose"
  "frame-evidence evidence.cose"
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

# A block (spec 3.1), a pin in hex, the README, and protocol 2's protobuf messages.
not_cbor=(block.bin trust-store.pin README.md wire)

# Coverage first: a vector without a check, or a check without its vector, fails the run before
# anything is validated.
uncovered=0
for path in "$vectors"/*; do
  file="${path##*/}" covered=0
  for listed in "${not_cbor[@]}"; do
    if [[ $listed == "$file" ]]; then covered=1; fi
  done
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
schema() { { printf 'root = %s\n\n' "$1"; cat "$here/serenlink-v2.cddl"; } > "$tmp/schema.cddl"; }
check() {
  local rule=$1 file=$2
  schema "$rule"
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

# ---- Instances built by hand ------------------------------------------------------------
# Each is hex, built by the functions below from the item outwards, so that a length always
# fits what it counts. Signatures are filler: CDDL sees their length only.
head() { # major type, argument
  if (( $2 < 24 )); then printf '%02x' $(( $1 << 5 | $2 ))
  elif (( $2 < 256 )); then printf '%02x%02x' $(( $1 << 5 | 24 )) "$2"
  elif (( $2 < 65536 )); then printf '%02x%04x' $(( $1 << 5 | 25 )) "$2"
  else printf '%02x%08x' $(( $1 << 5 | 26 )) "$2"; fi
}
int() { if (( $1 < 0 )); then head 1 $(( -1 - $1 )); else head 0 "$1"; fi; }
bstr() { head 2 $(( ${#1} / 2 )); printf '%s' "$1"; }
tstr() { head 3 "${#1}"; printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
arr() { local IFS=; head 4 $#; printf '%s' "$*"; }
map() { local IFS=; head 5 $(( $# / 2 )); printf '%s' "$*"; } # key value key value ...
tag() { head 6 "$1"; printf '%s' "$2"; }
fill() { printf "%0$(( 2 * $1 ))d" 0; } # that many zero bytes
vector() { od -An -v -tx1 "$vectors/$1" | tr -d ' \n'; }

# good|bad <rule> <what it is, or what is wrong with it> <hex>
built=0
good() { instance good "$@"; }
bad() { instance bad "$@"; }
instance() {
  local dir="$tmp/built/$2" path
  mkdir -p "$dir"
  built=$(( built + 1 ))
  path="$dir/$(printf '%03d' "$built").$1"
  printf '%s\n' "$3" > "$path.txt"
  printf '%b' "$(sed 's/../\\x&/g' <<< "$4")" > "$path.cbor"
}

empty=$(map) null=f6 zero=00
alg=$(int 1) crit=$(int 2) type=$(int 3) kid=$(int 4) vds=$(int 395)
fmt=$(int -65538) size=$(int -65539) time=$(int -65540)
ed=$(int -19) slh=$(int -65537) two=$(int 2)
kid16=$(bstr "$(fill 16)") ed_sig=$(bstr "$(fill 64)") slh_sig=$(bstr "$(fill 7856)")
crit_fmt=$(arr "$fmt")
float2=f94000 float1=f93c00 float0=f90000 float32=f95000

# header_cases <rule> <label value ...>: the protected header given is right. Then each of its
# labels is left out, and labels that no header lists are added. (That each envelope holds its
# header to these rules, `protected_cases` shows.)
header_cases() {
  local rule=$1 i; shift
  local h=("$@")
  good "$rule" "the header the cases below break" "$(map "$@")"
  for (( i = 0; i < $#; i += 2 )); do
    bad "$rule" "no label ${h[i]}" "$(map "${h[@]:0:i}" "${h[@]:i+2}")"
  done
  bad "$rule" "label 5, which no kind lists" "$(map "$@" 05 "$zero")"
  bad "$rule" "a counter signature, label 7" "$(map "$@" 07 80)"
  bad "$rule" "label 1000: headers have no ignored range" "$(map "$@" "$(int 1000)" "$zero")"
  bad "$rule" "an unlisted private label" "$(map "$@" "$(int -65600)" "$zero")"
  bad "$rule" "a text label" "$(map "$@" "$(tstr x)" "$zero")"
  bad "$rule" "an array, not a map" "$(arr "$@")"
}

# bad_label <rule> <what is wrong> <label> <value> <label value ...>: one label's value replaced
bad_label() {
  local rule=$1 what=$2 label=$3 value=$4 i; shift 4
  local h=("$@")
  for (( i = 0; i < $#; i += 2 )); do
    if [[ ${h[i]} == "$label" ]]; then h[i + 1]=$value; fi
  done
  bad "$rule" "$what" "$(map "${h[@]}")"
}
bad_format_and_type() { # rule, label value ...
  bad_label "$1" "format 3" "$fmt" 03 "${@:2}"
  bad_label "$1" "format 1" "$fmt" 01 "${@:2}"
  bad_label "$1" "format 2.0, a float" "$fmt" "$float2" "${@:2}"
  bad_label "$1" "format a text string" "$fmt" "$(tstr 2)" "${@:2}"
  bad_label "$1" "content type of no kind" "$type" "$(tstr application/cbor)" "${@:2}"
  bad_label "$1" "content type a number" "$type" "$(int 60)" "${@:2}"
}
bad_alg_and_kid() { # rule, label value ...
  bad_label "$1" "alg EdDSA, the polymorphic id" "$alg" "$(int -8)" "${@:2}"
  bad_label "$1" "alg ES256" "$alg" "$(int -7)" "${@:2}"
  bad_label "$1" "alg -19.0, a float" "$alg" f9ccc0 "${@:2}"
  bad_label "$1" "alg a text string" "$alg" "$(tstr Ed25519)" "${@:2}"
  bad_label "$1" "kid of 15 bytes" "$kid" "$(bstr "$(fill 15)")" "${@:2}"
  bad_label "$1" "kid of 17 bytes" "$kid" "$(bstr "$(fill 17)")" "${@:2}"
  bad_label "$1" "kid a text string" "$kid" "$(tstr 0123456789abcdef)" "${@:2}"
}

# protected_cases <rule> <wrap> <label value ...>: `wrap` puts a protected header, given as an
# encoded item, in an object otherwise right for the rule.
protected_cases() {
  local rule=$1 wrap=$2 labels; labels=$(map "${@:3}")
  good "$rule" "the object the cases below break" "$($wrap "$(bstr "$labels")")"
  bad "$rule" "protected header with label 5" "$($wrap "$(bstr "$(map "${@:3}" 05 "$zero")")")"
  bad "$rule" "protected header with a byte after its map" "$($wrap "$(bstr "${labels}00")")"
  bad "$rule" "protected header of no bytes" "$($wrap "$(bstr '')")"
  bad "$rule" "protected header a map, not bytes" "$($wrap "$labels")"
}
content_type() { printf 'application/x.serenlink.%s+cbor' "$1"; }

# A right COSE_Sign or COSE_Sign1 of `$payload` with the header given, for the functions above.
signer=$(arr "$(bstr "$(map "$alg" "$ed" "$kid" "$kid16")")" "$empty" "$ed_sig")
sign() { tag 98 "$(arr "$1" "$empty" "$payload" "$(arr "$signer")")"; }
sign1() { tag 18 "$(arr "$1" "$empty" "$payload" "$ed_sig")"; }

declare -A other=([trust-store]=release-manifest [release-manifest]=identity-cert
  [identity-cert]=device-cert [device-cert]=frame [frame]=trust-store)
for kind in trust-store release-manifest identity-cert device-cert frame; do
  rule=signed-$kind
  payload=$(bstr "$(vector "$kind.payload.cbor")")
  body=("$crit" "$crit_fmt" "$type" "$(tstr "$(content_type "$kind")")")
  case $kind in
    device-cert | frame) wrap=sign1 signed_tag=18 other_tag=98 last=$ed_sig
      body=("$alg" "$ed" "${body[@]}" "$kid" "$kid16") ;;
    *) wrap=sign signed_tag=98 other_tag=18 last=$(arr "$signer") ;;
  esac
  body+=("$fmt" "$two")
  protected=$kind-protected
  header_cases "$protected" "${body[@]}"
  bad_format_and_type "$protected" "${body[@]}"
  bad_label "$protected" "content type of another kind" "$type" \
    "$(tstr "$(content_type "${other[$kind]}")")" "${body[@]}"
  bad_label "$protected" "content type in bytes" "$type" \
    "$(bstr "$(printf '%s' "$(content_type "$kind")" | od -An -v -tx1 | tr -d ' \n')")" "${body[@]}"
  bad_label "$protected" "crit empty" "$crit" "$(arr)" "${body[@]}"
  bad_label "$protected" "crit with a label no one knows" "$crit" "$(arr "$fmt" "$(int -65600)")" "${body[@]}"
  bad_label "$protected" "crit of a label no one knows, alone" "$crit" "$(arr "$(int -65600)")" "${body[@]}"
  bad_label "$protected" "crit with a checkpoint's label" "$crit" "$(arr "$fmt" "$size")" "${body[@]}"
  bad_label "$protected" "crit twice the same label" "$crit" "$(arr "$fmt" "$fmt")" "${body[@]}"
  bad_label "$protected" "crit a label, not a list" "$crit" "$fmt" "${body[@]}"
  if [[ $wrap == sign1 ]]; then
    bad_alg_and_kid "$protected" "${body[@]}"
    bad_label "$protected" "alg SLH-DSA" "$alg" "$slh" "${body[@]}"
  else
    bad "$protected" "an alg, which a COSE_Sign's signers carry" "$(map "$alg" "$ed" "${body[@]}")"
    bad "$protected" "a kid, which a COSE_Sign's signers carry" "$(map "${body[@]}" "$kid" "$kid16")"
  fi

  # The envelope.
  protected_cases "$rule" "$wrap" "${body[@]}"
  if [[ $wrap == sign1 ]]; then
    bad "$rule" "signature of 63 bytes" "$(tag 18 "$(arr "$(bstr "$(map "${body[@]}")")" "$empty" "$payload" "$(bstr "$(fill 63)")")")"
    bad "$rule" "signature null" "$(tag 18 "$(arr "$(bstr "$(map "${body[@]}")")" "$empty" "$payload" "$null")")"
  fi
  header=$(bstr "$(map "${body[@]}")")
  bad "$rule" "no tag" "$(arr "$header" "$empty" "$payload" "$last")"
  bad "$rule" "tag $other_tag" "$(tag "$other_tag" "$(arr "$header" "$empty" "$payload" "$last")")"
  bad "$rule" "tagged twice" "$(tag "$signed_tag" "$($wrap "$header")")"
  bad "$rule" "three elements" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$payload")")"
  bad "$rule" "five elements" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$payload" "$last" "$zero")")"
  bad "$rule" "unprotected header with a kid" "$(tag "$signed_tag" "$(arr "$header" "$(map "$kid" "$kid16")" "$payload" "$last")")"
  bad "$rule" "unprotected header with label 1000" "$(tag "$signed_tag" "$(arr "$header" "$(map "$(int 1000)" "$zero")" "$payload" "$last")")"
  bad "$rule" "unprotected header in bytes" "$(tag "$signed_tag" "$(arr "$header" "$(bstr "$empty")" "$payload" "$last")")"
  bad "$rule" "payload detached" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$null" "$last")")"
  bad "$rule" "payload a map, not bytes" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$(vector "$kind.payload.cbor")" "$last")")"
  bad "$rule" "payload with a byte after its map" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$(bstr "$(vector "$kind.payload.cbor")00")" "$last")")"
  bad "$rule" "payload of another kind" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$(bstr "$(vector "${other[$kind]}.payload.cbor")")" "$last")")"
  # A payload's map has fewer than 23 keys, so one more is one more in its first byte.
  raw=$(vector "$kind.payload.cbor") more=$(printf '%02x' $(( 16#${raw:0:2} + 1 )))${raw:2}
  good "$rule" "payload with key 1000, ignored" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$(bstr "$more$(int 1000)$(arr "$null")")" "$last")")"
  bad "$rule" "payload with key 999" "$(tag "$signed_tag" "$(arr "$header" "$empty" "$(bstr "$more$(int 999)$zero")" "$last")")"
done

# The signers of a COSE_Sign, on the identity certificate.
rule=signed-identity-cert payload=$(bstr "$(vector identity-cert.payload.cbor)")
header=$(bstr "$(map "$crit" "$crit_fmt" "$type" "$(tstr "$(content_type identity-cert)")" "$fmt" "$two")")
signers() { tag 98 "$(arr "$header" "$empty" "$payload" "$(arr "$@")")"; }
one_signer() { signers "$(arr "$1" "$empty" "$ed_sig")"; }
signer_header=("$alg" "$ed" "$kid" "$kid16")
header_cases signer-protected "${signer_header[@]}"
bad_alg_and_kid signer-protected "${signer_header[@]}"
good signer-protected "the SLH-DSA half" "$(map "$alg" "$slh" "$kid" "$kid16")"
bad signer-protected "a crit" "$(map "$alg" "$ed" "$crit" "$crit_fmt" "$kid" "$kid16")"
protected_cases "$rule" one_signer "${signer_header[@]}"
right=$(bstr "$(map "${signer_header[@]}")")
slh_signer=$(arr "$(bstr "$(map "$alg" "$slh" "$kid" "$kid16")")" "$empty" "$slh_sig")
good "$rule" "both halves of a key" "$(signers "$signer" "$slh_signer")"
good "$rule" "a signer with an empty signature: ignored if its key is unknown" "$(signers "$signer" "$slh_signer" \
  "$(arr "$(bstr "$(map "$alg" "$ed" "$kid" "$(bstr "$(printf 'ff%.0s' {1..16})")")")" "$empty" "$(bstr '')")")"
bad "$rule" "no signer" "$(signers)"
bad "$rule" "signers one signature, not a list" "$(tag 98 "$(arr "$header" "$empty" "$payload" "$ed_sig")")"
bad "$rule" "second signer without a kid" "$(signers "$signer" "$(arr "$(bstr "$(map "$alg" "$slh")")" "$empty" "$slh_sig")")"
bad "$rule" "signer's unprotected header with a kid" "$(signers "$(arr "$right" "$(map "$kid" "$kid16")" "$ed_sig")")"
bad "$rule" "signer of two elements" "$(signers "$(arr "$right" "$empty")")"
bad "$rule" "signer of four elements" "$(signers "$(arr "$right" "$empty" "$ed_sig" "$zero")")"
bad "$rule" "signer's signature null" "$(signers "$(arr "$right" "$empty" "$null")")"

# Checkpoints and receipts, each with either half of a log key.
root=$(bstr "$(fill 32)") hash=$root
proof=$(arr 03 02 "$(arr "$hash")")
vdp() { map "$(int 396)" "$(map "$(int -1)" "$1")"; }
inclusion=$(vdp "$(arr "$(bstr "$proof")")")
crit_checkpoint=$(arr "$fmt" "$size" "$time")
checkpoint_labels=("$crit" "$crit_checkpoint" "$type" "$(tstr "$(content_type receipt)")" "$kid" "$kid16"
  "$vds" 01 "$fmt" "$two" "$size" 03 "$time" "$(int 5)")
ed_header=("$alg" "$ed" "${checkpoint_labels[@]}") slh_header=("$alg" "$slh" "${checkpoint_labels[@]}")
as_checkpoint() { tag 18 "$(arr "$1" "$empty" "$root" "$ed_sig")"; }
as_slh_checkpoint() { tag 18 "$(arr "$1" "$empty" "$root" "$slh_sig")"; }
as_receipt() { tag 18 "$(arr "$1" "$inclusion" "$null" "$ed_sig")"; }
as_slh_receipt() { tag 18 "$(arr "$1" "$inclusion" "$null" "$slh_sig")"; }
rule=checkpoint-protected
header_cases "$rule" "${ed_header[@]}"
bad_format_and_type "$rule" "${ed_header[@]}"
bad_alg_and_kid "$rule" "${ed_header[@]}"
good "$rule" "the SLH-DSA half" "$(map "${slh_header[@]}")"
bad_label "$rule" "content type of another kind" "$type" "$(tstr "$(content_type frame)")" "${ed_header[@]}"
bad_label "$rule" "crit of format only" "$crit" "$crit_fmt" "${ed_header[@]}"
crit_labels=("$fmt" "$size" "$time") crit_names=(format "tree size" "checkpoint time")
for i in 0 1 2; do
  bad_label "$rule" "crit without ${crit_names[i]}" "$crit" \
    "$(arr "${crit_labels[@]:0:i}" "${crit_labels[@]:i+1}")" "${ed_header[@]}"
  bad_label "$rule" "crit with a label no one knows for ${crit_names[i]}" "$crit" \
    "$(arr "${crit_labels[@]:0:i}" "$(int -65600)" "${crit_labels[@]:i+1}")" "${ed_header[@]}"
done
bad_label "$rule" "crit in another order" "$crit" "$(arr "$size" "$fmt" "$time")" "${ed_header[@]}"
bad_label "$rule" "crit with vds" "$crit" "$(arr "$vds" "$fmt" "$size" "$time")" "${ed_header[@]}"
bad_label "$rule" "crit with a label no one knows" "$crit" "$(arr "$fmt" "$size" "$time" "$(int -65600)")" "${ed_header[@]}"
bad_label "$rule" "vds 2" "$vds" 02 "${ed_header[@]}"
bad_label "$rule" "vds 1.0, a float" "$vds" "$float1" "${ed_header[@]}"
bad_label "$rule" "tree size negative" "$size" 20 "${ed_header[@]}"
bad_label "$rule" "tree size in bytes" "$size" "$(bstr 03)" "${ed_header[@]}"
bad_label "$rule" "checkpoint time a float" "$time" "$float2" "${ed_header[@]}"
protected_cases checkpoint as_checkpoint "${ed_header[@]}"
protected_cases receipt as_receipt "${ed_header[@]}"
ed_h=$(bstr "$(map "${ed_header[@]}")") slh_h=$(bstr "$(map "${slh_header[@]}")")
good checkpoint "the SLH-DSA half" "$(as_slh_checkpoint "$slh_h")"
good receipt "the SLH-DSA half" "$(as_slh_receipt "$slh_h")"
bad checkpoint "alg Ed25519 over an SLH-DSA signature" "$(as_slh_checkpoint "$ed_h")"
bad receipt "alg Ed25519 over an SLH-DSA signature" "$(as_slh_receipt "$ed_h")"
bad checkpoint "alg SLH-DSA over an Ed25519 signature" "$(as_checkpoint "$slh_h")"
bad receipt "alg SLH-DSA over an Ed25519 signature" "$(as_receipt "$slh_h")"
bad checkpoint "no tag" "$(arr "$ed_h" "$empty" "$root" "$ed_sig")"
bad checkpoint "tag 98" "$(tag 98 "$(arr "$ed_h" "$empty" "$root" "$ed_sig")")"
bad checkpoint "five elements" "$(tag 18 "$(arr "$ed_h" "$empty" "$root" "$ed_sig" "$zero")")"
bad checkpoint "root detached" "$(tag 18 "$(arr "$ed_h" "$empty" "$null" "$ed_sig")")"
bad checkpoint "root of 31 bytes" "$(tag 18 "$(arr "$ed_h" "$empty" "$(bstr "$(fill 31)")" "$ed_sig")")"
bad checkpoint "a proof in the unprotected header" "$(tag 18 "$(arr "$ed_h" "$inclusion" "$root" "$ed_sig")")"
receipt_with() { tag 18 "$(arr "$ed_h" "$1" "$null" "$ed_sig")"; }
bad receipt "no tag" "$(arr "$ed_h" "$inclusion" "$null" "$ed_sig")"
bad receipt "tag 98" "$(tag 98 "$(arr "$ed_h" "$inclusion" "$null" "$ed_sig")")"
bad receipt "root attached" "$(tag 18 "$(arr "$ed_h" "$inclusion" "$root" "$ed_sig")")"
bad receipt "unprotected header empty" "$(receipt_with "$empty")"
bad receipt "unprotected header with another label" "$(receipt_with "$(map "$kid" "$kid16" "$(int 396)" "$(map 20 "$(arr "$(bstr "$proof")")")")")"
bad receipt "vdp a list" "$(receipt_with "$(map "$(int 396)" "$(arr "$(bstr "$proof")")")")"
bad receipt "vdp of consistency proofs, -2" "$(receipt_with "$(map "$(int 396)" "$(map 21 "$(arr "$(bstr "$proof")")")")")"
bad receipt "vdp with consistency proofs too" "$(receipt_with "$(map "$(int 396)" "$(map 20 "$(arr "$(bstr "$proof")")" 21 "$(arr "$(bstr "$proof")")")")")"
bad receipt "no inclusion proof" "$(receipt_with "$(vdp "$(arr)")")"
bad receipt "two inclusion proofs" "$(receipt_with "$(vdp "$(arr "$(bstr "$proof")" "$(bstr "$proof")")")")"
bad receipt "proof an array, not bytes" "$(receipt_with "$(vdp "$(arr "$proof")")")"
bad receipt "proof with a byte after it" "$(receipt_with "$(vdp "$(arr "$(bstr "${proof}00")")")")"
bad receipt "proof with an empty path" "$(receipt_with "$(vdp "$(arr "$(bstr "$(arr 03 02 "$(arr)")")")")")"

# The two objects presented as evidence, and the anchor's checkpoints.
receipts_label=$(int 394) registered=$(int -65541)
ed_receipt=$(bstr "$(as_receipt "$ed_h")") slh_receipt=$(bstr "$(as_slh_receipt "$slh_h")")
both=$(arr "$ed_receipt" "$slh_receipt")
bad_receipt=$(bstr "$(as_receipt "$(bstr "$(map "${ed_header[@]}" 05 "$zero")")")")
for kind in device-cert frame; do
  rule=$kind-evidence payload=$(bstr "$(vector "$kind.payload.cbor")")
  body=("$alg" "$ed" "$crit" "$crit_fmt" "$type" "$(tstr "$(content_type "$kind")")" "$kid" "$kid16" "$fmt" "$two")
  statement() { tag 18 "$(arr "$(bstr "$(map "${body[@]}")")" "$1" "$payload" "$ed_sig")"; }
  good "$rule" "the evidence the cases below break" "$(statement "$(map "$receipts_label" "$both" "$registered" 05)")"
  bad "$rule" "unprotected header empty" "$(statement "$empty")"
  bad "$rule" "no receipts" "$(statement "$(map "$registered" 05)")"
  bad "$rule" "no registration time" "$(statement "$(map "$receipts_label" "$both")")"
  bad "$rule" "registration time true" "$(statement "$(map "$receipts_label" "$both" "$registered" f5)")"
  bad "$rule" "registration time a float" "$(statement "$(map "$receipts_label" "$both" "$registered" "$float2")")"
  bad "$rule" "another unprotected label" "$(statement "$(map "$kid" "$kid16" "$receipts_label" "$both" "$registered" 05)")"
  bad "$rule" "unprotected label 1000" "$(statement "$(map "$receipts_label" "$both" "$(int 1000)" "$zero" "$registered" 05)")"
  bad "$rule" "receipts an empty list" "$(statement "$(map "$receipts_label" "$(arr)" "$registered" 05)")"
  bad "$rule" "the Ed25519 receipt alone" "$(statement "$(map "$receipts_label" "$(arr "$ed_receipt")" "$registered" 05)")"
  bad "$rule" "the SLH-DSA receipt first" "$(statement "$(map "$receipts_label" "$(arr "$slh_receipt" "$ed_receipt")" "$registered" 05)")"
  bad "$rule" "three receipts" "$(statement "$(map "$receipts_label" "$(arr "$ed_receipt" "$slh_receipt" "$slh_receipt")" "$registered" 05)")"
  bad "$rule" "a receipt not in bytes" "$(statement "$(map "$receipts_label" "$(arr "$(as_receipt "$ed_h")" "$slh_receipt")" "$registered" 05)")"
  bad "$rule" "a receipt whose header holds label 5" "$(statement "$(map "$receipts_label" "$(arr "$bad_receipt" "$slh_receipt")" "$registered" 05)")"
  body=("${body[@]}" 05 "$zero")
  bad "$rule" "protected header with label 5" "$(statement "$(map "$receipts_label" "$both" "$registered" 05)")"
done
ed_checkpoint=$(bstr "$(as_checkpoint "$ed_h")") slh_checkpoint=$(bstr "$(as_slh_checkpoint "$slh_h")")
anchor() { map 01 "$(arr "$@")" 02 "$(arr "$hash")" 03 "$(arr "$(bstr 00)" "$(bstr 00)")"; }
good anchor "the anchor the cases below break" "$(anchor "$ed_checkpoint" "$slh_checkpoint")"
bad anchor "checkpoints that are not CBOR" "$(anchor "$(bstr ff)" "$(bstr ff)")"
bad anchor "the SLH-DSA checkpoint first" "$(anchor "$slh_checkpoint" "$ed_checkpoint")"
bad anchor "the Ed25519 checkpoint alone" "$(anchor "$ed_checkpoint")"
bad anchor "the Ed25519 checkpoint twice" "$(anchor "$ed_checkpoint" "$ed_checkpoint")"
bad anchor "receipts for checkpoints" "$(anchor "$ed_receipt" "$slh_receipt")"

# A log key's roles and a log entry's kind, each a single number.
log_key() { map 01 "$hash" 02 "$hash" 03 "$1"; }
good release-key "the log key the case below breaks" "$(log_key "$(int 32)")"
bad release-key "roles 32.0, a float" "$(log_key "$float32")"
genesis_entry() { arr "$1" "$hash" 05; }
frame_entry() { arr "$1" "$hash" 05 "$kid16" "$kid16" 00 01 02; }
device_cert_entry() { arr "$1" "$hash" 05 "$kid16" 01; }
good log-entry "the genesis entry the case below breaks" "$(genesis_entry 00)"
bad log-entry "genesis of kind 0.0, a float" "$(genesis_entry "$float0")"
good log-entry "the frame entry the case below breaks" "$(frame_entry 01)"
bad log-entry "frame of kind 1.0, a float" "$(frame_entry "$float1")"
good log-entry "the device certificate entry the case below breaks" "$(device_cert_entry 02)"
bad log-entry "device certificate of kind 2.0, a float" "$(device_cert_entry "$float2")"

# The tool runs side by side, on a few instances each time. Few, because what it says of a list
# that does not match quotes, escaped again, all it said of lists before, and soon runs to
# megabytes; a header with no fault in its `crit` holds no such list. It says so once for each
# instance that it refuses, so a run that broke off for another reason (a schema it cannot
# parse, say) does not pass for a refusal.
refusals() { grep -ac '^CDDL validation failure (' "$1" || true; }
judge() { # <file> ...: instances of one rule, all good or all bad
  local schema="${1%/*}/schema.cddl" out="$1.out" rule path what
  rule="${1%/*}" rule="${rule##*/}"
  case $1 in
    *.good.cbor) if cddl "$schema" validate "$@" > "$out" 2>&1; then return; fi ;;
    *) cddl "$schema" validate "$@" > "$out" 2>&1 || true
      if [[ $(refusals "$out") == "$#" ]]; then return; fi ;;
  esac
  for path in "$@"; do # which one it was
    what=$(< "${path%.cbor}.txt")
    if cddl "$schema" validate "$path" > "$out" 2>&1; then
      if [[ $path == *.bad.cbor ]]; then echo "FAIL  $rule accepts: $what"; fi
    elif [[ $(refusals "$out") != 1 ]]; then
      echo "FAIL  $rule, the tool stopped at: $what"; tail -n 5 "$out" | cut -c 1-300
    elif [[ $path == *.good.cbor ]]; then echo "FAIL  $rule refuses: $what"; fi
  done
}
export -f judge refusals
for dir in "$tmp"/built/*; do
  schema "${dir##*/}"
  mv "$tmp/schema.cddl" "$dir/schema.cddl"
  case $dir in *-protected) few=16 lists=4 ;; */signed-*) few=2 lists=2 ;; *) few=1 lists=1 ;; esac
  find "$dir" -name '*.good.cbor' | sort | xargs -n 16
  for path in "$dir"/*.bad.cbor; do
    if grep -q '^crit' "${path%.cbor}.txt"; then echo "$path"; fi
  done | xargs -r -n "$lists"
  for path in "$dir"/*.bad.cbor; do
    if ! grep -q '^crit' "${path%.cbor}.txt"; then echo "$path"; fi
  done | xargs -r -n "$few"
done | xargs -P "$(nproc)" -L 1 bash -c 'judge "$@"' judge > "$tmp/failures" ||
  echo "FAIL  the instances could not be run" >> "$tmp/failures"
if [[ -s "$tmp/failures" ]]; then cat "$tmp/failures"; exit 1; fi
for dir in "$tmp"/built/*; do
  echo "ok    built ${dir##*/}: $(find "$dir" -name '*.good.cbor' | wc -l) accepted," \
    "$(find "$dir" -name '*.bad.cbor' | wc -l) refused"
done
