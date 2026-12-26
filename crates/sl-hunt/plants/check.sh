#!/usr/bin/env bash
# Prove the oracle has teeth. Each plant is a patch that adds a known bug. Applied to a
# scratch copy of the workspace, it must make the hunt fail, with one of the expected
# invariants, on at least one seed that passes without it. Comparing against an unplanted
# control run keeps the check valid while real findings make some seeds fail anyway.
#
# Run in the dev shell:  nix develop -c crates/sl-hunt/plants/check.sh
# SEEDS=0..400 widens the seed range.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
seeds=${SEEDS:-0..200}
work=$(mktemp -d "${TMPDIR:-/tmp}/sl-plants.XXXXXX")
trap 'rm -rf "$work"' EXIT
targets=$root/target/plants

# name | profile | expected invariants | extra flags. A plant with a bug for each server is run on both.
plants=(
    "trim-on-commit|baseline|PrematureTrim SilentLoss|"
    "no-dedup|identity|Duplicate|"
    "silent-evict|baseline|PrematureTrim SilentLoss|--capacity 65536 --without PowerCut"
    "resume-from-sent|link|PrematureTrim Undelivered|"
    "hidden-outage|baseline|HiddenOutage|"
    "jump-unsealed|storage|HiddenOutage|"
    "revoked-welcomed|everything|WrongState|"
    "revoked-welcomed|gateway|WrongState|--server gateway"
    "hold-credited|everything|WrongState|"
    "hold-credited|gateway|WrongState|--server gateway"
    "stolen-refused|everything|UnexpectedAlert|"
    "stolen-refused|gateway|UnexpectedAlert|--server gateway"
    "stale-applied|control|BadApply|--server gateway"
    "stale-deferred|control|BadApply|--server gateway"
    "storage-failed|control|UnexpectedAlert|--server gateway"
    "later-backlog|credit|CreditClose|--server gateway"
    "quota-ignored|everything|WrongCredit|"
    "quota-ignored|byzantine|WrongCredit|--server gateway"
    "release-forgets-credit|everything|WrongCredit|"
    "release-forgets-credit|byzantine|WrongCredit|--server gateway"
    "silent-drop|storage|SilentDrop|"
    "jump-undeclared|storage|PrematureTrim SilentLoss|"
)

# Copied with new times (-m), and the control and the plants each get a target directory: cargo
# sees the copies as one workspace and judges by time, so it would take another copy's build,
# bug included, for this one's.
copy_tree() {
    mkdir -p "$1"
    tar -C "$root" --exclude=target -cf - Cargo.toml Cargo.lock crates | tar -xmf - -C "$1"
}

# Prints "<seed> <invariant>" for every failing seed.
failing_seeds() {
    local dir=$1 profile=$2 extra=$3
    # The hunt exits non-zero whenever a seed fails, which is the point; only its output matters.
    { (cd "$dir" && CARGO_TARGET_DIR="$targets/$(basename "$dir")" cargo run -q --release -p sl-hunt -- \
        run --profile "$profile" --seeds "$seeds" --stop-after 99 $extra) || true; } |
        sed -n 's/^seed \([0-9]*\): \([A-Za-z]*\):.*/\1 \2/p'
}

copy_tree "$work/control"
failed=0
for entry in "${plants[@]}"; do
    IFS='|' read -r name profile expected extra <<<"$entry"
    control=$(failing_seeds "$work/control" "$profile" "$extra" | cut -d' ' -f1 | sort -u)

    rm -rf "$work/plant"
    copy_tree "$work/plant"
    patch -s -d "$work/plant" -p1 <"$here/$name.patch"
    planted=$(failing_seeds "$work/plant" "$profile" "$extra")

    caught=""
    while read -r seed invariant; do
        [ -z "$seed" ] && continue
        if grep -qx "$seed" <<<"$control"; then
            continue
        fi
        for want in $expected; do
            if [ "$invariant" = "$want" ]; then
                caught="seed $seed $invariant"
                break 2
            fi
        done
    done <<<"$planted"

    if [ -n "$caught" ]; then
        echo "caught   $name ($caught)"
    else
        echo "MISSED   $name: no seed in $seeds failed with [$expected] that passes unplanted"
        failed=1
    fi
done
exit $failed
