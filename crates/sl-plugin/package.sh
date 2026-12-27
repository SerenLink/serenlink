#!/usr/bin/env bash
# Builds the plugin's npm package, in the flake's `plugin` shell:
#
#   nix develop .#plugin -c crates/sl-plugin/package.sh TRUST_STORE DEV_ROOT OUT_DIR
#
# TRUST_STORE is what a device starts from. DEV_ROOT is one more root certificate (DER), which makes
# it a development build with another name; "" for none. Leaves the package's folder and the .tgz
# that SignalK can install in OUT_DIR.
set -euo pipefail
trust_store=$(realpath "$1") dev_root=${2:+$(realpath "$2")} out=$(realpath -m "$3")
cd "$(dirname "$0")/../.."

limit=$((2 * 1024 * 1024))
name=signalk-serenlink${dev_root:+-dev}

# Both always set: one from the caller's environment must not get into the package.
export SL_PLUGIN_TRUST_STORE=$trust_store SL_PLUGIN_DEV_ROOT=$dev_root
cargo build -p sl-plugin --lib --locked --target wasm32-wasip1 --profile plugin

rm -rf "$out/package" && mkdir -p "$out/package"
wasm-opt -Oz --all-features -o "$out/package/plugin.wasm" \
  "${CARGO_TARGET_DIR:-target}/wasm32-wasip1/plugin/sl_plugin.wasm"
size=$(stat -c %s "$out/package/plugin.wasm")
echo "plugin.wasm: $size bytes of $limit"
((size <= limit)) || { echo "the plugin is too large" >&2; exit 1; }
node --no-warnings crates/sl-plugin/signalk/check.mjs "$out/package/plugin.wasm" \
  "$([[ -n $dev_root ]] && echo development || echo production)"

version=$(cargo metadata --no-deps --format-version 1 |
  python3 -c 'import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "sl-plugin"))')
NAME=$name VERSION=$version python3 - crates/sl-plugin/package/package.json \
  "$out/package/package.json" <<'PY'
import json, os, sys
manifest = json.load(open(sys.argv[1]))
manifest["name"], manifest["version"] = os.environ["NAME"], os.environ["VERSION"]
json.dump(manifest, open(sys.argv[2], "w"), indent=2)
PY
cp crates/sl-plugin/package/README.md LICENSE "$out/package/"
(cd "$out" && npm pack --silent ./package)
