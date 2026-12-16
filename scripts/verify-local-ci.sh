#!/usr/bin/env bash
# Did the slow checks already pass locally for exactly what this PR merges?
#
#   scripts/verify-local-ci.sh BASE HEAD MERGE
#
# BASE is the PR's base commit, HEAD its last commit, MERGE GitHub's merge of the two (what CI
# checks out). Prints exactly one line, `attested=true` or `attested=false`, and the reason on
# stderr. It always exits 0: any doubt is `false`, and CI then runs the full checks.
#
# `true` needs all of:
# - HEAD is signed (git's SSH signing) by a key in .github/local-ci/allowed_signers *as on BASE*.
#   Only scripts/local-ci.sh signs with that key, after the checks pass on a clean export of HEAD.
#   The file is read from BASE, never from the PR, so a PR cannot list its own key.
# - MERGE has the same tree as HEAD, i.e. the branch is up to date with its base: the tree that was
#   tested is the tree that merges.
# - The PR leaves the check commands, the test runner's config, the dev shell and CI alone (else
#   they would vouch for themselves).
# - The PR leaves cargo, lint and toolchain config alone (.cargo, directory or symlink;
#   clippy.toml, rustfmt.toml, rust-toolchain), at any depth.
# - The PR leaves uv config alone (uv.toml, pyproject.toml), at any depth.
# - The PR leaves virtual environments alone (.venv, pyvenv.cfg), at any depth.
# - The PR adds or changes no symlink (whatever its target).
set -uo pipefail

no() { echo "local CI: $1; running the full checks" >&2; echo attested=false; exit 0; }

base=${1:-} head=${2:-} merge=${3:-}
for rev in "$base" "$head" "$merge"; do
  [ -n "$rev" ] && git rev-parse -q --verify "$rev^{commit}" >/dev/null \
    || no "commit '$rev' not found"
done

[ "$(git rev-parse "$merge^{tree}")" = "$(git rev-parse "$head^{tree}")" ] \
  || no "the merge differs from the PR's last commit (branch behind its base?)"

signers=$(mktemp) || no "mktemp failed"
trap 'rm -f "$signers"' EXIT
git show "$base:.github/local-ci/allowed_signers" >"$signers" 2>/dev/null \
  || no "no .github/local-ci/allowed_signers on the base"

status=$(git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" \
  log -1 --format='%G?' "$head" 2>/dev/null) || no "git could not check the signature"
[ "$status" = G ] || no "the PR's last commit has no good signature from a local CI key (status '$status')"

# The local run used the PR's own check commands, test runner config and dev shell: a PR that
# changes them is checked here, so a weakened check cannot attest itself.
# .config is nextest's config directory (whole, so a symlink in its place counts too).
git diff --quiet "$base" "$head" -- scripts/ci-checks.sh scripts/local-ci.sh scripts/verify-local-ci.sh \
  .config flake.nix flake.lock .github/ 2>/dev/null \
  || no "the PR changes how the checks run"

# Config that cargo, clippy and rustfmt read from the tree changes what the checks do: a .cargo/
# alias or target runner can stand in for the test run, a clippy.toml or rustfmt.toml loosens
# lints or formatting. clippy and rustfmt read theirs from crate directories too, so any depth.
# `**/.cargo` is a symlink in .cargo's place, `**/.cargo/**` what is in the directory.
git diff --quiet "$base" "$head" -- ':(glob)**/.cargo' ':(glob)**/.cargo/**' \
  ':(glob)**/clippy.toml' ':(glob)**/.clippy.toml' ':(glob)**/rustfmt.toml' \
  ':(glob)**/.rustfmt.toml' ':(glob)**/rust-toolchain' ':(glob)**/rust-toolchain.toml' 2>/dev/null \
  || no "the PR changes cargo, lint or toolchain config"

# uv reads uv.toml, and [tool.uv] in pyproject.toml (index-url, override-dependencies, ...), from
# the directory it runs in and every one above. ci-checks.sh runs it with --no-config, so they
# should change nothing; a PR that changes them still does not attest itself.
git diff --quiet "$base" "$head" -- ':(glob)**/uv.toml' ':(glob)**/pyproject.toml' 2>/dev/null \
  || no "the PR changes uv config"

# uv run uses a virtual environment it finds in the directory it runs in or above: a .venv, or the
# directory itself if it holds a pyvenv.cfg; its interpreter can be a script, and a .pth in its
# site-packages runs code at start-up. ci-checks.sh names its interpreter by path and runs with
# --isolated, so neither should run; a PR that changes one still does not attest itself.
# `**/.venv` is a file or symlink in .venv's place, `**/.venv/**` what is in the directory.
git diff --quiet "$base" "$head" -- ':(glob)**/.venv' ':(glob)**/.venv/**' \
  ':(glob)**/pyvenv.cfg' 2>/dev/null \
  || no "the PR changes a virtual environment"

# scripts/local-ci.sh exports HEAD with its symlinks as they are, so a link (to an absolute path,
# or up out of the tree) can make the local run check files CI never sees. Any entry the PR leaves
# as a symlink (mode 120000) counts, whatever its target: added, retargeted, renamed or replacing a
# file. Removing a link, or replacing one with a file, brings nothing in; submodules are 160000.
# --no-renames so a rename shows as the add it is, whatever diff.renames says.
raw=$(git diff --raw --no-renames "$base" "$head" 2>/dev/null) \
  || no "git could not diff the PR"
# A here-string, not a pipe: awk stops at the first link, and a failing awk must not read as none.
link=$(awk -F '\t' '$1 ~ /^:[0-7]+ 120000 / { print $2; exit }' <<<"$raw") \
  || no "could not read the diff for symlinks"
[ -z "$link" ] || no "the PR adds or changes a symlink ($link)"

echo "local CI: $(git rev-parse --short "$head") passed the checks locally; skipping them here" >&2
echo attested=true
