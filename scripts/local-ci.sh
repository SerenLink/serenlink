#!/usr/bin/env bash
# Run the slow CI checks (scripts/ci-checks.sh rust, verifier and hunt) here instead of on
# GitHub's slow runners, then sign HEAD with the local CI key so that PR CI skips them
# (scripts/verify-local-ci.sh says when).
#
#   scripts/local-ci.sh            after the last commit, before `git push`
#   scripts/local-ci.sh --verify   would CI accept HEAD, given origin/main as it is now?
#
# The checks run on a clean export of HEAD's tree, in a dev shell that inherits nothing from this
# environment, so an edited worktree or a stray env var cannot make a pass. Cargo gets a
# CARGO_HOME of its own, and the run refuses while cargo, clippy or rustfmt config outside the
# export (e.g. ~/.cargo/config.toml) would apply. HEAD is then re-signed with the local CI key, in
# place of the usual signing key: same tree, parents, author and message. The index and worktree
# are left alone. A commit already pushed is refused, since re-signing it would need a force-push.
#
# The key is ~/.config/serenlink/local-ci_ed25519; its public half is listed in
# .github/local-ci/allowed_signers. Use it only through this script: a signature from it tells CI
# that the checks passed.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
key=$HOME/.config/serenlink/local-ci_ed25519

if [ "${1:-}" = --verify ]; then
  git fetch -q origin main
  merge=$(git commit-tree --no-gpg-sign -m 'local CI: the merge CI would test' -p origin/main -p HEAD \
    "$(git merge-tree --write-tree origin/main HEAD)")
  # main's copy of the check, as CI runs it.
  exec bash <(git show origin/main:scripts/verify-local-ci.sh) origin/main HEAD "$merge"
fi
[ $# -eq 0 ] || { echo "usage: $0 [--verify]" >&2; exit 2; }

[ -f "$key" ] || { echo "no local CI key at $key; create it with:
  ssh-keygen -t ed25519 -N '' -C serenlink-local-ci -f $key" >&2; exit 1; }

head=$(git rev-parse HEAD)
tree=$(git rev-parse "$head^{tree}")
git fetch -q origin
if [ -n "$(git branch -r --contains "$head")" ]; then
  echo "HEAD ($(git rev-parse --short HEAD)) is already pushed: signing it would need a force-push.
Run this after your next commit, before pushing it." >&2
  exit 1
fi
git diff --quiet HEAD -- || echo "note: uncommitted changes are not tested; only HEAD is" >&2

cache=${XDG_CACHE_HOME:-$HOME/.cache}/serenlink-local-ci
mkdir -p "$cache"
exec 9>"$cache/lock"
flock -n 9 || { echo "another local CI run holds $cache/lock; waiting" >&2; flock 9; }

# One fixed path and target dir, so cargo reuses the dependencies' builds between runs. The tree
# is checked out as CI checks it out (not `git archive`, which honours export-ignore), and every
# file is new, so cargo rebuilds the workspace crates rather than trusting another run's build.
src=$cache/src
rm -rf "$src"
mkdir -p "$src"
index=$(mktemp)
GIT_INDEX_FILE=$index git read-tree "$head"
GIT_INDEX_FILE=$index git --work-tree="$src" checkout-index -a -f
rm -f "$index"
export CARGO_TARGET_DIR=$cache/target
# Config from outside the export would change what the checks do: cargo reads .cargo/config.toml
# (aliases, target runners) and clippy and rustfmt their .toml from every directory above the
# workspace (the export is under $HOME, so ~/.cargo too), cargo also $CARGO_HOME's, and rustfmt
# falls back to ~/.rustfmt.toml, ~/rustfmt.toml and ~/.config/rustfmt/. So a CARGO_HOME of our
# own, and none of those files may exist. The walk takes the physical path, as the tools do.
export CARGO_HOME=$cache/cargo-home
outside=("$CARGO_HOME/config" "$CARGO_HOME/config.toml" "$HOME/.rustfmt.toml" "$HOME/rustfmt.toml"
         "$HOME/.config/rustfmt/rustfmt.toml" "$HOME/.config/rustfmt/.rustfmt.toml")
d=$(cd "$src" && pwd -P)
while [ "$d" != / ]; do
  d=$(dirname "$d")
  for f in .cargo/config .cargo/config.toml clippy.toml .clippy.toml rustfmt.toml .rustfmt.toml; do
    outside+=("${d%/}/$f")
  done
done
for f in "${outside[@]}"; do
  [ ! -e "$f" ] || { echo "the checks would read $f; move it aside, then rerun" >&2; exit 1; }
done
echo "local CI: checking $(git rev-parse --short "$head") in $src"
# bash -c whose stdin is a socket takes itself for an ssh session and, at SHLVL below 2 (which
# --ignore-environment gives it), sources /etc/bashrc and ~/.bashrc: they reset PATH, and the dev
# shell's cargo is gone. Some callers' stdin is a socket (an agent's shell tool, for some
# commands), so --norc, and the checks get /dev/null, which is all they need.
nix develop "path:$src" --ignore-environment --keep HOME --keep CARGO_TARGET_DIR --keep CARGO_HOME \
  -c bash --norc -c 'cd "$1" && scripts/ci-checks.sh rust && scripts/ci-checks.sh verifier &&
    scripts/ci-checks.sh hunt' \
  _ "$src" </dev/null

# Re-sign HEAD exactly as it was; update-ref refuses if HEAD moved during the run.
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
git cat-file commit "$head" | sed '1,/^$/d' >"$msg"
author=$(git cat-file commit "$head" | sed -n '/^$/q; s/^author //p')
[[ $author =~ ^(.*)\ \<(.*)\>\ ([0-9]+\ [-+][0-9]{4})$ ]] \
  || { echo "cannot read the author of $head: $author" >&2; exit 1; }
parents=()
for p in $(git rev-parse "$head^@"); do parents+=(-p "$p"); done
signed=$(
  GIT_AUTHOR_NAME=${BASH_REMATCH[1]} GIT_AUTHOR_EMAIL=${BASH_REMATCH[2]} GIT_AUTHOR_DATE=${BASH_REMATCH[3]} \
  git -c gpg.format=ssh -c user.signingkey="$key" commit-tree -S "${parents[@]}" -F "$msg" "$tree"
)
git update-ref -m "local CI: checks passed, signed" HEAD "$signed" "$head"
echo "local CI: passed; HEAD is now $(git rev-parse --short HEAD), signed with the local CI key. Push it."
