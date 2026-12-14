#!/usr/bin/env bash
# Public guard. This whole repository is public, history included, so nothing private may enter
# it: no hostnames, private IPs, personal names, ops detail, keys or secrets.
#
# Generic patterns live here. The private ones (hostnames, names) cannot: they come from the
# environment variable PUBLIC_GUARD_PATTERNS, an extended regex. CI fills it from the repository
# secret of the same name; locally, export it from the private patterns file in the cloud repo.
#
# Usage: scripts/check-public.sh [<base-rev>]
#   Checks the tree at HEAD, then every commit in <base-rev>..HEAD (diffs and messages).
#   Without <base-rev>, checks the whole history.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

patterns='10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+'
patterns="$patterns|BEGIN [A-Z ]*PRIVATE KEY|BEGIN CERTIFICATE|JWT_SECRET|eyJ[A-Za-z0-9_-]{10,}\.eyJ"
patterns="$patterns|postgres(ql)?://[^@ ]*:[^@ ]*@|/home/[a-z]+/"
if [ -n "${PUBLIC_GUARD_PATTERNS:-}" ]; then
  patterns="$patterns|$PUBLIC_GUARD_PATTERNS"
else
  echo "note: PUBLIC_GUARD_PATTERNS is not set; only the generic patterns are checked" >&2
fi
# Commit messages are also checked for Claude co-author and session trailers.
msg_patterns="$patterns|Co-Authored-By:.*(Claude|anthropic)|Claude-Session:|noreply@anthropic"
self=':!scripts/check-public.sh'
range=${1:+$1..HEAD}
fail=0

rc=0; git grep -nIiE "$patterns" HEAD -- . "$self" || rc=$?
case $rc in 0) echo "the tree at HEAD holds something private (above)" >&2; fail=1 ;; 1) ;; *) exit 2 ;; esac

hist=$(git log -p --format='commit %h' -i -G"$patterns" "${range:-HEAD}" -- . "$self")
if [ -n "$hist" ]; then
  grep -iE "^commit |$patterns" <<<"$hist" >&2 || true
  echo "history holds something private (commits above)" >&2; fail=1
fi

rc=0
hits=$(git log --format='commit %h%n%B' "${range:-HEAD}" | grep -iE -B1 "$msg_patterns" | grep -v '^--$') || rc=$?
case $rc in 0) echo "$hits" >&2; echo "commit messages hold something private (above)" >&2; fail=1 ;; 1) ;; *) exit 2 ;; esac

rc=0
# A GitHub noreply address names only the login, which GitHub shows anyway: not matched.
who=$(git log --format='%an <%ae> | %cn <%ce>' "${range:-HEAD}" | sort -u \
  | sed -E 's/<[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com>/<noreply>/g' | grep -iE "$patterns") || rc=$?
case $rc in 0) echo "$who" >&2; echo "author or committer identities would publish something private (above)" >&2; fail=1 ;; 1) ;; *) exit 2 ;; esac

rc=0; bad=$(git ls-tree -r --name-only HEAD | grep -iE '\.(pem|key|p12|der|env|seed)$') || rc=$?
case $rc in 0) echo "$bad" >&2; echo "key or secret files are tracked (above)" >&2; fail=1 ;; 1) ;; *) exit 2 ;; esac

if [ "$fail" -ne 0 ]; then echo "public guard: FAILED" >&2; exit 1; fi
echo "public guard: clean"
