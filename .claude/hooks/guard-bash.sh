#!/usr/bin/env bash
# PreToolUse(Bash): refuse a git commit whose command carries a Claude co-author or session
# trailer. This repository's history never holds them (and the public guard fails on them).
set -uo pipefail
cmd=$(jq -r '.tool_input.command // ""')
deny() { jq -n --arg r "$1" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}'; exit 0; }
if grep -qE '(^|[;&|(])[[:space:]]*git([[:space:]]+-[^[:space:]]+)*[[:space:]]+commit' <<<"$cmd" \
   && grep -qiE 'Co-Authored-By:.*(Claude|anthropic)|Claude-Session:|noreply@anthropic\.com' <<<"$cmd"; then
  deny "Commits here carry no Claude co-author or session trailers. Remove those lines and commit again."
fi
# The local CI key's signature tells CI the slow checks passed: only scripts/local-ci.sh uses it.
if grep -qE 'local-ci_ed25519([^.]|$)' <<<"$cmd"; then
  deny "The local CI key is used only by scripts/local-ci.sh, which signs after the checks pass. Run that script instead."
fi
exit 0
