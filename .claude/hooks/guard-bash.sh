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
exit 0
