@AGENTS.md

## Claude Code specifics

- Skill `next-task` (`.claude/skills/next-task/SKILL.md`) is how any session takes work from the
  SerenLink V3 Project. "Take the next Ready issue" means: invoke it.
- Path rules in `.claude/rules/` load when you touch matching files.
- Hooks in `.claude/settings.json` refuse commit messages with Claude trailers. Don't work around them.
- Work in a worktree of your own, never in the main checkout.
- Explore and Plan subagents don't see this file or AGENTS.md: brief them with the hard rules.
- `scripts/check-agent-docs.py` enforces budgets (AGENTS.md 120 lines, this file 40, a rule 60,
  a skill 120) and that every path these files name exists.
