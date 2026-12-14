---
name: next-task
description: Use when asked to take, pick up or continue work on the SerenLink V3 Project ("take the next Ready issue", "work on #12"). Picks the issue, works it test-first in a worktree, opens the PR, gets it reviewed and moves the issue through the board.
---
# Take the next task from the SerenLink V3 Project

The Project (org `serenlink`, project 1) holds work state; specs, plans and ADRs in the repo hold
what and why. An issue only links to them. If an issue and its spec disagree, the spec wins:
stop and comment on the issue rather than guess.

## 1. Pick
- Given an issue URL, take that one. Otherwise `scripts/project.py next --repo serenlink/serenlink`
  (it refuses when 3 issues are already In progress, and skips issues whose `Blocked by:` are open).
- Read the issue, then **everything it links** (plan task, spec section, ADRs). The plan task is
  the recipe: follow its steps and interfaces exactly.
- Kind `decision` or `spec`, or Status other than Ready: not yours. Stop and say so.
- `scripts/project.py set <issue-url> Status="In progress"`, and assign yourself:
  `gh issue edit <n> --add-assignee @me`.

## 2. Work
- New worktree from up-to-date `main`, branch `<issue-number>-<short-slug>`.
- Test first (superpowers:test-driven-development): the failing test, then the code.
- Run the checks CI runs (AGENTS.md, "Commands") before every commit. One logical change per commit;
  message style `<crate or area>: <what>`; no Claude co-author or session trailers.
- Stay inside the issue's "Files" and "Out of scope". Found something else? Open a new issue
  (template "agent task", Status Inbox) and link it; don't fix it here.

## 3. Hand over
- Push and open a PR: title as the issue, body from the PR template, `Closes <issue-url>`.
- Review: dispatch a Claude code-review agent on the diff (superpowers:requesting-code-review),
  and run Copilot CLI as a second model (`copilot -p "Review this diff for bugs: $(git diff main...)"`).
  Fix what holds up (superpowers:receiving-code-review); note what you rejected and why in the PR.
- `scripts/project.py set <issue-url> Status="In review"`.
- **Owner gate.** If the PR touches a CODEOWNERS path (`.github/CODEOWNERS`) or the issue has the
  label `owner-gate`, stop here: the owner merges. Otherwise, once CI is green:
  `gh pr merge --auto --rebase` (this public repo allows rebase merges only: a squash commit
  would be authored with the account's email, not the commits' noreply address).
- Report: the PR URL, the checks run with their results, and anything left open.

## Never
- Change a spec, an ADR or a committed test vector to make code pass.
- Merge red CI, or disable a check.
- Push to `main` directly.
