---
name: next-task
description: Use when asked to take, pick up or continue work on the SerenLink V3 Project ("take the next Ready issue", "work on #12"). Picks the issue, works it test-first in a worktree, opens the PR, gets it reviewed and moves the issue through the board.
---
# Take the next task from the SerenLink V3 Project

The Project (org `serenlink`, project 1) holds work state; specs, plans and ADRs in the repo hold
what and why. An issue only links to them. If an issue or a plan task disagrees with the spec,
the spec wins, but you don't decide how: stop, comment on the issue and ask the owner, even when
the fix looks obvious (a review finding that the plan's code breaks the spec included).

## 1. Pick
- First bring the main checkout up to date, since this skill and the docs are read from it:
  `git -C "$(git worktree list --porcelain | sed -n '1s/^worktree //p')" pull --ff-only`.
  If this file changed, read it again before going on. If the pull fails (not on `main`, local
  changes, diverged), stop and tell the owner; don't repair the checkout.
- Then `scripts/project.py sweep`: it moves In review issues whose PR has merged to Done, since
  the owner may merge after the session that opened the PR has gone.
- Given an issue URL, take that one. Otherwise `scripts/project.py next --repo serenlink/serenlink`
  (it refuses when 3 issues are already In progress, and skips issues whose `Blocked by:` are open).
- Read the issue, then **everything it links** (plan task, spec section, ADRs). The plan task is
  the recipe: follow its steps and interfaces exactly.
- Kind `decision` or `spec`, or Status other than Ready: not yours. Stop and say so.
- `scripts/project.py set <issue-url> Status="In progress"`, and assign the commit author
  (the App cannot be an assignee, so `@me` fails):
  `gh issue edit <n> --add-assignee "$(git config user.email | sed -nE 's/^[0-9]+\+(.+)@users\.noreply\.github\.com$/\1/p')"`

## 2. Work
- New worktree with its own branch, not tracking main (so a bare `git push` can never hit main):
  `git fetch && git worktree add --no-track -b <n>-<slug> .claude/worktrees/<n>-<slug> origin/main`,
  then `git push -u origin <n>-<slug>` on first push.
- Test first (superpowers:test-driven-development): the failing test, then the code.
- Run the checks CI runs (AGENTS.md, "Commands") before every commit. One logical change per commit;
  message style `<crate or area>: <what>`; no Claude co-author or session trailers.
- Stay inside the issue's "Files" and "Out of scope". Found something else? Open a new issue
  (template "agent task", Status Inbox) and link it; don't fix it here.

## 3. Hand over
- Before every push, `scripts/local-ci.sh`: it runs CI's slow checks on a clean copy of HEAD and
  signs HEAD, so the PR's `rust` and `verifier` jobs skip them. Red: fix it, commit, run it again.
- Push and open a PR: title as the issue, body from the PR template, `Closes <issue-url>`.
- Review: dispatch a Claude code-review agent on the diff (superpowers:requesting-code-review),
  and run Copilot CLI as a second model (`env -u GH_TOKEN copilot -p "Review this diff for bugs: $(git diff origin/main...HEAD)"`:
  `GH_TOKEN` is the App's token, which has no Copilot access; it reads the diff but
  cannot run commands non-interactively, so say so in the PR).
  Fix what holds up (superpowers:receiving-code-review); note what you rejected and why in the PR.
- `scripts/project.py set <issue-url> Status="In review"`.
- Merge: `gh pr merge --auto --rebase` (rebase merges only here: a squash commit would be
  authored with an account email, not the commits' noreply address). It completes on its own
  once CI is green and, for a gated PR, once the owner approves.
- **Owner gate.** If the PR touches a CODEOWNERS path (`.github/CODEOWNERS`) or the issue has the
  label `owner-gate`: `gh pr edit <n> --add-reviewer SerenLink/owners --add-label owner-gate`,
  and stop. Never bypass a rule; you can't (you act as the `serenlink-agent` App).
- Moving the card to Done is automatic: the Project's "Item closed" workflow does it when the
  merge closes the issue, and every session's first `sweep` is the backstop. Never leave it to
  the owner, nor list it as open.
- Before reporting, wait for CI: `gh pr checks <n> --watch`. Red: fix it, don't report.
  If the PR has merged by then, pull the main checkout again (the first step of Pick).
- Report. **The first line is the verdict**, exactly one of:
  - `**Needs you: nothing.** <PR URL> merges itself on green CI. Safe to /clear and take the next task.`
  - `**Needs you:**` then each item, with its link: a PR waiting for your review or merge (owner
    gate), or a question the work stopped on.
  Then the sections **What landed**, **Checks run** (each command and its result), **Review**
  (what was fixed, what was rejected and why), and **Filed for later** (new issues, already on
  the Project, nothing to do now). Nothing that needs the owner goes below the verdict line.

## The same change in the other repo
`scripts/project.py`, `scripts/check-agent-docs.py`, the templates and this skill exist in both
repos. If the issue says to port a change, open a second PR in the other repo, rebased on its
`origin/main`, and link the two PRs to each other.

## Never
- Change a spec, an ADR or a committed test vector to make code pass.
- Merge red CI, or disable a check.
- Push to `main` directly.
