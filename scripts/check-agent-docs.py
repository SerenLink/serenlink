#!/usr/bin/env python3
"""Checks the agent instruction files stay small and pointed at things that exist.

- budgets: AGENTS.md 120 lines, CLAUDE.md 40, each .claude/rules/*.md 60, each SKILL.md 120;
- every `paths:` glob of a rule (and skill) matches at least one tracked file, so a move cannot
  silently switch a rule off;
- every backticked repo path in those files exists (tried at the root, then under docs/specs/).
Exit 1 on any failure.
"""
import pathlib, re, subprocess, sys

root = pathlib.Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
tracked = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard'], cwd=root, text=True).split('\n')
tracked = [t for t in tracked if t]
fail = []

def files():
    for p in ['AGENTS.md', 'CLAUDE.md']:
        yield root / p
    yield from sorted((root / '.claude/rules').rglob('*.md'))
    yield from sorted((root / '.claude/skills').rglob('SKILL.md'))

budget = {'AGENTS.md': 120, 'CLAUDE.md': 40}
for f in files():
    rel = f.relative_to(root).as_posix()
    if not f.exists():
        fail.append(f'{rel}: missing'); continue
    text = f.read_text()
    n = text.count('\n')
    limit = budget.get(rel, 60 if '/rules/' in rel else 120)
    if n > limit:
        fail.append(f'{rel}: {n} lines, budget {limit}')
    fm = re.match(r'---\n(.*?)\n---\n', text, re.S)
    if fm:
        for g in re.findall(r'^\s*-\s*"([^"]+)"', fm.group(1), re.M):
            if not any(pathlib.PurePosixPath(t).full_match(g) for t in tracked):
                fail.append(f'{rel}: paths glob {g!r} matches no file')
    body = text[fm.end():] if fm else text
    body = re.sub(r'```.*?```', '', body, flags=re.S)
    for tok in re.findall(r'`([^`\s]+)`', body):
        tok = tok.split(':')[0] if re.search(r':\d+$', tok) else tok
        if not re.search(r'/|\.(md|rs|sh|sql|py|nix|toml)$', tok): continue
        if re.search(r'[*<>{}$|=]|::|^(https?:|~|/|\.\./)|^[a-z]+\.[a-z]+\.\*', tok): continue
        if '.' not in tok.rsplit('/', 1)[-1] and not (root / tok).is_dir(): continue  # e.g. boat/data subjects
        if subprocess.run(['git', 'check-ignore', '-q', tok], cwd=root).returncode == 0: continue  # local-only files
        cands = [root / tok, root / 'docs/specs' / tok]
        if not any(c.exists() for c in cands):
            fail.append(f'{rel}: points at `{tok}`, which does not exist')

for m in fail: print(m, file=sys.stderr)
print(f'agent docs: {len(fail)} problem(s)')
sys.exit(1 if fail else 0)
