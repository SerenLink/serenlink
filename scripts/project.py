#!/usr/bin/env python3
"""The SerenLink V3 Project, from the command line (through `gh api graphql`).

    project.py next [--area A] [--repo owner/name]   the Ready issue an agent should take next
    project.py ready [--area A] [--repo owner/name]  every Ready agent issue (task, bug, chore, spike), in pick order
    project.py wip                                   issues In progress (agent kinds count toward WIP_CAP)
    project.py set <issue-url> <Field>=<Option> ...  set single-select fields on an issue's item
    project.py add <issue-url> <Field>=<Option> ...  add an issue to the Project, then set fields
    project.py show <issue-url>                      an issue's field values
    project.py sweep                                 move In review issues whose PR has merged to Done

Pick order: Priority (Urgent, High, Normal, Low), then Phase (M0 first), then issue number.
An issue is skipped while any issue named on a `Blocked by:` line of its body is still open.
Field and option ids are looked up by name on every run, so nothing here goes stale.
Sweep moves an In review issue to Done once it is closed as completed and a PR that closes it has merged; the
owner may merge long after the agent that opened the PR has gone, and closing does not move a card.
"""
import json, re, subprocess, sys

ORG, NUMBER = 'SerenLink', 1
WIP_CAP = 3
PRIORITY = ['Urgent', 'High', 'Normal', 'Low']
# Kinds an agent takes. Epics, decisions, specs and plans belong to the owner and the main session.
AGENT_KINDS = {'task', 'bug', 'chore', 'spike'}


def gql(query, **vars):
    args = ['gh', 'api', 'graphql', '-f', f'query={query}']
    for k, v in vars.items():
        args += ['-F' if isinstance(v, int) else '-f', f'{k}={v}']
    out = subprocess.run(args, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f'gh api graphql failed: {out.stderr.strip()}')
    return json.loads(out.stdout)['data']


def project():
    d = gql('''query($org:String!,$n:Int!){organization(login:$org){projectV2(number:$n){id
      fields(first:50){nodes{... on ProjectV2SingleSelectField{id name options{id name}}}}}}}''',
            org=ORG, n=NUMBER)['organization']['projectV2']
    fields = {f['name']: f for f in d['fields']['nodes'] if f}
    return d['id'], fields


def items():
    out, after = [], None
    while True:
        q = '''query($org:String!,$n:Int!,$after:String){organization(login:$org){projectV2(number:$n){
          items(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{id
            content{... on Issue{url number title state stateReason body repository{nameWithOwner}
              closedByPullRequestsReferences(first:5,includeClosedPrs:true){nodes{merged}}}}
            fieldValues(first:30){nodes{... on ProjectV2ItemFieldSingleSelectValue{name
              field{... on ProjectV2SingleSelectField{name}}}}}}}}}}'''
        vars = dict(org=ORG, n=NUMBER)
        if after:
            vars['after'] = after
        page = gql(q, **vars)['organization']['projectV2']['items']
        for node in page['nodes']:
            c = node['content']
            if not c or 'url' not in c:
                continue  # draft items and pull requests are not work items
            vals = {v['field']['name']: v['name'] for v in node['fieldValues']['nodes'] if v and 'field' in v}
            prs = c.pop('closedByPullRequestsReferences')['nodes']
            out.append(dict(item=node['id'], **c, fields=vals, prs=prs))
        if not page['pageInfo']['hasNextPage']:
            return out
        after = page['pageInfo']['endCursor']


# A line that starts with `Blocked by:`, also as a list item, task, quote or in bold.
BLOCKED_BY = re.compile(r'(?im)^[ \t>]*(?:(?:[-*+]|\d+[.)])[ \t]+)?(?:\[[ xX]\][ \t]+)?'
                        r'(?:\*\*|__)?blocked by(?:\*\*|__)?:(?:\*\*|__)?(.*)$')
# An issue URL, `owner/repo#12` or `#12`. A `#` glued to a word (`other-repo#4`, `notes.md#4`,
# `.../pull/9#4`) is not a reference, as on GitHub.
ISSUE_REF = re.compile(r'(?:(?:https?://)?(?:www\.)?github\.com/([\w.-]+/[\w.-]+)/issues/'
                       r'|(?:(?<![\w./-])([\w.-]+/[\w.-]+)|(?<![\w.]))#)(\d+)')


def blocked_refs(body, repo):
    """(repo, number) for each issue named on a `Blocked by:` line, once each; a bare `#12` is in `repo`.

    Only the header counts, so prose that says "blocked by #4" does not; anything after the header
    on its line is read, so `Blocked by: none (#3 closed)` still names #3."""
    refs = []
    for line in BLOCKED_BY.findall(body or ''):
        for m in ISSUE_REF.finditer(line):
            refs.append((m.group(1) or m.group(2) or repo, int(m.group(3))))
    return list(dict.fromkeys(refs))


def blockers(issue):
    """Issues named on `Blocked by:` lines that are still open (or whose state could not be read)."""
    open_ = []
    for r, n in blocked_refs(issue['body'], issue['repository']['nameWithOwner']):
        s = subprocess.run(['gh', 'api', f'repos/{r}/issues/{n}', '--jq', '.state'], capture_output=True, text=True)
        if s.stdout.strip() != 'closed':
            open_.append(f'{r}#{n}')
    return open_


def order(i):
    f = i['fields']
    p = PRIORITY.index(f['Priority']) if f.get('Priority') in PRIORITY else len(PRIORITY)
    m = f.get('Phase', 'M9')
    return (p, m, i['number'])


def ready(args):
    area = args[args.index('--area') + 1] if '--area' in args else None
    repo = args[args.index('--repo') + 1] if '--repo' in args else None
    out = []
    for i in sorted(items(), key=order):
        f = i['fields']
        if i['state'] != 'OPEN' or f.get('Status') != 'Ready' or f.get('Kind') not in AGENT_KINDS:
            continue
        if area and f.get('Area') != area or repo and i['repository']['nameWithOwner'].lower() != repo.lower():
            continue
        out.append((i, blockers(i)))
    return out


def sweepable(i):
    """In review, closed as completed (not as not planned or a duplicate), and closed by a merged
    PR: the work has landed."""
    return (i['fields'].get('Status') == 'In review' and i['state'] == 'CLOSED'
            and i['stateReason'] == 'COMPLETED' and any(p['merged'] for p in i['prs']))


def find(url):
    for i in items():
        if i['url'] == url:
            return i
    sys.exit(f'{url} is not on the Project')


def set_fields(pid, fields, item, pairs):
    for pair in pairs:
        name, _, value = pair.partition('=')
        f = fields.get(name) or sys.exit(f'no single-select field {name!r}; fields: {", ".join(fields)}')
        opt = next((o['id'] for o in f['options'] if o['name'] == value), None) or sys.exit(
            f'{name} has no option {value!r}; options: {", ".join(o["name"] for o in f["options"])}')
        gql('''mutation($p:ID!,$i:ID!,$f:ID!,$o:String!){updateProjectV2ItemFieldValue(input:{
              projectId:$p,itemId:$i,fieldId:$f,value:{singleSelectOptionId:$o}}){projectV2Item{id}}}''',
            p=pid, i=item, f=f['id'], o=opt)


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__); return
    cmd, args = argv[0], argv[1:]
    if cmd in ('next', 'ready'):
        wip = sum(1 for i in items() if i['state'] == 'OPEN' and i['fields'].get('Status') == 'In progress'
                  and i['fields'].get('Kind') in AGENT_KINDS)
        if cmd == 'next' and wip >= WIP_CAP:
            sys.exit(f'{wip} issues are In progress (cap {WIP_CAP}): finish or review one first')
        for i, blocked in ready(args):
            line = f"{i['url']}  [{i['fields'].get('Priority', '-')}/{i['fields'].get('Phase', '-')}/{i['fields'].get('Area', '-')}]  {i['title']}"
            if blocked:
                print(f'(blocked by {", ".join(blocked)}) {line}'); continue
            print(line)
            if cmd == 'next':
                return
        if cmd == 'next':
            sys.exit('no unblocked Ready issue')
    elif cmd == 'wip':
        for i in items():
            if i['state'] == 'OPEN' and i['fields'].get('Status') == 'In progress':
                print(f"{i['url']}  {i['title']}")
    elif cmd == 'sweep':
        done = [i for i in items() if sweepable(i)]
        if done:
            pid, fields = project()
        for i in done:
            set_fields(pid, fields, i['item'], ['Status=Done'])
            print(f"{i['url']}: Status=Done")
    elif cmd == 'show':
        i = find(args[0]); print(json.dumps(i['fields'], indent=2))
    elif cmd == 'set':
        pid, fields = project(); set_fields(pid, fields, find(args[0])['item'], args[1:])
        print(f"{args[0]}: {', '.join(args[1:])}")
    elif cmd == 'add':
        pid, fields = project()
        m = re.match(r'https://github\.com/([\w.-]+/[\w.-]+)/issues/(\d+)$', args[0]) or sys.exit('need an issue URL')
        node = subprocess.run(['gh', 'api', f'repos/{m.group(1)}/issues/{m.group(2)}', '--jq', '.node_id'],
                              capture_output=True, text=True, check=True).stdout.strip()
        item = gql('''mutation($p:ID!,$c:ID!){addProjectV2ItemById(input:{projectId:$p,contentId:$c}){item{id}}}''',
                   p=pid, c=node)['addProjectV2ItemById']['item']['id']
        set_fields(pid, fields, item, args[1:])
        print(item)
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
