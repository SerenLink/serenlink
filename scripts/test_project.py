"""Tests for project.py's `Blocked by:` parser. Run: python3 -m unittest discover -s scripts"""
import subprocess, unittest
from unittest import mock

import project

REPO = 'octo-org/this-repo'   # the repo of the issue being parsed
OTHER = 'octo-org/other-repo'


def refs(body):
    return project.blocked_refs(body, REPO)


class BlockedRefs(unittest.TestCase):
    def test_bare_number_is_this_repo(self):
        self.assertEqual(refs('Blocked by: #12'), [(REPO, 12)])

    def test_owner_repo_number(self):
        self.assertEqual(refs(f'Blocked by: {OTHER}#3'), [(OTHER, 3)])

    def test_issue_url(self):
        self.assertEqual(refs(f'Blocked by: https://github.com/{OTHER}/issues/5'), [(OTHER, 5)])
        self.assertEqual(refs(f'Blocked by: http://www.github.com/{OTHER}/issues/6#issuecomment-1'), [(OTHER, 6)])

    def test_several_per_line(self):
        self.assertEqual(refs(f'Blocked by: #1, {OTHER}#2 and https://github.com/{OTHER}/issues/3'),
                         [(REPO, 1), (OTHER, 2), (OTHER, 3)])

    def test_several_per_line_without_spaces(self):
        for body in ('Blocked by: #1,#2', 'Blocked by: #1/#2', 'Blocked by: #1-#2', 'Blocked by: (#1) (#2)'):
            with self.subTest(body=body):
                self.assertEqual(refs(body), [(REPO, 1), (REPO, 2)])
        self.assertEqual(refs(f'Blocked by: ({OTHER}#3),{OTHER}#4'), [(OTHER, 3), (OTHER, 4)])

    def test_several_lines(self):
        body = 'Plan: docs/plans/x.md, Task 3\n\nBlocked by: #4\nblocked by: #5\n- Blocked by: #6\n* BLOCKED BY: #7'
        self.assertEqual(refs(body), [(REPO, 4), (REPO, 5), (REPO, 6), (REPO, 7)])

    def test_markdown_forms_of_the_header(self):
        for body in ('+ Blocked by: #3', '1. Blocked by: #3', '2) Blocked by: #3', '> Blocked by: #3',
                     '- [ ] Blocked by: #3', '**Blocked by:** #3', '**Blocked by**: #3', '__Blocked by:__ #3'):
            with self.subTest(body=body):
                self.assertEqual(refs(body), [(REPO, 3)])

    def test_crlf_line_endings(self):
        # Bodies written through GitHub's issue forms come back with CRLF.
        self.assertEqual(refs('Context\r\nBlocked by: #4\r\nBlocked by: #5\r\n'), [(REPO, 4), (REPO, 5)])

    def test_duplicates_are_listed_once(self):
        self.assertEqual(refs('Blocked by: #3, #3\nBlocked by: #3'), [(REPO, 3)])

    def test_prose_mentions_are_not_matched(self):
        body = ('This was blocked by #4 for a week.\n'
                'Not blocked by: #5 any more.\n'
                'Blocked by #6 (no colon)\n'
                'See #7, which is unrelated.')
        self.assertEqual(refs(body), [])

    def test_hash_glued_to_a_word_is_not_a_reference(self):
        # GitHub links none of these; reading them as `#4` here would block on the wrong issue.
        for body in ('Blocked by: other-repo#4', 'Blocked by: notes.md#4',
                     f'Blocked by: https://github.com/{OTHER}/pull/9#4'):
            with self.subTest(body=body):
                self.assertEqual(refs(body), [])

    def test_pull_request_url_is_not_an_issue(self):
        self.assertEqual(refs(f'Blocked by: https://github.com/{OTHER}/pull/9'), [])

    def test_empty_and_missing_body(self):
        self.assertEqual(refs(''), [])
        self.assertEqual(refs(None), [])


class Blockers(unittest.TestCase):
    def test_only_open_issues_are_returned(self):
        states = {f'repos/{REPO}/issues/1': 'closed\n', f'repos/{REPO}/issues/2': 'open\n',
                  f'repos/{OTHER}/issues/3': 'open\n'}

        def run(args, **_):
            return subprocess.CompletedProcess(args, 0, stdout=states[args[2]], stderr='')

        issue = {'repository': {'nameWithOwner': REPO}, 'body': f'Blocked by: #1, #2, {OTHER}#3'}
        with mock.patch.object(project.subprocess, 'run', side_effect=run):
            self.assertEqual(project.blockers(issue), [f'{REPO}#2', f'{OTHER}#3'])

    def test_unknown_state_counts_as_open(self):
        # A failed lookup (typo, no access) must not unblock the issue.
        def run(args, **_):
            return subprocess.CompletedProcess(args, 1, stdout='', stderr='Not Found')

        issue = {'repository': {'nameWithOwner': REPO}, 'body': 'Blocked by: #99'}
        with mock.patch.object(project.subprocess, 'run', side_effect=run):
            self.assertEqual(project.blockers(issue), [f'{REPO}#99'])


def item(status, state, merged, reason='COMPLETED'):
    """A Project item as `items()` returns it; `merged` holds one flag per closing PR."""
    return {'item': f'I_{status}_{state}', 'url': f'https://github.com/{REPO}/issues/1', 'state': state,
            'stateReason': reason if state == 'CLOSED' else None,
            'fields': {'Status': status} if status else {}, 'prs': [{'merged': m} for m in merged]}


class Sweep(unittest.TestCase):
    def test_closed_in_review_with_a_merged_pr_is_done(self):
        self.assertTrue(project.sweepable(item('In review', 'CLOSED', [True])))
        self.assertTrue(project.sweepable(item('In review', 'CLOSED', [False, True])))

    def test_anything_else_stays(self):
        for i in (item('In review', 'OPEN', [True]),       # merged, but work left on the issue
                  item('In review', 'CLOSED', [False]),    # PR closed unmerged
                  item('In review', 'CLOSED', []),         # closed by hand, no PR
                  item('In progress', 'CLOSED', [True]),   # never handed over
                  item('Done', 'CLOSED', [True]),
                  item(None, 'CLOSED', [True]),
                  item('In review', 'CLOSED', [True], 'NOT_PLANNED'),  # dropped, not landed
                  item('In review', 'CLOSED', [True], 'DUPLICATE')):
            with self.subTest(i=i):
                self.assertFalse(project.sweepable(i))

    def test_sweep_sets_done_on_sweepable_items_only(self):
        done, stays = item('In review', 'CLOSED', [True]), item('In review', 'OPEN', [True])
        with mock.patch.object(project, 'items', return_value=[done, stays]), \
             mock.patch.object(project, 'project', return_value=('P', {})), \
             mock.patch.object(project, 'set_fields') as set_fields, \
             mock.patch('builtins.print'):
            project.main(['sweep'])
        set_fields.assert_called_once_with('P', {}, done['item'], ['Status=Done'])

    def test_items_flattens_the_closing_prs(self):
        issue = {'url': f'https://github.com/{REPO}/issues/1', 'number': 1, 'title': 't', 'state': 'CLOSED',
                 'stateReason': 'COMPLETED', 'body': '', 'repository': {'nameWithOwner': REPO},
                 'closedByPullRequestsReferences': {'nodes': [{'merged': True}]}}
        status = {'name': 'In review', 'field': {'name': 'Status'}}
        page = {'organization': {'projectV2': {'items': {
            'pageInfo': {'hasNextPage': False, 'endCursor': None},
            'nodes': [{'id': 'I_1', 'content': issue, 'fieldValues': {'nodes': [status, {}]}},
                      {'id': 'I_2', 'content': {}, 'fieldValues': {'nodes': []}}]}}}}  # a draft item
        with mock.patch.object(project, 'gql', return_value=page):
            [got] = project.items()
        self.assertEqual(got['prs'], [{'merged': True}])
        self.assertNotIn('closedByPullRequestsReferences', got)
        self.assertTrue(project.sweepable(got))


if __name__ == '__main__':
    unittest.main()
