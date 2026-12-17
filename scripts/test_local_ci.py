"""Tests for verify-local-ci.sh, the check that lets CI skip the slow jobs for a commit whose
checks already passed locally. Run: python3 -m unittest discover -s scripts

Each test builds a scratch repository standing in for a PR: `base` (main), `head` (the PR's last
commit) and `merge` (GitHub's merge of the two), with throwaway SSH keys. The check must say
`attested=true` only for a head signed by a key listed on the base, whose tree is what CI merges.
"""
import os, pathlib, shlex, shutil, socket, subprocess, tempfile, unittest

VERIFY = pathlib.Path(__file__).resolve().parent / 'verify-local-ci.sh'
SIGNERS = '.github/local-ci/allowed_signers'


@unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
class VerifyLocalCi(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / 'repo'
        self.repo.mkdir()
        self.env = {
            'PATH': os.environ['PATH'], 'HOME': str(self.tmp), 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_AUTHOR_NAME': 'a', 'GIT_AUTHOR_EMAIL': 'a@example.invalid',
            'GIT_COMMITTER_NAME': 'a', 'GIT_COMMITTER_EMAIL': 'a@example.invalid',
        }
        self.git('init', '-q', '-b', 'main')
        self.ci_key = self.keygen('ci')
        self.other_key = self.keygen('other')

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def keygen(self, name):
        key = self.tmp / name
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', str(key)],
                       check=True)
        return key

    def signers_line(self, key):
        kind, blob = key.with_suffix('.pub').read_text().split()[:2]
        return f'local-ci namespaces="git" {kind} {blob}\n'

    def commit(self, files, key=None, msg='c'):
        for path, text in files.items():
            p = self.repo / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            self.git('add', path)
        sign = ['-c', 'gpg.format=ssh', '-c', f'user.signingkey={key}'] if key else []
        self.git(*sign, 'commit', '-q', *(['-S'] if key else []), '-m', msg)
        return self.git('rev-parse', 'HEAD')

    def merge(self, base, head):
        """GitHub's refs/pull/N/merge: a merge commit of head into base."""
        self.git('checkout', '-q', '--detach', base)
        self.git('merge', '-q', '--no-ff', '--no-edit', head)
        return self.git('rev-parse', 'HEAD')

    def pr(self, head_key, base_signers=True, head_files=None, behind=False):
        base = self.commit({'a.txt': '1', **({SIGNERS: self.signers_line(self.ci_key)} if base_signers else {})})
        self.git('checkout', '-q', '-b', 'pr')
        head = self.commit(head_files or {'b.txt': '2'}, key=head_key)
        self.git('checkout', '-q', 'main')
        if behind:
            base = self.commit({'c.txt': '3'})
        return base, head, self.merge(base, head)

    def stage(self, path, text=None, link=None):
        """Stage `path` as a file holding `text`, or as a symlink to `link`, in place of whatever
        is there."""
        p = self.repo / path
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.is_symlink() or p.exists():
            p.unlink()
        if link is None:
            p.write_text(text)
        else:
            p.symlink_to(link)
        self.git('add', path)

    def pr_by(self, change, prepare=None):
        """A PR signed by the CI key whose last commit is what `change()` stages, on a base that
        also holds what `prepare()` staged."""
        if prepare:
            prepare()
        base = self.commit({'a.txt': '1', SIGNERS: self.signers_line(self.ci_key)})
        self.git('checkout', '-q', '-b', 'pr')
        change()
        head = self.commit({}, key=self.ci_key)
        self.git('checkout', '-q', 'main')
        return base, head, self.merge(base, head)

    def verify(self, base, head, merge, why=''):
        """The check's verdict; for `false`, `why` must be in the reason it gives."""
        r = subprocess.run([str(VERIFY), base, head, merge], cwd=self.repo, env=self.env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(why, r.stderr)
        return r.stdout.strip()

    def test_signed_by_ci_key_up_to_date(self):
        self.assertEqual(self.verify(*self.pr(self.ci_key)), 'attested=true')

    def test_unsigned(self):
        self.assertEqual(self.verify(*self.pr(None), why="status 'N'"), 'attested=false')

    def test_signed_by_another_key(self):
        self.assertEqual(self.verify(*self.pr(self.other_key), why='no good signature'), 'attested=false')

    def test_key_added_only_by_the_pr(self):
        files = {'b.txt': '2', SIGNERS: self.signers_line(self.ci_key) + self.signers_line(self.other_key)}
        self.assertEqual(self.verify(*self.pr(self.other_key, head_files=files), why='no good signature'), 'attested=false')

    def test_no_signers_on_base(self):
        files = {'b.txt': '2', SIGNERS: self.signers_line(self.ci_key)}
        self.assertEqual(self.verify(*self.pr(self.ci_key, base_signers=False, head_files=files),
                                     why='no .github/local-ci/allowed_signers'),
                         'attested=false')

    def test_branch_behind_base(self):
        self.assertEqual(self.verify(*self.pr(self.ci_key, behind=True), why='the merge differs'), 'attested=false')

    def test_pr_that_changes_how_the_checks_run(self):
        for path in ('scripts/ci-checks.sh', 'flake.lock', '.github/workflows/ci.yml',
                     '.config/nextest.toml'):
            with self.subTest(path=path):
                self.setUp()
                files = {'b.txt': '2', path: 'weakened'}
                self.assertEqual(self.verify(*self.pr(self.ci_key, head_files=files),
                                             why='changes how the checks run'), 'attested=false')

    def test_pr_that_changes_cargo_lint_or_toolchain_config(self):
        # cargo reads .cargo/ (aliases, runners); clippy and rustfmt read their config from the
        # crate's directory and its parents, so any depth counts.
        for path in ('.cargo/config.toml', '.cargo/config', 'crates/x/.cargo/config.toml',
                     'clippy.toml', '.clippy.toml', 'crates/x/clippy.toml', 'rustfmt.toml',
                     'crates/x/.rustfmt.toml', 'rust-toolchain', 'crates/x/rust-toolchain.toml'):
            with self.subTest(path=path):
                self.setUp()
                files = {'b.txt': '2', path: 'weakened'}
                self.assertEqual(self.verify(*self.pr(self.ci_key, head_files=files),
                                             why='changes cargo, lint or toolchain config'),
                                 'attested=false')

    def test_pr_that_links_a_config_directory_in(self):
        # A symlink named .cargo or .config to a tracked directory: cargo and nextest follow it.
        for link, why in (('.cargo', 'changes cargo, lint or toolchain config'),
                          ('crates/x/.cargo', 'changes cargo, lint or toolchain config'),
                          ('.config', 'changes how the checks run')):
            with self.subTest(link=link):
                self.setUp()
                base = self.commit({'a.txt': '1', SIGNERS: self.signers_line(self.ci_key)})
                self.git('checkout', '-q', '-b', 'pr')
                self.commit({'cfg/config.toml': 'weakened', 'cfg/nextest.toml': 'weakened'})
                (self.repo / link).parent.mkdir(parents=True, exist_ok=True)
                (self.repo / link).symlink_to(self.repo / 'cfg')
                self.git('add', link)
                head = self.commit({}, key=self.ci_key)
                self.git('checkout', '-q', 'main')
                self.assertEqual(self.verify(base, head, self.merge(base, head), why=why),
                                 'attested=false')

    def test_pr_that_changes_uv_config(self):
        # uv reads uv.toml, and [tool.uv] in pyproject.toml, from the directory it runs in and
        # every one above it (index-url, override-dependencies), so any depth counts.
        for path in ('uv.toml', 'pyproject.toml', 'tools/uv.toml', 'tools/pyproject.toml',
                     'crates/x/sub/pyproject.toml'):
            with self.subTest(path=path):
                self.setUp()
                files = {'b.txt': '2', path: '[tool.uv]\nindex-url = "http://example.invalid"\n'}
                self.assertEqual(self.verify(*self.pr(self.ci_key, head_files=files),
                                             why='changes uv config'), 'attested=false')

    def test_pr_that_changes_uv_config_on_the_base(self):
        # A change to a uv.toml or pyproject.toml already on the base counts as much as a new one.
        for path in ('uv.toml', 'tools/pyproject.toml'):
            with self.subTest(path=path):
                self.setUp()
                pr = self.pr_by(lambda: self.stage(path, 'changed'),
                                prepare=lambda: self.stage(path, 'original'))
                self.assertEqual(self.verify(*pr, why='changes uv config'), 'attested=false')

    def test_pr_that_changes_a_virtual_environment(self):
        # uv runs a virtual environment's interpreter when it finds one (a .venv, or a directory
        # with a pyvenv.cfg) where it runs or above, and a .pth in its site-packages runs code at
        # start-up. Any depth counts, as for config.
        for path in ('pyvenv.cfg', 'tools/pyvenv.cfg', '.venv/pyvenv.cfg', '.venv/bin/python',
                     '.venv/lib/python3.12/site-packages/x.pth', 'tools/.venv/bin/python',
                     'crates/x/sub/.venv/x', '.venv'):
            with self.subTest(path=path):
                self.setUp()
                files = {'b.txt': '2', path: 'import os'}
                self.assertEqual(self.verify(*self.pr(self.ci_key, head_files=files),
                                             why='changes a virtual environment'), 'attested=false')

    def test_pr_that_changes_a_virtual_environment_on_the_base(self):
        # A change to a .venv or pyvenv.cfg already on the base counts as much as a new one: new
        # content, the executable bit alone (a script interpreter becomes runnable), or a file
        # moved in from elsewhere.
        python, pth = '.venv/bin/python', '.venv/lib/python3.12/site-packages/x.pth'
        cases = {
            'changed': (lambda: self.stage(python, 'changed'), lambda: self.stage(python, 'x')),
            'pyvenv.cfg changed': (lambda: self.stage('tools/pyvenv.cfg', 'changed'),
                                   lambda: self.stage('tools/pyvenv.cfg', 'original')),
            'made executable': (lambda: ((self.repo / python).chmod(0o755), self.git('add', python)),
                                lambda: self.stage(python, '#!/bin/sh\n')),
            'renamed into .venv': (lambda: (pathlib.Path(self.repo / pth).parent.mkdir(parents=True),
                                            self.git('mv', 'x.pth', pth)),
                                   lambda: self.stage('x.pth', 'import os')),
        }
        for name, (change, prepare) in cases.items():
            with self.subTest(name):
                self.setUp()
                pr = self.pr_by(change, prepare)
                self.assertEqual(self.verify(*pr, why='changes a virtual environment'),
                                 'attested=false')

    def test_names_like_config_files_are_not_config(self):
        for path in ('notclippy.toml', 'clippy.toml.bak', '.cargofoo/config.toml', '.configfoo',
                     'crates/x/rustfmt.toml.orig', 'notuv.toml', 'uv.toml.bak',
                     'tools/mypyproject.toml', 'pyproject.toml.orig', 'uv.lock',
                     'venv.cfg', 'pyvenv.cfg.bak', 'tools/mypyvenv.cfg', 'my.venv/x', '.venvfoo/x',
                     'venv/bin/python', '.venv.bak', 'tools/x.venv'):
            with self.subTest(path=path):
                self.setUp()
                files = {'b.txt': '2', path: 'x'}
                self.assertEqual(self.verify(*self.pr(self.ci_key, head_files=files)),
                                 'attested=true')

    def test_pr_that_adds_or_changes_a_symlink(self):
        # scripts/local-ci.sh exports HEAD with its symlinks as they are, so a link can make the
        # local run check files CI never sees. Any added or changed link counts, whatever its target.
        link = lambda target: lambda: self.stage('l', link=target)
        cases = {
            'in-tree target': (link('a.txt'), None),
            'nested, in-tree target': (lambda: self.stage('crates/x/src', link='../../a.txt'), None),
            'target outside the tree': (link('../../outside'), None),
            'absolute target': (lambda: self.stage('l', link=str(self.tmp / 'outside')), None),
            'retargeted': (link('b.txt'), lambda: (link('a.txt')(), self.stage('b.txt', '2'))),
            'renamed': (lambda: self.git('mv', 'l', 'm'), link('a.txt')),
            'file replaced by a symlink': (link('a.txt'), lambda: self.stage('l', 'x')),
        }
        for name, (change, prepare) in cases.items():
            with self.subTest(name):
                self.setUp()
                pr = self.pr_by(change, prepare)
                self.assertEqual(self.verify(*pr, why='symlink'), 'attested=false')

    def test_pr_that_leaves_symlinks_alone_or_removes_one(self):
        # Removing a link, or replacing one with a regular file, brings in nothing from outside the
        # tree; a link already on the base was checked there. A submodule is not a symlink.
        cases = {
            'other file': lambda: self.stage('b.txt', '2'),
            'removed': lambda: self.git('rm', '-q', 'l'),
            'symlink replaced by a file': lambda: self.stage('l', 'x'),
            'submodule': lambda: self.git('update-index', '--add', '--cacheinfo',
                                          f'160000,{"1" * 40},sub'),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.setUp()
                pr = self.pr_by(change, prepare=lambda: self.stage('l', link='a.txt'))
                self.assertEqual(self.verify(*pr), 'attested=true')

    def test_symlink_check_that_cannot_read_the_diff(self):
        # A failing awk leaves no link found; that must not pass for "no symlink".
        pr = self.pr_by(lambda: self.stage('l', link='/etc'))
        bin = self.tmp / 'bin'
        bin.mkdir()
        (bin / 'awk').write_text('#!/bin/sh\nexit 2\n')
        (bin / 'awk').chmod(0o755)
        self.env['PATH'] = f'{bin}:{self.env["PATH"]}'
        self.assertEqual(self.verify(*pr, why='could not read the diff'), 'attested=false')

    def test_unknown_revisions(self):
        base, head, merge = self.pr(self.ci_key)
        self.assertEqual(self.verify(base, head, '0' * 40, why='not found'), 'attested=false')
        self.assertEqual(self.verify('', head, merge, why='not found'), 'attested=false')


class CiChecksVerifier(unittest.TestCase):
    """`scripts/ci-checks.sh verifier` runs uv with no configuration files, on the dev shell's
    Python named by path, in an environment of its own: no uv.toml or pyproject.toml in or above
    the checkout, nor user or system uv config, nor a virtual environment there, changes what it
    runs. The tests that run the real uv need it and python3.12 on PATH (the dev shell has both);
    they are skipped without, unless REQUIRE_UV is set, as in CI's verifier job."""

    def tmpdir(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        return tmp

    def uv_calls(self, path=None, check=True):
        """The arguments of each uv call `ci-checks.sh verifier` makes, from a stand-in uv first on
        PATH (`path`, else the test's PATH, after it)."""
        tmp = self.tmpdir()
        log = tmp / 'uv.log'
        # A stand-in uv that logs each call, one argument per line, and a blank line after it.
        (tmp / 'uv').write_text('#!/bin/sh\nprintf "%s\\n" "$@" "" >>"$UV_LOG"\n')
        (tmp / 'uv').chmod(0o755)
        env = {**os.environ, 'PATH': f'{tmp}:{path or os.environ["PATH"]}', 'UV_LOG': str(log)}
        r = subprocess.run([str(VERIFY.parent / 'ci-checks.sh'), 'verifier'], env=env,
                           check=check, capture_output=True, text=True)
        calls = [c.split('\n') for c in log.read_text().split('\n\n') if c] if log.exists() else []
        return calls, r

    def stand_in_python(self):
        """A PATH whose python3.12 is a stand-in, then the test's PATH."""
        bin = self.tmpdir()
        (bin / 'python3.12').write_text('#!/bin/sh\nexit 1\n')
        (bin / 'python3.12').chmod(0o755)
        return bin, f'{bin}:{os.environ["PATH"]}'

    def test_every_uv_run_ignores_uv_config_projects_and_virtual_environments(self):
        bin, path = self.stand_in_python()
        calls, _ = self.uv_calls(path)
        self.assertEqual(len(calls), 2)
        for args in calls:
            with self.subTest(args=args):
                self.assertEqual(args[0], 'run')
                # uv's own options come before the command it runs (`python ...`).
                own = args[:args.index('python')]
                self.assertIn('--no-config', own)
                self.assertIn('--no-project', own)
                self.assertIn('--isolated', own)
                # The interpreter by path, never a version for uv to look for.
                self.assertEqual(own[own.index('--python') + 1], str(bin / 'python3.12'))

    def test_no_python3_12_on_path_is_a_failure_not_a_search(self):
        # `--python ""` would have uv look for an interpreter after all.
        bin = self.tmpdir()
        for tool in ('bash', 'dirname', 'cat'):
            (bin / tool).symlink_to(shutil.which(tool))
        calls, r = self.uv_calls(str(bin), check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('no python3.12', r.stderr)
        self.assertEqual(calls, [])

    def real_uv(self):
        """The real uv, and ci-checks.sh's options for it (the dev shell's python3.12)."""
        uv = shutil.which('uv')
        if not (uv and shutil.which('python3.12')):
            if os.environ.get('REQUIRE_UV'):
                self.fail('REQUIRE_UV is set, but uv or python3.12 is not on PATH')
            self.skipTest('needs uv and python3.12 (the dev shell has them)')
        (args, _), _ = self.uv_calls()
        # An active environment would win over a .venv found where uv runs.
        self.env = {k: v for k, v in os.environ.items() if k not in ('VIRTUAL_ENV', 'CONDA_PREFIX')}
        return uv, args[1:args.index('python')]

    @staticmethod
    def asking_for(own, python):
        """`own`, with `--python` set to `python`."""
        own = list(own)
        own[own.index('--python') + 1] = python
        return own

    def test_a_virtual_environment_in_the_checkout_adds_no_modules(self):
        # uv run --no-project runs in a virtual environment it finds in the directory it runs in
        # or above, so a committed .venv's site-packages would be on the verifier's sys.path, even
        # under python -I. Run the real uv with ci-checks.sh's options next to such a .venv: its
        # module must not import. With the options before #113 (no --isolated, `--python 3.12`) it
        # does, so a broken setup cannot pass.
        uv, own = self.real_uv()
        tmp = self.tmpdir()
        subprocess.run([uv, 'venv', '-q', '--no-config', '--python', '3.12', '.venv'], cwd=tmp,
                       env=self.env, check=True, capture_output=True)
        site, = (tmp / '.venv').glob('lib/python3.12/site-packages')
        (site / 'planted.py').write_text('')

        def imports(own):
            r = subprocess.run([uv, 'run', *own, 'python', '-I', '-c', 'import planted'], cwd=tmp,
                               env=self.env, capture_output=True, text=True)
            if r.returncode == 0:
                return True
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("ModuleNotFoundError: No module named 'planted'", r.stderr)
            return False

        before = self.asking_for([a for a in own if a != '--isolated'], '3.12')
        self.assertTrue(imports(before), 'the .venv is not used even before #113: this shows nothing')
        self.assertFalse(imports(own))

    def test_a_virtual_environment_in_the_checkout_runs_no_code(self):
        # Asked for a version, uv runs the interpreter of a virtual environment it finds, to see
        # which Python it is, whether or not --isolated; a committed .venv/bin/python can be a
        # script. Named by path, uv looks for none. `--python 3.12` with --isolated runs it, so a
        # broken setup cannot pass.
        uv, own = self.real_uv()
        real = os.path.realpath(shutil.which('python3.12'))

        def runs(own):
            # A new directory each time: uv caches what it learns of an interpreter by its path,
            # and a fresh CI runner has no cache.
            tmp = self.tmpdir()
            venv, marker = tmp / '.venv', tmp / 'ran'
            (venv / 'bin').mkdir(parents=True)
            (venv / 'lib/python3.12/site-packages').mkdir(parents=True)
            (venv / 'pyvenv.cfg').write_text(f'home = {os.path.dirname(real)}\nversion = 3.12\n')
            (venv / 'bin/python').write_text(
                f'#!/bin/sh\ntouch {shlex.quote(str(marker))}\nexec {shlex.quote(real)} "$@"\n')
            (venv / 'bin/python').chmod(0o755)
            subprocess.run([uv, 'run', *own, 'python', '-I', '-c', 'pass'], cwd=tmp, env=self.env,
                           check=True, capture_output=True)
            return marker.exists()

        self.assertTrue(runs(self.asking_for(own, '3.12')),
                        'the planted interpreter does not run under `--python 3.12`: this shows nothing')
        self.assertFalse(runs(own))


@unittest.skipUnless(all(map(shutil.which, ('ssh-keygen', 'flock', 'bash'))),
                     'needs ssh-keygen, flock and bash')
class LocalCiRun(unittest.TestCase):
    """`scripts/local-ci.sh` gives the same result whatever its stdin (#104). Bash run with `-c`
    takes a socket on stdin for an ssh session and, at SHLVL below 2, sources /etc/bashrc and
    ~/.bashrc, which reset PATH. `nix develop --ignore-environment` drops SHLVL, and an agent's
    shell tool hands some commands a socket as stdin, so the dev shell's cargo went missing at
    random. Here a stand-in nix runs the checks as `nix develop --ignore-environment` would, a
    stand-in ci-checks.sh needs the dev shell's cargo, and ~/.bashrc empties PATH."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        home, dev, fake = self.tmp / 'home', self.tmp / 'dev-shell', self.tmp / 'fake-bin'
        for d in (home / '.config/serenlink', dev, fake):
            d.mkdir(parents=True)
        self.bashrc_ran = self.tmp / 'bashrc-ran'
        (home / '.bashrc').write_text(
            f': > {shlex.quote(str(self.bashrc_ran))}\nPATH=/no-such-dir\n')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'test',
                        '-f', str(home / '.config/serenlink/local-ci_ed25519')], check=True)
        self.exe(dev / 'cargo', '#!/bin/sh\n')
        # `nix develop path:SRC --ignore-environment --keep VAR... -c CMD...`: CMD with only the
        # kept variables, no SHLVL, and the dev shell's PATH.
        self.exe(fake / 'nix', '#!/usr/bin/env bash\nshift 2\nkept=()\n'
                 'while [ "$1" != -c ]; do\n'
                 '  if [ "$1" = --keep ]; then kept+=("$2=${!2}"); shift; fi\n  shift\ndone\n'
                 'shift\nexec env -i "${kept[@]}" PATH="$DEV_PATH" "$@"\n')
        path = f'{fake}:{os.environ["PATH"]}'
        self.env = {
            'PATH': path, 'DEV_PATH': f'{dev}:{path}', 'HOME': str(home),
            'XDG_CACHE_HOME': str(self.tmp / 'cache'), 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_AUTHOR_NAME': 'a', 'GIT_AUTHOR_EMAIL': 'a@example.invalid',
            'GIT_COMMITTER_NAME': 'a', 'GIT_COMMITTER_EMAIL': 'a@example.invalid',
        }
        self.repo = self.tmp / 'repo'
        self.git('init', '-q', '--bare', str(self.tmp / 'origin.git'), cwd=self.tmp)
        self.git('clone', '-q', str(self.tmp / 'origin.git'), str(self.repo), cwd=self.tmp)
        self.exe(self.repo / 'scripts/ci-checks.sh',
                 '#!/usr/bin/env bash\n'
                 'command -v cargo >/dev/null || { echo "no cargo" >&2; exit 1; }\n')
        self.git('add', '.')
        self.git('commit', '-q', '-m', 'c')

    @staticmethod
    def exe(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def git(self, *args, cwd=None):
        return subprocess.run(['git', *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def over_a_socket(self, *args):
        """Run args with a connected socket as stdin, as an ssh session (or a shell tool) has."""
        a, b = socket.socketpair()
        with a, b:
            return subprocess.run(args, stdin=a, cwd=self.repo, env=self.env,
                                  capture_output=True, text=True)

    def test_the_checks_read_no_bashrc_whatever_stdin(self):
        # The setup can fail: bash, started as the dev shell starts it, reads ~/.bashrc.
        self.over_a_socket('env', '-i', f'HOME={self.env["HOME"]}', f'PATH={self.env["DEV_PATH"]}',
                           'bash', '-c', 'true')
        self.assertTrue(self.bashrc_ran.exists(),
                        'bash reads no ~/.bashrc here: this shows nothing')
        self.bashrc_ran.unlink()

        head = self.git('rev-parse', 'HEAD')
        r = self.over_a_socket(str(VERIFY.parent / 'local-ci.sh'))
        self.assertFalse(self.bashrc_ran.exists(), "the checks' shell read ~/.bashrc")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('local CI: passed', r.stdout)
        # Re-signed: a new commit with the same tree.
        self.assertNotEqual(self.git('rev-parse', 'HEAD'), head)
        self.assertEqual(self.git('rev-parse', 'HEAD^{tree}'),
                         self.git('rev-parse', f'{head}^{{tree}}'))


if __name__ == '__main__':
    unittest.main()
