"""Git/source and argv preflight; no Docker daemon is used."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOL = Path(__file__).with_name('plan-docker-release.py')
SOURCE = 'https://github.com/example/happy'
DOCKERFILE = b'FROM scratch\n'


class ReleaseSourcePlan(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix='happy-docker-source-plan-')
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Fixture')
        self.git('remote', 'add', 'origin', SOURCE + '.git')
        (self.root / 'Dockerfile').write_bytes(DOCKERFILE)
        (self.root / '.dockerignore').write_text('.git\n')
        (self.root / 'go.mod').write_text('module fixture.invalid/release\n')
        self.revision = self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args]).decode().strip()

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def plan(self, revision=None, repository='example/happy'):
        return subprocess.run(
            [sys.executable, '-B', str(TOOL), '--checkout', str(self.root),
             '--revision', revision or self.revision, '--repository', repository],
            capture_output=True, timeout=15,
        )

    def test_pinned_context_produces_identical_oci_labels_for_both_architectures(self):
        (self.root / 'Dockerfile').write_text('DIRTY COPY\n')
        (self.root / 'untracked.bin').write_bytes(b'not a build input')
        run = self.plan()
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        plan = json.loads(run.stdout)
        tar = subprocess.check_output(plan['source_archive_argv'], cwd=self.root)
        self.assertEqual(plan['source_archive_sha256'], hashlib.sha256(tar).hexdigest())
        self.assertEqual(plan['dockerfile_sha256'], hashlib.sha256(DOCKERFILE).hexdigest())
        self.assertEqual(set(plan['builds']), {'amd64', 'arm64'})
        for arch, build in plan['builds'].items():
            expected = ['docker', 'buildx', 'build', '--file', 'Dockerfile',
                        '--platform', 'linux/' + arch, '--label',
                        'org.opencontainers.image.revision=' + self.revision,
                        '--label', 'org.opencontainers.image.source=' + SOURCE,
                        '--build-arg', 'SOURCE_DATE_EPOCH=' + self.git('show', '-s', '--format=%ct', self.revision),
                        '--iidfile', 'happy-image-' + arch + '.iid',
                        '--tag', 'happy-docker-check:' + arch, '--load', '-']
            self.assertEqual(build, expected)
        self.assertEqual(self.git('status', '--porcelain'), 'M Dockerfile\n?? untracked.bin')

    def test_selected_commit_not_head_or_environment_sets_both_build_epochs(self):
        epoch = self.git('show', '-s', '--format=%ct', self.revision)
        (self.root / 'Dockerfile').write_text('FROM scratch\n# later source\n')
        with patch.dict(os.environ, GIT_COMMITTER_DATE='@' + str(int(epoch) + 60) + ' +0000'):
            self.commit()
        self.assertNotEqual(epoch, self.git('show', '-s', '--format=%ct', 'HEAD'))
        with patch.dict(os.environ, SOURCE_DATE_EPOCH=str(int(epoch) + 90)):
            run = self.plan()
        self.assertEqual(run.returncode, 0, run.stderr.decode())
        plan = json.loads(run.stdout)
        self.assertEqual(plan['source_date_epoch'], int(epoch))
        for arch in ('amd64', 'arm64'):
            argv = plan['builds'][arch]
            self.assertEqual([argv[i + 1] for i, flag in enumerate(argv) if flag == '--build-arg'],
                             ['SOURCE_DATE_EPOCH=' + epoch])

    def test_rejects_symbolic_revision_and_source_mismatch(self):
        for rev, repo in [('HEAD', 'example/happy'), (self.revision, 'mistaken/project')]:
            with self.subTest(rev=rev, repo=repo):
                result = self.plan(rev, repo)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    def test_rejects_committed_archive_exclusion_and_lfs_pointer(self):
        attr = self.root / '.gitattributes'
        attr.write_text('go.mod export-ignore\n')
        excluded = self.plan(self.commit())
        self.assertNotEqual(excluded.returncode, 0)
        self.assertIn(b'omitted', excluded.stderr)
        self.assertEqual(excluded.stdout, b'')
        attr.unlink()
        (self.root / 'app.dat').write_text('version https://git-lfs.github.com/spec/v1\n'
                                          'oid sha256:' + 'a' * 64 + '\nsize 100\n')
        pointer = self.plan(self.commit())
        self.assertNotEqual(pointer.returncode, 0)
        self.assertIn(b'LFS', pointer.stderr)
        self.assertEqual(pointer.stdout, b'')


    def test_rejects_gitlink_and_archive_substitution(self):
        # A raw gitlink avoids external setup/network but exercises an actual
        # commit tree containing a submodule reference.
        self.git('update-index', '--add', '--cacheinfo',
                 '160000,' + self.revision + ',third_party/module')
        self.git('commit', '-qm', 'fixture gitlink')
        result = self.plan(self.git('rev-parse', 'HEAD'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'submodule', result.stderr)
        self.assertEqual(result.stdout, b'')

        self.git('switch', '--detach', self.revision)
        (self.root / '.gitattributes').write_text('Dockerfile export-subst\n')
        (self.root / 'Dockerfile').write_bytes(DOCKERFILE + b'# $Format:%H$\n')
        result = self.plan(self.commit())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'transformed', result.stderr)
        self.assertEqual(result.stdout, b'')


if __name__ == '__main__':
    unittest.main(verbosity=2)
