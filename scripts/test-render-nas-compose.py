import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
REVISION = '1234567890abcdef1234567890abcdef12345678'


def render(*args, root=ROOT):
    return subprocess.run(
        [sys.executable, str(root / 'scripts/render-nas-compose.py'), *args],
        capture_output=True, text=True, timeout=5,
    )


class RenderNASCompose(unittest.TestCase):
    def test_import_uses_local_revision_only_without_weakening_runtime(self):
        args = ('--revision', REVISION, '--arch', 'arm64', '--port', '16881')
        result = render(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, render(*args).stdout)
        for content in (
            f'    image: happy-private:{REVISION}',
            '    pull_policy: never', '    platform: linux/arm64',
            '    user: "10001:10001"', '    read_only: true', '      - ALL',
            '      - no-new-privileges:true', '      - happy_data:/var/lib/happy',
            '      - /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
            '      - "127.0.0.1:16881:16881"',
            '      - 0.0.0.0:16881', '      - 127.0.0.1:16881',
            '-listen", "127.0.0.1:16881"]',
        ):
            self.assertIn(content, result.stdout)
        for content in ('build:', 'Dockerfile', '${', 'privileged:', 'network_mode:', '/var/run/docker.sock', '16666'):
            self.assertNotIn(content, result.stdout)
        self.assertEqual(result.stdout.count('      - happy_data:'), 1)
        self.assertEqual(result.stdout.count('\n  happy:\n'), 1)
        for forbidden in ('extends:', 'profiles:', '!override', 'happy-loopback-template',
                          'happy-storage-template', 'happy_storage_management',
                          '/var/lib/happy-storage', 'networks:', '/dev/null'):
            self.assertNotIn(forbidden, result.stdout)
        self.assertTrue(result.stdout.endswith('volumes:\n  happy_data:\n'))

    def test_both_supported_targets_and_port_edges(self):
        for arch, port in (('amd64', '1024'), ('arm64', '65535')):
            with self.subTest(arch=arch, port=port):
                result = render('--revision', REVISION, '--arch', arch, '--port', port)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'    platform: linux/{arch}', result.stdout)
                self.assertIn(f'      - "127.0.0.1:{port}:{port}"', result.stdout)
                self.assertEqual(result.stdout.count('    pull_policy: never'), 1)

    def test_forbids_injected_values_and_unsupported_targets(self):
        for revision, arch, port in (
            ('latest', 'amd64', '16666'),
            (REVISION + '\n    privileged: true', 'amd64', '16666'),
            (REVISION, 'arm/v7', '16666'), (REVISION, 'arm64', '80'),
            (REVISION, 'amd64', '65536'), (REVISION, 'amd64', '1:2'),
        ):
            with self.subTest(arch=arch, port=port):
                result = render('--revision', revision, '--arch', arch, '--port', port)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertIn('error:', result.stderr)

    def test_opt_in_separate_storage_is_never_an_implicit_volume(self):
        result = render('--revision', REVISION, '--arch', 'amd64', '--port', '16881',
                        '--storage-dir', '/share/CACHEDEV1_DATA/Happy User Files')
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            'source: "/share/CACHEDEV1_DATA/Happy User Files"',
            'target: /var/lib/happy-storage', 'create_host_path: false',
            '- happy_data:/var/lib/happy',
            '127.0.0.1:16881:16881', 'https://localhost:16881',
            '/var/lib/happy/management-tls.json', '/var/lib/happy/management-ca.pem',
            'happy_storage_management:', 'subnet: 172.30.92.0/24',
        ):
            self.assertIn(expected, result.stdout)
        for forbidden in ('build:', '${', 'extends:', 'profiles:', '!override', '/dev/null'):
            self.assertNotIn(forbidden, result.stdout)
        self.assertEqual(result.stdout.count('      - happy_data:'), 1)

    def test_storage_path_rejects_ambiguous_or_non_share_paths(self):
        for location in ('', '/share', '/share/', '/share//data', '/share/data/',
                         '/share/../etc', '/share/./data', '/share/mnt:$VAR',
                         '/share/data\nprivileged: true', '/var/run/docker.sock',
                         'share/path', '/etc'):
            with self.subTest(location=location):
                result = render('--revision', REVISION, '--arch', 'amd64',
                                '--storage-dir', location)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('storage directory must', result.stderr)
                self.assertEqual(result.stdout, '')

    def test_synology_separates_dedicated_shared_folder_from_app_state(self):
        path = '/volume2/Docker Projects/Happy Files'
        result = render('--revision', REVISION, '--arch', 'amd64',
                        '--target', 'synology', '--storage-dir', path)
        self.assertEqual(result.returncode, 0, result.stderr)
        for item in ('source: "' + path + '"', 'target: /var/lib/happy-storage',
                     'create_host_path: false', '- happy_data:/var/lib/happy',
                     'pull_policy: never', '127.0.0.1:16666:16666'):
            self.assertIn(item, result.stdout)
        self.assertNotIn('build:', result.stdout)

    def test_synology_rejects_volume_root_share_root_and_ambiguous_paths(self):
        for path in ('/share/Docker/Happy', '/volume2', '/volume2/Docker',
                     '/volume02/Docker/Happy', '/volume2/Docker/../Happy',
                     '/volume2/Docker/@tmp', '/volume2//Happy',
                     '/volume2/Docker/Happy:', '/volume2/Docker/ Happy'):
            with self.subTest(path=path):
                result = render('--revision', REVISION, '--arch', 'amd64',
                                '--target', 'synology', '--storage-dir', path)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('storage directory must', result.stderr)
                self.assertEqual(result.stdout, '')

    def test_changed_default_template_never_emits_a_partial_file(self):
        with tempfile.TemporaryDirectory() as temp:
            copied = pathlib.Path(temp)
            (copied / 'scripts').mkdir()
            (copied / 'docker/compose').mkdir(parents=True)
            shutil.copy(ROOT / 'scripts/render-nas-compose.py', copied / 'scripts')
            source = (ROOT / 'docker/compose/source.yml').read_text()
            (copied / 'docker/compose/source.yml').write_text(
                source.replace('127.0.0.1:', '0.0.0.0:')
            )
            result = render('--revision', REVISION, '--arch', 'amd64', root=copied)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertIn('reviewed default Compose', result.stderr)


if __name__ == '__main__':
    unittest.main()
