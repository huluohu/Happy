"""Negative and positive orchestration fixtures; no sockets or Docker daemon."""
import json
from pathlib import Path
import tempfile
import unittest

from docker_upgrade_cold_restore import apply_operator_upgrade, capture_upgrade_backup, verify_cold_restore, verify_restored_owner

MARKER = {'name': 'docker-enrolled-fixture', 'listen': '127.0.0.1:21083',
          'target': '127.0.0.1:21084', 'enabled': False}
OWNER = {'username': 'owned-fixture', 'password': 'synthetic-fixture'}
BOOTSTRAP = 'synthetic-inert-token'


class ColdOwnerCheck(unittest.TestCase):
    def test_restored_candidate_rejects_original_session_and_initialization_credential(self):
        for fault in ('', 'old-cookie', 'bootstrap-mode', 'old-token', 'no-state',
                      'wrong-listen', 'duplicate', 'enabled', 'not-enrolled'):
            with self.subTest(fault=fault):
                calls = []
                old, fresh, denied = object(), object(), object()

                def request(path, payload=None, opener=None):
                    calls.append((path, opener))
                    if path == '/api/state' and opener is old:
                        return (200 if fault == 'old-cookie' else 401), b'{}'
                    if path == '/api/auth/mode':
                        return 200, json.dumps({'kind': 'bootstrap' if fault == 'bootstrap-mode' else 'local-account'}).encode()
                    if path == '/api/login':
                        if opener is denied:
                            self.assertEqual(payload, {'token': BOOTSTRAP})
                            return (200 if fault == 'old-token' else 401), b'{}'
                        self.assertIs(opener, fresh)
                        self.assertEqual(payload, OWNER)
                        return (401 if fault == 'not-enrolled' else 200), b'{}'
                    self.assertEqual(path, '/api/state')
                    self.assertIs(opener, fresh)
                    marker = dict(MARKER)
                    if fault == 'wrong-listen':
                        marker['listen'] = '127.0.0.1:19999'
                    if fault == 'enabled':
                        marker['enabled'] = True
                    rows = [marker, marker] if fault == 'duplicate' else [marker]
                    return (503 if fault == 'no-state' else 200), json.dumps({'services': rows}).encode()

                args = (request, iter((fresh, denied)).__next__, old, OWNER, BOOTSTRAP, MARKER)
                if fault:
                    with self.assertRaises(AssertionError):
                        verify_restored_owner(*args)
                else:
                    verify_restored_owner(*args)
                    self.assertEqual(calls, [('/api/state', old), ('/api/auth/mode', fresh),
                                             ('/api/login', fresh), ('/api/state', fresh),
                                             ('/api/auth/mode', denied), ('/api/login', denied)])


class ComposeRestoreOrchestration(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]
    SOURCE = 'a' * 64
    TARGET = 'b' * 64
    SOURCE_PROJECT = 'happy-docker-test-abcdef012345'
    LABEL = 'c' * 32
    IMAGE = 'sha256:' + 'd' * 64
    DIGEST = 'e' * 64

    def test_backup_uses_explicit_project_and_private_scratch(self):
        with tempfile.TemporaryDirectory() as temp:
            scratch = Path(temp)
            def execute(argv, *, extra_env):
                self.assertEqual(extra_env['COMPOSE_PROJECT_NAME'], self.SOURCE_PROJECT)
                self.assertEqual(extra_env['COMPOSE_FILE'], '/fixtures/one:/fixtures/two')
                self.assertEqual(Path(argv[1]).parent.parent, scratch / 'cold-backup')
                backup = scratch / 'cold-backup' / 'backup'
                backup.mkdir()
                p = backup / 'happy-volume.ABC123'
                p.write_bytes(b'owned')
                return f'Private cold archive: {p}\nSHA-256: {self.DIGEST}\nCaptured instance remains stopped.\n'.encode()
            archive, digest = capture_upgrade_backup(execute, self.ROOT, scratch,
                                                     (Path('/fixtures/one'), Path('/fixtures/two')), self.SOURCE_PROJECT)
            self.assertEqual(archive.read_bytes(), b'owned')
            self.assertEqual(digest, self.DIGEST)

    def test_operator_runs_copied_entrypoint_preview_then_apply_and_returns_owned_archive(self):
        for flaw in ("", "wrong-image-proof", "backup-at-plan", "unexpected-file", "wrong-created", "wrong-receipt"):
            with self.subTest(flaw=flaw), tempfile.TemporaryDirectory() as temp:
                scratch = Path(temp)
                calls = []

                def execute(argv, *, timeout):
                    script = Path(argv[2])
                    self.assertEqual(script, scratch / "operator-upgrade/docker/upgrade-local.py")
                    copied_root = script.parent.parent
                    self.assertTrue((copied_root / "docker/compose/source.yml").is_file())
                    self.assertEqual(script.with_name("install-local.py").read_bytes(),
                                     (self.ROOT / "docker/install-local.py").read_bytes())
                    self.assertEqual(argv[3:],
                        ["--project", self.SOURCE_PROJECT, "--port", "24010",
                         "--source-container", self.SOURCE, "--image", self.IMAGE]
                        + (["--apply"] if argv[-1] == "--apply" else []))
                    plan = (f"upgrade_plan_verified project={self.SOURCE_PROJECT} source={self.SOURCE} "
                            f"from=sha256:{'e' * 64} to={self.IMAGE}\n")
                    calls.append(argv[-1])
                    if argv[-1] != "--apply":
                        if flaw == "backup-at-plan":
                            (copied_root / "backup").mkdir()
                        return plan.encode()
                    archive = copied_root / "backup/happy-volume.ABC123"
                    archive.parent.mkdir()
                    archive.write_bytes(b"synthetic archive")
                    image = self.IMAGE if flaw != "wrong-image-proof" else "sha256:" + "f" * 64
                    printed = scratch / "happy-volume.ABC123" if flaw == "unexpected-file" else archive
                    return (plan + f"upgrade_backup_verified archive={printed}\nSHA-256: {self.DIGEST}\n"
                            f"upgrade_created_receipt_saved file=docker-upgrade-created.local-{self.SOURCE_PROJECT}-{self.TARGET}.json "
                            f"container={self.SOURCE if flaw == 'wrong-created' else self.TARGET}\n"
                            f"upgrade_login_receipt_saved file=docker-upgrade.local-{self.SOURCE_PROJECT}-"
                            f"{self.SOURCE if flaw == 'wrong-receipt' else self.TARGET}.json\n"
                            f"upgrade_container_ready container={self.TARGET} image={image} "
                            "account_login_not_checked\n").encode()

                args = (execute, self.ROOT, scratch, self.SOURCE_PROJECT, 24010, self.SOURCE, "sha256:" + "e" * 64, self.IMAGE)
                if flaw:
                    with self.assertRaises(AssertionError):
                        apply_operator_upgrade(*args)
                else:
                    file, digest, replacement = apply_operator_upgrade(*args)
                    self.assertEqual(file.read_bytes(), b"synthetic archive")
                    self.assertEqual((digest, replacement), (self.DIGEST, self.TARGET))
                self.assertEqual(calls, [self.IMAGE] if flaw == "backup-at-plan" else [self.IMAGE, "--apply"])

    def test_restore_witness_uses_operator_start_and_preserves_unknown_outcomes(self):
        for fault in ('', 'bad-output', 'bad-mount', 'missing-readback', 'bad-volume-identity'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temp:
                scratch = Path(temp)
                calls = []
                volume = 'happy-restore-' + self.LABEL
                sent, denied, source = object(), object(), object()

                def execute(argv, *, extra_env=None, timeout=120):
                    if argv[:2] == ['docker', 'compose']:
                        self.assertEqual(extra_env, {'HAPPY_RESTORE_VOLUME': volume,
                                                     'HAPPY_RESTORE_IMAGE': self.IMAGE, 'HAPPY_PORT': '23456'})
                        self.assertNotEqual(argv[5], self.SOURCE_PROJECT)
                        self.assertEqual(argv[10:], ['down', '--remove-orphans'])
                        calls.append('down')
                        return b''
                    if argv[:3] == ['docker', 'volume', 'inspect']:
                        calls.append('volume-inspect')
                        self.assertEqual(argv[-1], volume)
                        return f'{volume}|{self.LABEL if fault != "bad-volume-identity" else "wrong"}\n'.encode()
                    if argv[:3] == ['docker', 'volume', 'rm']:
                        calls.append('volume-remove')
                        self.assertEqual(argv[-1], volume)
                        return b''
                    if Path(argv[2]).name == 'restore-cold-volume.py':
                        calls.append('restore-bytes')
                        self.assertEqual(argv[4:6], ['--sha256', self.DIGEST])
                        self.assertEqual(argv[-2:], ['--image', self.IMAGE])
                        output = 'restore_volume_unverified' if fault == 'bad-output' else 'restore_volume_bytes_verified'
                        return f'{output} {volume}\n'.encode()
                    if Path(argv[2]).name == 'start-restored-local.py':
                        self.assertIn(self.SOURCE, argv)
                        self.assertIn(self.SOURCE_PROJECT + '_happy_data', argv)
                        self.assertIn(volume, argv)
                        self.assertEqual(argv[argv.index('--sha256') + 1], self.DIGEST)
                        self.assertEqual(argv[argv.index('--archive') + 1], str(scratch / 'archive'))
                        project = argv[argv.index('--project') + 1]
                        plan = f'restore_start_plan_verified project={project} volume={volume} image={self.IMAGE}\n'
                        if argv[-1] != '--apply':
                            calls.append('operator-preview')
                            return plan.encode()
                        calls.append('operator-apply')
                        if fault == 'bad-mount':
                            return plan.encode()
                        return (plan + f'restore_start_receipt_saved file=docker-restore-start.local-{project}.json\n'
                                + ('' if fault == 'missing-readback' else 'restore_prestart_archive_bytes_verified\n')
                                + f'restore_container_ready container={self.TARGET} volume={volume} '
                                'account_login_not_checked\n').encode()
                    self.assertEqual(Path(argv[2]).name, 'verify-restore-mount.py')
                    phase = argv[-1]
                    calls.append(phase)
                    self.assertIn(self.SOURCE, argv)
                    self.assertIn(self.TARGET, argv)
                    self.assertIn(self.SOURCE_PROJECT + '_happy_data', argv)
                    return f'restore_mount_verified phase={phase}\n'.encode()

                def request(path, payload=None, opener=None):
                    if path == '/api/auth/mode':
                        return 200, b'{"kind":"local-account"}'
                    if path == '/api/login':
                        return (200 if opener is sent else 401), b'{}'
                    if opener is source:
                        return 401, b'{}'
                    calls.append('read-restored-state')
                    return 200, json.dumps({'services': [MARKER]}).encode()

                args = (execute, self.ROOT, scratch, (scratch / 'archive', self.DIGEST),
                        self.IMAGE, self.SOURCE_PROJECT, self.SOURCE, 23456,
                        request, iter((sent, denied)).__next__, source, OWNER, BOOTSTRAP, MARKER)
                complete = ['restore-bytes','operator-preview','operator-apply','healthy',
                            'read-restored-state','down','volume-inspect','volume-remove']
                if fault:
                    with self.assertRaises(AssertionError):
                        verify_cold_restore(*args)
                else:
                    verify_cold_restore(*args)
                self.assertEqual(calls, {
                    '': complete,
                    'bad-output': ['restore-bytes'],
                    'bad-mount': ['restore-bytes','operator-preview','operator-apply'],
                    'missing-readback': ['restore-bytes','operator-preview','operator-apply'],
                    'bad-volume-identity': complete[:-1],
                }[fault])


if __name__ == '__main__':
    unittest.main()
