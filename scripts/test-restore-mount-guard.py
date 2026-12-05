#!/usr/bin/env python3
"""CLI test using a synthetic Docker response, not a real engine."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

GUARD = Path(__file__).resolve().parents[1] / 'docker/verify-restore-mount.py'
OLD, NEW, IMAGE = 'a' * 64, 'b' * 64, 'sha256:' + 'd' * 64
ORIGINAL, FRESH = 'source_happy_data', 'happy-restore-' + 'e' * 32
PORTS = {'26666/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '26666'}]}
SPEC = importlib.util.spec_from_file_location("mount_guard", GUARD)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class HealthPoll(unittest.TestCase):
    def test_unhealthy_fails_without_retry(self):
        probe = Mock(return_value="unhealthy")
        with patch.object(MODULE.time, "monotonic", side_effect=[1, 1, 1.5]), \
                patch.object(MODULE.time, "sleep") as sleep:
            with self.assertRaises(ValueError):
                MODULE.await_healthy(probe, limit=3)
        probe.assert_called_once_with(3)
        sleep.assert_not_called()

    def test_late_healthy_still_fails_and_no_second_probe(self):
        probe = Mock(return_value="healthy")
        with patch.object(MODULE.time, "monotonic", side_effect=[1, 1, 3]), \
                patch.object(MODULE.time, "sleep") as sleep:
            with self.assertRaises(ValueError):
                MODULE.await_healthy(probe, limit=2)
        probe.assert_called_once_with(2)
        sleep.assert_not_called()


class MountGuard(unittest.TestCase):
    def invoke(self, flaw='', phase='created'):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / 'docker'
            cli.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args=sys.argv[1:]
assert args[:3]==['container','inspect','--format'] and len(args)==5
assert '.Config.Env' not in args[3]
# Docker 28 may omit the Health key entirely for a created container.
assert '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}' in args[3]
data=json.loads((Path(os.environ['FIXTURE'])/'engine.json').read_text())
print(json.dumps(data[args[4]]))
''')
            cli.chmod(0o700)
            def mount(name):
                return {'Type': 'volume', 'Name': name, 'Destination': '/var/lib/happy', 'RW': True}
            source = dict(id=OLD, image=IMAGE, user='10001:10001', project='source', service='happy',
                          mounts=[mount(ORIGINAL)], status='exited', health=None, bindings={}, actual={})
            restore = dict(id=NEW, image=IMAGE, user='10001:10001', project='check', service='happy',
                           mounts=[mount(FRESH)], status='created' if phase=='created' else 'running',
                           health=None if phase=='created' else 'healthy',
                           bindings=PORTS, actual={**PORTS, '16666/tcp': None} if phase=='healthy' else {})
            if flaw == 'original-volume':
                restore['mounts'] = [mount(ORIGINAL)]
            if flaw == 'missing-health':
                restore['health'] = None
            if flaw == 'missing-publication':
                restore['actual'] = {}
            if flaw == 'extra-bound-port':
                restore['actual']['8080/tcp'] = [{'HostIp': '0.0.0.0', 'HostPort': '8080'}]
            if flaw == 'extra-mount':
                restore['mounts'].append({'Type': 'bind', 'Destination': '/extra'})
            if flaw == 'old-volume-moved':
                source['mounts'] = [mount('other')]
            if flaw == 'new-image':
                restore['image'] = 'sha256:' + 'f' * 64
            if flaw == 'same-project':
                restore['project'] = 'source'
            if flaw == 'wide-port':
                restore['bindings'] = {'26666/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '26666'}]}
            if flaw == 'unhealthy':
                restore['health'] = 'unhealthy'
            (root/'engine.json').write_text(json.dumps({OLD: source, NEW: restore}))
            args = ['--source-container', OLD, '--source-volume', ORIGINAL,
                    '--restore-container', NEW, '--restore-volume', FRESH,
                    '--image', IMAGE, '--project', 'check', '--port', '26666',
                    '--phase', phase]
            return subprocess.run(['python3', str(GUARD), *args], text=True, capture_output=True,
                                  timeout=10, env={**os.environ, 'PATH': f"{root}:{os.environ['PATH']}", 'FIXTURE': tmp})

    def test_accepts_distinct_mounts_before_and_after_start(self):
        for phase in ('created', 'healthy'):
            with self.subTest(phase=phase):
                result = self.invoke(phase=phase)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), f'restore_mount_verified phase={phase}')

    def test_refuses_shared_moved_wrong_or_exposed_mount_and_wrong_identity(self):
        for flaw in ('original-volume', 'old-volume-moved', 'extra-mount', 'new-image', 'same-project', 'wide-port'):
            with self.subTest(flaw=flaw):
                result = self.invoke(flaw)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.strip(), 'restore_mount_refused')
                self.assertEqual(result.stdout, '')

    def test_running_container_requires_health_and_actual_bound_port(self):
        for flaw in ('unhealthy', 'missing-health', 'missing-publication', 'extra-bound-port'):
            with self.subTest(flaw=flaw):
                result = self.invoke(flaw, phase='healthy')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.strip(), 'restore_mount_refused')

if __name__ == '__main__':
    unittest.main()
