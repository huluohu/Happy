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
    def invoke(self, flaw='', phase='created', split=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / 'docker'
            cli.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args=sys.argv[1:]
if args[0]=='volume':
    assert args[:3]==['volume','inspect','--format'] and len(args)==5
    assert args[3]==('[{{json .Name}},{{json .Driver}},{{json .Scope}},{{json .Mountpoint}},'
                     '{{if .Options}}true{{else}}false{{end}},{{json .CreatedAt}}]')
    root=Path(os.environ['FIXTURE'])
    name=args[4]
    fresh=name.startswith('happy-restore-')
    assert name==('happy-restore-'+'e'*32 if fresh else 'source_happy_data')
    flaw=os.environ['FIXTURE_FLAW']
    marker=root/('volume-'+name)
    second=marker.exists()
    marker.touch()
    options=None if fresh else {}
    if (fresh and flaw=='restore-bind') or (not fresh and flaw=='source-bind'):
        options={'type':'none','device':'/owned/old-app','o':'bind'}
    if not fresh and second and flaw=='source-late-options':
        options={'type':'ext4','device':'/dev/synthetic'}
    row=[name,'local','local','/owned/fresh-app' if fresh else '/owned/old-app',
         bool(options),'2026-01-01T00:00:00Z']
    if fresh:
        if flaw=='volume-name': row[0]='wrong'
        if flaw=='volume-driver': row[1]='other'
        if flaw=='volume-scope': row[2]='global'
        if flaw=='volume-path': row[3]='/owned/old-app'
        if flaw=='volume-options-unknown': row[4]=None
        if flaw=='volume-time': row[5]=' '
        if flaw=='volume-changed' and second: row[5]='2026-01-02T00:00:00Z'
    print(json.dumps(row))
    sys.exit(0)
assert args[:3]==['container','inspect','--format'] and len(args)==5
assert '.Config.Env' not in args[3]
assert 'index .HostConfig "Mounts"' in args[3]
# Docker 28 may omit the Health key entirely for a created container.
assert '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}' in args[3]
root=Path(os.environ['FIXTURE'])
data=json.loads((root/'engine.json').read_text())
record=data[args[4]]
if os.environ['FIXTURE_FLAW']=='media_changed_during_check' and args[4]==os.environ['RESTORE_ID']:
    read=root/'read-marker'
    if read.exists():
        record['mounts'][1]['Source']='/owned/changed-while-checking'
    read.touch()
if os.environ['FIXTURE_FLAW'] == 'single_old_drift' and record['project'] == 'source':
    read = root/'old-marker'
    if read.exists():
        record['mounts'][0]['Name'] = 'other'
    read.touch()
if os.environ['FIXTURE_FLAW'] == 'single_restore_drift' and args[4] == os.environ['RESTORE_ID']:
    read = root/'restore-marker'
    if read.exists():
        record['bindings']['26666/tcp'][0]['HostIp'] = '0.0.0.0'
    read.touch()
print(json.dumps(record))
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
            if split:
                source['mounts'][0].update(Driver='local',Source='/owned/old-app')
                restore['mounts'][0].update(Driver='local',Source='/owned/fresh-app')
                for record, source_dir in ((source,'/owned/old-files'),(restore,'/owned/fresh-files')):
                    record['mounts'].append(dict(Type='bind',Source=source_dir,Destination='/var/lib/happy-storage',
                                                 RW=True,Propagation='rprivate'))
            source['specs'] = None  # Legacy Binds.
            restore['specs'] = [dict(Type='volume', Target='/var/lib/happy', Source=FRESH,
                                     VolumeOptions={'Subpath': '', 'NoCopy': False})]
            if split:
                restore['specs'].append(dict(Type='bind', Target='/var/lib/happy-storage', Source='/owned/fresh-files'))
            if flaw == 'subpath': restore['specs'][0]['VolumeOptions']['Subpath'] = 'other'
            if flaw == 'raw-duplicate': restore['specs'].append(restore['specs'][0])
            if flaw == 'raw-bind': restore['specs'][1]['Source'] = '/owned/old-files'
            if flaw == 'null-mount-list':
                restore['mounts'] = None
            if flaw == 'nonobject-mount':
                restore['mounts'].append(42)
            if flaw == 'numeric-write-intent':
                restore['mounts'][1]['RW'] = 1
            if flaw == 'volume-as-media':
                restore['mounts'][1]['Type'] = 'volume'
            if flaw == 'missing-app-source':
                restore['mounts'][0].pop('Source')
            if flaw == 'nonnormalized-engine-source':
                restore['mounts'][0]['Source'] = '/owned//fresh-app'
            if flaw == 'media-name-present':
                restore['mounts'][1]['Name'] = 'unexpected_named_volume'
            if flaw == 'missing-media':
                restore['mounts'].pop()
            if flaw == 'readonly-media':
                restore['mounts'][1]['RW']=False
            if flaw == 'same-media':
                restore['mounts'][1]['Source']='/owned/old-files'
            if flaw == 'media-under-original':
                source['mounts'][1]['Source']='/owned/fresh-files/old'
            if flaw == 'bad-propagation':
                restore['mounts'][1]['Propagation']='rshared'
            if flaw == 'shared-app-path':
                restore['mounts'][0]['Source']='/owned/old-app'
            if flaw == 'nonlocal-app':
                restore['mounts'][0]['Driver']='other'
            if flaw == 'extra-mounted-files':
                restore['mounts'].append(dict(Type='bind',Source='/elsewhere',Destination='/var/lib/happy-storage'))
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
            if split:
                args += ['--source-storage-dir', '/owned/fresh-files/old' if flaw == 'media-under-original' else '/owned/old-files']
                if flaw != 'half-opt-in':
                    args += ['--restore-storage-dir', '/owned/fresh-files']
            return subprocess.run(['python3', str(GUARD), *args], text=True, capture_output=True,
                                  timeout=10, env={**os.environ, 'PATH': f"{root}:{os.environ['PATH']}", 'FIXTURE': tmp,
                                                   'RESTORE_ID': NEW, 'FIXTURE_FLAW': flaw})

    def test_accepts_distinct_mounts_before_and_after_start(self):
        for phase in ('created', 'healthy'):
            with self.subTest(phase=phase):
                result = self.invoke(phase=phase)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), f'restore_mount_verified phase={phase}')

    def test_refuses_shared_moved_wrong_or_exposed_mount_and_wrong_identity(self):
        for flaw in ('subpath', 'raw-duplicate', 'original-volume', 'old-volume-moved', 'extra-mount', 'new-image', 'same-project', 'wide-port'):
            with self.subTest(flaw=flaw):
                result = self.invoke(flaw)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.strip(), 'restore_mount_refused')
                self.assertEqual(result.stdout, '')

    def test_split_mounts_require_explicit_fresh_writable_files_before_and_after_start(self):
        for phase in ('created','healthy'):
            with self.subTest(phase=phase):
                result=self.invoke(phase=phase,split=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),f'restore_split_mount_metadata_verified phase={phase}')
        for unsafe in ('subpath','raw-duplicate','raw-bind','missing-media','readonly-media','same-media','media-under-original','bad-propagation',
                       'shared-app-path','extra-mounted-files','half-opt-in','original-volume','new-image',
                       'nonlocal-app','media_changed_during_check','null-mount-list','nonobject-mount',
                       'numeric-write-intent','volume-as-media','missing-app-source',
                       'nonnormalized-engine-source','media-name-present','extra-bound-port'):
            with self.subTest(unsafe=unsafe):
                result=self.invoke(unsafe,phase='healthy',split=True)
                self.assertEqual(result.returncode,1,result.stderr)
                self.assertEqual(result.stdout,'')

    def test_split_requires_stable_plain_local_volume_identity(self):
        for phase in ('created', 'healthy'):
            for flaw in ('restore-bind', 'source-bind', 'source-late-options', 'volume-name',
                         'volume-driver', 'volume-scope', 'volume-path', 'volume-options-unknown',
                         'volume-time', 'volume-changed'):
                with self.subTest(phase=phase, flaw=flaw):
                    result = self.invoke(flaw, phase=phase, split=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr.strip(), 'restore_mount_refused')

    def test_single_volume_refuses_metadata_drift_before_reporting_success(self):
        for phase in ('created', 'healthy'):
            for flaw in ('single_old_drift', 'single_restore_drift'):
                with self.subTest(phase=phase, flaw=flaw):
                    result = self.invoke(flaw, phase=phase)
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
