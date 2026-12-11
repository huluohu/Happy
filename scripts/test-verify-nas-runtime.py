import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import os

ROOT = Path(__file__).resolve().parent.parent
CID, REV, IMAGE = 'a' * 64, 'b' * 40, 'sha256:' + 'c' * 64
BIND = {'16666/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '16666'}]}
ARGS = ('--container', CID, '--revision', REV, '--image-id', IMAGE,
        '--arch', 'amd64', '--project', 'happy-nas', '--volume', 'happy-nas_happy_data')
CONTAINER = dict(id=CID, image=IMAGE, user='10001:10001', project='happy-nas',
                 service='happy', mounts=[dict(Type='volume', Name='happy-nas_happy_data',
                     Destination='/var/lib/happy', RW=True, Driver='local',
                     Source='/nas/docker/volumes/happy-nas_happy_data/_data')], status='running', health='healthy',
                 bindings=BIND, actual={**BIND, '9999/tcp': None},
                 privileged=False, read_only=True, cap_add=None, cap_drop=['ALL'],
                 security=['no-new-privileges:true'], network='happy-nas_default', networks={'happy-nas_default': {}},
                 tmpfs={'/tmp': 'rw,nosuid,nodev,noexec,size=16m,mode=1777'})
INSPECT_IMAGE = dict(id=IMAGE, os='linux', arch='amd64', revision=REV)


class NASRuntime(unittest.TestCase):
    def run_cli(self, container=CONTAINER, image=INSPECT_IMAGE, args=ARGS):
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / 'docker'
            docker.write_text(f'#!{sys.executable}\n' + '''
import os,sys
kind, action, flag, fmt, identity = sys.argv[1:]
assert action == "inspect" and flag == "--format"
assert ".Config.Env" not in fmt and ".State.Health.Log" not in fmt
if kind == "container":
    assert identity == os.environ["MOCK_CONTAINER"]
    assert ".NetworkSettings.Networks" in fmt and ".HostConfig.ReadonlyRootfs" in fmt
    print(os.environ["CONTAINER_RECORD"])
elif kind == "image":
    assert identity == os.environ["MOCK_IMAGE"]
    assert ".Architecture" in fmt and "org.opencontainers.image.revision" in fmt
    print(os.environ["IMAGE_RECORD"])
else:
    raise AssertionError(kind)
''')
            docker.chmod(0o700)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'],
                       CONTAINER_RECORD=json.dumps(container), IMAGE_RECORD=json.dumps(image),
                       MOCK_CONTAINER=CID, MOCK_IMAGE=IMAGE)
            return subprocess.run([sys.executable, str(ROOT / 'docker/verify-nas-runtime.py'), *args],
                                  env=env, text=True, capture_output=True, timeout=5)

    def test_exact_runtime_returns_only_read_only_attestation(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out['status'], 'runtime-inspection-only')
        self.assertEqual(out['container_id'], CID)
        self.assertEqual(out['image_id'], IMAGE)
        self.assertEqual(out['platform'], 'linux/amd64')
        self.assertEqual(out['management'], '127.0.0.1:16666')
        self.assertNotIn('authenticated', out)

    def test_refuses_wrong_runtime_or_unexpected_container_access(self):
        for change in (
            dict(id='d' * 64), dict(image='sha256:' + 'd' * 64), dict(project='other'),
            dict(service='other'), dict(user='root'), dict(health='starting'),
            dict(status='exited'), dict(read_only=False), dict(privileged=True),
            dict(network='host'), dict(networks={'happy-nas_default': {}, 'extra': {}}), dict(cap_add=['NET_ADMIN']), dict(cap_drop=[]),
            dict(security=[]), dict(tmpfs={}), dict(tmpfs={'/tmp': 'rw'}),
            dict(bindings={'16666/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '16666'}]}),
            dict(actual={**BIND, '4444/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '4444'}]}),
            dict(mounts=[]), dict(mounts=[*CONTAINER['mounts'],
                 dict(Type='bind', Destination='/var/run/docker.sock', RW=True)]),
        ):
            with self.subTest(change=change):
                result = self.run_cli(container={**copy.deepcopy(CONTAINER), **change})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    def storage_fixture(self, path='/share/CACHEDEV1_DATA/Happy User Files'):
        storage = dict(Type='bind', Source=path, Destination='/var/lib/happy-storage',
                       RW=True, Propagation='rprivate')
        network = 'happy-nas_happy_storage_management'
        cmd = ['-data', '/var/lib/happy', '-listen', '127.0.0.1:16666', '-container-bind',
               '0.0.0.0:16666', '-password-policy', '/var/lib/happy/password-policy.json',
               '-container-management-network', '172.30.92.0/24',
               '-management-origin', 'https://localhost:16666', '-management-tls-input',
               '/var/lib/happy/management-tls.json']
        return path, {**CONTAINER, 'mounts': [*CONTAINER['mounts'], storage],
                      'network': network, 'networks': {network: {}}, 'cmd': cmd}

    def test_explicit_storage_verifies_exact_separate_bind_and_private_management(self):
        path, live = self.storage_fixture()
        result = self.run_cli(live, args=(*ARGS, '--storage-dir', path))
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out['storage_mount'], 'verified-exact-user-files-bind')
        self.assertEqual(out['management'], '127.0.0.1:16666')
        self.assertNotIn(path, result.stdout)
        self.assertEqual(self.run_cli(live).returncode, 1, 'default cannot silently accept another mount')

    def test_explicit_storage_refuses_proven_source_overlap_or_unreviewed_application_driver(self):
        path, baseline = self.storage_fixture()
        for change in (dict(Source=path), dict(Source=path + "/app"), dict(Source="/share"),
                       dict(Source="/nas//repeat"), dict(Source=None), dict(Driver="other")):
            with self.subTest(change=change):
                live = copy.deepcopy(baseline)
                live["mounts"][0].update(change)
                result = self.run_cli(live, args=(*ARGS, "--storage-dir", path))
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(path, result.stderr)

    def test_synology_rendered_storage_path_has_matching_readonly_runtime_preflight(self):
        path, live = self.storage_fixture('/volume1/共享资料/大喜 Files')
        rendered = subprocess.run([sys.executable, str(ROOT / 'scripts/render-nas-compose.py'),
            '--revision', REV, '--arch', 'amd64', '--target', 'synology', '--storage-dir', path],
            text=True, capture_output=True, timeout=5)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn(json.dumps(path), rendered.stdout)
        result = self.run_cli(live, args=(*ARGS, '--target', 'synology', '--storage-dir', path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['storage_mount'], 'verified-exact-user-files-bind')
        self.assertNotIn(path, result.stdout)
        self.assertEqual(self.run_cli(live, args=(*ARGS, '--storage-dir', path)).returncode, 1)
        for bad in ('/volume0/share/data', '/volume1/share', '/volume1/share/..',
                    '/volume1/share/a$b', '/share/Happy', '/volume1/share/'+'界'*86):
            with self.subTest(bad=bad):
                _, bad_live = self.storage_fixture(bad)
                result = self.run_cli(bad_live, args=(*ARGS, '--target','synology','--storage-dir',bad))
                self.assertEqual((result.returncode, result.stdout), (1, ''))

    def test_explicit_storage_refuses_wrong_path_mode_network_or_tls(self):
        path, live = self.storage_fixture()
        for change in ({'mounts': [*CONTAINER['mounts']]},
                       {'mounts': [*CONTAINER['mounts'], {**live['mounts'][1], 'Source': '/share/other'}]},
                       {'mounts': [*CONTAINER['mounts'], {**live['mounts'][1], 'RW': False}]},
                       {'mounts': [*live['mounts'], live['mounts'][1]]},
                       {'mounts': [*live['mounts'], dict(Type='bind', Destination='/etc', RW=True)]},
                       {'network': 'happy-nas_default'}, {'networks': {**live['networks'], 'extra': {}}},
                       {'cmd': live['cmd'][:8]}, {'cmd': [*live['cmd'], '-injected']},
                       {'cmd': [*live['cmd'][:11], 'http://localhost:16666', *live['cmd'][12:]]}):
            with self.subTest(change=change):
                result = self.run_cli({**live, **change}, args=(*ARGS, '--storage-dir', path))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_refuses_wrong_platform_revision_or_id(self):
        for change in (dict(arch='arm64'), dict(os='windows'), dict(revision='d' * 40),
                       dict(id='sha256:' + 'd' * 64)):
            with self.subTest(change=change):
                result = self.run_cli(image={**INSPECT_IMAGE, **change})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
