"""Tiny offline transfers through the stock before-load checks, no engine."""
from argparse import Namespace
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import tarfile
import tempfile
import unittest

from native_oci_inputs import OCI
from native_oci_transfer import write_transfer

PIN = runpy.run_path(str(Path(__file__).with_name('pin-docker-native.py')))
REV = 'a' * 40
TREE = 'b' * 40


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def tar(name, content):
    item = tarfile.TarInfo(name)
    item.mode, item.size = 0o755, len(content)
    return item.tobuf(format=tarfile.USTAR_FORMAT) + content + bytes(-len(content) % 512 + 1024)


class Transfer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.blobs = self.root / 'blobs' / 'sha256'
        self.blobs.mkdir(parents=True)

    def blob(self, role, data):
        pin = digest(data)
        (self.blobs / pin[7:]).write_bytes(data)
        return dict(mediaType=OCI + role, size=len(data), digest=pin)

    def fixture(self, arch='amd64', case=''):
        machine = 62 if arch == 'amd64' else 183
        binary = (b'\x7fELF\x02\x01\x01' + bytes(9) + struct.pack('<HHI', 2, machine, 1)
                  + bytes(28) + b'\x40\x00' + bytes(10))
        raw = [tar('base', b'base'), tar('runtime', b'license'), tar('usr/local/bin/happy', binary)]
        layers = [self.blob('layer.v1.tar+gzip', gzip.compress(data, mtime=0)
                            + (b'extra' if case == 'trailer' else b'')) for data in raw]
        labels = {'org.opencontainers.image.source': 'https://github.com/huluohu/Happy',
                  'org.opencontainers.image.revision': REV, 'io.happy.source.tree': TREE}
        run = dict(Labels=labels, User='10001:10001', WorkingDir='/var/lib/happy',
                   StopSignal='SIGTERM', Entrypoint=['/usr/local/bin/happy'],
                   Cmd=['-data', '/var/lib/happy', '-listen', '127.0.0.1:16666',
                        '-container-bind', '0.0.0.0:16666', '-password-policy',
                        '/var/lib/happy/password-policy.json'],
                   Healthcheck=dict(Test=['CMD', '/usr/local/bin/happy', '-healthcheck']))
        ids = [digest(data) for data in raw]
        if case == 'wrong-diff':
            ids.reverse()
        config = self.blob('config.v1+json', encode(dict(os='linux', architecture=arch, config=run,
                                                        rootfs=dict(type='layers', diff_ids=ids))))
        manifest = dict(schemaVersion=2, mediaType=OCI + 'manifest.v1+json', config=config, layers=layers)
        if case == 'tag':
            manifest['annotations'] = {'org.opencontainers.image.ref.name': 'latest'}
        if case == 'alias':
            layers[0]['urls'] = ['not-used']
        if case == 'corrupt':
            (self.blobs / layers[0]['digest'][7:]).write_bytes(bytes(layers[0]['size']))
        desc = self.blob('manifest.v1+json', encode(manifest))
        return desc['digest'], config['digest'], digest(binary)[7:]

    def test_both_platforms_through_stock_preload(self):
        rows, products, images = [], {}, {}
        for arch in ('amd64', 'arm64'):
            pin, images[arch], products[arch] = self.fixture(arch)
            path = self.root / ('happy-linux-' + arch + '.tar')
            with path.open('xb+') as stream:
                result = write_transfer(self.root, stream.fileno(), arch=arch, manifest_digest=pin)
                self.assertEqual(stream.tell(), 0)
            with tempfile.TemporaryFile(dir=self.root) as stream:
                again = write_transfer(self.root, stream.fileno(), arch=arch, manifest_digest=pin)
                self.assertEqual(result, again)
                self.assertEqual(path.read_bytes(), stream.read())
            self.assertEqual(result['imageID'], images[arch])
            self.assertEqual(result['sha256'], digest(path.read_bytes())[7:])
            with tarfile.open(path, 'r:') as archive:
                self.assertNotIn('repositories', archive.getnames())
                self.assertEqual(len(archive.getnames()), 8)
                docker, = json.loads(archive.extractfile('manifest.json').read())
                self.assertEqual(docker['RepoTags'], [])
                index, = json.loads(archive.extractfile('index.json').read())['manifests']
                self.assertEqual(index['digest'], pin)
                self.assertNotIn('annotations', index)
            rows.append(dict(architecture=arch, platform='docker', path=str(path), sha256=result['sha256']))
        pair = self.root / 'docker-pair.json'
        pair.write_bytes(encode(dict(source=REV, tree=TREE, artifacts=rows, binaries=products)))
        for arch in images:
            args = Namespace(pair=pair, pair_sha256=digest(pair.read_bytes())[7:], revision=REV,
                             repository='huluohu/Happy', arch=arch)
            proof = PIN['verified_pair'](args, before_load=True)
            self.assertEqual(proof['imageID'], images[arch])

    def test_reject(self):
        for case in ('tag', 'alias', 'wrong-diff', 'trailer', 'corrupt', 'arch', 'pin', 'occupied'):
            pin, _, _ = self.fixture(case=case)
            if case == 'pin':
                pin = digest(b'unknown')
            arch = 'arm64' if case == 'arch' else 'amd64'
            with self.subTest(case=case), tempfile.TemporaryFile(dir=self.root) as stream:
                if case == 'occupied':
                    os.write(stream.fileno(), b'x')
                with self.assertRaises((ValueError, FileNotFoundError)):
                    write_transfer(self.root, stream.fileno(), arch=arch, manifest_digest=pin)


if __name__ == '__main__':
    unittest.main()
