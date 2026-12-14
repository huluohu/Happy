"""Small offline fixtures, with separately pinned synthetic upstream metadata."""
import gzip
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import native_oci_inputs as gate
from native_oci_config import image_config
from native_oci_verify import verify_layout

RECIPE = (Path(__file__).resolve().parents[1] / 'Dockerfile').read_bytes()
SOURCE = dict(revision='a' * 40, tree='b' * 40)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def descriptor(role, data):
    return dict(mediaType=gate.OCI + role, size=len(data), digest=digest(data))


def doc(role, **kwargs):
    return encode(dict(schemaVersion=2, mediaType=gate.OCI + role + '.v1+json', **kwargs))


def tar(name, body):
    item = tarfile.TarInfo(name)
    item.mode, item.size = 0o755, len(body)
    return item.tobuf(format=tarfile.USTAR_FORMAT) + body + bytes(-len(body) % 512 + 1024)


def binary(machine):
    return (b'\x7fELF\x02\x01\x01' + bytes(9) + struct.pack('<HHI', 2, machine, 1)
            + bytes(28) + b'\x40\x00' + bytes(10))


class Verify(unittest.TestCase):
    def run_case(self, case='', **overrides):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            blobs = path / 'blobs' / 'sha256'
            blobs.mkdir(parents=True)
            (path / 'oci-layout').write_bytes(encode(dict(imageLayoutVersion='1.0.0')))
            bases, products, runtime = {}, {}, {}
            lower, index, upstream = {}, [], []
            for arch in ('amd64', 'arm64'):
                platform = dict(os='linux', architecture=arch)
                if arch == 'arm64':
                    platform['variant'] = 'v8'
                lower[arch] = tar('base', arch.encode())
                defaults = dict(Cmd=['bash'], Entrypoint=[],
                                Env=['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'])
                cfg = encode(dict(**platform, config=defaults,
                                  rootfs=dict(type='layers', diff_ids=[digest(lower[arch])])))
                ref = descriptor('layer.v1.tar+gzip', gzip.compress(lower[arch], mtime=0))
                manifest = doc('manifest', config=descriptor('config.v1+json', cfg), layers=[ref])
                upstream.append(dict(descriptor('manifest.v1+json', manifest), platform=platform))
                bases[arch] = (manifest, cfg)
            original = doc('index', manifests=upstream)

            def put(kind, body):
                ref = descriptor(kind, body)
                (blobs / ref['digest'][7:]).write_bytes(body)
                return ref

            with patch.dict(gate.PINS, debian=digest(original)):
                for arch, machine in [('amd64', 62), ('arm64', 183)]:
                    bases[arch] = (original, *bases[arch])
                    elf = binary(machine)
                    if case == 'wrong-machine' and arch == 'amd64':
                        elf = binary(183) + b'wrong'
                    products[arch] = digest(elf)[7:]
                    assets = tar('etc/test', arch.encode())
                    runtime[arch] = digest(assets)
                    if arch == 'amd64':
                        if case == 'changed-product':
                            elf += b'altered'
                        if case == 'changed-assets':
                            assets = tar('etc/test', b'altered')
                    final = tar('usr/local/bin/happy', elf)
                    if case == 'extra-member':
                        final = final[:-1024] + tar('extra', b'abc')
                    if case == 'tail':
                        final += b'extra'
                    if case == 'missing-eof':
                        final = final[:-512]
                    layers = [gzip.compress(b, mtime=0) for b in (lower[arch], assets, final)]
                    if case == 'truncated':
                        layers[2] = layers[2][:-3]
                    if case == 'extra-gzip':
                        layers[1] += gzip.compress(b'', mtime=0)
                    refs = [put('layer.v1.tar+gzip', raw) for raw in layers]
                    if case == 'remote':
                        refs[2]['urls'] = []
                    if case == 'size':
                        refs[1]['size'] += 1
                    if case == 'extra-layer':
                        refs.append(refs[2])
                    if case == 'order':
                        refs.reverse()
                    if case == 'symlink':
                        p = blobs / refs[2]['digest'][7:]
                        target = path.parent / (path.name + '-unused')
                        p.unlink()
                        p.symlink_to(target)
                    if case == 'wire':
                        (blobs / refs[2]['digest'][7:]).write_bytes(layers[2][:4] + b'\x01' + layers[2][5:])
                    cfg = image_config(RECIPE, arch, *bases[arch], assets_diff_id=digest(assets),
                                       happy_diff_id=digest(b'other' if case == 'diff' else final), **SOURCE)
                    if case == 'root':
                        cfg = cfg.replace(b'10001:10001', b'0')
                    manifest = doc('manifest', config=put('config.v1+json', cfg), layers=refs)
                    index.append(dict(put('manifest.v1+json', manifest),
                                      platform=dict(os='linux', architecture=arch)))
                if case == 'duplicate-arch':
                    index[1] = index[0]
                if case == 'unused':
                    (blobs / ('f' * 64)).write_bytes(b'unused')
                if case == 'foreign-base':
                    bases['arm64'] = bases['amd64']
                raw = doc('index', manifests=index)
                if case == 'duplicate-key':
                    raw = b'{"schemaVersion":2,' + raw[1:]
                (path / 'index.json').write_bytes(raw)
                kwargs = dict(recipe=RECIPE, products=products, bases=bases, runtime_diff_ids=runtime, **SOURCE)
                return verify_layout(path, **{**kwargs, **overrides})

    def test_dual_content_only(self):
        result = self.run_case()
        self.assertEqual(result['status'], 'offline-native-oci-content-only')
        self.assertEqual(set(result['targets']), {'amd64', 'arm64'})
        self.assertRegex(result['indexDigest'], r'^sha256:[0-9a-f]{64}$')
        for key in ('buildkitVerified', 'runtimeVerified', 'published'):
            self.assertIs(result[key], False)

    def test_mutated_layout(self):
        for case in ('foreign-base', 'changed-product', 'changed-assets', 'extra-member',
                     'tail', 'missing-eof', 'truncated', 'extra-gzip', 'remote', 'size',
                     'extra-layer', 'order', 'wire', 'diff', 'root', 'duplicate-arch',
                     'unused', 'duplicate-key', 'symlink', 'wrong-machine'):
            with self.subTest(case=case), self.assertRaises((ValueError, OSError)):
                self.run_case(case)

    def test_independent_authority(self):
        for override in (dict(recipe=RECIPE + b' '), dict(revision='c' * 40), dict(tree='0' * 40),
                         dict(products={}), dict(bases={}), dict(runtime_diff_ids={}),
                         dict(products=dict(amd64='a' * 64, arm64='b' * 64))):
            with self.subTest(keys=tuple(override)), self.assertRaises(ValueError):
                self.run_case(**override)


if __name__ == '__main__':
    unittest.main()
