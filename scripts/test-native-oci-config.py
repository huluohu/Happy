"""Synthetic OCI metadata only. No network, layer creation or engine."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import native_oci_inputs as gate
from native_oci_config import image_config

RECIPE = (Path(__file__).resolve().parents[1] / 'Dockerfile').read_bytes()
ENV = ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']


def digest(value):
    return 'sha256:' + hashlib.sha256(value).hexdigest()


def encode(value):
    return json.dumps(value).encode()


def ref(kind, raw):
    return dict(mediaType=gate.OCI + kind, size=len(raw), digest=digest(raw))


def fixture(arch, runtime, variant):
    platform = dict(architecture=arch, os='linux', **variant)
    cfg = encode(dict(**platform, config=runtime, rootfs=dict(type='layers', diff_ids=[digest(b'base')])))
    manifest = encode(dict(schemaVersion=2, mediaType=gate.OCI + 'manifest.v1+json',
                           layers=[ref('layer.v1.tar+gzip', b'wire')], config=ref('config.v1+json', cfg)))
    index = encode(dict(schemaVersion=2, mediaType=gate.OCI + 'index.v1+json',
                        manifests=[dict(ref('manifest.v1+json', manifest), platform=platform)]))
    return index, manifest, cfg


class ImageConfig(unittest.TestCase):
    def build(self, arch='amd64', runtime=None, variant=None, **overrides):
        if runtime is None:
            runtime = dict(Env=ENV, Entrypoint=[], Cmd=['bash'])
        idx, manifest, cfg = fixture(arch, runtime, variant or {})
        args = dict(recipe=RECIPE, arch=arch, index_bytes=idx, manifest_bytes=manifest, config_bytes=cfg,
                    assets_diff_id=digest(b'assets'), happy_diff_id=digest(b'happy'),
                    revision='a' * 40, tree='b' * 40)
        with patch.dict(gate.PINS, debian=digest(idx)):
            return image_config(**{**args, **overrides})

    def test_runtime(self):
        for arch, variant in [('amd64', {}), ('arm64', {'variant': 'v8'})]:
            raw = self.build(arch, variant=variant)
            self.assertEqual(raw, self.build(arch, variant=variant))
            obj = json.loads(raw)
            self.assertEqual(obj['os'], 'linux')
            self.assertEqual(obj['architecture'], arch)
            self.assertEqual(obj.get('variant'), 'v8' if arch == 'arm64' else None)
            self.assertEqual(obj['rootfs'], dict(type='layers', diff_ids=[
                digest(b'base'), digest(b'assets'), digest(b'happy')]))
            self.assertNotIn('history', obj)
            self.assertNotIn('created', obj)
            runtime = obj['config']
            labels = runtime.pop('Labels')
            self.assertEqual(labels['org.opencontainers.image.revision'], 'a' * 40)
            self.assertEqual(labels['io.happy.source.tree'], 'b' * 40)
            self.assertEqual(labels['org.opencontainers.image.source'], 'https://github.com/huluohu/Happy')
            self.assertEqual(labels['org.opencontainers.image.base.digest'],
                             digest(fixture(arch, dict(Env=ENV, Entrypoint=[], Cmd=['bash']), variant)[1]))
            self.assertEqual(len(labels), 4)
            self.assertEqual(runtime, dict(
                Env=ENV, Entrypoint=['/usr/local/bin/happy'], User='10001:10001', StopSignal='SIGTERM',
                WorkingDir='/var/lib/happy', ExposedPorts={'16666/tcp': {}},
                Cmd=['-data', '/var/lib/happy', '-listen', '127.0.0.1:16666', '-container-bind',
                     '0.0.0.0:16666', '-password-policy', '/var/lib/happy/password-policy.json'],
                Healthcheck=dict(Test=['CMD', '/usr/local/bin/happy', '-healthcheck'], Interval=10000000000,
                                 Timeout=3000000000, StartPeriod=5000000000, Retries=3)))

    def test_pins_and_shape(self):
        for bad in [dict(recipe=RECIPE+b' '), dict(index_bytes=b'{}'), dict(manifest_bytes=b'{}'),
                    dict(config_bytes=b'{}'), dict(arch='386'), dict(arch='arm64'), dict(variant={'variant': 'v8'}),
                    dict(arch='arm64', variant={'variant': 'v7'}), dict(revision='a'*39),
                    dict(revision='a'*40+'\n'), dict(tree=False), dict(tree='0'*40),
                    dict(assets_diff_id=digest(b'base')), dict(happy_diff_id=digest(b'assets')),
                    dict(happy_diff_id='a'*64), dict(assets_diff_id=[digest(b'assets')])]:
            with self.subTest(bad=tuple(bad)), self.assertRaises(ValueError):
                self.build(**bad)

    def test_unreviewed_defaults(self):
        for change in [dict(Env=ENV+['OTHER=value']), dict(Env=[]), dict(Entrypoint=['sh']),
                       dict(Volumes={'/var/lib/happy': {}}), dict(User='0'), dict(Labels={'x': 'y'})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.build(runtime={**dict(Env=ENV, Entrypoint=[], Cmd=['bash']), **change})


if __name__ == '__main__':
    unittest.main()
