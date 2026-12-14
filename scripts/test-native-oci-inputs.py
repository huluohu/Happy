"""Synthetic metadata only; no network, layers or product output."""
import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import native_oci_inputs as gate


def encode(doc):
    return json.dumps(doc, separators=(',', ':')).encode()


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def descriptor(kind, raw):
    return dict(mediaType='application/vnd.oci.image.' + kind, size=len(raw), digest=digest(raw))


class Inputs(unittest.TestCase):
    def setUp(self):
        self.recipe = (Path(__file__).resolve().parents[1] / 'Dockerfile').read_bytes()
        self.layer = descriptor('layer.v1.tar+gzip', b'not an actual layer')
        self.cfg = dict(architecture='arm64', os='linux', variant='v8',
                        rootfs=dict(type='layers', diff_ids=[digest(b'uncompressed')]))
        self.platform = dict(os='linux', architecture='arm64', variant='v8')

    def fixture(self, *, copies=1, config=None, alter=None):
        config = encode(self.cfg) if config is None else config
        child = dict(schemaVersion=2, mediaType='application/vnd.oci.image.manifest.v1+json',
                     config=descriptor('config.v1+json', config), layers=[self.layer])
        if alter:
            alter(child)
        manifest = encode(child)
        entry = dict(descriptor('manifest.v1+json', manifest), platform=self.platform)
        other = dict(descriptor('manifest.v1+json', b'attestation'),
                     platform=dict(os='unknown', architecture='unknown'))
        index = encode(dict(schemaVersion=2, mediaType='application/vnd.oci.image.index.v1+json',
                            manifests=[other] + [entry] * copies))
        return index, manifest, config

    def check(self, docs, *, index=None):
        with patch.dict(gate.PINS, {'debian': digest(index or docs[0])}):
            return gate.checked_inputs(self.recipe, 'debian', 'arm64', *docs)

    def test_order_and_binding(self):
        docs = self.fixture()
        info = self.check(docs)
        self.assertEqual(info.manifest, digest(docs[1]))
        self.assertEqual(info.config, digest(docs[2]))
        self.assertEqual(info.layers, (gate.Layer(self.layer['digest'], self.layer['size'],
                                               self.cfg['rootfs']['diff_ids'][0]),))

    def test_production_pins_and_recipe(self):
        docs = self.fixture()
        with self.assertRaisesRegex(ValueError, 'index digest'):
            gate.checked_inputs(self.recipe, 'debian', 'arm64', *docs)
        with self.assertRaisesRegex(ValueError, 'recipe'):
            gate.checked_inputs(self.recipe + b'\n', 'debian', 'arm64', *docs)
        with self.assertRaisesRegex(ValueError, 'platform'):
            gate.checked_inputs(self.recipe, 'golang', 'arm64', *docs)

    def test_changed_bytes(self):
        docs = self.fixture()
        for i in range(3):
            changed = list(docs)
            changed[i] += b' '
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.check(changed, index=docs[0])

    def test_missing_and_duplicate(self):
        for count in (0, 2):
            with self.assertRaises(ValueError):
                self.check(self.fixture(copies=count))

    def test_descriptor_and_config_platform(self):
        for doc in (self.platform, self.cfg):
            for field, bad in [('os', 'windows'), ('architecture', 'amd64'), ('variant', 'v7')]:
                with patch.dict(doc, {field: bad}), self.assertRaises(ValueError):
                    self.check(self.fixture())

    def test_inline_config_must_equal_checked_config(self):
        docs = self.fixture()
        encoded = base64.b64encode(docs[2]).decode('ascii')
        for data in (encoded, 'AAAA', encoded.rstrip('=') + '!', None):
            docs = self.fixture(alter=lambda child: child['config'].update(data=data))
            if data == encoded:
                self.assertEqual(self.check(docs).config, digest(docs[2]))
            else:
                with self.assertRaises(ValueError):
                    self.check(docs)

    def test_preserve_order_across_distinct_layers(self):
        second = descriptor('layer.v1.tar+gzip', b'second')
        self.cfg['rootfs']['diff_ids'].append(digest(b'second unpacked'))
        docs = self.fixture(alter=lambda child: child['layers'].append(second))
        inputs = self.check(docs)
        self.assertEqual([x.digest for x in inputs.layers], [self.layer['digest'], second['digest']])
        self.assertEqual([x.diff_id for x in inputs.layers], self.cfg['rootfs']['diff_ids'])

    def test_invalid_layer(self):
        for change in [dict(size=True), dict(size=-1), dict(size=1 << 40), dict(digest='sha256:123'),
                       dict(mediaType='application/vnd.oci.image.layer.v1.tar+zstd'),
                       dict(urls=['unused']), dict(data='unused')]:
            with patch.dict(self.layer, change), self.assertRaises(ValueError):
                self.check(self.fixture())

    def test_invalid_diff_ids(self):
        for ids in ([], ['bad'], [digest(b'a')] * 2):
            with patch.dict(self.cfg['rootfs'], diff_ids=ids), self.assertRaises(ValueError):
                self.check(self.fixture())

    def test_reject_duplicate_keys_and_wrong_types(self):
        with self.assertRaises(ValueError):
            self.check(self.fixture(config=b'{"os":"other",' + encode(self.cfg)[1:]))
        for edit in [dict(schemaVersion=2.0), dict(layers=[]), dict(config=None),
                     dict(artifactType='not an image'), dict(subject={})]:
            with self.assertRaises(ValueError):
                self.check(self.fixture(alter=lambda child: child.update(edit)))


    def test_offline_cli_metadata_only_and_duplicate_refusal(self):
        index, manifest, config = self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            args = ['--role', 'debian', '--arch', 'arm64']
            for key, raw in [('recipe', self.recipe), ('index', index),
                             ('manifest', manifest), ('config', config)]:
                path = root / key
                path.write_bytes(raw)
                args.extend(['--' + key, str(path)])
            out = io.StringIO()
            with patch.dict(gate.PINS, {'debian': digest(index)}), redirect_stdout(out):
                gate.main(args)
            result = json.loads(out.getvalue())
            self.assertEqual(result['status'], 'upstream-metadata-only')
            self.assertEqual(result['manifest'], digest(manifest))
            self.assertEqual(result['architecture'], 'arm64')
            for claim in ('layerContentsVerified', 'imageBuilt', 'runtimeVerified'):
                self.assertIs(result[claim], False)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                gate.main([*args, '--role', 'debian'])
            self.assertEqual(error.exception.code, 2)

    def test_metadata_reader_refuses_symlinks_fifos_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / 'target'
            target.write_bytes(b'bytes')
            self.assertEqual(gate.read_metadata(target), b'bytes')
            link = root / 'link'
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                gate.read_metadata(link)
            fifo = root / 'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                gate.read_metadata(fifo)
            with target.open('wb') as stream:
                stream.truncate(gate.META_LIMIT + 1)
            with self.assertRaises(ValueError):
                gate.read_metadata(target)


if __name__ == '__main__':
    unittest.main()
