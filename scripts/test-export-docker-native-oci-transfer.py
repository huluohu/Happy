"""Synthetic double-platform export through the unmodified stock pre-load verifier."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
exporter = runpy.run_path(str(HERE/'export-docker-native-oci-transfer.py'))
fixtures = runpy.run_path(str(HERE/'test-native-oci-verify.py'))
digest = fixtures['digest']


class Export(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root/'pair'
        self.layout = self.root/'layout'
        self.meta = self.root/'bases'
        self.meta.mkdir()

        # Borrow the verifier's tiny source generator, not its assertions.
        # The export itself uses the actual verify_layout and both stock pair gates.
        def retain(path, **inputs):
            shutil.copytree(path, self.layout)
            return inputs

        Verify = fixtures['Verify']
        with patch.dict(Verify.run_case.__globals__, verify_layout=retain):
            pins = Verify().run_case()
        recipe = self.root/'recipe'
        recipe.write_bytes(pins['recipe'])
        self.args = ['--layout', str(self.layout), '--recipe', str(recipe),
                     '--revision', pins['revision'], '--tree', pins['tree'],
                     '--output', str(self.out), '--base-metadata', str(self.meta),
                     '--index-sha256', digest((self.layout/'index.json').read_bytes())[7:]]
        for arch, (index, manifest, config) in pins['bases'].items():
            (self.meta/f'debian-{arch}-manifest.json').write_bytes(manifest)
            (self.meta/f'debian-{arch}-config.json').write_bytes(config)
            self.args += [f'--{arch}-product-sha256', pins['products'][arch],
                          f'--{arch}-runtime-diff-id', pins['runtime_diff_ids'][arch]]
        (self.meta/'debian-index.json').write_bytes(index)
        self.enterContext(patch.dict(fixtures['gate'].PINS, debian=digest(index)))

    def invoke(self, args=None):
        with redirect_stdout(io.StringIO()) as result, redirect_stderr(io.StringIO()):
            exporter['main'](args or self.args)
        return json.loads(result.getvalue())

    def refuse(self, args=None):
        with self.assertRaises(SystemExit):
            self.invoke(args)
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.root.glob('.native-oci-*')))

    def test_pair(self):
        proof = self.invoke()
        self.assertEqual({p.name for p in self.out.iterdir()},
                         {'happy-linux-amd64.tar', 'happy-linux-arm64.tar', 'docker-pair.json',
                          'engine-free-provenance.json'})
        self.assertEqual(proof, json.loads((self.out/'engine-free-provenance.json').read_bytes()))
        pair = (self.out/'docker-pair.json').read_bytes()
        self.assertEqual(set(json.loads(pair)), {'source', 'tree', 'binaries', 'artifacts'})
        self.assertEqual(proof['pairSHA256'], digest(pair)[7:])
        for flag in ('engineLoaded', 'runtimeVerified', 'buildkitVerified', 'published', 'dockerProduced'):
            self.assertIs(proof[flag], False)
        self.assertEqual(len(set(proof['imageIDs'].values())), 2)
        for path in self.out.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual((self.out/'docker-pair.json').read_bytes(), pair)

    def test_wrong_pins_duplicates_and_overlap(self):
        for flag in ('--index-sha256', '--revision', '--tree', '--arm64-product-sha256',
                     '--amd64-runtime-diff-id', '--amd64-product-sha256', '--arm64-runtime-diff-id'):
            with self.subTest(flag=flag):
                args = self.args.copy()
                i = args.index(flag)+1
                self.refuse(args+[flag, args[i]])
                args[i] = args[i][:-1] + ('0' if args[i][-1] != '0' else '1')
                self.refuse(args)
        for parent in (self.layout, self.meta):
            args = self.args.copy()
            args[args.index('--output')+1] = str(parent/'unexpected')
            self.refuse(args)
            self.assertFalse((parent/'unexpected').exists())
        (self.meta/'debian-arm64-config.json').write_bytes(b'{}')
        self.refuse()

    def test_collision_and_unsafe_parent(self):
        self.root.chmod(0o755)
        self.refuse()
        self.root.chmod(0o700)
        namespace = exporter['export'].__globals__
        original = namespace['verified_pair']

        def race(args, **kwargs):
            result = original(args, **kwargs)
            if args.arch == 'arm64':
                self.out.mkdir()
                (self.out/'keep').write_bytes(b'other')
            return result

        with patch.dict(namespace, verified_pair=race), self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(list(self.out.iterdir()), [self.out/'keep'])
        self.assertEqual((self.out/'keep').read_bytes(), b'other')
        self.assertFalse(list(self.root.glob('.native-oci-*')))

    def test_no_publish_on_recipe_change_or_symlink(self):
        recipe = self.root/'recipe'
        previous = recipe.read_bytes()
        recipe.write_bytes(b'other')
        self.refuse()
        recipe.write_bytes(previous)
        alias = self.root/'alias'
        alias.symlink_to(recipe)
        args = self.args.copy()
        args[args.index('--recipe')+1] = str(alias)
        self.refuse(args)

    def test_post_verify_failure_removes_stage(self):
        namespace = exporter['export'].__globals__
        original = namespace['write_transfer']

        def wrong(*args, **kwargs):
            result = original(*args, **kwargs)
            if kwargs['arch'] == 'arm64':
                result['imageID'] = 'sha256:' + '0'*64
            return result

        with patch.dict(namespace, write_transfer=wrong):
            self.refuse()

        def change(*args, **kwargs):
            result = original(*args, **kwargs)
            if kwargs['arch'] == 'arm64':
                (self.layout/'index.json').write_bytes(b'{}')
            return result

        with patch.dict(namespace, write_transfer=change):
            self.refuse()


if __name__ == '__main__':
    unittest.main()
