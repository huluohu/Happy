"""Source-only checks; no Docker, network, compilation or repository writes."""
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tarfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
tool = runpy.run_path(str(ROOT / 'scripts/plan-docker-source-go.py'))
base = (ROOT / 'Dockerfile').read_bytes()
isolated = (ROOT / 'docker/source-go.Dockerfile.inc').read_bytes()


class ImagePlan(unittest.TestCase):
    def test_exact_original_frontend_isolated_go_and_runtime(self):
        recipe = tool['recipe'](base, isolated)
        self.assertTrue(recipe.startswith(base[base.index(b'FROM '):base.index(b'FROM toolchain AS source-product')]))
        self.assertIn(isolated[isolated.index(b'FROM scratch AS happy-go-input'):isolated.index(b'FROM scratch AS source-go-binary')], recipe)
        self.assertIn(b'install -D -m 0755 /build/bin/happy /out/happy', recipe)
        self.assertIn(b'COPY --from=frontend /build/web/node_modules/vue/LICENSE /out/Vue-MIT.txt', recipe)
        self.assertIn(b'FROM source-product AS core\n' + base.split(b' AS core\n')[1].split(b'# Explicit BuildKit')[0], recipe)
        self.assertTrue(recipe.endswith(base[base.index(b'FROM debian:'):]))
        for text in (b'native-product', b'HAPPY_PRODUCT_STAGE', b'source-evidence', b'source-go-binary'):
            self.assertNotIn(text, recipe)
        self.assertEqual(recipe.count(b'go build '), 1)
        # Syntax only; no shell commands run.
        for delimiter in ('HAPPY_DEPS', 'HAPPY_COMPILE'):
            body = recipe.decode().split("<<'" + delimiter + "'\n")[1].split('\n' + delimiter)[0]
            subprocess.run(['sh', '-n'], input=body, text=True, check=True)

    def test_both_recipe_pins_required(self):
        for args in ((base + b'\n', isolated), (base, isolated + b'\n')):
            with self.assertRaises(ValueError):
                tool['recipe'](*args)

    def test_context_preserves_tracked_inputs_only(self):
        files = {'Dockerfile': base, 'docker/source-go.Dockerfile.inc': isolated,
                 '.dockerignore': b'**\n', 'go.mod': b'approved\n', 'go.sum': b'pinned\n'}
        entries = {k: (0o644, hashlib.sha1(b'blob %d\0' % len(v)+v, usedforsecurity=False).hexdigest())
                   for k, v in files.items()}
        objects = {entries[k][1]: v for k, v in files.items()}
        revision = '1' * 40

        def git(root, *args):
            if args == ('rev-parse', '--verify', 'HEAD^{commit}'):
                return revision.encode()+b'\n'
            if args == ('rev-parse', '--verify', revision + '^{tree}'):
                return b'a'*40 + b'\n'
            self.assertEqual(args[:2], ('cat-file', 'blob'))
            return objects[args[2]]

        with patch.dict(tool['PLAN'], git=git, tracked=lambda root, rev: entries):
            result = tool['prepare'](ROOT, revision)
            self.assertTrue(b'LABEL org.opencontainers.image.revision=' + revision.encode() + b'\n' in result[1])
            _, data, hashes, labels = result
            self.assertEqual(labels, {'org.opencontainers.image.revision': revision, 'happy.source.tree': 'a'*40,
                                      'happy.source.unlabelled-recipe-sha256': hashlib.sha256(tool['recipe'](base, isolated)).hexdigest()})
            for key, value in labels.items():
                self.assertIn(f'LABEL {key}={value}\n'.encode(), data)
            self.assertEqual(hashes, [hashlib.sha256(files[k]).hexdigest() for k in ('go.mod', 'go.sum')])
            with self.assertRaises(ValueError):
                tool['prepare'](ROOT, '2'*40)
            for path in (tool['NAME'], tool['NAME']+'.dockerignore'):
                with patch.dict(entries, {path: entries['Dockerfile']}), self.assertRaises(ValueError):
                    tool['prepare'](ROOT, revision)
        for change in ({}, {'go.sum': b'different'}, {'unexpected': b'file'}):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w:') as archive:
                for key, raw in {**files, **change}.items():
                    row = tarfile.TarInfo(key)
                    row.size = len(raw)
                    archive.addfile(row, io.BytesIO(raw))
            if change:
                with self.assertRaises(ValueError):
                    tool['append_recipe'](entries, data, stream)
                continue
            tool['append_recipe'](entries, data, stream)
            with tarfile.open(fileobj=stream, mode='r:') as archive:
                self.assertEqual(set(archive.getnames()), {*files, tool['NAME']})
                self.assertEqual(archive.extractfile(tool['NAME']).read(), data)

    def test_only_local_dual_oci_export(self):
        argv = tool['argv'](['1'*64, '2'*64], '/private/go-pool', '3'*64)
        self.assertEqual(argv, ['docker', 'buildx', 'build', '--file', tool['NAME'],
            '--platform', 'linux/amd64,linux/arm64', '--build-context', 'happy-go-input=/private/go-pool',
            '--build-arg', 'HAPPY_GO_MOD_SHA256='+'1'*64,
            '--build-arg', 'HAPPY_GO_SUM_SHA256='+'2'*64,
            '--build-arg', 'HAPPY_GO_SUMS_SHA256='+'3'*64, '--output', 'type=oci,dest=-', '-'])
        for path in ('http://example.invalid', '/foo/../proxy', '/x,other=image', './relative', '/'):
            with self.assertRaises(ValueError):
                tool['argv'](['1'*64, '2'*64], path, '3'*64)
        for pin in ('', 'F'*64, '0'*64):
            with self.assertRaises(ValueError):
                tool['argv'](['1'*64, '2'*64], '/private/proxy', pin)
        with self.assertRaises(ValueError):
            tool['main'](['argv', 'a'*40, '/private/proxy', '3'*64, '--push'])


if __name__ == '__main__':
    unittest.main()
