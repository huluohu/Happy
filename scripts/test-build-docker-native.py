"""Local Git and Buildx boundary fixtures. No Docker daemon, download or product execution."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/build-docker-native.py'


class NativeDistribution(unittest.TestCase):
    def test_native_stage_is_separate_from_source_builds(self):
        recipe = (ROOT / 'Dockerfile').read_text()
        self.assertTrue(recipe.startswith('ARG HAPPY_PRODUCT_STAGE=source-product\n'))
        native = recipe.split('FROM toolchain AS native-product\n')[1].split('FROM ', 1)[0]
        self.assertNotIn('go build', native)
        self.assertNotIn('frontend', native)
        self.assertIn('COPY --chmod=0755 docker/happy-native/$TARGETARCH/happy /out/happy', native)
        self.assertIn('sha256sum -c -', native)
        self.assertIn('FROM ${HAPPY_PRODUCT_STAGE} AS core', recipe)
        for arch in ('amd64', 'arm64'):
            self.assertIn('!docker/happy-native/' + arch + '/happy',
                          (ROOT / '.dockerignore').read_text().splitlines())

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Fixture')
        self.git('remote', 'add', 'origin', 'https://github.com/example/happy.git')
        for name in ('.gitignore', '.dockerignore', 'Dockerfile'):
            (self.root / name).write_bytes((ROOT / name).read_bytes())
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        self.rev = self.git('rev-parse', 'HEAD')
        self.products = {}
        for arch in ('amd64', 'arm64'):
            path = self.root / 'bin' / 'packages' / ('happy-v1-linux-' + arch) / 'happy'
            path.parent.mkdir(parents=True)
            machine = 62 if arch == 'amd64' else 183
            path.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + machine.to_bytes(2, 'little') + arch.encode())
            self.products[arch] = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.root, *args], text=True).strip()

    def test_build_context_carries_only_the_matching_pinned_binary(self):
        tool = runpy.run_path(str(TOOL))
        for arch, product in self.products.items():
            with self.subTest(arch=arch), tempfile.TemporaryFile() as context:
                tool['write_context'](self.root, self.rev, arch, product, context)
                with tarfile.open(fileobj=context) as tar:
                    path = 'docker/happy-native/' + arch + '/happy'
                    self.assertEqual([s for s in tar.getnames() if 'happy-native/' in s], [path])
                    self.assertEqual(tar.extractfile(path).read(), Path(product['path']).read_bytes())
                    self.assertEqual(tar.extractfile('Dockerfile').read(), (ROOT / 'Dockerfile').read_bytes())
                argv = tool['build_argv'](self.rev, 'https://github.com/example/happy', arch, product)
                self.assertIn('linux/' + arch, argv)
                self.assertIn('HAPPY_PRODUCT_STAGE=native-product', argv)
                self.assertIn('HAPPY_NATIVE_SHA256=' + product['sha256'], argv)
                self.assertIn('type=docker,dest=-', argv)
                self.assertFalse({'--load', '--push'} & set(argv))

    def export(self, source='https://github.com/example/happy', *, replace_amd64=False):
        tool = runpy.run_path(str(TOOL))
        build = tool['build']
        build.__globals__['ROOT'] = self.root
        run = subprocess.run
        calls = []

        def tar(stream, members):
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, data in members.items():
                    entry = tarfile.TarInfo(name)
                    entry.size, entry.mode = len(data), 0o755
                    archive.addfile(entry, io.BytesIO(data))

        def builder(argv, **kwargs):
            if argv[:3] != ['docker', 'buildx', 'build']:
                return run(argv, **kwargs)
            arch = argv[argv.index('--platform') + 1].split('/')[1]
            calls.append(arch)
            if replace_amd64 and arch == 'arm64':
                (self.root/'bin/packages/happy-docker-v1/happy-linux-amd64.tar').write_bytes(b'changed')
            self.assertIn('org.opencontainers.image.source=https://github.com/example/happy', argv)
            with tarfile.open(fileobj=kwargs['stdin']) as context:
                happy = context.extractfile('docker/happy-native/' + arch + '/happy').read()
            top = io.BytesIO()
            tar(top, {'usr/local/bin/happy': happy})
            config = dict(architecture=arch, os='linux', config={
                'Labels': {'org.opencontainers.image.revision': self.rev,
                           **({'org.opencontainers.image.source': source} if source is not None else {})},
                'Entrypoint': ['/usr/local/bin/happy'], 'User': '10001:10001', 'StopSignal': 'SIGTERM',
                'WorkingDir': '/var/lib/happy', 'Healthcheck': {'Test': ['CMD', '/usr/local/bin/happy', '-healthcheck']},
                'Cmd': ['-data', '/var/lib/happy', '-listen', '127.0.0.1:16666', '-container-bind',
                        '0.0.0.0:16666', '-password-policy', '/var/lib/happy/password-policy.json'],
            }, rootfs=dict(type='layers', diff_ids=['sha256:' + hashlib.sha256(top.getvalue()).hexdigest()]))
            tar(kwargs['stdout'], {'manifest.json': b'[{"Config":"config.json","Layers":["top.tar"]}]',
                                   'config.json': json.dumps(config).encode(), 'top.tar': top.getvalue()})

        def product(root, version, arch, kind, source):
            self.assertEqual((root, version, kind, source['sourceCommit']), (self.root, 'v1', 'product', self.rev))
            self.assertFalse(calls)
            return self.products[arch]

        with patch.dict(tool['NATIVE'], verified_program=product), patch.object(subprocess, 'run', builder):
            result = build('v1', self.rev, 'example/happy')
        return result, calls

    def test_pair_export_uses_both_verified_inputs_and_checks_last_layer(self):
        result, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(result['binaries'], {a: row['sha256'] for a, row in self.products.items()})
        self.assertEqual(json.loads((self.root / 'bin/packages/happy-docker-v1/docker-pair.json').read_text()), result)

    def test_missing_image_source_refuses_pair(self):
        with self.assertRaisesRegex(ValueError, 'repository'):
            self.export(None)
        self.assertFalse((self.root/'bin/packages/happy-docker-v1/docker-pair.json').exists())

    def test_different_source_with_matching_commit_refuses_pair(self):
        with self.assertRaisesRegex(ValueError, 'repository'):
            self.export('https://github.com/example/unrelated')
        self.assertFalse((self.root/'bin/packages/happy-docker-v1/docker-pair.json').exists())

    def test_first_archive_changed_during_second_export_refuses_pair(self):
        with self.assertRaisesRegex(ValueError, 'archive changed'):
            self.export(replace_amd64=True)
        self.assertFalse((self.root/'bin/packages/happy-docker-v1/docker-pair.json').exists())

    def test_wrong_architecture_even_with_matching_digest_stops_before_build(self):
        tool = runpy.run_path(str(TOOL))
        with tempfile.TemporaryFile() as context, self.assertRaisesRegex(ValueError, 'architecture'):
            tool['write_context'](self.root, self.rev, 'arm64', self.products['amd64'], context)

    def test_replaced_product_stops_before_build(self):
        tool = runpy.run_path(str(TOOL))
        product = self.products['arm64']
        Path(product['path']).write_bytes(Path(product['path']).read_bytes() + b'changed')
        with tempfile.TemporaryFile() as context, self.assertRaisesRegex(ValueError, 'payload|different native Happy binary'):
            tool['write_context'](self.root, self.rev, 'arm64', product, context)


if __name__ == '__main__':
    unittest.main()
