"""Tiny offline CLI fixtures. No real Go builds, registry, engine or image deployment."""
from contextlib import redirect_stdout
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

tool = runpy.run_path(str(Path(__file__).with_name('build-docker-native-oci.py')))
import native_oci_inputs as gate
import native_oci_runtime as plan

encode = tool['encode']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ref(kind, data):
    return dict(mediaType=gate.OCI+kind, digest='sha256:'+sha(data), size=len(data))


class Build(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root/'new'
        self.src = src = self.root/'checkout'
        self.args = ['--output', str(self.out), '--native-version', 'local']
        for key in ['source', 'base-metadata', 'base-blobs', 'toolchain-assets', 'frp-archives']:
            directory = src if key == 'source' else self.root/key
            directory.mkdir()
            self.args += ['--'+key, str(directory)]

        def git(*args):
            return subprocess.check_output(['git', *args], cwd=src,
                                           env=dict(PATH=os.environ['PATH'], HOME=str(self.root),
                                                    GIT_CONFIG_NOSYSTEM='1')).decode().strip()

        git('init', '-q')
        (src/'.gitignore').write_text('/bin/\n')
        recipe = (Path(__file__).resolve().parents[1]/'Dockerfile').read_bytes()
        (src/'Dockerfile').write_bytes(recipe)
        (src/'docker').mkdir()
        (src/'docker/install-pinned-frp.sh').write_bytes(b'installer')
        notices = {}
        for path in (*plan.FILES, 'docs/reference/licenses/runtime/test/LICENSE',
                     'web/public/brand/licenses/font.txt'):
            (src/path).parent.mkdir(parents=True, exist_ok=True)
            (src/path).write_bytes(path.encode())
            notices[path] = sha(path.encode())
        git('add', '.')
        git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture')
        revision, tree = git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}')
        self.args += ['--revision', revision, '--tree', tree]
        self.enterContext(patch.object(plan, 'NOTICES', sha(encode(notices))))
        self.enterContext(patch.object(plan, 'INSTALLER', sha(b'installer')))
        assets = {name: name.encode() for name in plan.TOOLCHAIN}
        self.enterContext(patch.dict(plan.TOOLCHAIN, {k: sha(v) for k, v in assets.items()}))
        for path, body in assets.items():
            (self.root/'toolchain-assets'/Path(path).name).write_bytes(body)
        # Stub only the local Go metadata reader. Actual native evidence,
        # record pins and final ELF header checks remain in the pipeline.
        native = tool['NATIVE']
        self.enterContext(patch.dict(native['_verified_program'].__globals__,
                                     build_metadata=lambda *a, **kw: ('fixture', {})))
        meta = self.root/'base-metadata'
        platforms = []
        for arch, machine in [('amd64', 62), ('arm64', 183)]:
            binary = src/f'bin/packages/happy-local-linux-{arch}/happy'
            binary.parent.mkdir(parents=True)
            elf = (b'\x7fELF\x02\x01\x01'+bytes(9)+struct.pack('<HHI', 2, machine, 1)
                   +bytes(28)+b'\x40\x00'+bytes(10))
            binary.write_bytes(elf)
            record = native['record_path'](src, 'local', arch, 'product')
            record.parent.mkdir(parents=True, exist_ok=True)
            raw = encode(dict(format='happy-native-build-verification-v2', kind='product',
                              sourceCommit=revision, sourceTree=tree, sourceDateEpoch=int(git('show','-s','--format=%ct')),
                              scope='compile-and-metadata-only', path=str(binary), exit=0,
                              command=['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true',
                                       '-ldflags', '-s -w', '-o', str(binary), './cmd/happy'],
                              environment=native['target_environment']('linux', arch), goVersion='fixture',
                              buildSettings={}, webDistSHA256='a'*64, size=len(elf), sha256=sha(elf)))
            record.write_bytes(raw)
            self.args += [f'--{arch}-product-sha256', sha(elf), f'--{arch}-record-sha256', sha(raw)]
            name = 'frp_0.72.0_linux_'+arch
            archive = self.root/'frp-archives'/(name+'.tar.gz')
            with tarfile.open(archive, 'w:gz') as tf:
                directory = tarfile.TarInfo(name)
                directory.type = tarfile.DIRTYPE
                tf.addfile(directory)
                for leaf in ('LICENSE', 'frpc', 'frps', 'frpc.toml', 'frps.toml'):
                    item = tarfile.TarInfo(name+'/'+leaf)
                    data = (arch+leaf).encode()
                    item.size = len(data)
                    tf.addfile(item, io.BytesIO(data))
            self.enterContext(patch.dict(plan.FRP, {arch: sha(archive.read_bytes())}))
            platform = dict(os='linux', architecture=arch)
            if arch == 'arm64':
                platform['variant'] = 'v8'
            base = tarfile.TarInfo(arch).tobuf()+bytes(1024)
            wire = gzip.compress(base, mtime=0)
            (self.root/'base-blobs'/sha(wire)).write_bytes(wire)
            defaults = dict(Cmd=['bash'], Entrypoint=[],
                            Env=['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'])
            config = encode(dict(**platform, config=defaults,
                                 rootfs=dict(type='layers', diff_ids=['sha256:'+sha(base)])))
            manifest = encode(dict(schemaVersion=2, mediaType=gate.OCI+'manifest.v1+json',
                                   config=ref('config.v1+json', config), layers=[ref('layer.v1.tar+gzip', wire)]))
            (meta/f'debian-{arch}-manifest.json').write_bytes(manifest)
            (meta/f'debian-{arch}-config.json').write_bytes(config)
            platforms.append(dict(ref('manifest.v1+json', manifest), platform=platform))
        index = encode(dict(schemaVersion=2, mediaType=gate.OCI+'index.v1+json', manifests=platforms))
        self.enterContext(patch.dict(gate.PINS, debian='sha256:'+sha(index)))
        (meta/'debian-index.json').write_bytes(index)

    def invoke(self):
        with redirect_stdout(io.StringIO()) as result:
            tool['main'](self.args)
        return json.loads(result.getvalue())

    def blocked(self):
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.root.glob('.native-oci-*')))

    def test_pair(self):
        result = self.invoke()
        self.assertEqual(result['indexDigest'], 'sha256:'+sha((self.out/'index.json').read_bytes()))
        self.assertEqual(set(result['targets']), {'amd64', 'arm64'})
        self.assertFalse(result['runtimeVerified'] or result['buildkitVerified'] or result['published'])
        self.assertEqual(len(list((self.out/'blobs/sha256').iterdir())), 10)
        with self.assertRaises(SystemExit):
            self.invoke()

    def test_wrong_role_and_identity(self):
        for arg in ('--arm64-product-sha256', '--amd64-record-sha256', '--revision', '--tree'):
            i = self.args.index(arg)+1
            old = self.args[i]
            self.args[i] = '0'*len(old)
            self.blocked()
            self.args[i] = old
        (self.src/'dirty').touch()
        self.blocked()

    def test_second_platform_changed(self):
        (self.root/'frp-archives/frp_0.72.0_linux_arm64.tar.gz').write_bytes(b'other')
        self.blocked()

    def test_runtime_row_changed(self):
        original = tool['write_runtime_layer']
        def changed(entries, fd):
            # The writer accepts a nonempty FRP license. Only independent
            # comparison with the planned bytes detects the replacement.
            return original(tuple(e._replace(data=b'X'*len(e.data)) if e.path.endswith('frp-Apache-2.0.txt')
                                  else e for e in entries), fd)
        with patch.dict(tool['assemble'].__globals__, write_runtime_layer=changed):
            self.blocked()

    def test_late_change(self):
        original = tool['verify_layout']
        def change(layout, **kwargs):
            result = original(layout, **kwargs)
            (layout/'index.json').write_bytes(b'{}')
            return result
        with patch.dict(tool['assemble'].__globals__, verify_layout=change):
            self.blocked()

    def test_parent_swap(self):
        parent = self.root/'parent'
        parent.mkdir(mode=0o700)
        moved = self.root/'other'
        def move(stage):
            parent.rename(moved)
            parent.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            tool['publish'](parent/'result', move)
        self.assertFalse(list(parent.iterdir()) or list(moved.iterdir()))

    def test_input_symlink(self):
        asset = self.root/'toolchain-assets/LICENSE'
        actual = self.root/'copy'
        asset.rename(actual)
        asset.symlink_to(actual)
        self.blocked()

    def test_atomic_collision(self):
        def race(stage):
            self.out.mkdir()
            (self.out/'winner').write_bytes(b'kept')
        with self.assertRaises(OSError):
            tool['publish'](self.out, race)
        self.assertEqual((self.out/'winner').read_bytes(), b'kept')

    def test_output_overlap(self):
        self.args[1] = str(self.src/'bin/image')
        self.blocked()
        self.assertFalse((self.src/'bin/image').exists())


if __name__ == '__main__':
    unittest.main()
