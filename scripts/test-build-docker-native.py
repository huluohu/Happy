"""Local Git and Buildx boundary fixtures. No Docker daemon, download or product execution."""
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/build-docker-native.py'
linux_oci = unittest.skipUnless(sys.platform == 'linux', 'OCI staging requires Linux renameat2')


def fresh_model(image, arch, port="16666", subnet="172.30.92.0/24"):
    state = "/var/lib/happy"
    origin = "https://localhost:" + port
    listen = "127.0.0.1:" + port
    net = "happy_storage_management"
    service = {
        "image": image, "platform": "linux/" + arch, "pull_policy": "never",
        "user": "10001:10001", "read_only": True, "networks": {net: {}},
        "command": ["-data", state, "-listen", listen, "-container-bind", "0.0.0.0:" + port,
                    "-password-policy", state + "/password-policy.json",
                    "-container-management-network", subnet, "-management-origin", origin,
                    "-management-tls-input", state + "/management-tls.json"],
        "healthcheck": {"test": ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", listen,
                                 "-management-origin", origin, "-management-ca", state + "/management-ca.pem"]},
        "ports": [{"target": int(port), "published": port, "protocol": "tcp", "host_ip": "127.0.0.1"}],
        "volumes": [{"type": "volume", "source": "happy_data", "target": state},
                    {"type": "bind", "source": "/srv/owned", "target": state + "-storage", "bind": {}}]}
    return {"name": "owned", "services": {"happy": service}, "volumes": {"happy_data": {"name": "owned_happy_data"}},
            "networks": {net: {"name": "owned_" + net, "ipam": {"config": [{"subnet": subnet}]}}}}


class FreshStorage(unittest.TestCase):
    def test_split_accepts_only_inherited_entrypoint(self):
        verify = runpy.run_path(str(ROOT / "scripts/pin-docker-native.py"))["fresh_storage"]
        image = "sha256:" + "a"*64
        model = fresh_model(image, "amd64")
        service = model["services"]["happy"]

        def check():
            verify(json.dumps(model).encode(), "owned", "/srv/owned", image, "amd64")

        check()
        service["entrypoint"] = None
        check()
        for value in ("", [], False, 0, {}, ["/usr/local/bin/happy"], "/bin/sh"):
            service["entrypoint"] = value
            with self.subTest(entrypoint=value), self.assertRaises(ValueError):
                check()

    def test_split_before_first_import(self):
        verify = runpy.run_path(str(ROOT / "scripts/pin-docker-native.py"))["fresh_storage"]
        image = "sha256:" + "a"*64

        def check(model, directory="/srv/owned"):
            verify(json.dumps(model).encode(), "owned", directory, image, "amd64")

        for port, subnet in (("1024", "10.0.0.0/8"), ("65535", "192.168.0.0/16"), ("16666", "172.16.0.0/12")):
            check(fresh_model(image, "amd64", port, subnet))
        for port, subnet in (("443", "10.0.0.0/8"), ("1023", "10.0.0.0/8"), ("65536", "10.0.0.0/8"),
                             ("016666", "10.0.0.0/8"), ("16666", "192.0.2.0/24"), ("16666", "127.0.0.0/8"),
                             ("16666", "172.16.0.0/11"), ("16666", "192.168.1.1/24"), ("16666", "fd00::/64")):
            with self.subTest(port=port, subnet=subnet), self.assertRaises(ValueError):
                check(fresh_model(image, "amd64", port, subnet))
        # Compose can emit the empty volume options object for short syntax.
        model = fresh_model(image, "amd64")
        app = model["services"]["happy"]["volumes"][0]
        app["volume"] = {}
        check(model)
        definition = model["volumes"]["happy_data"]
        definition.update(driver="local", external=False)
        check(model)
        for option in ({"driver": "remote"}, {"external": True},
                       {"driver_opts": {"type": "none", "o": "bind", "device": "/srv/owned"}},
                       {"driver_opts": {"type": "none", "o": "bind", "device": "/srv/other"}}):
            with self.subTest(option=option), self.assertRaises(ValueError):
                check(dict(model, volumes={"happy_data": dict(definition, **option)}))
        for option in ({"subpath": "files"}, {"nocopy": True}):
            app["volume"] = option
            with self.subTest(option=option), self.assertRaises(ValueError):
                check(model)
        for change in (lambda s: s.update(image="other"), lambda s: s.update(platform="linux/arm64"),
                       lambda s: s.update(build={}), lambda s: s.update(pull_policy="always"),
                       lambda s: s.update(environment={"KEY":"PRIVATE_RENDER"}),
                       lambda s: s["volumes"].pop(), lambda s: s["volumes"][1].update(source="/other"),
                       lambda s: s["volumes"][1]["bind"].update(create_host_path=True),
                       lambda s: s["command"].pop(), lambda s: s["healthcheck"].update(disable=True),
                       lambda s: s["ports"][0].update(host_ip="0.0.0.0")):
            model = fresh_model(image, "amd64")
            change(model["services"]["happy"])
            with self.assertRaises(ValueError):
                check(model)
        model = fresh_model(image, "amd64")
        model["services"]["happy"]["volumes"][1].update(source="/dev/null")
        with self.assertRaises(ValueError):
            check(model, "/dev/null")


class NativeSelection(unittest.TestCase):
    def test_duplicate_build_inputs_are_refused_before_git(self):
        # No Git or Docker on PATH: a single selection reaches source intake,
        # while duplicate selections must stop in the CLI parser itself.
        command = [sys.executable, '-IB', str(TOOL), '--version', 'v1',
                   '--revision', 'a' * 40, '--repository', 'example/happy',
                   '--frp-archives', '/approved/frp',
                   '--transferred-products', '1' * 64 + ',' + '2' * 64,
                   '--portable-archives', '5' * 64 + ',' + '6' * 64]

        def invoke(extra):
            with tempfile.TemporaryDirectory() as empty:
                return subprocess.run(command + extra, env=dict(PATH=empty), capture_output=True, text=True)

        single = invoke([])
        self.assertEqual(single.returncode, 1)
        self.assertIn('Native Docker export failed:', single.stderr)
        self.assertIn('git', single.stderr)
        for flag, replacement in (('--version', 'v2'), ('--revision', 'b' * 40),
                                  ('--repository', 'other/happy'), ('--frp-archives', '/other/frp'),
                                  ('--transferred-products', '3' * 64 + ',' + '4' * 64),
                                  ('--portable-archives', '7' * 64 + ',' + '8' * 64)):
            for value in (command[command.index(flag) + 1], replacement):
                with self.subTest(flag=flag, value=value):
                    result = invoke([flag + '=' + value])
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('supply ' + flag + ' only once', result.stderr)
                    self.assertEqual(result.stdout, '')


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

    @unittest.skipUnless(sys.platform == 'linux', 'the native stage runs on Linux')
    def test_native_run_rejects_cross_architecture_even_with_its_real_hash(self):
        # Exercise the recipe itself, independently of the Python exporter.
        # Only remap its fixed input path. Do not execute any fixture binary.
        recipe = (ROOT / 'Dockerfile').read_text().replace('\\\n', ' ')
        stage = recipe.split('FROM toolchain AS native-product\n')[1].split('FROM ', 1)[0]
        commands = [line[4:] for line in stage.splitlines() if line.startswith('RUN ')]
        self.assertEqual(len(commands), 1)
        command = commands[0].replace('/out/happy', './happy')
        target = self.root / 'happy'

        def check(data, arch, accepted, system='linux', digest=None):
            target.write_bytes(data)
            env = {'PATH': '/usr/bin:/bin', 'TARGETOS': system, 'TARGETARCH': arch,
                   'HAPPY_NATIVE_SHA256': digest if digest is not None else hashlib.sha256(data).hexdigest()}
            result = subprocess.run(['/bin/sh', '-c', command], cwd=self.root, env=env,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode == 0, accepted, (arch, result.stderr))
            self.assertEqual(target.read_bytes(), data)

        for arch, machine, other in (('amd64', 62, 'arm64'), ('arm64', 183, 'amd64')):
            header = bytearray(64)
            header[:7] = b'\x7fELF\x02\x01\x01'
            header[16:20] = bytes([2, 0, machine, 0])
            with self.subTest(arch=arch, case='direct native input'):
                check(header, arch, True)
                check(header, other, False)
            with self.subTest(arch=arch, case='format and digest'):
                check(header, arch, False, system='darwin')
                check(header, arch, False, digest='0' * 64)
                check(header, 'unsupported', False)
                check(header[:20], arch, False)
                for index, value in ((0, 0), (4, 1), (5, 2), (6, 0), (16, 1), (19, 1)):
                    changed = header.copy()
                    changed[index] = value
                    check(changed, arch, False)
                header[16] = 3  # Position-independent executable.
                check(header, arch, True)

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
                argv = tool['build_argv'](self.rev, 'https://github.com/example/happy', arch, product,
                                          source_epoch=0)
                self.assertIn('SOURCE_DATE_EPOCH=0', argv)
                self.assertIn('linux/' + arch, argv)
                self.assertIn('HAPPY_PRODUCT_STAGE=native-product', argv)
                self.assertIn('HAPPY_NATIVE_SHA256=' + product['sha256'], argv)
                self.assertIn('type=docker,dest=-', argv)
                self.assertFalse({'--load', '--push'} & set(argv))

    def export(self, source='https://github.com/example/happy', *, replace_amd64=False, oci=False,
               damage=None, wrong_arch=False, scratch_on_output=False, omit_on_arm=False, frp_dir=None, bundled=None, frp_layers=None,
               cross_layers=False, late_damage=None, on_arm=None, alias=None, adjust_time=None, transferred=None):
        tool = runpy.run_path(str(TOOL))
        build = tool['build']
        build.__globals__['ROOT'] = self.root
        if cross_layers:
            # Simulate a converter assigning the other platform's already
            # verified top layer *before* hashing the generated manifests.
            encode = tool['encoded']
            swapped = {}

            def crossed(value):
                if value.get('mediaType') == tool['OCI'] + 'manifest.v1+json':
                    layer = value['layers'][-1]
                    value = dict(value, layers=[*value['layers'][:-1], swapped[layer['digest']]])
                return encode(value)

            build.__globals__['encoded'] = crossed

        if late_damage:
            original_write = tool['write_layout']

            def damaged(output, *args):
                result = original_write(output, *args)
                (output / late_damage).write_bytes(b'corrupt after conversion')
                return result

            build.__globals__['write_layout'] = damaged

        if damage:
            original = build.__globals__['verify_layout']

            def tampered(layout, *args):
                damage(layout)
                original(layout, *args)

            build.__globals__['verify_layout'] = tampered
        run = subprocess.run
        epoch = self.git('show', '-s', '--format=%ct', self.rev)
        calls = self.build_calls = []

        def tar(stream, members):
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, data in members.items():
                    entry = tarfile.TarInfo(name)
                    entry.size, entry.mode = len(data), 0o755
                    archive.addfile(entry, io.BytesIO(data))

        if cross_layers:
            top_layers = []
            for row in self.products.values():
                buf = io.BytesIO()
                tar(buf, {'usr/local/bin/happy': Path(row['path']).read_bytes()})
                top_layers.append(dict(mediaType=tool['OCI'] + 'layer.v1.tar', size=buf.tell(),
                                       digest='sha256:' + hashlib.sha256(buf.getvalue()).hexdigest()))
            a, b = top_layers
            swapped.update({a['digest']: b, b['digest']: a})

        def builder(argv, **kwargs):
            if transferred and argv == [str(Path(sys.executable).resolve()), 'env', 'GOVERSION']:
                return subprocess.CompletedProcess(argv, 0, b'go' + (ROOT / '.go-version').read_bytes())
            prefix = ([str(Path(sys.executable).resolve())] if transferred else ['sh', 'scripts/go.sh']) + ['version', '-m']
            if hasattr(self, 'metadata') and argv[:-1] == prefix:
                path = Path(argv[-1])
                self.assertIn(path, [Path(p['path']) for p in self.products.values()])
                return subprocess.CompletedProcess(argv, 0, self.metadata[path])
            if argv[:3] != ['docker', 'buildx', 'build']:
                return run(argv, **kwargs)
            arch = argv[argv.index('--platform') + 1].split('/')[1]
            calls.append(arch)
            stamps = [argv[i + 1] for i, flag in enumerate(argv)
                      if flag == '--build-arg' and argv[i + 1].split('=', 1)[0] == 'SOURCE_DATE_EPOCH']
            self.assertEqual(stamps, ['SOURCE_DATE_EPOCH=' + epoch])
            if arch == 'arm64':
                first = Path(kwargs['stdout'].name).with_name('happy-linux-amd64.tar')
                if replace_amd64:
                    first.write_bytes(b'changed')
                if on_arm:
                    on_arm(first)
            self.assertIn('org.opencontainers.image.source=https://github.com/example/happy', argv)
            with tarfile.open(fileobj=kwargs['stdin']) as context:
                frp = [p for p in context.getnames() if p.endswith('/frp.tar.gz')]
                if bundled is None:
                    self.assertFalse(frp)
                    self.assertNotIn('--network', argv)
                else:
                    self.assertEqual(frp, ['docker/happy-native/' + arch + '/frp.tar.gz'])
                    self.assertEqual(context.extractfile(frp[0]).read(), bundled[arch])
                    self.assertIn('HAPPY_PRODUCT_STAGE=native-frp-product', argv)
                    self.assertEqual(argv[argv.index('--network') + 1], 'none')
                    self.assertNotIn(str(frp_dir), ' '.join(argv))
                if omit_on_arm and arch == 'arm64':
                    self.assertNotIn('.dockerignore', context.getnames())
                    self.fail('Buildx received a context missing .dockerignore')
                happy = context.extractfile('docker/happy-native/' + arch + '/happy').read()
                self.assertEqual(context.extractfile('Dockerfile').read(), (self.root / 'Dockerfile').read_bytes())
                self.assertEqual(context.extractfile('.dockerignore').read(), (self.root / '.dockerignore').read_bytes())
            if omit_on_arm:
                # Simulate an export attribute change after planning and the first build.
                info = self.root / '.git/info'
                info.mkdir(exist_ok=True)
                (info / 'attributes').write_text('.dockerignore export-ignore\n')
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
            layers = {'top.tar': top.getvalue()}
            if hasattr(self, 'metadata'):
                layers = {'top.tar.gz': gzip.compress(top.getvalue())}
            if oci:
                base = io.BytesIO()
                tar(base, {'etc/os-release': b'local test input'})
                layers = {'base.tar.gz': gzip.compress(base.getvalue(), mtime=0), **layers}
                config['rootfs']['diff_ids'].insert(0, 'sha256:' + hashlib.sha256(base.getvalue()).hexdigest())
                if wrong_arch and arch == 'arm64':
                    config['architecture'] = 'amd64'
            if frp_layers:
                for i, layer in reversed(list(enumerate(frp_layers[arch]))):
                    layers = {f'frp-{i}.tar.gz': gzip.compress(layer), **layers}
                    config['rootfs']['diff_ids'].insert(0, 'sha256:' + hashlib.sha256(layer).hexdigest())
            stamp = datetime.fromtimestamp(int(epoch), timezone.utc)
            config['created'] = stamp.isoformat()
            if adjust_time:
                adjust_time(arch, config, stamp)
            manifest = [dict(Config='config.json', Layers=list(layers))]
            extra = {}
            if alias == (arch, 'tags'):
                manifest[0]['RepoTags'] = ['example/happy:latest']
            if alias == (arch, 'legacy'):
                extra['repositories'] = b'{"example/happy":{"latest":"alias"}}'
            tar(kwargs['stdout'], {'manifest.json': json.dumps(manifest).encode(),
                                   'config.json': json.dumps(config).encode(), **layers, **extra})

        def product(root, version, arch, kind, source):
            self.assertEqual((root, version, kind, source['sourceCommit']), (self.root, 'v1', 'product', self.rev))
            self.assertFalse(calls)
            return self.products[arch]

        anonymous_file = tempfile.TemporaryFile

        def context_file(*args, **kwargs):
            if scratch_on_output:
                folder = kwargs.get('dir')
                packages = self.root / 'bin/packages'
                staged = oci or sys.platform == 'linux'
                prefix = '.happy-oci-' if oci else '.happy-pair-'
                if (not isinstance(folder, Path)
                        or (not staged and folder != packages / 'happy-docker-v1')
                        or (staged and (folder.name != 'pair' or folder.parent.parent != packages
                                        or not folder.parent.name.startswith(prefix)))):
                    raise OSError('system temporary volume is full; only package volume has space')
                self.assertEqual(folder.stat().st_mode & 0o077, 0)
            return anonymous_file(*args, **kwargs)

        # Plain archive-layout fixtures have no on-disk Go records.
        # Provenance cases below use the actual native readers for both paths.
        fake = {} if hasattr(self, 'metadata') else dict(verified_program=product, product_web_pin=lambda *_: None)
        with (patch.dict(tool['NATIVE'], **fake),
              patch.object(shutil, 'which', return_value=sys.executable),
              patch.object(subprocess, 'run', builder),
              patch.object(tempfile, 'TemporaryFile', context_file)):
            result = build('v1', self.rev, 'example/happy', oci_layout=oci, frp_archives=frp_dir,
                           transferred_products=transferred)
        return result, calls

    def make_product_records(self, *, transferred):
        tool = runpy.run_path(str(TOOL))
        native = tool['NATIVE']
        source = native['source_identity'](self.root)
        self.metadata, pins, records = {}, [], {}
        for arch, item in self.products.items():
            local = Path(item['path'])
            raw = local.read_bytes().ljust(64, b'\0')
            local.write_bytes(raw)
            historical = self.root / 'gone' / local.relative_to(self.root) if transferred else local
            self.assertEqual(historical.exists(), not transferred)
            settings = dict(GOOS='linux', GOARCH=arch, CGO_ENABLED='0', vcs='git',
                            **{'vcs.modified':'false', 'vcs.revision':self.rev},
                            **({'GOAMD64':'v1'} if arch == 'amd64' else {'GOARM64':'v8.0'}))
            compiler = 'go' + (ROOT / '.go-version').read_text().strip()
            self.metadata[local] = (str(local) + ': ' + compiler + '\n\tpath\thappy.local/happy/cmd/happy\n'
                                    + ''.join(f'\tbuild\t{k}={v}\n' for k,v in settings.items()))
            item['sha256'] = hashlib.sha256(raw).hexdigest()
            record = dict(format='happy-native-build-verification-v2', kind='product',
                          scope='compile-and-metadata-only', **source, exit=0, path=str(historical),
                          command=['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true',
                                   '-ldflags', '-s -w', '-o', str(historical), './cmd/happy'],
                          sha256=item['sha256'], size=len(raw), goVersion=compiler,
                          buildSettings=settings, environment=native['target_environment']('linux', arch),
                          webDistSHA256='1'*64)
            path = native['record_path'](self.root, 'v1', arch, 'product')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(json.dumps(record).encode())
            pins.append(hashlib.sha256(path.read_bytes()).hexdigest())
            records[arch] = path

        return native, source, pins, records

    @linux_oci
    def test_local_frontend_pair_before_build_and_publication(self):
        _, _, _, records = self.make_product_records(transferred=False)
        out = self.root / 'bin/packages/happy-docker-v1'
        arm = records['arm64']
        original = arm.read_bytes()
        mixed = dict(json.loads(original), webDistSHA256='e'*64)
        legacy = dict(json.loads(original), format='happy-native-build-verification-v1')
        del legacy['webDistSHA256']
        for other in (mixed, legacy):
            arm.write_bytes(json.dumps(other).encode())
            with self.subTest(format=other['format']), self.assertRaisesRegex(ValueError, 'web input evidence differs'):
                self.export()
            self.assertEqual(self.build_calls, [])
            self.assertFalse(out.exists())
        arm.write_bytes(original)
        with self.assertRaisesRegex(ValueError, 'Product evidence changed'):
            self.export(on_arm=lambda _: arm.write_bytes(json.dumps(mixed).encode()))
        self.assertEqual(self.build_calls, ['amd64', 'arm64'])
        self.assertFalse(out.exists())
        arm.write_bytes(original)
        pair, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(json.loads((out/'docker-pair.json').read_bytes()), pair)

    def test_classic_without_atomic_rename_withholds_receipt_on_local_record_drift(self):
        _, _, _, records = self.make_product_records(transferred=False)
        path = records['amd64']
        changed = dict(json.loads(path.read_bytes()), webDistSHA256='f'*64)
        with patch.object(sys, 'platform', 'darwin'), self.assertRaisesRegex(ValueError, 'Product evidence changed'):
            self.export(on_arm=lambda _: path.write_bytes(json.dumps(changed).encode()))
        self.assertEqual(self.build_calls, ['amd64', 'arm64'])
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1/docker-pair.json').exists())

    @linux_oci
    def test_local_legacy_pair_without_web_evidence(self):
        _, _, _, records = self.make_product_records(transferred=False)
        for path in records.values():
            record = dict(json.loads(path.read_bytes()), format='happy-native-build-verification-v1')
            del record['webDistSHA256']
            path.write_bytes(json.dumps(record).encode())
        _, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])

    @linux_oci
    def test_transferred_metadata_uses_only_installed_go(self):
        _, _, pins, _ = self.make_product_records(transferred=True)
        expected = dict(GOTOOLCHAIN='local', GOPROXY='off', GONOPROXY='none', GOENV='off',
                        GOFLAGS='', GOWORK='off', GOTELEMETRY='off')
        ambient = {k: 'fixture' for k in expected}
        tool = runpy.run_path(str(TOOL))
        build = tool['build']
        build.__globals__['ROOT'] = self.root
        calls = []
        run = subprocess.run
        go = str(Path(sys.executable).resolve())
        pin = (ROOT / '.go-version').read_bytes()

        def inspect(argv, **kwargs):
            if argv[0] == 'git':
                return run(argv, **kwargs)
            self.assertEqual(argv[0], go)
            self.assertEqual({k:os.environ[k] for k in expected}, ambient)
            self.assertEqual(kwargs.get('env'), expected)
            calls.append(argv[1:])
            if argv[1:] == ['env', 'GOVERSION']:
                return subprocess.CompletedProcess(argv, 0, b'go' + version)
            self.assertEqual(argv[1:3], ['version', '-m'])
            if len(calls) == 4:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, self.metadata[Path(argv[3])])

        with (patch.dict(os.environ, ambient), patch.object(subprocess, 'run', inspect),
              patch.object(shutil, 'which', return_value=go)):
            for version in (b'1.23.0\n', pin + b'1.23.0\n'):
                calls.clear()
                with self.assertRaisesRegex(ValueError, 'Wrong local Go'):
                    build('v1', self.rev, 'example/happy', transferred_products=','.join(pins))
                self.assertEqual(calls, [['env', 'GOVERSION']])
            calls.clear()
            version = pin
            with self.assertRaises(subprocess.CalledProcessError):
                build('v1', self.rev, 'example/happy', transferred_products=','.join(pins))
            self.assertEqual({k:os.environ[k] for k in expected}, ambient)
        self.assertEqual(calls, [a for path in self.metadata for a in
                                 (['env', 'GOVERSION'], ['version', '-m', str(path)])])
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'transferred programs require Linux')
    def test_transferred_preflight_cli_never_exports(self):
        # Real clean Git checkout, planner and CLI. Only the installed Go
        # reader is replaced; no image, context file or export is permitted.
        scripts = self.root / 'scripts'
        scripts.mkdir()
        for name in (TOOL.name, 'native-packages.py', 'plan-docker-release.py',
                     'verify-platform-cohort.py', 'frp-native-supplement.py'):
            shutil.copyfile(ROOT / 'scripts' / name, scripts / name)
        shutil.copyfile(ROOT / '.go-version', self.root / '.go-version')
        self.git('add', '.')
        self.git('commit', '-qm', 'receiver')
        self.rev = self.git('rev-parse', 'HEAD')
        _, source, pins, records = self.make_product_records(transferred=True)
        command = [str(scripts / TOOL.name), '--preflight-only', '--version', 'v1',
                   '--revision', self.rev, '--repository', 'example/happy']
        approved = ['--transferred-products', ','.join(pins)]
        go, run = str(Path(sys.executable).resolve()), subprocess.run

        def reader(argv, **kwargs):
            if argv[0] == 'git':
                if 'status' in argv and late_change:
                    if late_change.pop():
                        arm = records['arm64']
                        replacement = arm.with_suffix('.new')
                        replacement.write_bytes(arm.read_bytes())
                        replacement.replace(arm)
                return run(argv, **kwargs)
            self.assertEqual(argv[0], go)
            if argv[1:] == ['env', 'GOVERSION']:
                return subprocess.CompletedProcess(argv, 0, b'go' + (ROOT / '.go-version').read_bytes())
            self.assertEqual(argv[1:3], ['version', '-m'])
            return subprocess.CompletedProcess(argv, 0, self.metadata[Path(argv[3])])

        def invoke(flags, code=0):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.object(sys, 'argv', command + flags), patch.object(sys, 'stdout', stdout),
                  patch.object(sys, 'stderr', stderr), patch.object(subprocess, 'run', reader),
                  patch.object(shutil, 'which', return_value=go),
                  patch.object(tempfile, 'TemporaryDirectory', side_effect=AssertionError('created stage'))):
                try:
                    runpy.run_path(command[0], run_name='__main__')
                except SystemExit as error:
                    self.assertEqual(error.code, code, stderr.getvalue())
                    self.assertEqual(stdout.getvalue(), '')
                    return
            self.assertEqual(code, 0)
            return json.loads(stdout.getvalue())

        late_change = []
        result = invoke(approved)
        self.assertEqual(result, dict(status='transferred-inputs-only', source=self.rev,
                                     tree=source['sourceTree'], webDistSHA256='1'*64, frpChecked=False,
                                     binaries={a: p['sha256'] for a, p in self.products.items()}))
        invoke([], 2)
        invoke(approved + ['--oci-layout'], 2)
        invoke(approved + ['--preflight-only'], 2)
        invoke(approved + approved, 2)
        invoke(['--transferred-products', ','.join(reversed(pins))], 1)
        invoke(approved + ['--frp-archives', str(self.root / 'missing')], 1)
        # Replace the record with identical bytes after both inputs were
        # read. The last custody check must refuse even this replacement.
        late_change.extend([True, False])
        invoke(approved, 1)
        self.assertEqual(late_change, [])
        arm = records['arm64']
        original = arm.read_bytes()
        arm.write_text(json.dumps(dict(json.loads(original), webDistSHA256='d'*64)))
        invoke(['--transferred-products', pins[0] + ',' + hashlib.sha256(arm.read_bytes()).hexdigest()], 1)
        arm.write_bytes(original)
        Path(self.products['amd64']['path']).write_bytes(b'changed')
        invoke(approved, 1)
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'transferred programs require Linux')
    def test_portable_transfer_cli(self):
        scripts = self.root / 'scripts'
        scripts.mkdir()
        for name in (TOOL.name, 'native-packages.py', 'plan-docker-release.py', 'verify-platform-cohort.py'):
            shutil.copyfile(ROOT / 'scripts' / name, scripts / name)
        shutil.copyfile(ROOT / '.go-version', self.root / '.go-version')
        self.git('add', '.')
        self.git('commit', '-qm', 'receiver')
        self.rev = self.git('rev-parse', 'HEAD')
        _, source, pins, records = self.make_product_records(transferred=True)
        paths = [Path(p['path']) for p in self.products.values()]
        packages = self.root / 'bin/packages'
        blobs = [p.read_bytes() for p in paths]
        for path in paths:
            path.unlink()
        go, run = str(Path(sys.executable).resolve()), subprocess.run
        def reader(argv, **kwargs):
            if argv[0] == 'git':
                return run(argv, **kwargs)
            self.assertEqual(argv[0], go)
            if argv[1:] == ['env', 'GOVERSION']:
                return subprocess.CompletedProcess(argv, 0, b'go' + (ROOT / '.go-version').read_bytes())
            self.assertEqual(argv[1:3], ['version', '-m'])
            program = Path(argv[3])
            self.assertTrue(program.is_relative_to(packages))
            original = next(p for p in paths if p.parent.name == program.parent.name)
            if change and original == paths[1]:
                change.pop()()
            return subprocess.CompletedProcess(argv, 0, self.metadata[original])

        def pack(index, fault=None):
            name = paths[index].parent.name
            path = packages / (name + '.tar.gz')
            with tarfile.open(path, 'w:gz') as tar:
                prefix = name if fault != 'version' else name.replace('v1', 'v2')
                entry = tarfile.TarInfo(prefix + '/happy')
                entry.mode = 0o644 if fault == 'mode' else 0o755
                data = blobs[1-index] if fault == 'swapped' else blobs[index]
                if fault == 'bytes':
                    data += b'changed'
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
                if fault == 'duplicate':
                    tar.addfile(entry, io.BytesIO(data))
                if fault == 'link':
                    other = tarfile.TarInfo(name + '/other')
                    other.type, other.linkname = tarfile.SYMTYPE, 'happy'
                    tar.addfile(other)
            return hashlib.sha256(path.read_bytes()).hexdigest()

        def invoke(archives, code, record_pins=pins):
            cmd = [str(scripts / TOOL.name), '--preflight-only', '--version', 'v1',
                   '--revision', self.rev, '--repository', 'example/happy',
                   '--portable-archives', ','.join(archives)]
            if record_pins:
                cmd.extend(['--transferred-products', ','.join(record_pins)])
            before = [p.exists() for p in paths]
            out, err = io.StringIO(), io.StringIO()
            with (patch.object(sys, 'argv', cmd), patch.object(sys, 'stdout', out),
                  patch.object(sys, 'stderr', err), patch.object(subprocess, 'run', reader),
                  patch.object(shutil, 'which', return_value=go)):
                if code:
                    with self.assertRaises(SystemExit) as stop:
                        runpy.run_path(cmd[0], run_name='__main__')
                    self.assertEqual(stop.exception.code, code)
                    self.assertEqual(out.getvalue(), '')
                else:
                    runpy.run_path(cmd[0], run_name='__main__')
                    result = json.loads(out.getvalue())
                    self.assertEqual(result['status'], 'transferred-inputs-only')
                    self.assertEqual(result['tree'], source['sourceTree'])
                    self.assertEqual(result['binaries'], {a: v['sha256'] for a, v in self.products.items()})
            self.assertEqual(set(packages.iterdir()), original_files)
            self.assertEqual([p.exists() for p in paths], before)

        change = []
        approved = [pack(0), pack(1)]
        original_files = set(packages.iterdir())
        invoke(approved, 0)
        invoke(approved, 2, [])
        invoke(approved, 1, pins[::-1])
        invoke(approved[::-1], 1)
        paths[0].write_bytes(blobs[0])
        try:
            invoke(approved, 1)
            self.assertEqual(paths[0].read_bytes(), blobs[0])
        finally:
            paths[0].unlink()
        arm = records['arm64']
        change.append(lambda: arm.write_bytes(arm.read_bytes()))
        invoke(approved, 1)
        self.assertFalse(change)
        for fault in ('version', 'swapped', 'bytes', 'duplicate', 'link', 'mode'):
            with self.subTest(fault=fault):
                invoke([approved[0], pack(1, fault)], 1)

    @linux_oci
    def test_transfer_from_another_checkout(self):
        native, source, pins, records = self.make_product_records(transferred=True)
        out = self.root / 'bin/packages/happy-docker-v1'
        approved = ','.join(pins)
        with self.assertRaisesRegex(ValueError, 'another artifact'):
            native['verified_program'](self.root, 'v1', 'amd64', 'product', source)
        for wrong in (pins[0], ','.join(reversed(pins)), pins[0] + ',' + 'b'*64):
            with self.assertRaises(ValueError):
                self.export(transferred=wrong)
            self.assertFalse(out.exists())
        arm = records['arm64']
        original = arm.read_bytes()
        for field, value in (('sourceCommit','c'*40), ('sourceTree','d'*40), ('webDistSHA256','e'*64),
                             ('sha256','f'*64), ('path','/unrelated/happy')):
            arm.write_bytes(json.dumps(dict(json.loads(original), **{field:value})).encode())
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.export(transferred=pins[0] + ',' + hashlib.sha256(arm.read_bytes()).hexdigest())
            self.assertFalse(out.exists())
        arm.write_bytes(original)
        binary = Path(self.products['arm64']['path'])
        saved = binary.read_bytes()
        binary.write_bytes(Path(self.products['amd64']['path']).read_bytes())
        with self.assertRaisesRegex(ValueError, 'binary hash/size differs'):
            self.export(transferred=approved)
        binary.write_bytes(saved)
        self.assertFalse(out.exists())

        def replace_after_checks(_):
            temp = arm.with_suffix('.new')
            temp.write_bytes(original)
            temp.replace(arm)

        with self.assertRaisesRegex(ValueError, 'Transferred input changed'):
            self.export(transferred=approved, on_arm=replace_after_checks)
        self.assertFalse(out.exists())
        pair, calls = self.export(transferred=approved)
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(pair['binaries'], {a:p['sha256'] for a,p in self.products.items()})
        self.assertEqual(json.loads((out/'docker-pair.json').read_bytes()), pair)

    def test_explicit_frp_pair_is_checked_before_buildx_and_separated(self):
        folder = self.root / 'bin/frp'
        folder.mkdir()
        pins = runpy.run_path(str(ROOT / 'scripts/frp-native-supplement.py'))
        expected = {a: ('local fixture ' + a).encode() for a in self.products}

        def archive(arch):
            return folder / ('frp_' + pins['VERSION'] + '_linux_' + arch + '.tar.gz')

        def put(arch, data):
            path = archive(arch)
            path.unlink(missing_ok=True)
            path.write_bytes(data)
            path.chmod(0o400)

        def refused():
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.export(frp_dir=folder)
            self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

        put('amd64', expected['amd64'])
        # Real upstream pin rejects a stand-in, even if it is read-only.
        refused()
        def files(arch):
            return {'frpc': expected[arch] + b' client', 'frps': expected[arch] + b' server',
                    'LICENSE': b'fixture notice'}

        def layer(arch, change=''):
            entries = {}
            for role in ('frpc', 'frps'):
                name = 'usr/local/libexec/happy/' + role
                raw = files(arch)[role]
                entries[name] = (raw, 0o755)
                entries[name + '.sha256'] = ((hashlib.sha256(raw).hexdigest() + '\n').encode(), 0o644)
            notice = 'usr/share/doc/happy/licenses/frp-Apache-2.0.txt'
            entries[notice] = (files(arch)['LICENSE'], 0o644)
            if change == 'license':
                del entries[notice]
            if change == 'digest':
                entries[name + '.sha256'] = (b'0'*64 + b'\n', 0o644)
            if change == 'access':
                entries[name] = (raw, 0o700)
            if change == 'mask':
                entries = {'usr/local/libexec/happy/.wh.frps': (b'', 0o000)}
            if change == 'opaque':
                entries = {'usr/local/.wh..wh..opq': (b'', 0o000)}
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w') as archive:
                for path, (data, mode) in entries.items():
                    member = tarfile.TarInfo(path)
                    member.size, member.mode = len(data), mode
                    archive.addfile(member, io.BytesIO(data))
            return buffer.getvalue()

        # Replace only the release authenticator for tiny synthetic inputs.
        original = runpy.run_path

        def controlled(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if Path(path).name == 'frp-native-supplement.py':
                def checked(arch, raw):
                    if expected[arch] != raw:
                        raise ValueError('fixture digest')
                    return files(arch)
                result['checked_members'] = checked
            return result

        with patch.object(runpy, 'run_path', controlled):
            refused()
            archive('arm64').symlink_to(archive('amd64'))
            refused()
            put('arm64', expected['amd64'])
            refused()
            put('arm64', expected['arm64'] + b'changed')
            refused()
            put('arm64', expected['arm64'])
            archive('arm64').chmod(0o600)
            refused()
            archive('arm64').chmod(0o400)
            layers = {a: [layer(a)] for a in self.products}
            invalid = {'missing': [], 'crossed': layers['amd64'], 'duplicate': layers['arm64']*2}
            for change in ('license', 'digest', 'access', 'mask', 'opaque'):
                prior = layers['arm64'] if change in ('mask', 'opaque') else []
                invalid[change] = prior + [layer('arm64', change)]
            for case, bad in invalid.items():
                with self.subTest(case=case):
                    with self.assertRaisesRegex(ValueError, 'FRP'):
                        self.export(frp_dir=folder, bundled=expected, frp_layers=dict(layers, arm64=bad))
                    out = self.root / 'bin/packages/happy-docker-v1'
                    if sys.platform == 'linux':
                        self.assertFalse(out.exists())
                    elif out.exists():
                        self.assertFalse((out / 'docker-pair.json').exists())
                        out.rename(self.root / ('partial-' + case))
            _, calls = self.export(frp_dir=folder, bundled=expected, frp_layers=layers)
            self.assertEqual(calls, ['amd64', 'arm64'])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux Docker build stage')
    def test_local_frp_shell_authenticates_and_never_downloads(self):
        recipe = (ROOT / 'Dockerfile').read_text()
        stage = recipe.split('FROM native-product AS native-frp-product\n')[1].split('FROM ', 1)[0]
        self.assertIn('COPY docker/happy-native/$TARGETARCH/frp.tar.gz /build/frp.tar.gz', stage)
        self.assertIn('ENV HAPPY_FRP_INPUT=local', stage)
        helper = (ROOT / 'docker/install-pinned-frp.sh').read_text()
        pins = runpy.run_path(str(ROOT / 'scripts/frp-native-supplement.py'))
        path = self.root / 'frp.tar.gz'
        for arch in ('amd64', 'arm64'):
            self.assertIn('!docker/happy-native/' + arch + '/frp.tar.gz',
                          (ROOT / '.dockerignore').read_text().splitlines())
            payload = {'frpc': b'fixture client', 'frps': b'fixture server', 'LICENSE': b'fixture notice'}
            with tarfile.open(path, mode='w:gz') as tar:
                for name, data in payload.items():
                    member = tarfile.TarInfo('frp_' + pins['VERSION'] + '_linux_' + arch + '/' + name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
            raw = path.read_bytes()
            pin = pins['PINS'][arch][0]
            self.assertIn(pin, helper)
            # Exercise the installer, substituting only this synthetic archive's digest.
            command = 'curl() { echo unexpected-download >&2; exit 90; }\n' + helper.replace(
                pin, hashlib.sha256(raw).hexdigest())

            def invoke(dest, prefix=''):
                return subprocess.run(['/bin/sh', '-c', prefix + '\n' + command, 'sh', arch, '', str(dest)],
                                      cwd=self.root, capture_output=True, timeout=5,
                                      env={'PATH': '/usr/bin:/bin', 'HAPPY_FRP_INPUT': 'local',
                                           'TMPDIR': str(self.root)})

            dest = self.root / arch
            for supplied in (None, raw + b'changed', raw):
                path.unlink(missing_ok=True)
                if supplied is not None:
                    path.write_bytes(supplied)
                result = invoke(dest)
                self.assertNotIn(b'unexpected-download', result.stderr)
                self.assertEqual(result.returncode == 0, supplied == raw, result.stderr)
                for name in ('frpc', 'frps'):
                    installed = dest / 'usr/local/libexec/happy' / name
                    if supplied == raw:
                        self.assertEqual(installed.read_bytes(), payload[name])
                    else:
                        self.assertFalse(installed.exists())

            # The native process runs as a non-root UID. Group-writable
            # parents are refused and mode 0700 would make them inaccessible.
            for mask in ('0002', '0077'):
                dest = self.root / (arch + '-' + mask)
                result = invoke(dest, 'umask ' + mask)
                with self.subTest(arch=arch, mask=mask):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for directory in ('usr', 'usr/local', 'usr/local/libexec', 'usr/local/libexec/happy'):
                        self.assertEqual((dest / directory).stat().st_mode & 0o777, 0o755)
                    for name in ('frpc', 'frps'):
                        installed = dest / 'usr/local/libexec/happy' / name
                        proof = installed.with_suffix('.sha256')
                        self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
                        self.assertEqual(proof.stat().st_mode & 0o777, 0o644)
                        self.assertEqual(proof.read_bytes(), (hashlib.sha256(payload[name]).hexdigest() + '\n').encode())

            # Preserve the real archive authentication. Fail a later helper
            # read, or emulate an install that produced different bytes.
            for label, fault in (
                ('read', 'sha256sum() { if [ "${1-}" = "-c" ]; then command sha256sum "$@"; else return 77; fi; }'),
                ('copy', 'install() { command install "$@" || exit 91; printf x >> "$4"; }'),
            ):
                dest = self.root / (arch + '-' + label)
                result = invoke(dest, fault)
                with self.subTest(arch=arch, fault=label):
                    self.assertNotIn(b'unexpected-download', result.stderr)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((dest / 'usr/local/libexec/happy/frpc.sha256').exists())

    def test_recheck_actual_second_context_before_buildx(self):
        with self.assertRaisesRegex(ValueError, 'archive omitted tracked source'):
            self.export(omit_on_arm=True)
        self.assertTrue((self.root / '.git/info/attributes').is_file())
        output = self.root / 'bin/packages/happy-docker-v1'
        for name in ('happy-linux-arm64.tar', 'docker-pair.json'):
            self.assertFalse((output / name).exists())

    def test_actual_context_binds_git_bytes_modes_and_single_native_member(self):
        tool = runpy.run_path(str(TOOL))
        run = subprocess.run
        for change in ('content', 'mode', 'link', 'extra', 'duplicate', 'other-arch'):
            def altered(argv, **kwargs):
                if 'archive' not in argv:
                    return run(argv, **kwargs)
                out = kwargs['stdout']
                result = run(argv, **dict(kwargs, stdout=subprocess.PIPE))
                with (tarfile.open(fileobj=io.BytesIO(result.stdout)) as src,
                      tarfile.open(fileobj=out, mode='w') as dst):
                    for member in src:
                        stream = src.extractfile(member) if member.isreg() else None
                        if member.name == 'Dockerfile':
                            if change == 'content':
                                stream = io.BytesIO(b'x' * member.size)
                            elif change == 'mode':
                                member.mode ^= 0o111
                            elif change == 'link':
                                member.type, member.linkname, member.size = tarfile.SYMTYPE, '.gitignore', 0
                                stream = None
                            elif change == 'duplicate':
                                dst.addfile(member, src.extractfile(member))
                        dst.addfile(member, stream)
                    if change in ('extra', 'other-arch'):
                        dst.addfile(tarfile.TarInfo('extra' if change == 'extra' else 'docker/happy-native/arm64/happy'))
                return result

            with (self.subTest(change=change), patch.object(subprocess, 'run', altered),
                  self.assertRaises(ValueError)):
                tool['write_context'](self.root, self.rev, 'amd64', self.products['amd64'], io.BytesIO())

    @linux_oci
    def test_unloadable_named_archives_never_publish_the_pair(self):
        for oci in (False, True):
            for arch in ('amd64', 'arm64'):
                for key, error in (('tags', 'Docker save carries a tag'), ('legacy', 'legacy Docker tags')):
                    with self.subTest(oci=oci, arch=arch, key=key):
                        fixture = NativeDistribution()
                        fixture.setUp()
                        self.addCleanup(fixture.doCleanups)
                        with self.assertRaisesRegex(ValueError, error):
                            fixture.export(oci=oci, alias=(arch, key))
                        self.assertFalse((fixture.root / 'bin/packages/happy-docker-v1').exists())

    def check_private_transfer(self, *, oci, mask):
        import shutil
        previous = os.umask(mask)
        try:
            pair, _ = self.export(oci=oci)
        finally:
            self.assertEqual(os.umask(previous), mask)
        source = self.root / 'bin/packages/happy-docker-v1'
        self.assertEqual(source.stat().st_mode & 0o777, 0o700)
        receipt = source / 'docker-pair.json'
        pin = hashlib.sha256(receipt.read_bytes()).hexdigest()
        # Copy precisely the supported trio with modes intact. OCI extras
        # stay on the producer, and the producer paths become unavailable.
        folder = self.root / 'received'
        folder.mkdir(mode=0o700)
        for name in (receipt.name, 'happy-linux-amd64.tar', 'happy-linux-arm64.tar'):
            shutil.copy2(source / name, folder / name)
        source.rename(source.with_name('offline'))
        receive = runpy.run_path(str(ROOT / 'scripts/verify-platform-cohort.py'))['received_docker']
        local = folder / receipt.name
        trust = (pin, 'example/happy')
        rows, identity, _ = receive(local, trust, pair)
        self.assertEqual(identity['binaries'], pair['binaries'])
        for row in rows:
            result = subprocess.run([
                sys.executable, '-IB', str(ROOT / 'scripts/pin-docker-native.py'),
                '--pair', str(local), '--pair-sha256', pin, '--repository', trust[1],
                '--revision', self.rev, '--arch', row['architecture'], '--inspect-before-load',
            ], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['archiveSHA256'], row['sha256'])
        local.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'private Docker handoff'):
            receive(local, trust, pair)

    @linux_oci
    def test_private_transfer_classic(self):
        self.check_private_transfer(oci=False, mask=0o022)

    @linux_oci
    def test_private_transfer_oci(self):
        self.check_private_transfer(oci=True, mask=0o002)

    @linux_oci
    def test_pair_refuses_changed_archive_mode_during_second_build(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        with self.assertRaisesRegex(ValueError, 'private Docker handoff'):
            self.export(on_arm=lambda first: first.chmod(0o644))
        self.assertFalse(out.exists())
        self.assertFalse(list(out.parent.glob('.happy-pair-*')))

    @linux_oci
    def test_pair_rechecks_private_modes_after_serialization(self):
        dump = json.dump
        for name in ('happy-linux-amd64.tar', 'happy-linux-arm64.tar', 'docker-pair.json'):
            def changed(value, stream, **kwargs):
                dump(value, stream, **kwargs)
                if Path(stream.name).name == 'docker-pair.json':
                    Path(stream.name).with_name(name).chmod(0o400)

            with self.subTest(name=name), patch.object(json, 'dump', changed):
                fixture = NativeDistribution()
                fixture.setUp()
                try:
                    out = fixture.root / 'bin/packages/happy-docker-v1'
                    with self.assertRaisesRegex(ValueError, 'private Docker handoff'):
                        fixture.export()
                    self.assertFalse(out.exists())
                    self.assertFalse(list(out.parent.glob('.happy-pair-*')))
                finally:
                    fixture.doCleanups()

    @linux_oci
    def test_private_transfer_never_replaces_existing_receipt(self):
        held = []

        def occupy(first):
            receipt = first.with_name('docker-pair.json')
            receipt.write_bytes(b'occupied')
            receipt.chmod(0o644)
            stream = receipt.open('rb')
            self.addCleanup(stream.close)
            held.append(stream)

        with self.assertRaises(FileExistsError):
            self.export(on_arm=occupy)
        self.assertEqual(held[0].read(), b'occupied')
        self.assertEqual(os.fstat(held[0].fileno()).st_mode & 0o777, 0o644)
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    def test_inspect_before_loading_untagged_pair(self):
        pair, _ = self.export()
        directory = self.root / "bin/packages/happy-docker-v1"
        receipt = directory / "docker-pair.json"
        original = hashlib.sha256(receipt.read_bytes()).hexdigest()
        output = self.root / "not-created.yml"

        def inspect(arch, *extra, pin=original, accept=False):
            argv = [sys.executable, "-IB", str(ROOT / "scripts/pin-docker-native.py"),
                    "--pair", str(receipt), "--pair-sha256", pin, "--repository", "example/happy",
                    "--revision", self.rev, "--arch", arch, "--inspect-before-load", *extra]
            result = subprocess.run(argv, capture_output=True, timeout=8)
            self.assertFalse(output.exists())
            if not accept:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                self.assertNotIn(b"Traceback", result.stderr)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        for arch in ("amd64", "arm64"):
            path = directory / ("happy-linux-" + arch + ".tar")
            with tarfile.open(path) as tar:
                config = tar.extractfile("config.json").read()
            expected = "sha256:" + hashlib.sha256(config).hexdigest()
            self.assertEqual(inspect(arch, accept=True),
                             dict(status="archive-verified-not-loaded", architecture=arch,
                                  revision=self.rev, imageID=expected, archive=path.name,
                                  archiveSHA256=hashlib.sha256(path.read_bytes()).hexdigest()))
            inspect(arch, "--output", str(output))
            inspect(arch, "--image", expected)
        inspect("amd64", pin="c"*64)
        arm = directory / "happy-linux-arm64.tar"
        original_tar = arm.read_bytes()
        arm.write_bytes(original_tar + b"changed")
        inspect("amd64")
        row = next(r for r in pair["artifacts"] if r["architecture"] == "arm64")
        for change in ("cross", "tags", "legacy"):
            with self.subTest(change=change):
                if change == "cross":
                    arm.write_bytes((directory / "happy-linux-amd64.tar").read_bytes())
                else:
                    with tarfile.open(fileobj=io.BytesIO(original_tar)) as src, tarfile.open(arm, "w") as dst:
                        for entry in src:
                            data = src.extractfile(entry).read()
                            if entry.name == "manifest.json" and change == "tags":
                                image, = json.loads(data)
                                data = json.dumps([dict(image, RepoTags=["example/happy:latest"])]).encode()
                            entry.size = len(data)
                            dst.addfile(entry, io.BytesIO(data))
                        if change == "legacy":
                            entry = tarfile.TarInfo("repositories")
                            data = b'{"example/happy":{"latest":"alias"}}'
                            entry.size = len(data)
                            dst.addfile(entry, io.BytesIO(data))
                row["sha256"] = hashlib.sha256(arm.read_bytes()).hexdigest()
                receipt.write_text(json.dumps(pair))
                for selected in ("arm64", "amd64"):
                    inspect(selected, pin=hashlib.sha256(receipt.read_bytes()).hexdigest())

    def test_read_only_service_pin_from_approved_archive(self):
        self.export()
        directory = self.root / "bin/packages/happy-docker-v1"
        receipt = directory / "docker-pair.json"
        base = [sys.executable, "-IB", str(ROOT/"scripts/pin-docker-native.py"),
                "--pair", str(receipt), "--pair-sha256", hashlib.sha256(receipt.read_bytes()).hexdigest(),
                "--revision", self.rev, "--repository", "example/happy"]
        pin = self.root/"existing.yml"
        fresh = self.root/"new.yml"

        def invoke(args, *, accept=False, model=None):
            observed = {p: (p.lstat(), p.read_bytes()) for p in self.root.glob("*.yml")}
            r = subprocess.run(base + args, input=model, capture_output=True, timeout=8)
            self.assertNotIn(b"PRIVATE_RENDER", r.stderr)
            self.assertEqual(r.returncode == 0, accept, r.stderr)
            self.assertEqual(r.stdout, b"")
            self.assertNotIn(b"Traceback", r.stderr)
            self.assertEqual(set(self.root.glob("*.yml")), set(observed))
            for p, (info, raw) in observed.items():
                self.assertEqual(p.read_bytes(), raw)
                self.assertEqual(p.lstat().st_ctime_ns, info.st_ctime_ns)
                self.assertTrue(os.path.samestat(p.lstat(), info))

        approved = {}
        for arch in ("amd64","arm64"):
            selected = subprocess.run(base + ["--arch", arch, "--inspect-before-load"],
                                      check=True, capture_output=True, timeout=8)
            row = json.loads(selected.stdout)
            flags = ["--arch", arch, "--image", row["imageID"]]
            approved[arch] = flags + ["--archive-sha256", row["archiveSHA256"]]
            subprocess.run(base + flags + ["--output", str(pin)], check=True, capture_output=True, timeout=8)
            check = approved[arch] + ["--check-output", str(pin)]
            invoke(check, accept=True)
            split = check + ["--fresh-storage-project", "owned", "--storage-dir", "/srv/owned"]
            model = fresh_model(row["imageID"], arch)
            invoke(split, model=json.dumps(model).encode(), accept=True)
            invoke(split, model=json.dumps(fresh_model(row["imageID"], arch, "443")).encode())
            invoke(split[:-2], model=b"{}")
            invoke(split + ["--installed-project", "owned"], model=b"{}")
            invoke(split, model=b'{"name":"PRIVATE_RENDER", "name":"owned"}')
            invoke(split, model=b" " * 65537 + json.dumps(model).encode())
            invoke(flags + ["--check-output", str(pin)])
            invoke(approved[arch] + ["--output", str(fresh)])
            invoke(check + ["--output", str(fresh)])
            invoke(check + ["--check-output", str(pin)])
            invoke(check + ["--archive-sha256", row["archiveSHA256"]])
            invoke(check[:5] + ["0"*64] + check[6:])
            invoke(check[:2] + ["--inspect-before-load"] + check[4:])
            # Use the canonical permanent override written by both
            # install-local and upgrade-local. Never rewrite it as service-only.
            project = "owned_test-1"
            permanent = self.root / f"docker-compose.local-{project}.yml"
            option = ["--installed-project", project]
            installed = approved[arch] + ["--check-output", str(permanent)]
            content = runpy.run_path(str(ROOT / "docker/local-image-pin.py"))["content"]
            permanent.write_bytes(content(row["imageID"], arch, project + "_happy_data"))
            permanent.chmod(0o600)
            with self.subTest(arch=arch):
                invoke(installed + option, accept=True)
            if arch == "arm64":
                module = runpy.run_path(str(ROOT / "scripts/pin-docker-native.py"))
                verify = module["verified_pair"]
                def swap(*args, **kwargs):
                    result = verify(*args, **kwargs)
                    fresh.write_bytes(permanent.read_bytes())
                    fresh.chmod(0o600)
                    fresh.replace(permanent)
                    return result
                with patch.dict(module["main"].__globals__, verified_pair=swap), \
                        patch.object(sys, "argv", base[2:] + installed + option), \
                        self.assertRaises(SystemExit) as error:
                    module["main"]()
                with self.subTest(change="replaced after inspection"):
                    self.assertEqual(error.exception.code, 1)
            invoke(installed)
            invoke(installed + option + option)
            invoke(installed + ["--installed-project", "other"])
            invoke(installed[:5] + ["0"*64] + installed[6:] + option)
            invoke(flags + ["--output", str(fresh)] + option)
            permanent.rename(fresh)
            invoke(approved[arch] + ["--check-output", str(fresh)] + option)
            fresh.rename(permanent)
            wrong_arch = "arm64" if arch == "amd64" else "amd64"
            permanent.write_bytes(content(row["imageID"], wrong_arch, project + "_happy_data"))
            invoke(installed + option)
            permanent.write_bytes(content(row["imageID"], arch, "other_happy_data"))
            invoke(installed + option)
            permanent.write_bytes(pin.read_bytes())
            invoke(installed + option)
            permanent.unlink()
            if arch == "amd64":
                pin.unlink()
        invoke(approved["amd64"] + ["--check-output", str(pin)])
        invoke(check[:3] + [approved["amd64"][3]] + check[4:])
        invoke(approved["arm64"] + ["--check-output", str(fresh)])
        original = pin.read_bytes()
        pin.chmod(0o644)
        invoke(check)
        pin.chmod(0o600)
        pin.write_bytes(original + b"volumes:\n  happy_data:\n    external: true\n")
        invoke(check)
        pin.write_bytes(original)
        fresh.symlink_to(pin)
        invoke(approved["arm64"] + ["--check-output", str(fresh)])
        fresh.unlink()
        # A same-byte replacement during archive verification must not count.
        module = runpy.run_path(str(ROOT/"scripts/pin-docker-native.py"))
        real = module["verified_pair"]
        def exchange(*args, **kwargs):
            result = real(*args, **kwargs)
            fresh.write_bytes(original)
            fresh.chmod(0o600)
            fresh.replace(pin)
            return result
        with patch.dict(module["main"].__globals__, verified_pair=exchange), \
             patch.object(sys, "argv", base[2:] + check), self.assertRaises(SystemExit) as error:
            module["main"]()
        self.assertEqual(error.exception.code, 1)
        (directory/"happy-linux-amd64.tar").write_bytes(b"changed other architecture")
        invoke(check)

    def test_image_pin_one_selection_only_before_any_write(self):
        self.export()
        directory = self.root/"bin/packages/happy-docker-v1"
        receipt = directory/"docker-pair.json"
        selected = ["--pair", str(receipt), "--revision", self.rev, "--repository", "example/happy",
                    "--pair-sha256", hashlib.sha256(receipt.read_bytes()).hexdigest(), "--arch", "arm64"]
        base = [sys.executable, "-IB", str(ROOT/"scripts/pin-docker-native.py")]
        image = json.loads(subprocess.check_output(base+selected+["--inspect-before-load"]))["imageID"]
        for index, flag in enumerate(["--pair", "--pair-sha256", "--revision", "--repository",
                                      "--arch", "--image", "--output"]):
            with self.subTest(flag=flag):
                target = self.root/f"pin{index}.yml"
                flags = selected + ["--image", image, "--output", str(target)]
                r = subprocess.run(base+[flag+"="+flags[flags.index(flag)+1]]+flags, capture_output=True)
                self.assertFalse(target.exists())
                self.assertEqual(r.returncode, 2)

    def test_loaded_image_override_preserves_project_and_mounts(self):
        pair, _ = self.export()
        directory = self.root / 'bin/packages/happy-docker-v1'
        receipt = directory / 'docker-pair.json'
        pin = hashlib.sha256(receipt.read_bytes()).hexdigest()
        # A reviewed release can be copied, not renamed or mixed with other archives.
        directory.rename(self.root / 'offline')
        directory = self.root / 'offline'
        output = self.root / 'pin.yml'

        def cli(arch, image, *, approved=pin, revision=self.rev, repo='example/happy', accept=False, occupied=False):
            command = [sys.executable, '-IB', str(ROOT / 'scripts/pin-docker-native.py'),
                       '--pair', str(directory / 'docker-pair.json'), '--pair-sha256', approved,
                       '--revision', revision, '--repository', repo, '--arch', arch,
                       '--image', image, '--output', str(output)]
            process = subprocess.run(command, capture_output=True)
            if accept:
                self.assertEqual(process.returncode, 0, process.stderr)
            else:
                self.assertNotEqual(process.returncode, 0)
                if not occupied:
                    self.assertFalse(output.exists())
                self.assertNotIn(b'Traceback', process.stderr)

        ids = {}
        for arch in ('amd64','arm64'):
            with tarfile.open(directory / ('happy-linux-' + arch + '.tar')) as tar:
                ids[arch] = 'sha256:' + hashlib.sha256(tar.extractfile('config.json').read()).hexdigest()
            cli(arch, ids[arch], accept=True)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(output.read_text(), 'services:\n  happy:\n    build: !reset null\n'
                             f'    image: "{ids[arch]}"\n    pull_policy: never\n    platform: linux/{arch}\n')
            output.write_bytes(b'keep')
            cli(arch, ids[arch], occupied=True)
            self.assertEqual(output.read_bytes(), b'keep')
            output.unlink()
        cli('amd64', ids['arm64'])
        cli('amd64', 'example/happy:latest')
        cli('amd64', ids['amd64'], approved='a'*64)
        cli('amd64', ids['amd64'], revision='b'*40)
        cli('amd64', ids['amd64'], repo='wrong/project')
        arm = directory / 'happy-linux-arm64.tar'
        arm.write_bytes(arm.read_bytes() + b'changed')
        cli('amd64', ids['amd64'])

    def test_native_export_refuses_other_tree_at_the_same_revision_and_epoch(self):
        tool = runpy.run_path(str(TOOL))
        build = tool['build']
        build.__globals__['ROOT'] = self.root
        original = tool['NATIVE']['source_identity'](self.root)
        # Two actual trees in the disposable repo. The native checkout sees
        # the locally replaced commit; Docker archives the original revision.
        (self.root / 'Dockerfile').write_text('FROM scratch\n# alternate tree\n')
        self.git('add', 'Dockerfile')
        other_tree = self.git('write-tree')
        self.assertNotEqual(original['sourceTree'], other_tree)
        with patch.dict(os.environ, GIT_COMMITTER_DATE='@' + str(original['sourceDateEpoch']) + ' +0000'):
            other = self.git('commit-tree', other_tree, '-m', 'local source view')
        self.git('replace', self.rev, other)
        self.assertEqual(tool['NATIVE']['source_identity'](self.root), dict(original, sourceTree=other_tree))
        self.assertEqual(self.git('--no-replace-objects', 'rev-parse', 'HEAD^{tree}'), original['sourceTree'])
        with patch.dict(tool['NATIVE'], verified_program=lambda *_: self.fail('attempted product intake')):
            for layout in (False, True):
                with self.subTest(oci_layout=layout), self.assertRaisesRegex(ValueError, 'source tree differs'):
                    build('v1', self.rev, 'example/happy', oci_layout=layout)
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    def test_native_export_refuses_record_timestamp_drift_before_products_or_buildx(self):
        tool = runpy.run_path(str(TOOL))
        build = tool['build']
        build.__globals__['ROOT'] = self.root
        record = tool['NATIVE']['source_identity'](self.root)
        record['sourceDateEpoch'] += 1
        with patch.dict(tool['NATIVE'], source_identity=lambda root: record,
                        verified_program=lambda *_: self.fail('attempted product intake')):
            with self.assertRaisesRegex(ValueError, 'source epoch differs'):
                build('v1', self.rev, 'example/happy')
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    def test_native_epoch_wins_over_unrelated_buildx_environment(self):
        ambient = str(int(self.git('show', '-s', '--format=%ct', self.rev)) + 42)
        with patch.dict(os.environ, SOURCE_DATE_EPOCH=ambient):
            _, calls = self.export()
            self.assertEqual(calls, ['amd64', 'arm64'])
            self.assertEqual(os.environ['SOURCE_DATE_EPOCH'], ambient)

    @linux_oci
    def test_export_rejects_unclamped_or_unconfirmed_image_times(self):
        for oci, target, defect in ((False, 'amd64', 'future'), (True, 'arm64', 'nanosecond'),
                                    (True, 'amd64', 'invalid'), (False, 'arm64', 'missing'),
                                    (True, 'arm64', 'unconfirmed')):
            def adjust(arch, config, stamp):
                if arch != target:
                    return
                config['history'] = [{'created': stamp.isoformat()}]
                if defect == 'future':
                    config['created'] = (stamp + timedelta(seconds=1)).isoformat()
                elif defect == 'nanosecond':
                    config['created'] = stamp.strftime('%Y-%m-%dT%H:%M:%S.000000001Z')
                elif defect == 'invalid':
                    config['created'] = '1999-02-30T00:00:00Z'
                else:
                    del config['created']
                    if defect == 'missing':
                        del config['history']
                    else:
                        config['history'].append({})

            with self.subTest(oci=oci, target=target, defect=defect):
                fixture = NativeDistribution()
                fixture.setUp()
                self.addCleanup(fixture.doCleanups)
                with self.assertRaisesRegex(ValueError, 'Docker image creation time'):
                    fixture.export(oci=oci, adjust_time=adjust)
                self.assertFalse((fixture.root / 'bin/packages/happy-docker-v1').exists())

    @linux_oci
    def test_export_accepts_older_cache_and_final_history_with_offset(self):
        def adjust(arch, config, stamp):
            # A base image timestamp need not have been clamped by this build.
            config['history'] = [{'created': (stamp + timedelta(days=1)).isoformat()}]
            if arch == 'amd64':
                config['created'] = (stamp - timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S.999999999Z')
            else:
                del config['created']
                config['history'].append({'created': stamp.astimezone(timezone(timedelta(hours=8))).isoformat()})

        result, calls = self.export(oci=True, adjust_time=adjust)
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(len(result['artifacts']), 2)

    def test_pair_export_uses_both_verified_inputs_and_checks_last_layer(self):
        result, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(result['binaries'], {a: row['sha256'] for a, row in self.products.items()})
        self.assertEqual(json.loads((self.root / 'bin/packages/happy-docker-v1/docker-pair.json').read_text()), result)
        self.assertFalse((self.root / 'bin/packages/happy-docker-v1/oci').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'atomic pair requires Linux renameat2')
    def test_classic_second_export_failure_can_retry_same_version(self):
        out = self.root / 'bin/packages/happy-docker-v1'

        def interrupt(first):
            self.assertTrue(tarfile.is_tarfile(first))
            raise subprocess.CalledProcessError(1, ['controlled-arm-export'])

        with self.assertRaises(subprocess.CalledProcessError):
            self.export(on_arm=interrupt)
        self.assertFalse(out.exists())
        self.assertFalse(list(out.parent.glob('.happy-pair-*')))
        pair, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(json.loads((out / 'docker-pair.json').read_bytes()), pair)
        for row in pair['artifacts']:
            path = out / ('happy-linux-' + row['architecture'] + '.tar')
            self.assertEqual(row['path'], str(path))
            self.assertEqual(row['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertFalse(list(out.parent.glob('.happy-pair-*')))

    @unittest.skipUnless(sys.platform == 'linux', 'atomic pair requires Linux renameat2')
    def test_classic_pair_never_takes_a_concurrent_empty_destination(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        competitor = []

        def race(first):
            self.assertFalse(out.exists())
            self.assertNotEqual(first.parent, out)
            out.mkdir()
            competitor.append(out.stat())

        with self.assertRaises(FileExistsError):
            self.export(on_arm=race)
        self.assertTrue(os.path.samestat(out.stat(), competitor[0]))
        self.assertFalse(list(out.iterdir()))
        self.assertFalse(list(out.parent.glob('.happy-pair-*')))

    @unittest.skipUnless(sys.platform == 'linux', 'atomic pair requires Linux renameat2')
    def test_classic_pair_requires_safe_rename_before_export(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        with patch('ctypes.CDLL', return_value=object()), self.assertRaisesRegex(ValueError, 'renameat2'):
            self.export()
        self.assertFalse(out.exists())

    @linux_oci
    def test_dual_platform_layout_preserves_config_and_layer_bytes(self):
        pair, calls = self.export(oci=True)
        self.assertEqual(calls, ['amd64', 'arm64'])
        out = self.root / 'bin/packages/happy-docker-v1'
        self.assertEqual(json.loads((out / 'docker-pair.json').read_bytes()), pair)
        layout = out / 'oci'
        self.assertEqual(json.loads((layout / 'oci-layout').read_bytes()), {'imageLayoutVersion': '1.0.0'})
        index = (layout / 'index.json').read_bytes()
        receipt = json.loads((out / 'oci-receipt.json').read_bytes())
        self.assertEqual(receipt['indexDigest'], 'sha256:' + hashlib.sha256(index).hexdigest())
        self.assertEqual(receipt['binaries'], pair['binaries'])
        descriptors = json.loads(index)['manifests']
        self.assertEqual(len(descriptors), 2)
        blobs = layout / 'blobs/sha256'
        self.assertEqual(len(list(blobs.iterdir())), 7)

        def read(desc, kind):
            data = (blobs / desc['digest'].split(':')[1]).read_bytes()
            self.assertEqual(desc['digest'], 'sha256:' + hashlib.sha256(data).hexdigest())
            self.assertEqual(desc['size'], len(data))
            self.assertEqual(desc['mediaType'], 'application/vnd.oci.image.' + kind)
            return data

        shared = set()
        for row, desc in zip(pair['artifacts'], descriptors):
            self.assertEqual(desc['platform'], dict(os='linux', architecture=row['architecture']))
            image = json.loads(read(desc, 'manifest.v1+json'))
            shared.add(image['layers'][0]['digest'])
            with tarfile.open(row['path']) as archive:
                self.assertEqual(read(image['config'], 'config.v1+json'), archive.extractfile('config.json').read())
                for layer, name, kind in zip(image['layers'], ('base.tar.gz', 'top.tar'),
                                             ('layer.v1.tar+gzip', 'layer.v1.tar')):
                    self.assertEqual(read(layer, kind), archive.extractfile(name).read())
        self.assertEqual(len(shared), 1)

    @linux_oci
    def test_oci_rejects_crossed_valid_blobs_and_late_damage_before_publish(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        def changed_pair(layout):
            (layout.parent / 'docker-pair.json').write_bytes(b'incomplete')

        for options in (dict(cross_layers=True), dict(damage=changed_pair), dict(late_damage='oci/index.json'),
                        dict(late_damage='oci-receipt.json')):
            with self.subTest(options=options):
                with self.assertRaisesRegex(ValueError, 'OCI'):
                    self.export(oci=True, **options)
                self.assertFalse(out.exists())
                self.assertFalse(list(out.parent.glob('.happy-oci-*')))

    @linux_oci
    def test_oci_failure_does_not_publish_either_platform(self):
        def missing(layout):
            next((layout / 'blobs/sha256').iterdir()).unlink()

        def wrong_bytes(layout):
            path = next((layout / 'blobs/sha256').iterdir())
            path.write_bytes(b'!' * path.stat().st_size)

        def changed_size(layout):
            path = layout / 'index.json'
            index = json.loads(path.read_bytes())
            index['manifests'][1]['size'] += 1
            path.write_text(json.dumps(index))

        for options in (dict(damage=missing), dict(damage=wrong_bytes), dict(damage=changed_size), dict(wrong_arch=True),
                        dict(source='https://github.com/example/other')):
            with self.subTest(options=options), self.assertRaises((ValueError, OSError)):
                self.export(oci=True, **options)
            self.assertFalse((self.root / 'bin/packages/happy-docker-v1').exists())

    @linux_oci
    def test_oci_does_not_replace_a_concurrent_destination(self):
        out = self.root / 'bin/packages/happy-docker-v1'

        def competing_writer(layout):
            out.mkdir()
            (out / 'keep').write_bytes(b'original')

        with self.assertRaises(FileExistsError):
            self.export(oci=True, damage=competing_writer)
        self.assertEqual(list(out.iterdir()), [out / 'keep'])
        self.assertEqual((out / 'keep').read_bytes(), b'original')

    @linux_oci
    def test_oci_does_not_replace_an_empty_concurrent_directory(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        identities = []

        def competing_writer(layout):
            out.mkdir()
            identities.append(out.stat().st_ino)

        with self.assertRaises(FileExistsError):
            self.export(oci=True, damage=competing_writer)
        self.assertEqual([out.stat().st_ino], identities)
        self.assertEqual(list(out.iterdir()), [])

    @linux_oci
    def test_oci_failed_publish_never_reserves_an_empty_name(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        with patch('ctypes.CDLL') as libc:
            def refused(*args):
                self.assertFalse(out.exists())
                return -1

            libc.return_value.renameat2.side_effect = refused
            with patch('ctypes.get_errno', return_value=22), self.assertRaises(OSError):
                self.export(oci=True)
            libc.return_value.renameat2.assert_called_once()
        self.assertFalse(out.exists())
        self.assertFalse(list(out.parent.glob('.happy-oci-*')))

    def test_oci_unavailable_rename_refuses_without_fallback(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        with patch('ctypes.CDLL', return_value=object()), patch.object(sys, 'platform', 'linux'), \
                self.assertRaisesRegex(ValueError, 'renameat2'):
            self.export(oci=True)
        self.assertFalse(out.exists())

    def test_non_linux_refuses_oci_but_keeps_classic_pair(self):
        out = self.root / 'bin/packages/happy-docker-v1'
        with patch.object(sys, 'platform', 'darwin'):
            with self.assertRaisesRegex(ValueError, 'requires Linux renameat2'):
                self.export(oci=True)
            self.assertFalse(out.exists())
            pair, calls = self.export()
        self.assertEqual(calls, ['amd64', 'arm64'])
        self.assertEqual(json.loads((out / 'docker-pair.json').read_bytes()), pair)
        self.assertFalse((out / 'oci').exists())

    def test_build_succeeds_with_space_only_on_private_package_volume(self):
        result, calls = self.export(scratch_on_output=True)
        self.assertEqual(calls, ['amd64', 'arm64'])
        output = self.root / 'bin/packages/happy-docker-v1'
        self.assertEqual(set(p.name for p in output.iterdir()),
                         {'happy-linux-amd64.tar', 'happy-linux-arm64.tar', 'docker-pair.json'})
        self.assertEqual(output.stat().st_mode & 0o077, 0)
        self.assertEqual(json.loads((output / 'docker-pair.json').read_text()), result)

    def test_oci_build_also_uses_private_package_volume(self):
        result, calls = self.export(oci=True, scratch_on_output=True)
        self.assertEqual(calls, ['amd64', 'arm64'])
        parent = self.root / 'bin/packages'
        output = parent / 'happy-docker-v1'
        self.assertFalse(list(parent.glob('.happy-oci-*')))
        self.assertEqual(set(p.name for p in output.iterdir()),
                         {'happy-linux-amd64.tar', 'happy-linux-arm64.tar', 'docker-pair.json',
                          'oci', 'oci-receipt.json'})
        self.assertEqual(json.loads((output / 'docker-pair.json').read_text()), result)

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
