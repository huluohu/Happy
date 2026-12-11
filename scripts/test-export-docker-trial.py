"""Stdlib fake-Docker COMMAND CONTRACT tests, NOT engine/build/load acceptance."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

HELPER = Path(__file__).with_name('export-docker-trial.py')
REVISION = 'a' * 40
REPOSITORY = 'example/happy'


def saved_image(arch="amd64", tags=None):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode='w') as tar:
        item = tarfile.TarInfo('synthetic.txt')
        item.size = 5
        tar.addfile(item, io.BytesIO(b'happy'))
    layer = layer.getvalue()
    config = json.dumps({'os': 'linux', 'architecture': arch,
        'config': {'Labels': {'org.opencontainers.image.revision': REVISION,
                             'org.opencontainers.image.source': 'https://github.com/' + REPOSITORY}},
        'rootfs': {'type': 'layers',
                   'diff_ids': ['sha256:' + hashlib.sha256(layer).hexdigest()]}}).encode()
    config_id = hashlib.sha256(config).hexdigest()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w') as tar:
        manifest = json.dumps([{'Config': config_id + '.json',
                                'RepoTags': tags, 'Layers': ['layer/layer.tar']}]).encode()
        for name, data in (('manifest.json', manifest), (config_id + '.json', config),
                           ('layer/layer.tar', layer)):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return 'sha256:' + config_id, archive.getvalue()


IMAGE_ID, PAYLOAD = saved_image()
FAKE = '''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['COMMAND_LOG'], 'a') as log:
    log.write(json.dumps(args) + '\\n')
mode = os.environ.get('FAKE_MODE', '')
if args[:2] == ['image', 'inspect']:
    platform = os.environ.get('IMAGE_ARCH', 'amd64')
    if args[2:] != ['happy-docker-check:' + platform]: sys.exit(15)
    count = pathlib.Path(os.environ['INSPECT_COUNT'])
    n = int(count.read_text()) if count.exists() else 0
    count.write_text(str(n + 1))
    if mode == 'inspect-failure': sys.exit(12)
    if mode == 'invalid-json': print('not json'); sys.exit(0)
    image_id = ('sha256:' + 'c' * 64 if mode == 'wrong-id' or (mode == 'retag' and n > 0)
                else os.environ['EXPECTED_IMAGE_ID'])
    print(json.dumps([{'Id': image_id, 'Os': 'linux',
        'Architecture': ('arm64' if platform == 'amd64' else 'amd64') if mode == 'wrong-platform' else platform,
        'Config': {'Labels': {'org.opencontainers.image.revision': 'd' * 40 if mode == 'wrong-revision' else 'a' * 40,
        'org.opencontainers.image.source': 'https://github.com/wrong/repo' if mode == 'wrong-source' else 'https://github.com/example/happy'}}}]))
elif args[:3] == ['image', 'save', '--output']:
    data = pathlib.Path(os.environ['SAVE_PAYLOAD']).read_bytes()
    if mode == 'empty-save': data = b''
    elif mode == 'invalid-archive': data = b'not a Docker image archive'
    elif mode == 'wrong-layer': data = data.replace(b'happy' + bytes(507), b'other' + bytes(507), 1)
    pathlib.Path(args[3]).write_bytes(data)
    if mode == 'save-failure': sys.exit(13)
else: sys.exit(14)
'''


# Controlled shell-stage commands, not Docker runtime acceptance. The checksum
# wrapper runs the host's real sha256sum against the generated fixture files.
STAGE_FAKE = '''#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
args = sys.argv[1:]
checksum = pathlib.Path(sys.argv[0]).name == 'sha256sum'
with open(os.environ['COMMAND_LOG'], 'a') as log:
    log.write(json.dumps((['checksum'] if checksum else []) + args) + '\\n')
mode = os.environ.get('STAGE_MODE', '')
if checksum:
    sys.exit(subprocess.call([os.environ['REAL_CHECKSUM']] + args))
if args[:2] == ['image', 'load']:
    sys.exit(21 if mode == 'load-failure' else 0)
if args[:2] == ['image', 'inspect']:
    if mode == 'inspect-failure': sys.exit(22)
    image = 'sha256:' + 'c' * 64 if mode == 'wrong-id' else os.environ['EXPECTED_IMAGE_ID']
    if '.Architecture' in args[3]:
        image += ' linux/arm64' if mode == 'wrong-platform' else ' linux/amd64'
    print(image)
    sys.exit(0)
if args[:2] == ['image', 'tag']:
    sys.exit(23)
if args[:2] == ['compose', 'config']:
    if mode == 'config-failure':
        sys.exit(24)
    if mode == 'override-changed':
        print('happy-private:trial')
    else:
        print(os.environ['EXPECTED_IMAGE_ID'])
    sys.exit(0)
if args[:2] == ['compose', 'up']:
    raw = pathlib.Path('trial-image.yml').read_text()
    reference = next(line.split(':', 1)[1].strip().strip('"')
                     for line in raw.splitlines() if line.strip().startswith('image:'))
    selected = 'sha256:' + 'c' * 64 if mode == 'retag-after-check' and reference == 'happy-private:trial' else reference
    pathlib.Path('created-image').write_text(selected)
    sys.exit(25 if mode == 'up-failure' else 0)
sys.exit(26)
'''


class ExportContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='happy-export-contract-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / 'artifact'
        self.ids = self.root / 'tested.id'
        self.ids.write_text(IMAGE_ID + '\n')
        binary = self.root / 'docker'
        binary.write_text(FAKE)
        binary.chmod(0o700)
        self.log = self.root / 'commands.jsonl'
        payload = self.root / 'fixture-docker-archive.tar'
        payload.write_bytes(PAYLOAD)
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'],
                        EXPECTED_IMAGE_ID=IMAGE_ID, SAVE_PAYLOAD=str(payload),
                        COMMAND_LOG=str(self.log), INSPECT_COUNT=str(self.root / 'count'))

    def run_export(self, mode='', **overrides):
        args = dict(output=str(self.output), image_id_file=str(self.ids), revision=REVISION,
                    repository=REPOSITORY, run_id='123', run_attempt='2')
        args.update(overrides)
        command = [sys.executable, '-B', str(HELPER)]
        for key, value in args.items():
            command += ['--' + key.replace('_', '-'), value]
        return subprocess.run(command, env=dict(self.env, FAKE_MODE=mode), capture_output=True, timeout=10)

    def commands(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_success_has_exact_files_revision_identity_hash_and_immutable_save(self):
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'happy-image.tar', 'manifest.json', 'SHA256SUMS', 'LOAD.md'})
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertEqual(manifest['source_revision'], REVISION)
        self.assertEqual(manifest['source_repository'], REPOSITORY)
        self.assertEqual(manifest['image_id'], IMAGE_ID)
        self.assertEqual(manifest['platform'], 'linux/amd64')
        self.assertEqual(manifest['ci_run_url'], 'https://github.com/example/happy/actions/runs/123/attempts/2')
        self.assertEqual(manifest['archive_sha256'], hashlib.sha256(PAYLOAD).hexdigest())
        self.assertEqual(manifest['archive_bytes'], len(PAYLOAD))
        self.assertEqual((self.output / 'happy-image.tar').read_bytes(), PAYLOAD)
        checksums = (self.output / 'SHA256SUMS').read_text().splitlines()
        self.assertEqual({line.split('  ')[1] for line in checksums},
                         {'happy-image.tar', 'manifest.json', 'LOAD.md'})
        for line in checksums:
            digest, name = line.split('  ')
            self.assertEqual(digest, hashlib.sha256((self.output / name).read_bytes()).hexdigest())
        self.assertEqual(self.commands(), [
            ['image', 'inspect', 'happy-docker-check:amd64'],
            ['image', 'save', '--output', str(self.output / 'happy-image.tar'), IMAGE_ID],
            ['image', 'inspect', 'happy-docker-check:amd64'],
        ])
        load = (self.output / 'LOAD.md').read_text()
        for required in ('sha256sum -c SHA256SUMS', 'docker image load', IMAGE_ID, REVISION,
                         'docker image inspect', '--no-build', 'pull_policy: never',
                         'owner-input.json', 'password-policy.json', '0600', 'not target-device acceptance',
                         'export COMPOSE_FILE=docker-compose.yml:trial-image.yml'):
            self.assertIn(required, load)


    def test_arm64_is_an_exact_single_platform_operator_handoff(self):
        platform_id, platform_archive = saved_image("arm64")
        self.ids.write_text(platform_id + "\n")
        Path(self.env['SAVE_PAYLOAD']).write_bytes(platform_archive)
        self.env.update(IMAGE_ARCH="arm64", EXPECTED_IMAGE_ID=platform_id)
        result = self.run_export(arch="arm64")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertEqual(manifest['tested_image_reference'], 'happy-docker-check:arm64')
        self.assertEqual(manifest['image_id'], platform_id)
        self.assertEqual(manifest['platform'], 'linux/arm64')
        self.assertEqual(manifest['source_revision'], REVISION)
        self.assertEqual(manifest['archive_sha256'], hashlib.sha256(platform_archive).hexdigest())
        self.assertEqual((self.output / 'happy-image.tar').read_bytes(), platform_archive)
        load = (self.output / 'LOAD.md').read_text()
        self.assertIn('platform: linux/arm64', load)
        self.assertNotIn('linux/amd64', load)
        self.assertIn(platform_id, load)
        self.assertEqual(self.commands(), [
            ['image', 'inspect', 'happy-docker-check:arm64'],
            ['image', 'save', '--output', str(self.output / 'happy-image.tar'), platform_id],
            ['image', 'inspect', 'happy-docker-check:arm64'],
        ])

    def test_arm64_rejects_mismatched_saved_config_even_with_matching_image_id(self):
        # A live inspect claiming arm64 must not override the actual saved
        # config, even if the tested ID matches those configuration bytes.
        self.env.update(IMAGE_ARCH="arm64", EXPECTED_IMAGE_ID=IMAGE_ID)
        result = self.run_export(arch="arm64")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'saved image archive failed verification', result.stderr)
        self.assertEqual(self.commands(), [
            ['image', 'inspect', 'happy-docker-check:arm64'],
            ['image', 'save', '--output', str(self.output / 'happy-image.tar'), IMAGE_ID],
            ['image', 'inspect', 'happy-docker-check:arm64'],
        ])
        self.assertFalse(self.output.exists(), result.stderr)

    def test_arm64_rejects_wrong_architecture_on_local_tag_before_save(self):
        self.env['IMAGE_ARCH'] = 'arm64'
        result = self.run_export('wrong-platform', arch='arm64')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'unexpected platform', result.stderr)
        self.assertEqual(self.commands(), [['image', 'inspect', 'happy-docker-check:arm64']])
        self.assertFalse(self.output.exists(), result.stderr)

    def generated_stages(self):
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        load = (self.output / 'LOAD.md').read_text()
        stages = re.findall(r'```sh\n(.*?)```', load, re.DOTALL)
        self.assertEqual(len(stages), 2, 'test the two actual generated executable stages')
        override, = re.findall(r'```yaml\n(.*?)```', load, re.DOTALL)
        (self.output / 'trial-image.yml').write_text(override)
        self.log.unlink()
        for name in ('docker', 'sha256sum'):
            binary = self.root / name
            binary.write_text(STAGE_FAKE)
            binary.chmod(0o700)
        return stages

    def run_stage(self, block, mode=''):
        # The caller shell must keep COMPOSE_FILE after the actual second block.
        script = block + '\nstage_status=$?\nprintf %s "${COMPOSE_FILE-}" > retained-compose-file\nexit "$stage_status"\n'
        return subprocess.run(['sh', '-c', script], cwd=self.output,
                              env=dict(self.env, STAGE_MODE=mode,
                                       REAL_CHECKSUM=shutil.which('sha256sum'), COMPOSE_FILE=''),
                              capture_output=True, timeout=10)

    def test_generated_load_stage_fails_closed_and_orders_success(self):
        stage = self.generated_stages()[0]
        checksum = ['checksum', '-c', 'SHA256SUMS']
        load = ['image', 'load', '--input', 'happy-image.tar']
        inspect = ['image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', IMAGE_ID]
        for mode, expected in (
                ('corrupt-archive', [checksum]),
                ('load-failure', [checksum, load]),
                ('inspect-failure', [checksum, load, inspect]),
                ('wrong-id', [checksum, load, inspect]),
                ('wrong-platform', [checksum, load, inspect]),
                ('', [checksum, load, inspect])):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                (self.output / 'happy-image.tar').write_bytes(
                    PAYLOAD + b'corrupt' if mode == 'corrupt-archive' else PAYLOAD)
                result = self.run_stage(stage, mode)
                self.assertEqual(self.commands(), expected, result.stderr.decode())
                self.assertEqual(result.returncode == 0, mode == '', result.stderr.decode())
                if mode == 'corrupt-archive':
                    self.assertIn(b'FAILED', result.stdout, 'real sha256sum must detect corruption')

    def test_generated_start_stage_checks_id_before_compose_and_keeps_export(self):
        stage = self.generated_stages()[1]
        inspect = ['image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', IMAGE_ID]
        config = ['compose', 'config', '--images']
        up = ['compose', 'up', '-d', '--no-build', '--pull', 'never', '--wait']
        for mode, expected in (
                ('inspect-failure', [inspect]), ('wrong-id', [inspect]), ('wrong-platform', [inspect]),
                ('config-failure', [inspect, config]), ('override-changed', [inspect, config]),
                ('up-failure', [inspect, config, up]), ('', [inspect, config, up])):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                result = self.run_stage(stage, mode)
                self.assertEqual(self.commands(), expected, result.stderr.decode())
                self.assertEqual(result.returncode == 0, mode == '', result.stderr.decode())
                if mode == '':
                    self.assertEqual((self.output / 'retained-compose-file').read_text(),
                                     'docker-compose.yml:trial-image.yml')

    def test_generated_start_pins_image_after_mutable_tag_changes(self):
        stage = self.generated_stages()[1]
        result = self.run_stage(stage, 'retag-after-check')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual((self.output / 'created-image').read_text(), IMAGE_ID,
                         'Compose selected another image after a mutable-tag rebind')

    def test_failures_leave_no_successful_output(self):
        for mode in ('inspect-failure', 'invalid-json', 'wrong-id', 'wrong-platform',
                     'wrong-revision', 'wrong-source', 'retag', 'save-failure', 'empty-save'):
            with self.subTest(mode=mode):
                self.output = self.root / ('artifact-' + mode)
                for p in (self.log, self.root / 'count'):
                    p.unlink(missing_ok=True)
                result = self.run_export(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists(), (mode, result.stderr))
                self.assertEqual(len(self.commands()), 2 if mode in ('save-failure', 'empty-save') else
                                 3 if mode == 'retag' else 1)
                if mode in ('wrong-id', 'wrong-platform', 'wrong-revision', 'wrong-source',
                            'inspect-failure', 'invalid-json'):
                    self.assertFalse(any(c[:2] == ['image', 'save'] for c in self.commands()))

    def test_saved_archive_must_contain_verified_image_bytes_before_handoff(self):
        for mode in ('invalid-archive', 'wrong-layer'):
            with self.subTest(mode=mode):
                self.output = self.root / ('artifact-' + mode)
                result = self.run_export(mode)
                self.assertNotEqual(result.returncode, 0, 'invalid saved bytes became a trial artifact')
                self.assertFalse(self.output.exists(), result.stderr)


    def test_revision_tag_in_saved_tar_is_not_safe_to_hand_off(self):
        # Docker load may retag an existing image even when archive checksum and
        # the exact config ID are valid; this trial must never ship such a tag.
        expected_id, tagged = saved_image(tags=['happy-private:' + REVISION])
        self.assertEqual(expected_id, IMAGE_ID)
        Path(self.env['SAVE_PAYLOAD']).write_bytes(tagged)
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'must not contain tags', result.stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_metadata_refused_before_docker(self):
        for field, invalid in (('revision', 'main'), ('revision', '-' + 'a' * 39),
                               ('repository', '../private'), ('repository', 'x/y/z'),
                               ('run_id', '-1'), ('run_attempt', '0'), ('arch', 'ppc64le')):
            with self.subTest(field=field, invalid=invalid):
                self.assertNotEqual(self.run_export(**{field: invalid}).returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.commands(), [])
        self.ids.write_text('happy-other:tag')
        self.assertNotEqual(self.run_export().returncode, 0)
        self.assertEqual(self.commands(), [])

    def test_existing_output_and_symlinks_preserved_and_refused(self):
        self.output.mkdir()
        prior = self.output / 'unrelated-secret'
        prior.write_text('must remain private')
        self.assertNotEqual(self.run_export().returncode, 0)
        self.assertEqual(prior.read_text(), 'must remain private')
        self.assertEqual(list(self.output.iterdir()), [prior])
        self.assertEqual(self.commands(), [])
        prior.unlink()
        self.assertNotEqual(self.run_export().returncode, 0, 'even empty output must not be reused')
        self.output.rmdir()
        self.output.symlink_to(self.root / 'nonexistent')
        self.assertNotEqual(self.run_export().returncode, 0)
        self.assertTrue(self.output.is_symlink())
        self.output.unlink()
        link = self.root / 'linked-parent'
        link.symlink_to(self.root, target_is_directory=True)
        self.assertNotEqual(self.run_export(output=str(link / 'artifact')).returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.commands(), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
