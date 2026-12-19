"""Controlled Docker responses; optional stock Compose parser, no Engine or registry."""
from contextlib import redirect_stdout
from types import SimpleNamespace
import io
import tarfile
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
review = runpy.run_path(str(ROOT / 'docker/review-hub-update.py'))
hub = review['hub']
storage = hub['storage']
parser = os.getenv('HAPPY_COMPOSE_PARSER')
CID, ENGINE, LOCAL = 'a'*64, 'local-engine', 'unix:///var/run/docker.sock'
CREATED = '2026-12-01T00:00:00Z'
PROJECT = 'home'


def wire(value):
    return json.dumps(value).encode()


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def indexed(number, arch, fault):
    data, rows = {}, []
    repo = 'docker.io/example/happy@'
    for platform in ('amd64', 'arm64'):
        labels = {'org.opencontainers.image.source': 'https://github.com/huluohu/Happy',
                  'org.opencontainers.image.version': 'v1.0.' + str(number),
                  'org.opencontainers.image.revision': str(number)*40}
        config = wire(dict(os='linux', architecture=platform, rootfs=dict(type='layers', diff_ids=[]),
                           config=dict(User='10001:10001', Entrypoint=['/usr/local/bin/happy'], Labels=labels)))
        desc = dict(mediaType='application/vnd.oci.image.config.v1+json', size=len(config), digest=digest(config))
        if number == 2 and platform == arch:
            if fault == 'index-as-config': desc['digest'] = indexed(1, arch, 'ok')[1]
            if fault == 'bad-config-size': desc['size'] = True
            if fault == 'bad-config-digest': desc['digest'] = 'sha256:abc'
            if fault == 'bad-config-type': desc['mediaType'] = 'other'
        manifest = wire(dict(schemaVersion=2, mediaType='application/vnd.oci.image.manifest.v1+json',
                             config=desc, layers=[]))
        data[repo + digest(manifest)] = manifest
        rows.append(dict(mediaType='application/vnd.oci.image.manifest.v1+json', digest=digest(manifest),
                         size=len(manifest), platform=dict(os='linux', architecture=platform)))
    index = wire(dict(schemaVersion=2, mediaType='application/vnd.oci.image.index.v1+json', manifests=rows))
    data[repo + digest(index)] = index
    return [repo + digest(index), 'v1.0.' + str(number), str(number)*40], digest(index), data


def release(number, arch):
    image = 'sha256:' + str(number)*64
    manifest = wire(dict(schemaVersion=2, mediaType='application/vnd.oci.image.manifest.v1+json',
                         config=dict(mediaType='application/vnd.oci.image.config.v1+json', size=256, digest=image)))
    index = wire(dict(schemaVersion=2, mediaType='application/vnd.oci.image.index.v1+json',
                      manifests=[dict(mediaType='application/vnd.oci.image.manifest.v1+json',
                                      digest=digest(manifest if platform == arch else b'other'), size=len(manifest),
                                      platform=dict(os='linux', architecture=platform))
                                 for platform in ('amd64', 'arm64')]))
    repo = 'docker.io/example/happy@'
    return [repo + digest(index), 'v1.0.' + str(number), str(number)*40], image, {
        repo + digest(index): index, repo + digest(manifest): manifest}


def formatted(template, record):
    # docker container inspect --format emits one rendered object per line,
    # not the array returned by unformatted inspect.
    def render(match):
        path, label = match.groups()
        if label:
            value = record['Config']['Labels'][label]
        else:
            value = record
            for field in path.split('.'):
                value = value[field]
        return json.dumps(value)
    template = template.replace('{{json (index . "ImageManifestDescriptor")}}',
                                json.dumps(record.get('ImageManifestDescriptor')))
    return re.sub(r'{{json (?:\.([.a-zA-Z]+)|\(index \.Config.Labels "([^"]+)"\))}}', render, template).encode() + b'\n'


class Review(unittest.TestCase):
    def test_preflight_and_apply_failures_have_different_recovery_advice(self):
        cli = runpy.run_path(str(ROOT / 'docker/upgrade-hub.py'))['main']
        argv = ['upgrade-hub.py', '--source-container', CID, '--project', PROJECT,
                '--arch', 'amd64', '--storage-dir', '/media', '--private-dir', '/private',
                '--private-parent', '/backup', '--source', *release(1, 'amd64')[0],
                '--target', *release(2, 'amd64')[0]]
        for apply in (False, True):
            with self.subTest(apply=apply):
                def fail(args):
                    self.assertIs(args.apply, apply)
                    raise ValueError('synthetic failure detail')
                with patch('sys.argv', argv + (['--apply'] if apply else [])), \
                        patch.dict(cli.__globals__, upgrade=fail), patch.object(os, 'umask'), \
                        self.assertRaises(SystemExit) as failure:
                    cli()
                message = str(failure.exception)
                self.assertNotIn('synthetic failure detail', message)
                if apply:
                    self.assertIn('do not retry or reinitialize', message)
                    self.assertNotIn('rerun without --apply', message)
                else:
                    self.assertIn('Read-only Hub upgrade check failed', message)
                    self.assertIn('rerun without --apply', message)
                    self.assertNotIn('do not retry or reinitialize', message)

    def test_anchored_tls_substitution_is_refused_before_read(self):
        with tempfile.TemporaryDirectory() as scratch:
            private = Path(scratch)
            tls = private / 'management-tls.json'
            tls.write_bytes(b'first-fixture')
            tls.chmod(0o600)
            replacement = private / 'replacement'
            replacement.write_bytes(b'other-fixture')
            replacement.chmod(0o600)
            descriptor = os.open(private, os.O_DIRECTORY | os.O_PATH)
            opened = []
            processed = []
            actual_open, actual_fdopen = os.open, os.fdopen

            def swap_before_open(path, flags, *args, **kwargs):
                if path == tls.name and kwargs.get('dir_fd') == descriptor:
                    replacement.replace(tls)
                    fd = actual_open(path, flags, *args, **kwargs)
                    opened.append(fd)
                    return fd
                return actual_open(path, flags, *args, **kwargs)

            def watch_fdopen(fd, *args, **kwargs):
                stream = actual_fdopen(fd, *args, **kwargs)
                if fd in opened:
                    read = stream.read

                    def watch_read(*size):
                        processed.append(size)
                        return read(*size)
                    stream.read = watch_read
                return stream

            try:
                with patch.multiple(os, open=swap_before_open, fdopen=watch_fdopen):
                    with self.assertRaises(ValueError):
                        hub['ca']['inputs'](private / 'fixture-receipt', False, directory=descriptor)
                self.assertEqual(len(opened), 1)
                self.assertEqual(processed, [])
            finally:
                os.close(descriptor)

    def test_formatted_container(self):
        inspect = review['inspect_record']
        mounts = [dict(Type='volume', Driver='local', Source='/app', Name='home_happy_data',
                       Destination=storage['STATE'], RW=True),
                  dict(Type='bind', Source='/media', Destination=storage['MEDIA'], RW=True, Propagation='rprivate')]
        line = wire(dict(Mounts=mounts))
        for suffix in (b'', b'\n'):
            self.assertEqual(inspect(line + suffix)['Mounts'], mounts)
        for bad in (b'', b'[' + line + b']', line + b'\n' + line, line[:-1], b'{"a":1,"a":2,' + line[1:],
                    b'{"a":NaN,' + line[1:], b'{"a":"\xff",' + line[1:], b'{' + b' '*(1 << 20) + line[1:]):
            with self.assertRaises(ValueError):
                inspect(bad)

    def test_selection(self):
        old, new = (release(n, 'amd64')[0] for n in (1, 2))
        for bad in ([new[0].replace('example', 'other'), *new[1:]], old,
                    [new[0], 'v1.0.0', new[2]], [new[0], 'latest', new[2]], [*new[:2], 'short']):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                review['review'](CID, PROJECT, 'amd64', '/srv/media', Path('/private'), old, bad,
                                 lambda *args: self.fail('Docker must not run'))

    @unittest.skipUnless(parser, 'set HAPPY_COMPOSE_PARSER for stock Compose')
    def test_live_comparison(self):
        self.compare(False)

    @unittest.skipUnless(parser, 'set HAPPY_COMPOSE_PARSER for stock Compose')
    def test_indexed_comparison(self):
        for fault in ('ok', 'bad-config-size', 'bad-config-type', 'bad-config-digest', 'index-as-config'):
            self.compare(True, fault)

    @unittest.skipUnless(parser, 'set HAPPY_COMPOSE_PARSER for stock Compose')
    def test_hub_upgrade(self):
        self.addCleanup(os.umask, os.umask(0o077))
        for modern in (False, True):
            self.compare(modern, 'upgrade')

    def compare(self, modern, issue='ok'):
        for arch in ('amd64', 'arm64'):
            with tempfile.TemporaryDirectory() as tmp:
                media, private = Path(tmp)/'media', Path(tmp)/'private'
                media.mkdir()
                private.mkdir(mode=0o700)
                old, iid, raw = indexed(1, arch, issue) if modern else release(1, arch)
                new, candidate, other = indexed(2, arch, issue) if modern else release(2, arch)
                raw.update(other)
                models = {}
                for ref in (old[0], new[0]):
                    cmd, env = hub['selection'](ref, arch, PROJECT, str(media))
                    models[ref] = json.loads(subprocess.check_output([parser, *cmd[1:], 'config', '--format', 'json'],
                                                                     env={**os.environ, **env}, timeout=10))
                for name in ('management-tls.json', 'management-ca.pem'):
                    (private/name).write_bytes(name.encode())
                    (private/name).chmod(0o600)
                receipt = private/'.happy-hub-initial-home.json'
                attrs = lambda path: (os.stat(path).st_dev, os.stat(path).st_ino)
                with patch.dict(storage['storage_lock'].__wrapped__.__globals__, {'host_identity': attrs}), \
                     patch.dict(storage, {'host_identity': attrs}), patch.dict(os.environ, {}, clear=True):
                    token = old[0].split(':')[-1]
                    key, root = hub['fresh']['media_selection'](str(media), iid, token)
                    proof = f'{LOCAL} {ENGINE}:{key} home:{root} {CREATED}'
                    hub['ca']['receipt']('save', receipt, proof, 'c'*64, PROJECT, iid, token, str(media),
                                          *hub['ca']['inputs'](receipt, True).split())
                    faults = ('ok', 'reordered', 'array', 'two-lines', 'invalid', 'duplicate-key', 'nonfinite',
                                  'changed-mount', 'project', 'disk', 'volume', 'subpath', 'extra', 'duplicate', 'alias', 'root',
                                  'tag', 'platform', 'revision', 'digest',
                                  'config-id', 'manifest', 'index', 'engine', 'render', 'tls', 'network', 'peer')
                    if modern:
                        faults += ('no-index', 'index-size', 'index-type', 'wrong-index', 'ignore-platform',
                                   'no-manifest', 'wrong-child', 'wrong-size', 'variant', 'wrong-os',
                                   'no-container-child', 'other-child', 'changed-child', 'mixed', 'old-cli',
                                   'selected-tag', 'selected-id', 'remote', 'late-descriptor', 'bad-selected', 'float-size')
                    for fault in faults if issue == 'ok' else (issue,):
                        with self.subTest(fault=fault, arch=arch):
                            self.flow(fault, str(media), private, root, models, arch, old, new, iid, candidate, raw)

    def flow(self, fault, media, private, root, models, arch, old, new, iid, candidate, raw):
        checks = 0
        volume = 'home_happy_data'
        net = 'home_happy_storage_management'
        svc = models[old[0]]['services']['happy']
        labels = {'com.docker.compose.project': PROJECT, 'com.docker.compose.service': 'happy',
                  'com.docker.compose.oneoff': 'False', 'com.docker.compose.network': 'happy_storage_management',
                  'com.docker.compose.volume': 'happy_data'}
        ports = {'16666/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '16666'}]}
        modern = iid == old[0].split('@')[1]

        def child(ref):
            return next(m for m in json.loads(raw[ref])['manifests'] if m['platform']['architecture'] == arch)

        def execute(argv, env, timeout):
            nonlocal checks
            if argv[1] == 'context':
                return wire('unix:///tmp/not-docker.sock' if fault == 'remote' else LOCAL)
            self.assertEqual(argv[:3], ['docker', '--host', LOCAL])
            op = argv[3:]
            if op[0] == 'info':
                return b'changed-engine' if checks and fault == 'engine' else ENGINE.encode()
            if op[:2] == ['image', 'inspect']:
                target = op[-1] == new[0]
                ref, tag, sha = new if target else old
                image = candidate if target else iid
                if target:
                    if fault == 'config-id': image = 'sha256:' + 'd'*64
                    if fault == 'revision': sha = 'e'*40
                    if fault == 'tag': tag = 'v2.0.0'
                    if fault == 'digest': ref = old[0]
                desc = None
                if modern:
                    desc = dict(mediaType=json.loads(raw[ref])['mediaType'], digest=image, size=len(raw[ref]))
                    if '--platform' in op:
                        self.assertEqual(op[2:4], ['--platform', 'linux/' + arch])
                        if target and fault == 'old-cli': raise subprocess.CalledProcessError(1, 'fixture')
                        if not (target and fault == 'ignore-platform'):
                            desc = child(ref)
                            image = desc['digest']
                            if target:
                                if fault == 'wrong-child': desc['digest'] = image = 'sha256:' + 'b'*64
                                if fault == 'wrong-size': desc['size'] += 1
                                if fault == 'variant': desc['platform']['variant'] = 'v99'
                                if fault == 'wrong-os': desc['platform']['os'] = 'windows'
                                if fault == 'selected-tag': tag = 'v9.0.0'
                                if fault == 'selected-id': image = iid
                                if fault == 'no-manifest': desc = None
                                if fault == 'bad-selected': return b'[]\n[]'
                                if fault == 'late-descriptor' and checks: desc['size'] += 1
                    elif target:
                        if fault == 'no-index': desc = None
                        if fault == 'index-size': desc['size'] += 1
                        if fault == 'index-type': desc['mediaType'] = 'other'
                        if fault == 'wrong-index': desc['digest'] = iid
                        if fault == 'mixed':
                            image = json.loads(raw[ref.split('@')[0]+'@'+child(ref)['digest']])['config']['digest']
                            desc = None
                fields = [image, [ref], '10001:10001', 'linux', 'bad' if target and fault == 'platform' else arch,
                             ['/usr/local/bin/happy'], 'https://github.com/huluohu/Happy', tag, sha]
                if '(index . "Descriptor")' in op[-2]:
                    fields.append(desc)
                return wire(fields)
            if op[:2] == ['container', 'inspect']:
                self.assertEqual(op[-1], CID)
                checks += 1
                cfg = dict(User='10001:10001', Image=old[0], Entrypoint=['/usr/local/bin/happy'],
                           Cmd=svc['command'], Healthcheck={'Test': svc['healthcheck']['test']}, Labels=labels)
                if fault == 'project': labels['com.docker.compose.project'] = 'other'
                mounts = [dict(Type='volume', Source=volume, Target=storage['STATE']),
                          dict(Type='bind', Source=media, Target=storage['MEDIA'])]
                if fault == 'subpath': mounts[0]['VolumeOptions'] = {'Subpath': 'alternate'}
                if fault == 'extra': mounts.append(dict(Type='bind', Source=media, Target='/other'))
                if fault == 'duplicate': mounts.append(mounts[0])
                if fault == 'alias': mounts[0]['Source'] = 'other'
                self.assertEqual(op[2], '--format')
                self.assertIn('.HostConfig.Mounts', op[3])
                cfg['ExposedPorts'] = {'16666/tcp': {}}
                record = dict(Id=CID, Image=iid, RestartCount=0, Config=cfg,
                    HostConfig=dict(Mounts=mounts, Privileged=False, ReadonlyRootfs=True, PortBindings=ports),
                    NetworkSettings=dict(Ports=ports, Networks={net: {'NetworkID': 'f'*64}}),
                    State=dict(StartedAt=CREATED, Running=True, Status='running', Restarting=False, Pid=11,
                               Health={'Status': 'healthy'}),
                    Mounts=[dict(Name=volume, Type='volume', Driver='local', Source='/fixture/app',
                                 Destination=storage['STATE'], RW=True),
                            dict(Type='bind', Source=media, Destination=storage['MEDIA'], RW=True, Propagation='rprivate')])
                if modern and fault != 'no-container-child':
                    record['ImageManifestDescriptor'] = child(old[0])
                    if fault == 'float-size':
                        record['ImageManifestDescriptor']['size'] = float(record['ImageManifestDescriptor']['size'])
                    if fault == 'other-child' or (fault == 'changed-child' and checks > 1):
                        record['ImageManifestDescriptor'] = child(new[0])
                if checks > 1:
                    if fault == 'reordered': record['Mounts'].reverse()
                    if fault == 'changed-mount': record['Mounts'][1]['Mode'] = 'rw'
                line = formatted(op[3], record)
                if fault == 'array': return wire([record])
                if fault == 'two-lines': return line * 2
                if fault == 'invalid': return line[:-2]
                if fault == 'duplicate-key': return b'{"RestartCount":0,' + line[1:]
                if fault == 'nonfinite': return line.replace(b'"RestartCount":0', b'"RestartCount":NaN')
                return line
            if op[:2] == ['container', 'ls']:
                return (CID+'\n'+(CID+'\n' if fault == 'peer' else '')).encode()
            if op[:2] == ['container', 'exec']:
                if op[3] == '/usr/bin/stat':
                    app = '1:3' if checks > 1 and fault == 'root' else '1:2'
                    return (app+'\n'+('3:4' if fault == 'disk' else root)+'\n').encode()
                self.assertIn('verify-next', op)
                if fault == 'tls': raise subprocess.CalledProcessError(1, 'fixture')
                return b''
            if op[:2] == ['volume', 'inspect']:
                return wire([dict(Name=volume, Scope='local', Driver='local', Mountpoint='/fixture/app',
                                  Labels=labels, Options=None, CreatedAt=CREATED.replace('01T','02T') if fault == 'volume' else CREATED)])
            if op[:2] == ['network', 'inspect']:
                return wire([dict(Id='e'*64 if fault == 'network' else 'f'*64, Driver='bridge', Labels=labels,
                                  IPAM={'Config': [{'Subnet': '172.30.92.0/24'}]})])
            if op[0] == 'compose':
                if op[-1] == 'happy' and 'ps' in op: return CID.encode()
                self.assertEqual(op[-3:], ['config', '--format', 'json'])
                ref = (env['HAPPY_HUB_REPOSITORY'] + '@sha256:' + env['HAPPY_HUB_INDEX'])
                model = json.loads(wire(models[ref]))
                if fault == 'render' and ref == new[0]: model['services']['happy']['build'] = {}
                return wire(model)
            if op[0] == 'buildx':
                self.assertEqual(op[1:-1], ['--builder', 'default', 'imagetools', 'inspect', '--raw'])
                data = raw[op[-1]]
                return data + b'\n' if fault == ('index' if op[-1] in models else 'manifest') else data
            self.fail(op)
        if fault == 'upgrade':
            self.cutover(execute, media, private, arch, old, new, candidate, child(new[0]) if modern else None)
            return

        def check():
            return review['review'](CID, PROJECT, arch, media, private, old, new, execute)
        if fault in ('ok', 'reordered'):
            result = check()
            self.assertEqual(result['status'], 'hub_references_match_only')
            self.assertIs(result['upgradeAuthorized'], False)
            if modern:
                self.assertIs(result['localConfigRehashed'], False)
                for name, item in (('source', old), ('target', new)):
                    mid = child(item[0])['digest']
                    self.assertEqual(result[name+'Manifest'], mid)
                    self.assertEqual(result[name+'ConfigDescriptor'],
                                     json.loads(raw[item[0].split('@')[0]+'@'+mid])['config']['digest'])
            self.assertGreaterEqual(checks, 2)
        else:
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                check()


    def check_lost_successor_observation(self, st, receipt, private, vault, successor, arch, target,
                                         candidate, execute, effects, baseline, approved_reg, changed_reg):
        before = list(effects)
        for fault in ('exact', 'wrong-registration', 'late-registration', 'wrong-tls', 'successor-appearing',
                      'successor-invalid', 'source-missing'):
            with self.subTest(lost_successor=fault):
                # The late-arrival fixtures must not leave a successor behind
                # for the real final success case on the original private dir.
                isolated = vault / ('private-' + fault)
                isolated.mkdir(mode=0o700)
                for name in ('management-tls.json', 'management-ca.pem', f'.happy-hub-initial-{PROJECT}.json'):
                    if fault == 'source-missing' and name.startswith('.happy-'):
                        continue
                    path = isolated / name
                    path.write_bytes((private / name).read_bytes())
                    path.chmod(0o600)
                attempted_next = isolated / successor.name
                if fault == 'successor-invalid':
                    attempted_next.write_bytes(b'not a valid successor receipt')
                    attempted_next.chmod(0o600)
                registration_reads = []
                tls_reads = []
                owner_reads = []

                def observe_only(argv, env, timeout, **limits):
                    self.assertFalse(any(verb in argv for verb in
                                         ('start', 'stop', 'create', 'run', 'rm', 'pull', 'buildx', 'owner-login-check')))
                    response = execute(argv, env, timeout, **limits)
                    if 'verify-next' in argv:
                        tls_reads.append(argv[5])
                        if fault == 'wrong-tls':
                            raise ValueError('synthetic changed TLS')
                    if st['REGISTRATION_PROBE'] in argv:
                        registration_reads.append(argv[5])
                        self.assertEqual(response, approved_reg)
                        if fault == 'wrong-registration' or (fault == 'late-registration' and len(registration_reads) == 2):
                            return changed_reg
                    if 'owner-enrollment-status' in argv:
                        owner_reads.append(argv[5])
                        if fault == 'successor-appearing':
                            attempted_next.write_bytes(b'owned fixture only: not an authorized receipt')
                            attempted_next.chmod(0o600)
                    return response

                result = st['inspect_recovery'](str(receipt), execute=observe_only, approved=(target, candidate),
                                                hub_successor=(isolated, arch))
                expected = dict(baseline)
                if fault == 'exact':
                    expected['hubRunningInstallationVerified'] = True
                    self.assertEqual(registration_reads, [target, target])
                    self.assertEqual(tls_reads, [target, target])
                    self.assertEqual(owner_reads, [target])
                self.assertEqual(result, expected)
                self.assertEqual(effects, before)
                self.assertFalse(successor.exists())
                self.assertIs(attempted_next.exists(), fault in ('successor-invalid', 'successor-appearing'))

    def cutover(self, read, media, private, arch, old, new, candidate, manifest):
        module = runpy.run_path(str(ROOT/'docker/upgrade-hub.py'))
        st = module['st']
        pair = st['PAIR']
        pack = runpy.run_path(str(ROOT/'scripts/test-cold-storage-pair.py'))['pack']
        src, _ = pack(private, 'a', b'known-file', upgrade_epoch='3')
        with tarfile.open(src/'app.tgz') as fh:
            reg = fh.extractfile('./file-folders-enrolled-v1.json').read()
        changed_reg = json.dumps({**json.loads(reg), 'epoch': '9'*64}).encode()
        target = 'b'*64
        for issue in ('preview', 'owner', 'app', 'media', 'drift', 'wrong-ref', 'damaged',
                      'lost-start', 'tls-change', 'registration-during-owner', 'frozen-model-drift', 'frozen-model-refused-before-stop', 'ok'):
            vault = private.parent / ('vault-' + issue)
            vault.mkdir(mode=0o700)
            effects = []
            owner_read = False
            frozen_inputs = []
            args = SimpleNamespace(source_container=CID, project=PROJECT, arch=arch, storage_dir=media,
                                   private_dir=private, source=old, target=new, apply=issue != 'preview', private_parent=str(vault))

            def execute(argv, env, timeout, **kw):
                nonlocal owner_read
                op = argv[3:]
                replaced = 'create' in effects
                cid = target if replaced else CID
                if op[:2] == ['container', 'inspect']:
                    self.assertEqual(op[-1], cid)
                    obj = json.loads(read([*argv[:3], 'container', 'inspect', '--format', review['FIELDS'], CID],
                                          env, timeout))
                    state = obj['State']
                    state.update(Dead=False, Paused=False, OOMKilled=False, Error='', ExitCode=0)
                    if replaced:
                        obj.update(Id=target, Image=candidate, ImageManifestDescriptor=manifest)
                        obj['Config']['Image'] = 'other:latest' if issue == 'wrong-ref' else new[0]
                        state['StartedAt'] = '2026-12-03T00:00:00Z'
                        if 'start' not in effects:
                            state.update(Running=False, Pid=0, Status='created', StartedAt=st['ZERO_STARTED'])
                    elif 'stop' in effects:
                        state.update(Running=False, Pid=0, Status='exited', FinishedAt='2026-12-02T00:00:00Z')
                    return formatted(op[3], obj) if '--format' in op else wire([obj])
                if op[:2] == ['container', 'exec']:
                    self.assertEqual(op[2], cid)
                    if 'owner-enrollment-status' in op:
                        owner_read = replaced or owner_read
                        return b'owner_recovery_required\n' if issue == 'owner' else b'owner_enrolled_login_not_checked\n'
                    if 'verify-next' in op and replaced and issue == 'tls-change':
                        raise ValueError('changed TLS')
                    if st['REGISTRATION_PROBE'] in op:
                        return changed_reg if replaced and owner_read and issue == 'registration-during-owner' else reg
                if op[:2] == ['container', 'ls'] or op[:1] == ['compose'] and 'ps' in op:
                    return cid.encode()
                if op == ['container', 'stop', '--time', '15', CID]:
                    effects.append('stop')
                    return b''
                if op[:1] == ['compose'] and op[-3:] == ['config', '--format', 'json'] and 'input_bytes' in kw:
                    self.assertEqual(op[:7], ['compose', '--project-directory', str(ROOT), '-p', PROJECT, '-f', '-'])
                    payload = kw['input_bytes']
                    frozen_inputs.append(payload)
                    rendered = subprocess.run([parser, *op[1:]], env=env, input=payload, capture_output=True,
                                              check=True, timeout=10).stdout
                    if (issue == 'frozen-model-drift' and effects) or issue == 'frozen-model-refused-before-stop':
                        model = json.loads(rendered)
                        model['services']['happy']['volumes'][1]['source'] = '/owned-unapproved'
                        return wire(model)
                    return rendered
                if op[:1] == ['compose'] and 'create' in op:
                    self.assertEqual(op[-6:], ['create', '--no-build', '--pull', 'never', '--force-recreate', 'happy'])
                    # At the effect boundary a subsequent read of the source
                    # path could now choose another host bind. Only the
                    # already stock-rendered stdin bytes may reach dispatch.
                    if issue == 'ok' and 'input_bytes' not in kw:
                        effects.append('unapproved-mutable-path-create')
                    self.assertEqual(op[:7], ['compose', '--project-directory', str(ROOT), '-p', PROJECT, '-f', '-'])
                    self.assertEqual(frozen_inputs, [kw['input_bytes']]*2)
                    self.assertEqual(json.loads(kw['input_bytes'])['services']['happy']['volumes'][1]['source'],
                                     media)
                    self.assertEqual((env['HAPPY_HUB_REPOSITORY'] + '@sha256:' + env['HAPPY_HUB_INDEX']), new[0])
                    effects.append('create')
                    if issue == 'damaged':
                        archive, = vault.glob('happy-pair.*/media.tgz')
                        archive.write_bytes(b'broken')
                    return b''
                if op == ['container', 'start', target]:
                    effects.append('start')
                    if issue == 'lost-start':
                        raise subprocess.TimeoutExpired('start', 60)
                    return b''
                if issue == 'drift' and effects and op[:2] == ['image', 'inspect'] and op[-1] == new[0]:
                    raise ValueError('changed')
                return read(argv, env, timeout)

            def capture(argv, env, out, *a, **kw):
                self.assertIn(CID+':ro', argv)
                role = 'app' if argv[argv.index('-C')+1] == st['STATE'] else 'media'
                effects.append(role)
                if issue == role:
                    raise subprocess.TimeoutExpired('tar', 900)
                out.write((src/(role+'.tgz')).read_bytes())

            original = os.stat
            def fixture_stat(path, **kw):
                row = original(path, **kw)
                if path == media:
                    return SimpleNamespace(st_dev=row.st_dev, st_ino=row.st_ino, st_mode=0o40700,
                                           st_uid=10001, st_gid=10001)
                return row

            with self.subTest(issue=issue), patch.object(pair.restore, 'copy_bounded_readback', capture), \
                    patch.object(os, 'stat', fixture_stat), redirect_stdout(io.StringIO()):
                if issue == 'preview':
                    self.assertEqual(module['upgrade'](args, execute=execute)['status'], 'storage_upgrade_ready')
                    self.assertEqual(effects, [])
                    continue
                successor = review['successor'](private, PROJECT, new[0])
                self.assertFalse(successor.exists())
                if issue == 'ok':
                    result = module['upgrade'](args, execute=execute)
                    self.assertEqual(result['status'], 'hub_upgrade_healthy')
                    self.assertFalse(result['loginChecked'] or result['userFileChecked'])
                    token = new[0].split(':')[-1]
                    proof = hub['ca']['receipt']('read', successor, '', '', PROJECT, candidate, token,
                                                 media, *hub['ca']['inputs'](successor, False).split())
                    key, _ = hub['fresh']['media_selection'](media, candidate, token)
                    self.assertIn(ENGINE + ':' + key, proof)
                else:
                    failure = (self.assertRaisesRegex(ValueError, '^target_registration_changed$')
                               if issue == 'registration-during-owner'
                               else self.assertRaises((ValueError, subprocess.TimeoutExpired)))
                    with failure:
                        module['upgrade'](args, execute=execute)
                    self.assertFalse(successor.exists())
                if issue in ('owner', 'frozen-model-refused-before-stop'):
                    self.assertEqual(effects, [])
                    continue
                expected = ['stop', 'app', 'media', 'create', 'start']
                if issue in ('app', 'media'):
                    self.assertEqual(effects, expected[:expected.index(issue)+1])
                    continue
                self.assertEqual(effects, expected[:{'drift':3, 'frozen-model-drift':3, 'wrong-ref':4, 'damaged':4}.get(issue, 5)])
                receipt, = vault.glob('happy-storage-upgrade.*')
                intent = json.loads((receipt/'intent.json').read_bytes())
                self.assertEqual(intent['hub']['target'], new[0])
                if issue in ('ok', 'lost-start'):
                    recovered = st['inspect_recovery'](str(receipt), execute=execute, approved=(target, candidate))
                    self.assertEqual(recovered['liveRoots']['status'], 'both_roots_observed')
                    self.assertNotIn('hubSuccessorVerified', recovered)
                    recovered_successor = st['inspect_recovery'](
                        str(receipt), execute=execute, approved=(target, candidate),
                        hub_successor=(private, arch))
                    expected_recovery = dict(recovered)
                    if issue == 'ok':
                        expected_recovery['hubSuccessorVerified'] = True
                    else:
                        expected_recovery['hubRunningInstallationVerified'] = True
                    self.assertEqual(recovered_successor, expected_recovery)
                    if issue == 'lost-start':
                        self.check_lost_successor_observation(st, receipt, private, vault, successor, arch, target,
                                                              candidate, execute, effects, recovered, reg, changed_reg)
                    if issue == 'ok':
                        stored = hub['ca']['snapshot'](successor)
                        for change_after_read in (False, True):
                            reads = []
                            def changed_registration(argv, env, timeout, **limits):
                                response = execute(argv, env, timeout, **limits)
                                if st['REGISTRATION_PROBE'] in argv:
                                    reads.append(argv[5])
                                    if not change_after_read or len(reads) == 2:
                                        return changed_reg
                                return response
                            uncertain = st['inspect_recovery'](
                                str(receipt), execute=changed_registration, approved=(target, candidate),
                                hub_successor=(private, arch))
                            self.assertEqual(uncertain, recovered)
                            self.assertEqual(reads, [target] * (2 if change_after_read else 1))
                            self.assertEqual(hub['ca']['snapshot'](successor), stored)
                        wrong_arch = 'arm64' if arch == 'amd64' else 'amd64'
                        def check_extra(directory, selected_arch):
                            return st['inspect_recovery'](
                                str(receipt), execute=execute, approved=(target, candidate),
                                hub_successor=(directory, selected_arch))
                        saved = hub['ca']['snapshot'](successor)
                        self.assertEqual(check_extra(private, wrong_arch), recovered)
                        linked = vault / 'linked-private'
                        linked.symlink_to(private, target_is_directory=True)
                        unsafe = vault / 'unsafe-private'
                        unsafe.mkdir(mode=0o700)
                        unsafe.chmod(0o755)
                        aliased_parent = vault / 'linked-ancestor'
                        aliased_parent.symlink_to(private.parent, target_is_directory=True)
                        receipt_access = []
                        def watch(operation):
                            def observed(path, *args, **options):
                                if (isinstance(path, (str, os.PathLike))
                                        and Path(path).name.startswith('.happy-hub-')):
                                    receipt_access.append(path)
                                return operation(path, *args, **options)
                            return observed
                        with patch.multiple(os, lstat=watch(os.lstat), stat=watch(os.stat), open=watch(os.open)), \
                                redirect_stdout(io.StringIO()) as output:
                            for rejected in (linked, aliased_parent / private.name, unsafe):
                                self.assertEqual(check_extra(rejected, arch), recovered)
                        self.assertEqual(output.getvalue(), '')
                        self.assertEqual(receipt_access, [])
                        incomplete = vault / 'incomplete'
                        incomplete.mkdir(mode=0o700)
                        for path in (private / 'management-ca.pem', private / 'management-tls.json',
                                     private / f'.happy-hub-initial-{PROJECT}.json'):
                            artifact = incomplete / path.name
                            artifact.write_bytes(path.read_bytes())
                            artifact.chmod(0o600)
                        invalid = incomplete / successor.name
                        invalid.write_bytes(saved[1][:-1])
                        invalid.chmod(0o600)
                        self.assertEqual(check_extra(incomplete, arch), recovered)
                        self.assertEqual(hub['ca']['snapshot'](successor), saved)
                        self.assertEqual(invalid.read_bytes(), saved[1][:-1])
                        moved = vault / 'moved-original'
                        switched = []
                        def swap_during_owner_read(argv, env, timeout, **limits):
                            response = execute(argv, env, timeout, **limits)
                            if 'owner-enrollment-status' in argv:
                                self.assertEqual(switched, [])
                                private.rename(moved)
                                incomplete.rename(private)
                                switched.append(True)
                            return response
                        try:
                            result_after_swap = st['inspect_recovery'](
                                str(receipt), execute=swap_during_owner_read, approved=(target, candidate),
                                hub_successor=(private, arch))
                            self.assertEqual(result_after_swap, recovered)
                            self.assertEqual(switched, [True])
                        finally:
                            if switched:
                                private.rename(incomplete)
                                moved.rename(private)
                        self.assertEqual(hub['ca']['snapshot'](successor), saved)
                        tls = private / 'management-tls.json'
                        original_tls = tls.read_bytes()
                        tls_checks = []
                        def change_during_final_tls_check(argv, env, timeout, **limits):
                            response = execute(argv, env, timeout, **limits)
                            if 'verify-next' in argv:
                                tls_checks.append(True)
                                if len(tls_checks) == 2:
                                    incoming = private / 'owned-replacement-tls.json'
                                    incoming.write_bytes(original_tls + b'\n')
                                    incoming.chmod(0o600)
                                    incoming.replace(tls)
                            return response
                        try:
                            result_after_tls_change = st['inspect_recovery'](
                                str(receipt), execute=change_during_final_tls_check, approved=(target, candidate),
                                hub_successor=(private, arch))
                            self.assertEqual(tls_checks, [True, True])
                            self.assertEqual(result_after_tls_change, recovered)
                        finally:
                            tls.write_bytes(original_tls)
                        self.assertEqual(hub['ca']['snapshot'](successor), saved)
                        # Exercise the actual CLI parser/handler using the same owned Engine fixture.
                        cli = ['/fixture/upgrade-storage-local.py', '--inspect-recovery', str(receipt),
                               '--check-running-roots', target, candidate,
                               '--check-hub-successor', str(private), arch]
                        captured = io.StringIO()
                        with patch('sys.argv', cli), patch.dict(st['main'].__globals__, run=execute), \
                                redirect_stdout(captured):
                            self.assertEqual(st['main'](), 0)
                        self.assertEqual(json.loads(captured.getvalue()), expected_recovery)
                        self.assertEqual(hub['ca']['snapshot'](successor), saved)
                    out = vault/'restore'
                    out.mkdir(mode=0o700)
                    restored = pair.stage(str(vault/intent['pair']), intent['manifestSHA256'], str(out))
                    self.assertEqual((restored/'app/state.json').read_bytes(), b'app-known-file')
                    self.assertEqual((restored/('media/private-files-v1/b-'+'1'*32)).read_bytes(), b'known-file')
                    self.assertEqual(effects, expected)
                if issue == 'drift':
                    self.assertIn('sourceObservation', st['inspect_recovery'](str(receipt), execute=execute))


if __name__ == '__main__':
    unittest.main()
