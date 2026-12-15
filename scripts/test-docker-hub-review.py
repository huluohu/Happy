"""Controlled Docker responses; optional stock Compose parser, no Engine or registry."""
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
                ref = env['HAPPY_HUB_IMAGE']
                model = json.loads(wire(models[ref]))
                if fault == 'render' and ref == new[0]: model['services']['happy']['build'] = {}
                return wire(model)
            if op[0] == 'buildx':
                self.assertEqual(op[1:-1], ['--builder', 'default', 'imagetools', 'inspect', '--raw'])
                data = raw[op[-1]]
                return data + b'\n' if fault == ('index' if op[-1] in models else 'manifest') else data
            self.fail(op)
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


if __name__ == '__main__':
    unittest.main()
