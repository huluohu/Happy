"""Own disposable Docker project only; synthetic identities; never accepts secrets."""
import argparse
import errno
import http.cookiejar
import json
import ipaddress
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument('--image', default='happy-docker-check:arm64', help='already locally built candidate')
parser.add_argument('--network-fixture', help='optional compiled Linux synthetic peer binary')
parser.add_argument('--backend-ipv6-only', action='store_true', help='owned internal IPv6 DNS/target workflow, not host IPv6 setup')
parser.add_argument('--backend-dns-only', action='store_true', help='independent fresh-state M02 DNS scenario; no snapshot-cap inflation')
parser.add_argument('--loopback-ingress', action='store_true', help='actual optional restricted ingress profile')
parser.add_argument('--probe-loopback-publication', action='store_true', help='characterize explicit loopback-only business mapping; no remote exposure')
args = parser.parse_args()
if args.backend_ipv6_only:
    args.backend_dns_only = True
assert not args.backend_dns_only or args.network_fixture, 'DNS scenario needs owned peer binary'
assert re.fullmatch(r'happy-[A-Za-z0-9_.:/@-]+', args.image), 'only owned happy-* local candidate references'
root = Path(__file__).resolve().parent.parent
project = 'happy-docker-test-' + secrets.token_hex(6)
assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', project)
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
environment = os.environ.copy()
environment['HAPPY_PORT'] = str(port)
if args.loopback_ingress:
    assert args.network_fixture and not args.probe_loopback_publication
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        ingress_port = listener.getsockname()[1]
    assert ingress_port != port
    environment['HAPPY_INGRESS_PORT'] = str(ingress_port)
secret = 'synthetic docker isolated owner phrase'


def execute(arguments, data=None):
    result = subprocess.run(arguments, input=data, capture_output=True, env=environment, timeout=120)
    if result.returncode:
        safe = result.stderr.decode(errors='replace').replace(secret, '[redacted]')[-1200:]
        raise AssertionError('owned Docker command failed: ' + safe)
    return result.stdout


def ceremony(command):
    child, descriptor = pty.fork()
    if child == 0:
        os.execvpe(command[0], command, environment)
    output = bytearray()
    parsed = 0
    approved = False
    plan = None
    receipt = None
    status = None
    deadline = time.monotonic() + 40
    try:
        while time.monotonic() < deadline:
            if select.select([descriptor], [], [], 0.2)[0]:
                try:
                    chunk = os.read(descriptor, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output.extend(chunk)
                assert len(output) < 65536, 'unbounded initialization output'
                for line in output.split(b'\n')[parsed:-1]:
                    parsed += 1
                    if line.startswith(b'{'):
                        value = json.loads(line)
                        plan = value.get('plan', plan)
                        receipt = value.get('job', receipt)
                if plan and not approved and b'Type the exact plan ID' in output:
                    assert plan['operation'] == 'identity.local_initialize'
                    os.write(descriptor, (plan['id'] + '\n').encode())
                    approved = True
            finished, code = os.waitpid(child, os.WNOHANG)
            if finished:
                status = code
                break
        if status is None:
            for _ in range(40):
                finished, code = os.waitpid(child, os.WNOHANG)
                if finished:
                    status = code
                    break
                time.sleep(0.05)
        assert status is not None, 'owned initialization timed out'
        assert secret.encode() not in output and b'argon2id' not in output, 'private initialization output'
        assert approved and os.waitstatus_to_exitcode(status) == 0, 'container controlling-terminal confirmation failed'
        assert receipt and receipt['status'] == 'succeeded', 'no committed initialization receipt'
    finally:
        os.close(descriptor)
        if status is None:
            os.kill(child, signal.SIGTERM)
            os.waitpid(child, 0)


with tempfile.TemporaryDirectory(prefix='happy-docker-test-') as temporary:
    override = Path(temporary) / 'image.json'
    architecture = json.loads(execute(['docker', 'image', 'inspect', args.image]))[0]['Architecture']
    assert architecture in ['arm64', 'amd64']
    config = {'services': {'happy': {'image': args.image, 'pull_policy': 'never', 'platform': 'linux/' + architecture}}}
    if args.network_fixture:
        config['networks'] = {'default': {'ipam': {'config': [{'subnet': '172.30.89.0/24'}]}}, 'business': {'internal': True}}
        if args.backend_ipv6_only:
            token = project.rsplit('-', 1)[-1]
            config['networks']['business'].update({'enable_ipv6': True, 'ipam': {'config': [{'subnet': str(ipaddress.IPv6Network('fd42:' + token[:4] + ':' + token[4:8] + ':1::/64'))}]}})
        config['services']['happy']['networks'] = ['default', 'business']
        config['services']['happy']['command'] = ['-data','/var/lib/happy','-listen',f'127.0.0.1:{port}',
            '-container-bind',f'0.0.0.0:{port}','-container-management-network','172.30.89.0/24',
            '-password-policy','/var/lib/happy/password-policy.json']
    if args.probe_loopback_publication:
        assert args.network_fixture, 'publication probe requires isolated network fixture'
        config['services']['happy']['ports'] = ['127.0.0.1::18084']
    if args.loopback_ingress:
        config['services']['happy']['networks'] = {'default': {'ipv4_address': '172.30.89.2'}, 'business': {'ipv4_address': '172.30.88.2'}, 'ingress_transport': {'ipv4_address': '172.30.86.2'}}
        config['services']['ingress'] = {'image': project + '-ingress:local', 'pull_policy': 'never', 'platform': 'linux/' + architecture}
    override.write_text(json.dumps(config))
    compose = ['docker', 'compose', '-p', project, '-f', str(root / 'docker-compose.yml'), '-f', str(override)]
    if args.loopback_ingress:
        compose = ['docker', 'compose', '--profile', 'loopback-ingress', '-p', project, '-f', str(root / 'docker-compose.yml'), '-f', str(root / 'docker-compose.network-demo.yml'), '-f', str(root / 'docker-compose.ingress.yml'), '-f', str(override)]
    def dc(*arguments, data=None):
        return execute(compose + list(arguments), data)
    def request(path, payload=None, opener=None):
        client = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        headers = {'Origin': f'http://127.0.0.1:{port}'}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(f'http://127.0.0.1:{port}' + path, data=body, headers=headers)
        try:
            with client.open(req, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
    def login(payload):
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        assert request('/api/auth/mode', opener=client)[0] == 200
        assert request('/api/login', payload, client)[0] == 200, 'synthetic sign-in failed'
        return client
    resources_possible = False
    ingress_image_possible = False
    try:
        dc('config', '-q')
        if args.loopback_ingress:
            from ingress_profile import validate, validate_runtime
            reviewed = json.loads(dc('config','--format','json'))
            # Only this synthetic lifecycle replaces local image references; no
            # production validator exception or user-facing bypass flag exists.
            for service,expected in [('happy',args.image),('ingress',project+'-ingress:local')]:
                assert reviewed['services'][service].pop('image') == expected
                assert reviewed['services'][service].pop('pull_policy') == 'never'
            validate(reviewed)
            validate_runtime(execute(['docker','version','--format','{{.Server.Version}}']).decode().strip(),execute(['docker','compose','version','--short']).decode().strip())
            ingress_image_possible = True
            dc('build', 'ingress')
        resources_possible = True
        dc('up', '-d', '--no-build', '--wait', '--wait-timeout', '45')
        container = dc('ps', '-q', 'happy').decode().strip()
        details = json.loads(execute(['docker', 'inspect', container]))[0]
        assert details['Config']['User'] == '10001:10001'
        assert details['HostConfig']['ReadonlyRootfs'] and not details['HostConfig']['Privileged']
        assert 'ALL' in details['HostConfig']['CapDrop']
        assert any('no-new-privileges' in value for value in details['HostConfig']['SecurityOpt'])
        mappings = details['NetworkSettings']['Ports'][f'{port}/tcp']
        assert all(value['HostIp'] == '127.0.0.1' for value in mappings)
        assert details['State']['Health']['Status'] == 'healthy'
        assert dc('exec', '-T', 'happy', '/usr/bin/stat', '-c', '%u:%g:%a', '/var/lib/happy').strip() == b'10001:10001:700'
        assert request('/health/ready')[0] == 200 and request('/api/state')[0] == 401
        assert b'<div id="app">' in request('/')[1]
        bootstrap = dc('exec', '-T', 'happy', '/bin/cat', '/var/lib/happy/access-token').decode().strip()
        assert len(bootstrap) >= 32
        client = login({'token': bootstrap})
        status, raw = request('/api/preview', {'name': 'docker-disabled-fixture', 'listen': '127.0.0.1:21081', 'target': '127.0.0.1:21082', 'enabled': False}, client)
        assert status == 200
        plan = json.loads(raw)
        assert request('/api/execute', {'planId': plan['id'], 'key': 'docker-fixture-once', 'confirm': True}, client)[0] == 200
        dc('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '45')
        assert request('/api/state', opener=client)[0] == 401, 'restart retained RAM session'
        client = login({'token': bootstrap})
        status, raw = request('/api/state', opener=client)
        assert status == 200 and any(value['name'] == 'docker-disabled-fixture' and not value['enabled'] for value in json.loads(raw)['services'])
        print('PASS: real container healthy/nonroot/private volume/loopback/readonly; actual approved disabled config persists across recreate; old session rejected')
        dc('stop', 'happy')
        for filename, value in [('owner-input.json', {'username': 'docker-owner', 'displayName': 'Synthetic Docker owner', 'newPassword': secret, 'confirmPassword': secret}), ('password-policy.json', {'version': 1, 'source': 'project synthetic Docker test only', 'license': 'CC0 fixture', 'entries': ['synthetic Docker rejected fixture']})]:
            dc('run', '--rm', '--no-deps', '-T', '--entrypoint', '/bin/sh', 'happy', '-c', (root / 'docker/receive-private-file.sh').read_text(), '--', filename, data=json.dumps(value).encode())
        ceremony(compose + ['run', '--rm', '--no-deps', '-it', 'happy', '-data', '/var/lib/happy', '-identity-action', 'initialize', '-identity-input', '/var/lib/happy/owner-input.json', '-password-policy', '/var/lib/happy/password-policy.json'])
        dc('run', '--rm', '--no-deps', '-T', '--entrypoint', '/bin/rm', 'happy', '-f', '/var/lib/happy/owner-input.json')
        dc('up', '-d', '--no-build', '--wait', '--wait-timeout', '45')
        assert json.loads(request('/api/auth/mode')[1])['kind'] == 'local-account'
        client = login({'username': 'docker-owner', 'password': secret})
        assert request('/api/state', opener=client)[0] == 200
        denied = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        request('/api/auth/mode', opener=denied)
        assert request('/api/login', {'token': bootstrap}, denied)[0] == 401, 'old bootstrap gained enrolled authority'
        dc('stop', 'happy')
        stopped = json.loads(execute(['docker', 'inspect', dc('ps', '-aq', 'happy').decode().strip()]))[0]
        assert stopped['State']['ExitCode'] == 0, 'SIGTERM not graceful'
        dc('start', '--wait', '--wait-timeout', '45', 'happy')
        assert login({'username': 'docker-owner', 'password': secret})
        logs = dc('logs', '--no-color', 'happy')
        assert secret.encode() not in logs and bootstrap.encode() not in logs
        print('PASS: Linux container controlling-TTY first initialization, current-password sign-in, bootstrap rejected after enrollment, stop/start persistence and secret-free logs')
        if args.network_fixture:
            from business_network_check import check
            check(execute, dc, request, login, args.image, args.network_fixture, project,
                  dc('ps', '-q', 'happy').decode().strip(), secret, args.loopback_ingress, args.backend_dns_only, args.backend_ipv6_only)
    finally:
        if resources_possible:
            cleanup = subprocess.run(compose + ['down', '--volumes', '--remove-orphans'], capture_output=True, env=environment, timeout=40)
            assert cleanup.returncode == 0, 'owned project cleanup failed: ' + project
        if ingress_image_possible:
            inspection = subprocess.run(['docker','image','inspect',project+'-ingress:local'],capture_output=True,timeout=10)
            if inspection.returncode == 0:
                execute(['docker', 'image', 'rm', project + '-ingress:local'])
            else:
                assert b'No such image' in inspection.stderr, 'owned ingress image absence uncertain'
print('PASS: disposable Compose containers/network/volume removed; no real identity or host configuration changed')
