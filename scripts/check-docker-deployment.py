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

from docker_tested_image import capture, capture_built_container, inspect_container, write_receipt

parser = argparse.ArgumentParser()
parser.add_argument('--tested-image-id-file', type=Path, help='exclusive private ID receipt for this owned candidate test')
parser.add_argument('--image', help='already locally built candidate (fixture path only)')
parser.add_argument('--upgrade-from-image', help='separately built previous local image, same architecture, with full source revision label')
parser.add_argument('--operator-upgrade', action='store_true', help='use the shipped backup-gated upgrade entrypoint in this disposable project')
parser.add_argument('--verify-cold-restore', action='store_true', help='also restore a pre-upgrade archive to a fresh volume and sign in')
parser.add_argument('--exact-default-compose', action='store_true', help='build and exercise only the default customer Compose file, without overrides')
parser.add_argument('--network-fixture', help='optional compiled Linux synthetic peer binary')
parser.add_argument('--backend-ipv6-only', action='store_true', help='owned internal IPv6 DNS/target workflow, not host IPv6 setup')
parser.add_argument('--backend-dns-only', action='store_true', help='independent fresh-state M02 DNS scenario; no snapshot-cap inflation')
parser.add_argument('--loopback-ingress', action='store_true', help='actual optional restricted ingress profile')
parser.add_argument('--probe-loopback-publication', action='store_true', help='characterize explicit loopback-only business mapping; no remote exposure')
args = parser.parse_args()
if args.tested_image_id_file is not None:
    if not args.image or args.exact_default_compose or args.upgrade_from_image:
        parser.error('--tested-image-id-file requires the explicit single-image owned candidate test')
    if os.path.lexists(args.tested_image_id_file):
        parser.error('--tested-image-id-file must not already exist')
if args.backend_ipv6_only:
    args.backend_dns_only = True
assert not args.backend_dns_only or args.network_fixture, 'DNS scenario needs owned peer binary'
if not __debug__:
    parser.error('Compose evidence needs Python assertions enabled')
if args.upgrade_from_image and not args.image:
    parser.error('--upgrade-from-image requires an explicit --image candidate')
if (args.verify_cold_restore or args.operator_upgrade) and not args.upgrade_from_image:
    parser.error('--verify-cold-restore and --operator-upgrade require the two-image upgrade witness')
if args.upgrade_from_image and (args.network_fixture or args.loopback_ingress or args.probe_loopback_publication):
    parser.error('use the isolated Compose upgrade witness independently of network fixtures')
if args.exact_default_compose:
    assert not (args.image or args.upgrade_from_image or args.network_fixture or args.backend_dns_only or args.backend_ipv6_only
                or args.loopback_ingress or args.probe_loopback_publication), 'default evidence does not permit overlays'
else:
    args.image = args.image or 'happy-docker-check:arm64'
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


def execute(arguments, data=None, timeout=120, *, extra_env=None):
    child_env = environment if extra_env is None else {**environment, **extra_env}
    result = subprocess.run(arguments, input=data, capture_output=True, env=child_env, timeout=timeout)
    if result.returncode:
        safe = result.stderr.decode(errors='replace').replace(secret, '[redacted]')[-1200:]
        raise AssertionError('owned Docker command failed: ' + safe)
    return result.stdout


def fresh_cookie_client():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                       urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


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
            if status is None:
                finished, code = os.waitpid(child, os.WNOHANG)
                if finished:
                    status = code
            # A reaped process can still have a final receipt buffered in the
            # PTY. Continue bounded reads until EOF, rather than dropping it.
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
    upgrade = None
    starting_image = args.image
    tested_image_id = None
    if args.exact_default_compose or args.upgrade_from_image or args.tested_image_id_file is not None:
        daemon = os.environ.get('DOCKER_HOST')
        if not daemon or os.environ.get('DOCKER_CONTEXT'):
            daemon = execute(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}']).decode().strip()
        assert daemon.startswith('unix:///'), 'this witness needs an authorized local Docker daemon'
    if args.exact_default_compose:
        from docker_default_compose import default_compose_argv, check_default_config, check_default_runtime
        compose = default_compose_argv(root, project)
    else:
        override = Path(temporary) / 'image.json'
        if args.upgrade_from_image:
            from docker_enrolled_recreate import inspect_upgrade_images
            upgrade = inspect_upgrade_images(execute, args.upgrade_from_image, args.image)
            starting_image = args.upgrade_from_image
            architecture = upgrade[0][2]
        else:
            tested_image_id, architecture = capture(execute, starting_image)
        assert architecture in ['arm64', 'amd64']
        config = {'services': {'happy': {'image': starting_image, 'pull_policy': 'never', 'platform': 'linux/' + architecture}}}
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
        compose = ['docker', 'compose', '--project-directory', str(root), '-p', project, '-f', str(root / 'docker/compose/source.yml'), '-f', str(override)]
        if args.loopback_ingress:
            compose = ['docker', 'compose', '--project-directory', str(root), '--profile', 'loopback-ingress', '-p', project, '-f', str(root / 'docker/compose/source.yml'), '-f', str(root / 'docker/compose/compat/network-demo.yml'), '-f', str(root / 'docker/compose/compat/ingress.yml'), '-f', str(override)]
    def dc(*arguments, data=None, timeout=120):
        return execute(compose + list(arguments), data, timeout)
    cold_archive = []
    operator_replacement = []

    def operator_recreate(source):
        from docker_upgrade_cold_restore import apply_operator_upgrade
        archive, digest, replacement = apply_operator_upgrade(
            execute, root, Path(temporary), project, port, source, upgrade[0][0], upgrade[1][0],
        )
        cold_archive.append((archive, digest))
        operator_replacement.append(replacement)

    def select_upgrade():
        if args.verify_cold_restore:
            from docker_upgrade_cold_restore import capture_upgrade_backup
            cold_archive.append(capture_upgrade_backup(
                execute, root, Path(temporary), (root / 'docker/compose/source.yml', override), project,
            ))
        config['services']['happy']['image'] = args.image
        pending = override.with_suffix('.pending')
        pending.write_text(json.dumps(config))
        pending.replace(override)
        service = json.loads(dc('config', '--format', 'json'))['services']['happy']
        assert service['image'] == args.image and service['pull_policy'] == 'never', 'candidate image selection differs'

    def request(path, payload=None, opener=None, *, destination_port=port):
        client = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        headers = {'Origin': f'http://127.0.0.1:{destination_port}'}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(f'http://127.0.0.1:{destination_port}' + path, data=body, headers=headers)
        try:
            with client.open(req, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
    def login(payload):
        client = fresh_cookie_client()
        assert request('/api/auth/mode', opener=client)[0] == 200
        assert request('/api/login', payload, client)[0] == 200, 'synthetic sign-in failed'
        return client
    def enroll(payload):
        client = fresh_cookie_client()
        assert request('/api/auth/mode', opener=client)[0] == 200
        status, raw = request('/api/setup', payload, client)
        assert status == 200, 'setup-page enrollment failed: %s %s' % (status, raw.decode(errors='replace'))
        return client
    resources_possible = False
    ingress_image_possible = False
    try:
        dc('config', '-q')
        if args.exact_default_compose:
            check_default_config(json.loads(dc('config', '--format', 'json')), project, port)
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
        # The imported policy must exist before the first start: the server
        # loads it once at boot and refuses setup while it is unavailable.
        dc('run', '--rm', '--no-deps', '-T', '--entrypoint', '/bin/sh', 'happy', '-c',
           (root / 'docker/receive-private-file.sh').read_text(), '--', 'password-policy.json',
           data=json.dumps({'version': 1, 'source': 'project synthetic Docker test only',
                            'license': 'CC0 fixture', 'entries': ['synthetic Docker rejected fixture']}).encode())
        resources_possible = True
        dc('up', '-d', '--build' if args.exact_default_compose else '--no-build', '--wait', '--wait-timeout', '45',
           timeout=900 if args.exact_default_compose else 120)
        container = dc('ps', '-q', '--no-trunc', 'happy').decode().strip()
        if args.exact_default_compose:
            first_container_id = container
            tested_image_id, details = capture_built_container(execute, container)
        elif tested_image_id is not None:
            first_container_id = container
            details = inspect_container(execute, container, tested_image_id)
        else:
            details = json.loads(execute(['docker', 'inspect', container]))[0]
        if args.exact_default_compose:
            check_default_runtime(details, project, port)
        if upgrade is not None:
            from docker_default_compose import check_default_runtime
            check_default_runtime(details, project, port)
            assert details['Image'] == upgrade[0][0], 'previous release did not start'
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
        dc('exec', '-T', 'happy', '/bin/sh', '-c', 'test ! -e /var/lib/happy/access-token')
        assert json.loads(request('/api/auth/mode')[1])['kind'] == 'setup'
        owner_login = {'username': 'docker-owner', 'password': secret}
        client = enroll({'username': owner_login['username'], 'displayName': 'Synthetic Docker owner',
                         'password': secret, 'confirm': secret})
        status, raw = request('/api/preview', {'name': 'docker-disabled-fixture', 'listen': '127.0.0.1:21081', 'target': '127.0.0.1:21082', 'enabled': False}, client)
        assert status == 200
        plan = json.loads(raw)
        assert request('/api/execute', {'planId': plan['id'], 'key': 'docker-fixture-once', 'confirm': True}, client)[0] == 200
        dc('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '45')
        if tested_image_id is not None:
            recreated = dc('ps', '-q', '--no-trunc', 'happy').decode().strip()
            inspect_container(execute, recreated, tested_image_id, previous=first_container_id)
        assert request('/api/state', opener=client)[0] == 401, 'restart retained RAM session'
        client = login(owner_login)
        status, raw = request('/api/state', opener=client)
        assert status == 200 and any(value['name'] == 'docker-disabled-fixture' and not value['enabled'] for value in json.loads(raw)['services'])
        print('PASS: real container healthy/nonroot/private volume/loopback/readonly; actual approved disabled config persists across recreate; old session rejected')
        dc('stop', 'happy')
        dc('up', '-d', '--no-build', '--wait', '--wait-timeout', '45')
        if tested_image_id is not None:
            enrolled_container = dc('ps', '-q', '--no-trunc', 'happy').decode().strip()
            inspect_container(execute, enrolled_container, tested_image_id)
        assert json.loads(request('/api/auth/mode')[1])['kind'] == 'local-account'
        client = login(owner_login)
        assert request('/api/state', opener=client)[0] == 200
        denied = fresh_cookie_client()
        request('/api/auth/mode', opener=denied)
        assert request('/api/login', {'token': 'system-removed'}, denied)[0] in (400, 401), 'a token body must never regain authority'
        dc('stop', 'happy')
        if tested_image_id is not None:
            stopped_ref = dc('ps', '-aq', '--no-trunc', 'happy').decode().strip()
            assert stopped_ref == enrolled_container, 'enrolled container changed before start'
            stopped = inspect_container(execute, stopped_ref, tested_image_id)
        else:
            stopped = json.loads(execute(['docker', 'inspect', dc('ps', '-aq', 'happy').decode().strip()]))[0]
        assert stopped['State']['ExitCode'] == 0, 'SIGTERM not graceful'
        from docker_enrolled_recreate import start_same_healthy
        start_same_healthy(execute, stopped['Id'])
        owner_login = {'username': 'docker-owner', 'password': secret}
        client = login(owner_login)
        from docker_enrolled_recreate import check_enrolled_recreate, check_fixture_log_segment
        sentinels = (secret.encode(),)
        check_fixture_log_segment(
            compose + ['logs', '--no-color', 'happy'], environment, sentinels, 32 * 1024 * 1024,
        )
        upgrade_options = {}
        if tested_image_id is not None:
            upgrade_options['same_image'] = (tested_image_id, enrolled_container)
        if upgrade is not None:
            upgrade_options['expected_images'] = tuple(image[0] for image in upgrade)
            if args.operator_upgrade:
                upgrade_options['operator_recreate'] = operator_recreate
            else:
                upgrade_options['select_upgrade'] = select_upgrade
        client = check_enrolled_recreate(
            dc, execute, request, login, project, client, owner_login,
            fresh_cookie_client,
            **upgrade_options,
        )
        if args.exact_default_compose or upgrade is not None:
            if args.exact_default_compose:
                end_ref = dc('ps', '-q', '--no-trunc', 'happy').decode().strip()
                replacement = inspect_container(execute, end_ref, tested_image_id, previous=enrolled_container)
            else:
                end_ref = dc('ps', '-q', 'happy').decode().strip()
                replacement = json.loads(execute(['docker', 'inspect', end_ref]))[0]
            check_default_runtime(replacement, project, port)
            if upgrade is not None:
                assert replacement['Config']['User'] == '10001:10001'
                assert replacement['HostConfig']['ReadonlyRootfs'] and not replacement['HostConfig']['Privileged']
                assert 'ALL' in replacement['HostConfig']['CapDrop']
                assert any('no-new-privileges' in value for value in replacement['HostConfig']['SecurityOpt'])
        check_fixture_log_segment(
            compose + ['logs', '--no-color', '--tail', '200', 'happy'], environment, sentinels, 65536,
        )
        if args.exact_default_compose:
            print('PASS: exact default Compose built and started fresh; one private data volume, loopback-only, first enrolled administrator signed in and the built image identity survived recreate')
        print('PASS: Linux container setup-page first initialization, owner sign-in, token-body refusal and graceful stop/start')
        print('PASS: fixture password absent from retained pre-recreate logs and bounded replacement log tail')
        print('PASS: enrolled owner force-recreate changed the healthy container, kept the named volume and disabled marker, rejected the old cookie, and allowed fresh owner login')
        if args.operator_upgrade:
            assert operator_replacement == [replacement['Id']], 'operator receipt differs from authenticated instance'
            print('PASS: shipped operator entrypoint preview and backup-gated apply verified this replacement and owner sign-in')
        if upgrade is not None:
            print(f'PASS: Compose upgrade {upgrade[0][1]} ({upgrade[0][0]}) -> {upgrade[1][1]} ({upgrade[1][0]}); the enrolled owner and state survived on the same named volume')
        if args.verify_cold_restore:
            from docker_enrolled_recreate import ENROLLED_MARKER
            from docker_upgrade_cold_restore import verify_cold_restore
            from functools import partial
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                restore_port = listener.getsockname()[1]
            assert len(cold_archive) == 1 and port != restore_port
            verify_cold_restore(
                execute, root, Path(temporary), cold_archive[0], upgrade[1][0], project,
                replacement['Id'], restore_port, partial(request, destination_port=restore_port),
                fresh_cookie_client, client, owner_login, ENROLLED_MARKER,
            )
            assert request('/api/state', opener=client)[0] == 200, 'restore disrupted the source instance'
            print('PASS: production cold backup restored to a fresh named volume and distinct Compose project; enrolled owner signed in and read pre-upgrade state')
        if args.network_fixture:
            from business_network_check import check
            check(execute, dc, request, login, args.image, args.network_fixture, project,
                  dc('ps', '-q', 'happy').decode().strip(), secret, args.loopback_ingress, args.backend_dns_only, args.backend_ipv6_only)
    finally:
        if resources_possible:
            down = compose + ['down', '--volumes', '--remove-orphans']
            if args.exact_default_compose:
                down += ['--rmi', 'local']
            cleanup = subprocess.run(down, capture_output=True, env=environment, timeout=40)
            assert cleanup.returncode == 0, 'owned project cleanup failed: ' + project
        if ingress_image_possible:
            inspection = subprocess.run(['docker','image','inspect',project+'-ingress:local'],capture_output=True,timeout=10)
            if inspection.returncode == 0:
                execute(['docker', 'image', 'rm', project + '-ingress:local'])
            else:
                assert b'No such image' in inspection.stderr, 'owned ingress image absence uncertain'
print('PASS: disposable Compose containers/network/volume removed; no real identity or host configuration changed')
if args.tested_image_id_file is not None:
    write_receipt(args.tested_image_id_file, tested_image_id)
