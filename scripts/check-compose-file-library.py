"""Disposable witness: the default Compose file, a dedicated file directory and the setup page.

    python3 -IB scripts/check-compose-file-library.py --image happy:<tag> --engine-storage

A fresh project starts in setup mode with an untouched file directory; the
first administrator created on the page makes that directory their folder
library without a restart, and the library survives a stop and start. The
project, its volume and the directory are removed afterwards. Synthetic
identity only; it never touches another project or a real account.

--engine-storage creates the file directory on the Docker engine's own data
disk, for a VM-backed engine whose shared desktop directories cannot carry the
service account's ownership. Otherwise pass --storage-dir with an existing,
empty, dedicated directory on the Docker host.
"""
import argparse
import hashlib
import http.cookiejar
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

if not __debug__:
    sys.exit('run without -O: this witness relies on assertions')
parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--image', required=True, help='locally built image of the candidate')
parser.add_argument('--storage-dir', help='existing empty dedicated file directory on the Docker host')
parser.add_argument('--engine-storage', action='store_true',
                    help='create the file directory under the engine\'s /var/lib/docker/volumes instead')
args = parser.parse_args()
if (args.storage_dir is not None) == args.engine_storage:
    parser.error('choose exactly one of --storage-dir and --engine-storage')
root = Path(__file__).resolve().parent.parent
project = 'happy-library-' + secrets.token_hex(6)
engine_parent = '/var/lib/docker/volumes'
library = 'private-files-v1'
storage = (engine_parent + '/' + project + '-files') if args.engine_storage else args.storage_dir
password = 'synthetic folder library owner phrase'
with socket.socket() as reserved:
    reserved.bind(('127.0.0.1', 0))
    port = reserved.getsockname()[1]
environment = {k: v for k, v in os.environ.items() if k != 'DOCKER_CONTEXT'}
environment.update(HAPPY_IMAGE=args.image, HAPPY_PULL_POLICY='never', HAPPY_STORAGE_DIR=storage, HAPPY_PORT=str(port))
compose = ['docker', 'compose', '--project-directory', str(root), '-p', project, '-f', str(root / 'compose.yaml')]
trust = ssl.create_default_context()


def run(argv, data=None, env=None, timeout=180):
    result = subprocess.run(argv, input=data, capture_output=True, env=env or environment, timeout=timeout)
    if result.returncode:
        # The synthetic password is the only secret here; keep it out of the transcript.
        raise AssertionError('command failed: ' + result.stderr.decode(errors='replace').replace(password, '[redacted]')[-1500:])
    return result.stdout


def dc(*arguments, data=None, timeout=180):
    return run(compose + list(arguments), data, timeout=timeout)


def beside_directory(script):
    """A root shell in the image beside the engine's data disk: the directory only, never the service."""
    return run(['docker', 'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only', '--user', '0:0',
                '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER',
                '--mount', 'type=bind,src=' + engine_parent + ',dst=/parent',
                '--entrypoint', '/bin/sh', args.image, '-c', script]).decode()


def directory_names():
    if args.engine_storage:
        return beside_directory('ls -A /parent/' + project + '-files').split()
    return sorted(os.listdir(args.storage_dir))


def inside(script):
    return dc('exec', '-T', 'happy', '/bin/sh', '-c', script)


def browser():
    # The instance's own CA, published by the one-time initialization, is what a browser is asked to trust.
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=trust),
                                         urllib.request.HTTPCookieProcessor(jar))
    opener.stamp = ''
    return opener


def stamp(session):
    # The file routes echo a stamp derived from the session, which the page reads with the account.
    if not session.stamp:
        status, raw = request('/api/account/me', session=session)
        assert status == 200, 'the account of the new session did not answer: %s' % status
        session.stamp = json.loads(raw)['session']['stamp']
    return session.stamp


def request(path, payload=None, session=None):
    headers = {'Origin': f'https://localhost:{port}'}
    if path.startswith('/api/files/') and session is not None:
        headers['X-Happy-Session'] = stamp(session)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(f'https://localhost:{port}' + path, data=body, headers=headers)
    try:
        with (session or browser()).open(req, timeout=15) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def library_root(session):
    status, raw = request('/api/files/folders?parent=root', session=session)
    return status, json.loads(raw)


created = False
try:
    if args.engine_storage:
        beside_directory('mkdir /parent/' + project + '-files')
        created = True
    assert directory_names() == [], 'the file directory is not empty at start'

    dc('up', '-d', '--wait', '--wait-timeout', '120', timeout=600)
    assert dc('ps', '-q', '--no-trunc', 'happy').decode().strip(), 'the service did not start'

    trust.load_verify_locations(cadata=inside('cat /var/lib/happy/management-ca.pem').decode())

    # Before setup there is no administrator, and nothing has touched the directory.
    status, raw = request('/api/auth/mode')
    assert status == 200 and json.loads(raw)['kind'] == 'setup', 'a fresh instance is not in setup mode: %s %s' % (status, raw[:200])
    assert request('/api/files/folders?parent=root')[0] == 401, 'files answered without a session'
    assert 'file-folders-enrolled-v1.json' not in inside('ls -A /var/lib/happy').split(), 'a library was registered before its owner'
    assert directory_names() == [], 'the directory was touched before setup'

    # What the page does: read the mode, then submit the form.
    page = browser()
    assert request('/api/auth/mode', session=page)[0] == 200
    status, raw = request('/api/setup', {'username': 'library-owner', 'displayName': 'Synthetic library owner',
                                         'password': password, 'confirm': password}, session=page)
    assert status == 200, 'setup failed: %s %s' % (status, raw[:200])
    registered = inside('cat /var/lib/happy/file-folders-enrolled-v1.json')
    binding = json.loads(registered)
    assert binding['mediaRoot'] == '/var/lib/happy-storage' and binding['owner'] and binding['epoch'], binding
    assert 'private-folders-v1' not in inside('ls -A /var/lib/happy').split(), 'the library was created on the application volume'
    assert library in directory_names(), 'the library is missing from the file directory'

    # The running instance serves the new library at once: read, then write.
    status, view = library_root(page)
    assert status == 200 and view['current']['id'] == 'root' and view['children'] == [], view
    created = request('/api/files/folders/create', {'parent': 'root', 'name': 'Witness',
                                                     'parentRevision': view['current']['revision'],
                                                     'version': view['version'], 'generation': view['generation']}, page)
    assert created[0] in (200, 201), 'folder creation failed: %s %s' % (created[0], created[1][:200])

    # A stop and start keep the registration and the content.
    digest = hashlib.sha256(registered).hexdigest()
    dc('stop', 'happy')
    dc('up', '-d', '--wait', '--wait-timeout', '120', timeout=600)
    assert hashlib.sha256(inside('cat /var/lib/happy/file-folders-enrolled-v1.json')).hexdigest() == digest, 'the registration changed'
    status, raw = request('/api/auth/mode')
    assert status == 200 and json.loads(raw)['kind'] == 'local-account', raw
    signed = browser()
    assert request('/api/auth/mode', session=signed)[0] == 200
    assert request('/api/login', {'username': 'library-owner', 'password': password}, session=signed)[0] == 200, 'sign-in failed after the restart'
    status, view = library_root(signed)
    assert status == 200 and [child['name'] for child in view['children']] == ['Witness'], view
    print('PASS: default Compose file with a dedicated file directory; setup mode left the directory untouched')
    print('PASS: the first administrator created on the page made the directory their folder library without a restart')
    print('PASS: the library answered a listing and a creation at once and kept both across a stop and start')
finally:
    leftover = subprocess.run(compose + ['down', '--volumes', '--remove-orphans'], capture_output=True,
                              env=environment, timeout=120)
    assert leftover.returncode == 0, 'project cleanup failed: ' + leftover.stderr.decode(errors='replace')[-600:]
    if args.engine_storage and created:
        beside_directory('rm -rf /parent/' + project + '-files')
print('PASS: disposable project, volume and file directory removed')
