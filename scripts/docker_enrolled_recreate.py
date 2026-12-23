"""Qualification helper for the harness's generated, disposable Compose project."""
import json
import os
import re
import selectors
import subprocess
import time

from docker_tested_image import inspect_container


def check_fixture_log_segment(command, environment, sentinels, limit, timeout=20):
    """Check combined streams privately; incomplete or excessive input fails."""
    failure = 'owned fixture log check failed'
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with subprocess.Popen(command, env=environment, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL) as child:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(child.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not ready.select(remaining):
                            raise TimeoutError
                        chunk = os.read(child.stdout.fileno(), min(8192, limit - len(output) + 1))
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > limit:
                            raise ValueError
                remaining = deadline - time.monotonic()
                if remaining <= 0 or child.wait(timeout=remaining) != 0:
                    raise ValueError
            finally:
                if child.poll() is None:
                    child.kill()
    except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired):
        raise AssertionError(failure) from None
    if any(value in output for value in sentinels):
        raise AssertionError('owned fixture secret found in logs')


def start_same_healthy(execute, container, timeout=45):
    """Start this existing container, then verify its health without Compose start flags."""
    assert re.fullmatch(r'[a-f0-9]{64}', container), 'expected one exact stopped container'
    deadline = time.monotonic() + timeout
    started = execute(['docker', 'start', container], timeout=min(20, timeout))
    assert started.decode().strip() == container, 'Docker start reported a different container'
    while (remaining := deadline - time.monotonic()) > 0:
        rows = json.loads(execute(['docker', 'inspect', container], timeout=min(5, remaining)))
        assert len(rows) == 1 and rows[0].get('Id') == container, 'started container identity differs'
        state = rows[0]['State']
        health = (state.get('Health') or {}).get('Status')
        assert state.get('Running') is True and health in ('starting', 'healthy'), 'started container is not healthy'
        if health == 'healthy':
            return
        time.sleep(min(0.2, max(0, deadline - time.monotonic())))
    raise AssertionError('timed out verifying the started container')



def inspect_upgrade_images(execute, previous, candidate):
    """Resolve two locally built, versioned Happy images without pulling anything."""
    images = []
    for ref in (previous, candidate):
        assert re.fullmatch(r'happy-[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+', ref), 'not a local Happy fixture tag'
        items = json.loads(execute(['docker', 'image', 'inspect', ref]))
        assert len(items) == 1, 'expected one local fixture image'
        image = items[0]
        iid = image['Id']
        assert re.fullmatch(r'sha256:[a-f0-9]{64}', iid), 'not an immutable image ID'
        revision = (image['Config'].get('Labels') or {}).get('org.opencontainers.image.revision', '')
        assert re.fullmatch(r'[a-f0-9]{40}', revision), 'fixture image needs its full source revision'
        architecture = image['Architecture']
        assert architecture in ('amd64', 'arm64') and image['Os'] == 'linux', 'not a supported Linux image'
        images.append((iid, revision, architecture))
    before, after = images
    assert before[0] != after[0], 'previous and candidate point to the same image'
    assert before[1] != after[1], 'previous and candidate must have different source revisions'
    assert before[2] == after[2], 'previous and candidate architecture differs'
    return before, after


ENROLLED_MARKER = {'name': 'docker-enrolled-fixture', 'listen': '127.0.0.1:21083',
                   'target': '127.0.0.1:21084', 'enabled': False}


def check_enrolled_recreate(dc, execute, request, login, project, owner_client,
                            owner_login, fresh_client, *,
                            expected_images=None, select_upgrade=None, operator_recreate=None, same_image=None):
    assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', project), 'not an owned fixture project'

    assert select_upgrade is None or operator_recreate is None, 'ambiguous upgrade path'
    assert (expected_images is None) == (select_upgrade is None and operator_recreate is None), 'incomplete image upgrade witness'
    assert same_image is None or expected_images is None, 'same image and upgrade modes are exclusive'
    if expected_images is not None:
        before, after = expected_images
        assert all(re.fullmatch(r'sha256:[a-f0-9]{64}', iid) for iid in (before, after))
        assert before != after, 'upgrade needs distinct image IDs'

    def endpoint(expected_image=None):
        if same_image is not None:
            ref = dc('ps', '-q', '--no-trunc', 'happy').decode().strip()
            item = inspect_container(execute, ref, same_image[0])
        else:
            ref = dc('ps', '-q', 'happy').decode().strip()
            assert re.fullmatch(r'[a-f0-9]{12,64}', ref), 'expected one owned container'
            items = json.loads(execute(['docker', 'inspect', ref]))
            assert len(items) == 1, 'unexpected container inspect count'
            item = items[0]
        cid = item['Id']
        labels = item['Config']['Labels']
        assert re.fullmatch(r'[a-f0-9]{64}', cid) and cid.startswith(ref), 'container identity differs'
        assert (labels.get('com.docker.compose.project') == project
                and labels.get('com.docker.compose.service') == 'happy'), 'not the project service'
        if expected_image is not None:
            assert item['Image'] == expected_image, 'running image differs from the selected local image'
        assert item['State']['Health']['Status'] == 'healthy', 'owned fixture not healthy'
        mounts = [m for m in item['Mounts'] if m['Destination'] == '/var/lib/happy']
        assert len(mounts) == 1, 'expected exactly one private data mount'
        mount = mounts[0]
        assert (mount['Type'] == 'volume' and mount['RW'] is True
                and mount['Name'] == project + '_happy_data'), 'not the named data volume'
        assert mount['Source'] and mount['Driver'], 'missing named volume identity'
        return cid, (mount['Name'], mount['Source'], mount['Driver'])

    original, volume = endpoint(expected_images[0] if expected_images else None)
    if same_image is not None:
        assert original == same_image[1], 'enrolled container changed before owner recreate'
    marker = ENROLLED_MARKER

    def assert_marker(client):
        status, raw = request('/api/state', opener=client)
        assert status == 200, 'owner state unavailable'
        rows = [row for row in json.loads(raw)['services'] if row.get('name') == marker['name']]
        assert (len(rows) == 1 and rows[0].get('enabled') is False
                and all(rows[0].get(key) == marker[key] for key in ('listen', 'target'))), 'owned disabled marker differs'

    status, raw = request('/api/preview', marker, owner_client)
    assert status == 200, 'enrolled owner could not preview the fixture'
    plan = json.loads(raw)
    status, raw = request('/api/execute', {
        'planId': plan['id'], 'key': 'docker-enrolled-fixture-once', 'confirm': True,
    }, owner_client)
    assert status == 200 and json.loads(raw)['status'] == 'succeeded', 'enrolled marker not committed'
    assert_marker(owner_client)
    if operator_recreate is not None:
        operator_recreate(original)
    else:
        if select_upgrade is not None:
            select_upgrade()
        dc('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '45', 'happy')
    current, current_volume = endpoint(expected_images[1] if expected_images else None)
    assert current != original, 'expected a new container, not another start'
    assert current_volume == volume, 'named data volume changed'
    assert request('/api/state', opener=owner_client)[0] == 401, 'recreation retained old owner cookie'
    status, raw = request('/api/auth/mode')
    assert status == 200 and json.loads(raw)['kind'] == 'local-account', 'enrolled auth mode not preserved'
    fresh = login(owner_login)
    assert_marker(fresh)
    denied = fresh_client()
    assert request('/api/auth/mode', opener=denied)[0] == 200
    assert request('/api/login', {'token': 'system-removed'}, denied)[0] in (400, 401), 'a token body must never regain authority'
    if same_image is not None:
        assert endpoint() == (current, current_volume), 'final owner witness container changed'
    return fresh
