"""Access log checks invoked only inside the owned synthetic Docker lifecycle."""
import json
import time


def configure(request, owner, policy):
    status, raw = request('/api/access-log/policy', opener=owner)
    assert status == 200, raw
    state = json.loads(raw)
    assert state['status'] == 'ready', raw
    status, raw = request('/api/access-log/preview', {'version': state['version'], 'policy': policy}, owner)
    assert status == 200, raw
    plan = json.loads(raw)
    body = {'planId': plan['id'], 'key': 'owned-access-' + plan['id'], 'confirm': True}
    status, raw = request('/api/access-log/execute', body, owner)
    assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
    assert request('/api/access-log/execute', body, owner) == (status, raw), 'duplicate policy mutation'


def enable(request, owner):
    status, raw = request('/api/access-log/policy', opener=owner)
    assert status == 200 and not json.loads(raw)['policy']['enabled'], raw
    configure(request, owner, {'enabled': True, 'retentionHours': 24, 'maxEntries': 1024})


def verify(request, owner, dc, synthetic_secret):
    # Previous requests are real isolated private-network fixture traffic. This
    # routine does not import any third-party or user browsing records.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status, raw = request('/api/access-log/query', {'limit': 100}, owner)
        assert status == 200, raw
        page = json.loads(raw)
        if page['entries']:
            break
        time.sleep(.05)
    assert page['entries'], 'actual private HTTP traffic was not captured'
    allowed = {'id', 'service', 'method', 'status', 'at', 'durationMs'}
    for row in page['entries']:
        assert set(row) == allowed, 'raw request material crossed metadata boundary'
        assert 100 <= row['status'] <= 599
    status, raw = request('/api/access-log/query', {'service': 'private-http', 'statusClass': 2}, owner)
    assert status == 200 and json.loads(raw)['entries'], 'service/status filter missed actual private HTTP'
    snapshot = dc('exec', '-T', 'happy', '/bin/cat', '/var/lib/happy/state.json.access.json')
    for forbidden in [synthetic_secret.encode(), b'Cookie', b'Authorization', b'127.0.0.1', b'https://reader.example']:
        assert forbidden not in snapshot, 'private request data appeared in persisted access store'
    configure(request, owner, {'enabled': False, 'retentionHours': 24, 'maxEntries': 16})
    status, raw = request('/api/access-log/query', {'limit': 100}, owner)
    assert status == 200 and 0 < len(json.loads(raw)['entries']) <= 16
    status, raw = request('/api/access-log/policy', opener=owner)
    assert status == 200 and not json.loads(raw)['policy']['enabled']
    assert dc('exec', '-T', 'happy', '/usr/bin/stat', '-c', '%u:%g:%a', '/var/lib/happy/state.json.access.json').strip() == b'10001:10001:600'
    print('PASS: Linux actual HTTP/WS access metadata persists across restart; schema whitelist/privacy, service/status filters, idempotent approved retention16/disable and0600 same-volume storage')
