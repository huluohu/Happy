"""Actual typed scheduling only in the owned disposable Docker lifecycle."""
import datetime
import json
import time


def configure(request, owner, spec):
    status, raw = request('/api/schedules', opener=owner)
    assert status == 200 and json.loads(raw)['status'] == 'ready', raw
    state = json.loads(raw)
    status, raw = request('/api/schedules/preview', {'version': state['version'], 'spec': spec}, owner)
    assert status == 200, raw
    plan = json.loads(raw)
    payload = {'planId': plan['id'], 'key': 'owned-scheduler-' + plan['id'], 'confirm': True}
    status, raw = request('/api/schedules/execute', payload, owner)
    assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
    assert request('/api/schedules/execute', payload, owner) == (status, raw), 'duplicate schedule write'


def enable(request, owner):
    status, raw = request('/api/schedules', opener=owner)
    assert status == 200 and json.loads(raw)['items'] == [], raw
    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat().replace('+00:00', 'Z')
    spec = {'name': 'container-observer', 'type': 'service_status', 'service': 'private-http',
            'enabled': False, 'timing': {'mode': 'interval', 'zone': 'UTC', 'everySeconds': 10}, 'until': until}
    configure(request, owner, spec)
    status, raw = request('/api/schedules', opener=owner)
    state = json.loads(raw)
    assert not state['items'][0]['spec']['enabled'] and state['runs'] == [], 'disabled default ran'
    spec['enabled'] = True
    configure(request, owner, spec)


def verify(request, owner, dc, login, secret):
    deadline = time.monotonic() + 18
    state = None
    while time.monotonic() < deadline:
        status, raw = request('/api/schedules', opener=owner)
        assert status == 200, raw
        state = json.loads(raw)
        if any(row['name'] == 'container-observer' and row['status'] == 'succeeded' for row in state['runs']):
            break
        time.sleep(.2)
    records = [r for r in state['runs'] if r['status'] == 'succeeded']
    assert records and records[-1]['result']['runtime'] == 'listening', 'no actual passive scheduled status read'
    assert all(set(r['result']) == {'runtime', 'configVersion', 'observedAt'} for r in records)
    assert secret not in json.dumps(state) and 'AuthVersion' not in json.dumps(state), 'private grant leaked'
    spec = state['items'][0]['spec']
    spec['enabled'] = False
    configure(request, owner, spec)
    state = json.loads(request('/api/schedules', opener=owner)[1])
    count = len(state['runs'])
    assert dc('exec', '-T', 'happy', '/usr/bin/stat', '-c', '%u:%g:%a', '/var/lib/happy/state.json.schedules.json').strip() == b'10001:10001:600'
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/schedules', opener=owner)[0] == 401
    fresh = login({'username': 'docker-owner', 'password': secret})
    status, raw = request('/api/schedules', opener=fresh)
    restored = json.loads(raw)
    assert status == 200 and restored['status'] == 'ready'
    assert restored['items'][0]['condition'] == 'disabled' and not restored['items'][0]['spec']['enabled']
    assert len(restored['runs']) == count and not any(r['status'] == 'running' for r in restored['runs'])
    print('PASS: Linux actual10s service_status scheduler/defaultoff/approved-idempotent enable/passive result/private projection/disable/0600 same-volume/restart-no-replay/old-session rejection')
