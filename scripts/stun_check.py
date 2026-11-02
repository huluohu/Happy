"""Real loopback UDP Binding within the owned Happy container namespace only."""
import json
import time


def check(request, owner, peer):
    _, server = peer()
    spec = {'kind': 'stun', 'name': 'container-stun', 'enabled': False,
            'stun': {'server': server, 'timeoutMs': 1500, 'attempts': 2}}

    def configure():
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        plan = json.loads(raw)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': 'stun-config-'+plan['id'], 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw

    configure()
    assert request('/api/stun/probe-preview', {'name': spec['name']}, owner)[0] != 200
    spec['enabled'] = True
    configure()
    status, raw = request('/api/stun/probe-preview', {'name': spec['name']}, owner)
    assert status == 200, raw
    plan = json.loads(raw)
    payload = {'planId': plan['id'], 'key': 'stun-probe-'+plan['id'], 'confirm': True}
    status, raw = request('/api/stun/probe-execute', payload, owner)
    assert status == 200 and json.loads(raw)['status'] == 'running', raw
    job = json.loads(raw)
    for _ in range(30):
        status, raw = request('/api/stun/probe-result', {'jobId': job['id']}, owner)
        assert status == 200, raw
        result = json.loads(raw)
        if result['status'] != 'running':
            break
        time.sleep(.1)
    assert result['status'] == 'succeeded' and result['stun']['scope'] == 'loopback-only', result
    assert result['stun']['server'] == server and result['stun']['mapped'].startswith('127.0.0.1:')
    assert result['stun']['fingerprint'] == 'valid' and result['stun']['attempts'] == 1
    assert not result.get('key') and not result.get('transactionId')
    replay = json.loads(request('/api/stun/probe-execute', payload, owner)[1])
    assert replay['id'] == job['id']
    assert request('/api/stun/probe-execute', {**payload, 'key': 'fresh-key-consumed'}, owner)[0] != 200
    # Keep enabled across the later lifecycle restart: startup must remain passive.
    print('PASS: actual Linux container namespace loopback STUN/defaultoff/configured/real UDP transaction/fingerprint/receipt idempotency/no approval replay; no external NAT qualification')
