"""Owned private bridge: server never dials; explicit client follows fixed URL."""
import json
import subprocess


def check(execute, request, owner, trusted, denied, address, target, source):
    spec = {'name': 'private-redirect', 'kind': 'http', 'enabled': True,
            'listen': address + ':18087', 'target': target + ':19091',
            'httpAction': 'redirect', 'httpRedirectURL': 'http://' + target + ':19091/fixture-path/{PATH}?fixed=public',
            'httpRedirectStatus': 302, 'httpRedirectQuery': 'drop',
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'], 'targetCIDR': target + '/32'}}

    def counts():
        return tuple(map(int, execute(['docker', 'exec', trusted, '/network-fixture', 'count', target + ':19094']).decode().split(',')))

    def preview(value):
        before = counts()
        status, raw = request('/api/preview', value, owner)
        assert status == 200, raw
        assert counts() == before, 'redirect preview contacted destination'
        return json.loads(raw)

    def apply(value, key):
        before = counts()
        plan = preview(value)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
        assert counts() == before, 'private redirect Execute performed forbidden TCP preflight'

    plan = preview(spec)
    assert request('/api/cancel', {'planId': plan['id']}, owner)[0] == 200
    before = counts()
    assert request('/api/execute', {'planId': plan['id'], 'key': 'cancel-redirect', 'confirm': True}, owner)[0] != 200
    assert counts() == before
    apply(spec, 'private-redirect-start')
    before = counts()
    result = subprocess.run(['docker', 'exec', trusted, '/network-fixture', 'http', spec['listen'], spec['listen'], '/fixture/%E4%B8%AD/?private=synthetic'], capture_output=True, timeout=5)
    assert result.returncode == 0 and result.stdout == b'/fixture-path/fixture/%E4%B8%AD/?fixed=public', result.stderr[-300:]
    assert counts() == (before[0], before[1] + 1, before[2]), 'explicit client follow should make exactly one target connection'
    before = counts()
    refused = subprocess.run(['docker', 'exec', denied, '/network-fixture', 'http', spec['listen'], spec['listen'], '/fixture/%E4%B8%AD/?private=synthetic'], capture_output=True, timeout=5)
    assert refused.returncode != 0 and counts() == before, 'source-denied client followed redirect'
    for bad_path in ['/fixture/a%2fb','/%252fadmin','/fixture/%2e%2e/admin']:
        malformed = subprocess.run(['docker','exec',trusted,'/network-fixture','http',spec['listen'],spec['listen'],bad_path],capture_output=True,timeout=5)
        assert malformed.returncode != 0 and b'400' in malformed.stderr and counts() == before, 'bad encoded path reached target or failed for unrelated reason'
    changed = dict(spec, httpRedirectStatus=307)
    assert request('/api/preview', changed, owner)[0] != 200, 'live redirect policy changed'
    apply(dict(spec, enabled=False), 'private-redirect-stop')
    refused = subprocess.run(['docker', 'exec', trusted, '/network-fixture', 'http', spec['listen'], spec['listen'], '/fixture/%E4%B8%AD/?private=synthetic'], capture_output=True, timeout=5)
    assert refused.returncode != 0 and counts() == before
    apply(spec, 'private-redirect-reenable')
    print('PASS: private redirect cancel/approve/no TCP preflight, one explicit path-variable Unicode client follow connection, source denial, stop/re-enable; server response is not reachability proof')
    return spec
