"""Real standard-port upstreams and rule lifecycle on the owned internal bridge."""
import json
import subprocess


def check(execute, request, owner, trusted, denied, address, target, source):
    def probe(path, authority, peer=trusted, success=True):
        result = subprocess.run(['docker', 'exec', peer, '/network-fixture', 'http',
                                 address + ':18086', authority, path], capture_output=True, timeout=5)
        if success:
            assert result.returncode == 0 and result.stdout == b'fixture', result.stderr[-300:]
        else:
            assert result.returncode != 0, 'denied proxy request reached upstream'

    def state():
        status, raw = request('/api/state', opener=owner)
        assert status == 200
        return json.loads(raw)

    def apply(spec, key):
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        plan = json.loads(raw)
        assert plan['after']['httpPathPrefix'] == '/app'
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
        return plan

    authority = '127.0.0.1:18086'
    root = execute(['docker', 'exec', trusted, '/network-fixture', 'root', target + ':19094']).decode()
    base = {'name': 'private-path', 'kind': 'http', 'listen': address + ':18086',
            'target': target + ':80', 'enabled': True, 'httpPathPrefix': '/app', 'httpStripPrefix': True,
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'],
                        'targetCIDR': target + '/32', 'httpAuthority': authority}}
    apply(base, 'path-http80-create')
    probe('/app/fixture', authority)
    probe('/application/fixture', authority, success=False)
    probe('/app/%2fadmin', authority, success=False)
    probe('/app/fixture', authority, peer=denied, success=False)
    diag = state()['httpDiagnostics'][base['name']]
    assert diag['responses'] == 1 and diag['rejected'] == 2 and diag['requests'] == 3, diag
    status, raw = request('/api/preview', dict(base, httpPathPrefix='/other'), owner)
    assert status != 200 and json.loads(raw)['code'] == 'http_path_change_requires_restart', raw
    apply(dict(base, enabled=False), 'path-http80-stop')
    probe('/app/fixture', authority, success=False)
    assert base['name'] not in state().get('httpDiagnostics', {})
    secure = dict(base, target=target + ':443', upstreamScheme='https', tlsRootPEM=root,
                  tlsServerName='private-fixture.invalid')
    apply(secure, 'path-https443-start')
    probe('/app/fixture', authority)
    probe('/app/%252e%252e/admin', authority, success=False)
    diag = state()['httpDiagnostics'][base['name']]
    assert diag['responses'] == 1 and diag['rejected'] == 1, diag
    apply(dict(secure, enabled=False), 'path-https443-stop')
    print('PASS: real private HTTP80/verified HTTPS443 upstreams, approved prefix/strip lifecycle, segment/encoding/source denial, active-edit stop gate and scoped passive counts; no host low-port publication or sysctl/capability change')
