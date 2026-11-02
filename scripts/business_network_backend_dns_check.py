"""Independent fresh-state M02 DNS workflow in the OWNED internal test network."""
import json
import select
import subprocess
import time
import urllib.parse


def check(execute, dc, request, login, secret, trusted, denied, address, target, source, prefix, decoy, ipv6=False, target6=None, prefix6=None, decoy6=None):
    owner = login({'username': 'docker-owner', 'password': secret})
    def state():
        status, raw = request('/api/state', opener=owner)
        assert status == 200
        return json.loads(raw)
    def post(route, payload):
        status, raw = request('/api/' + route, payload, owner)
        assert status == 200, (route, status, json.loads(raw).get('code'))
        return json.loads(raw)
    def counts(ip=target):
        return execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', ip + ':19094'])
    def control(mode=None, ip=''):
        path = '/backend-dns'
        if mode:
            path += '?' + urllib.parse.urlencode({'mode': mode, 'ip': ip})
        return json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'http', target + ':19094', target + ':19094', path]))
    def apply(spec, key):
        before = counts()
        plan = post('preview', spec)
        assert counts() == before, 'DNS preview made a backend TCP connection'
        receipt = post('execute', {'planId': plan['id'], 'key': key, 'confirm': True})
        assert receipt['status'] == 'succeeded', receipt.get('code')
        assert post('execute', {'planId': plan['id'], 'key': key, 'confirm': True})['id'] == receipt['id']
        return next(s for s in state()['services'] if s['name'] == spec['name'])
    root = execute(['docker', 'exec', trusted, '/network-fixture', 'root', target + ':19094']).decode()
    spec = {'kind': 'http', 'name': 'container-backend-dns', 'listen': address + ':18400',
            'target': 'PRIVATE-FIXTURE.INVALID.:19093', 'enabled': False, 'httpHost': 'business.test:18400',
            'backendDNS': {'resolver': target + ':19097', 'addresses': ['client-forged']},
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'], 'targetCIDR': prefix},
            'upstreamScheme': 'https', 'tlsRootPEM': root, 'webSocket': True, 'webSocketMaxSeconds': 30}
    control('cname-tcp')
    if ipv6:
        spec['backendDNS'].update({'resolver': '['+target6+']:19097', 'family': 'dual', 'preferIPv6': True})
        spec['network']['targetIPv6CIDR']=prefix6
    before = counts()
    plan = post('preview', spec)
    assert plan['after']['target'] == 'private-fixture.invalid:19093'
    assert plan['after']['backendDNS']['addresses'] == ([target,target6] if ipv6 else [target])
    assert plan['backendDNS']['selectedAddress'] == (target6 if ipv6 else target)
    assert plan['after']['backendDNS']['cnameChain'] == ['edge.private-fixture.invalid']
    assert control()['tcpQueries'] >= 2
    assert plan['backendDNS']['ttlSeconds'] == 2
    assert counts() == before
    post('cancel', {'planId': plan['id']})
    assert request('/api/execute', {'planId': plan['id'], 'key': 'dns-cancelled', 'confirm': True}, owner)[0] != 200
    spec = apply(spec, 'dns-save-stopped')
    assert state()['schema'] == (11 if ipv6 else 10)
    spec = apply(dict(spec, enabled=True), 'dns-enable-http')
    data = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'http-response', spec['listen'], spec['httpHost'], '/fixture-headers']))
    assert data['status'] == 200
    assert json.loads(data['body'])['host'] == 'private-fixture.invalid:19093', 'original backend Host lost'
    assert state()['httpDiagnostics'][spec['name']]['backendDNS']['code'] == 'backend_dns_checked'
    material = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-material']))
    public = post('certificates/preview', {'name': 'backend-dns-public', 'pem': material['certificatePEM'], 'enabled': True})
    assert post('execute', {'planId': public['id'], 'key': 'dns-public', 'confirm': True})['status'] == 'succeeded'
    def approve_tls():
        staged = post('http/tls/material', {'certificate': 'backend-dns-public', 'version': state()['version'], 'keyPEM': material['keyPEM']})
        plan = post('http/tls/preview', {'listen': spec['listen'], 'version': state()['version'], 'certificate': 'backend-dns-public', 'materialId': staged['id'], 'enabled': True})
        receipt = post('http/tls/execute', {'planId': plan['id'], 'key': 'dns-tls-' + str(state()['version']), 'confirm': True})
        assert receipt['status'] == 'succeeded'
    approve_tls()
    def probe(mode='frontend-https', peer=trusted, success=True):
        r = subprocess.run(['docker', 'exec', '-i', peer, '/network-fixture', mode, spec['listen'], spec['httpHost']], input=material['certificatePEM'].encode(), capture_output=True, timeout=7)
        if success:
            assert r.returncode == 0 and r.stdout == b'fixture', ('owned DNS peer failed', mode, r.stderr[-250:])
        else:
            assert r.returncode != 0, 'blocked DNS/source reached actual business bytes'
    probe(); probe('frontend-wss')
    before = counts()
    probe(peer=denied, success=False)
    assert counts() == before
    if ipv6:
        def family_counts():
            return json.loads(execute(['docker','exec',trusted,'/network-fixture','http',target+':19094',target+':19094','/family-count']))
        def target_enabled(enabled):
            assert execute(['docker','exec',trusted,'/network-fixture','http',target+':19094',target+':19094','/ipv6-target?enabled='+('1' if enabled else '0')]) == b'ok'
        assert family_counts()['ipv6'] > 0 and family_counts()['ipv4'] == 0
        target_enabled(False); probe(success=False)
        assert family_counts()['ipv4'] == 0, 'failed selectedIPv6 silently fell back to IPv4'
        current=next(s for s in state()['services'] if s['name']==spec['name'])
        changed=json.loads(json.dumps(current)); changed['backendDNS']['preferIPv6']=False
        status,raw=request('/api/preview',changed,owner)
        assert status==409 and json.loads(raw)['code']=='network_change_requires_stop'
        spec=apply(dict(current,enabled=False),'ipv6-selection-stop')
        spec['backendDNS']['preferIPv6']=False
        spec=apply(dict(spec,enabled=True),'ipv4-selection-explicit')
        probe(); assert family_counts()['ipv4']>0
        spec=apply(dict(spec,enabled=False),'ipv4-selection-stop')
        target_enabled(True)
        control('ipv6-only'); spec['backendDNS'].update({'family':'ipv6','preferIPv6':False})
        spec['network']['targetCIDR']=prefix6; spec['network'].pop('targetIPv6CIDR',None)
        spec=apply(dict(spec,enabled=True),'ipv6-only-explicit')
        assert spec['backendDNS']['addresses']==[target6]
        probe();probe('frontend-wss')
        spec=apply(dict(spec,enabled=False),'ipv6-only-stop')
        control('cname-tcp'); spec['backendDNS'].update({'family':'dual','preferIPv6':True})
        spec['network'].update({'targetCIDR':prefix,'targetIPv6CIDR':prefix6})
        spec=apply(dict(spec,enabled=True),'dual-selection-restored')
        probe();probe('frontend-wss')
        print('PASS: actual internalIPv6 UDP/TCP DNS, pureAAAA with negativeA, original-name targetTLS/HTTPS/WSS, complete dual pins; selectedIPv6 failure made zeroIPv4 contacts, stop/explicit preference/IPv6-only/dual recovery; Schema11.')
    outstanding = post('preview', next(s for s in state()['services'] if s['name'] == spec['name']))
    held = None
    try:
        held = subprocess.Popen(['docker', 'exec', '-i', trusted, '/network-fixture', 'frontend-wss-stop', spec['listen'], spec['httpHost']], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        held.stdin.write(material['certificatePEM'].encode()); held.stdin.close(); held.stdin = None
        assert select.select([held.stdout], [], [], 6)[0], 'owned DNS held WSS did not become ready'
        assert held.stdout.readline() == b'ready\n'
        control('cname-short-negative')
        time.sleep(1.3)
        assert held.poll() is None, 'same address TTL refresh revoked WSS'
        assert state()['httpDiagnostics'][spec['name']]['backendDNS']['observation']['ttlSeconds'] == 1
        forbidden = counts(decoy)
        control('cname-changed')  # Same IP, different alias alone must revoke.
        out, err = held.communicate(timeout=7)
        assert held.returncode == 0 and out == b'fixture', ('DNS change did not close WSS', err[-250:])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and state()['runtime'][spec['name']] != 'failed':
            time.sleep(.05)
        assert state()['httpDiagnostics'][spec['name']]['backendDNS']['code'] == 'backend_dns_changed'
        probe(success=False)
        assert counts(decoy) == forbidden, 'changed DNS contacted decoy TLS listener'
        control('cname-tcp')
        status, raw = request('/api/execute', {'planId': outstanding['id'], 'key': 'dns-outstanding-before-failure', 'confirm': True}, owner)
        assert status == 400 and json.loads(raw)['code'] == 'backend_dns_requires_stop'
        locked = post('http/tls/preview', {'listen': spec['listen'], 'version': state()['version'], 'enabled': False, 'lock': True})
        assert post('http/tls/execute', {'planId': locked['id'], 'key': 'dns-same-set-tls-lock', 'confirm': True})['status'] == 'succeeded'
        approve_tls()
        probe(success=False)
        assert state()['runtime'][spec['name']] == 'failed'
        assert state()['httpDiagnostics'][spec['name']]['backendDNS']['code'] == 'backend_dns_changed'
        assert counts(decoy) == forbidden
        current = next(s for s in state()['services'] if s['name'] == spec['name'])
        status, raw = request('/api/preview', current, owner)
        assert status == 400 and json.loads(raw)['code'] == 'backend_dns_requires_stop'
        control('timeout'); before = control()['queries']
        spec = apply(dict(current, enabled=False), 'dns-stop-with-resolver-down')
        assert control()['queries'] == before, 'stop depended on resolver'
        control('cname-follow'); spec = apply(dict(spec, enabled=True), 'dns-fresh-approved')
        assert spec['backendDNS']['cnameChain'] == ['edge.private-fixture.invalid']
        probe(); probe('frontend-wss')
        dc('stop', 'happy'); control('ipv6-alternate' if ipv6 else 'alternate', decoy6 if ipv6 else decoy); dc('start', '--wait', '--wait-timeout', '45', 'happy')
        assert request('/api/state', opener=owner)[0] == 401
        owner = login({'username': 'docker-owner', 'password': secret})
        assert state()['schema'] == (11 if ipv6 else 10)
        probe(success=False)  # Frontend key is RAM-only and remains locked.
        approve_tls()  # Unlocking frontend identity must not authorize changed backend DNS.
        probe(success=False)
        assert counts(decoy) == forbidden
        control('cname-tcp')
        current = next(s for s in state()['services'] if s['name'] == spec['name'])
        spec = apply(dict(current, enabled=False), 'dns-restart-stop')
        spec = apply(dict(spec, enabled=True), 'dns-restart-fresh')
        probe(); probe('frontend-wss')
        spec = apply(dict(spec, enabled=False), 'dns-final-stop')
        probe(success=False)
        assert 'PRIVATE KEY' not in json.dumps(state()) + dc('logs', '--no-color', 'happy').decode()
        print(('IPv6Schema11: ' if ipv6 else 'IPv4Schema10: ')+'PASS: actual CNAME inline+followup, same-resolver TCP fallback, alias-only same-IP revocation; internal DNS A/AAAA pins/cancel/family-bound format/no targetTCP preview; original hostname verified upstream TLS/Host and frontend HTTPS/WSS; source isolation, minimum A/AAAA/SOA lifetime renewal preserves WSS, alias-only same-IP change revokes; changed in-CIDR restart makes zero decoy TLS contacts; outstanding plan and same-answer frontend lock/unlock cannot clear fence; stop while DNS down/fresh approval/receipt idempotence; restart TLS lock/fresh frontend approval cannot bypass backend DNS, explicit stop/reapprove restores and final stop; no OS DNS/host port/public/trust/real credentials.')
    finally:
        if held is not None and held.poll() is None:
            held.kill(); held.communicate(timeout=5)
