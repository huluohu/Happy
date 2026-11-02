"""Actual frontend TLS lifecycle inside the existing owned internal network only."""
import json
import subprocess


def check(execute, dc, request, login, secret, trusted, denied, address, target, source):
    owner = login({'username': 'docker-owner', 'password': secret})
    # These explicitly synthetic keys exist only in private child/API pipes, never argv/logs/disk.
    material = [json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-material'])) for _ in range(2)]
    def state():
        status, raw = request('/api/state', opener=owner)
        assert status == 200
        return json.loads(raw)
    def post(route, payload):
        status, raw = request('/api/' + route, payload, owner)
        assert status == 200, 'synthetic frontend TLS request rejected at ' + route
        return json.loads(raw)
    def apply(spec, key):
        plan = post('preview', spec)
        receipt = post('execute', {'planId': plan['id'], 'key': key, 'confirm': True})
        assert receipt['status'] == 'succeeded'
    for i, m in enumerate(material):
        p = post('certificates/preview', {'name': 'container-frontend-cert-' + str(i), 'pem': m['certificatePEM'], 'enabled': True})
        assert post('execute', {'planId': p['id'], 'key': 'frontend-public-' + str(i), 'confirm': True})['status'] == 'succeeded'
    root = execute(['docker', 'exec', trusted, '/network-fixture', 'root', target + ':19094']).decode()
    spec = {'name': 'container-frontend', 'kind': 'http', 'listen': address + ':18109', 'target': target + ':19093',
            'enabled': False, 'httpHost': 'business.test:18109', 'webSocket': True, 'webSocketMaxSeconds': 15,
            'httpForwardHeaders': 'socket-v1', 'upstreamScheme': 'https', 'tlsRootPEM': root,
            'tlsServerName': 'private-fixture.invalid',
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'], 'targetCIDR': target + '/32'}}
    apply(spec, 'frontend-stopped-rule')
    def draft(i, enabled=True):
        return {'listen': spec['listen'], 'certificate': 'container-frontend-cert-' + str(i), 'enabled': enabled, 'lock': False, 'version': state()['version']}
    def stage(i):
        d = draft(i)
        m = post('http/tls/material', {'certificate': d['certificate'], 'version': d['version'], 'keyPEM': material[i]['keyPEM']})
        d['materialId'] = m['id']
        return d
    def approve(d, key):
        p = post('http/tls/preview', d)
        receipt = post('http/tls/execute', {'planId': p['id'], 'key': key, 'confirm': True})
        assert receipt['status'] == 'succeeded'
        assert post('http/tls/execute', {'planId': p['id'], 'key': key, 'confirm': True})['id'] == receipt['id']
        return receipt
    d = stage(0)
    cancelled = post('http/tls/preview', d)
    post('http/tls/cancel', {'planId': cancelled['id']})
    assert request('/api/http/tls/execute', {'planId': cancelled['id'], 'key': 'frontend-cancelled', 'confirm': True}, owner)[0] != 200
    approve(d, 'frontend-initial-approval')
    spec = next(s for s in state()['services'] if s['name'] == spec['name'])
    assert spec['frontendProtocol'] == 'https'
    spec['enabled'] = True
    apply(spec, 'frontend-enable-rule')
    def probe(i, mode='frontend-https', peer=trusted, success=True):
        result = subprocess.run(['docker', 'exec', '-i', peer, '/network-fixture', mode, spec['listen'], spec['httpHost']], input=material[i]['certificatePEM'].encode(), capture_output=True, timeout=18 if mode == 'frontend-wss-expiry' else 10)
        if success:
            assert result.returncode == 0 and result.stdout == b'fixture', ('owned frontend probe failed', result.stderr[-200:])
        else:
            assert result.returncode != 0, 'unapproved source/material reached frontend business response'
    probe(0)
    probe(0, 'frontend-wss')
    probe(0, peer=denied, success=False)
    mismatch = {'certificate': 'container-frontend-cert-1', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']}
    assert request('/api/http/tls/material', mismatch, owner)[0] != 200
    probe(0)
    receipt = approve(stage(1), 'frontend-rotation')
    assert post('http/tls/receipt', {'jobId': receipt['id']})['id'] == receipt['id']
    probe(1)
    probe(1, 'frontend-wss')
    probe(0, success=False)
    approve(draft(1, False), 'frontend-stop')
    probe(1, success=False)
    approve(draft(1), 'frontend-resume')
    probe(1)
    old_owner = owner
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=old_owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    status, raw = request('/api/http/tls', opener=owner)
    assert status == 200
    view = next(i for i in json.loads(raw)['items'] if i['listen'] == spec['listen'])
    assert view['status'] == 'locked' and not view['materialAvailable']
    probe(1, success=False)
    approve(stage(1), 'frontend-after-restart-fresh')
    probe(1)
    probe(1, 'frontend-wss')
    safe = json.dumps(state())
    logs = dc('logs', '--no-color', 'happy').decode()
    container = dc('ps', '-q', 'happy').decode().strip()
    persisted = execute(['docker', 'exec', container, 'cat', '/var/lib/happy/state.json']).decode()
    assert 'PRIVATE KEY' not in safe + logs + persisted and all(m['keyPEM'] not in safe + logs + persisted for m in material)
    approve(draft(1, False), 'frontend-final-stop')
    print('PASS: actual internal HTTPS/WSS through protected short-term material and approved shared listener; cancel, strict pair, source denial, rotate/new trust, idempotence/receipt, stop/resume, restart locked and fresh import; no persisted keys or public/trust changes')

    # Same real product listener, now an explicitly approved two-domain certificate set.
    second = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-material', 'second.test']))
    p = post('certificates/preview', {'name': 'container-sni-second', 'pem': second['certificatePEM'], 'enabled': True})
    assert post('execute', {'planId': p['id'], 'key': 'sni-public-second', 'confirm': True})['status'] == 'succeeded'
    sibling = dict(spec, name='container-sni-rule', httpHost='second.test:18109', enabled=False)
    apply(sibling, 'sni-stopped-sibling')
    def sniset(first_index, staged_second=None, staged_first=None, enabled=True, lock=False):
        return {'listen': spec['listen'], 'enabled': enabled, 'lock': lock, 'version': state()['version'],
                **({'certificates': [
                    {'certificate': 'container-frontend-cert-' + str(first_index), 'hosts': ['business.test'], **({'materialId': staged_first['id']} if staged_first else {})},
                    {'certificate': 'container-sni-second', 'hosts': ['second.test'], **({'materialId': staged_second['id']} if staged_second else {})}]} if enabled else {})}
    def second_stage():
        return post('http/tls/material', {'certificate': 'container-sni-second', 'version': state()['version'], 'keyPEM': second['keyPEM']})
    def sniprobe(public, host='business.test', mode='frontend-https', success=True, peer=trusted):
        result = subprocess.run(['docker', 'exec', '-i', peer, '/network-fixture', mode, spec['listen'], host + ':18109'], input=public.encode(), capture_output=True, timeout=18 if mode == 'frontend-wss-expiry' else 10)
        if success:
            expected = b'rejected' if mode in ['frontend-fronting', 'frontend-unknown-sni', 'frontend-empty-sni', 'frontend-http-denied', 'frontend-malformed', 'frontend-upgrade-deny', 'frontend-upgrade-stopped', 'frontend-upgrade-ws-denied', 'frontend-upgrade-host-denied', 'frontend-upgrade-credentials'] else b'fixture'
            assert result.returncode == 0 and result.stdout == expected, ('owned SNI probe failed', result.stderr[:350], result.stderr[-250:])
        else:
            assert result.returncode != 0, 'unapproved identity/source reached SNI business response'
    d = sniset(1, staged_second=second_stage())
    previewed = post('http/tls/preview', d)
    assert len(previewed['tls']['certificates']) == 2 and len(previewed['tls']['services']) == 2
    post('http/tls/cancel', {'planId': previewed['id']})
    approve(d, 'sni-initial-set')
    sibling = next(s for s in state()['services'] if s['name'] == sibling['name'])
    sibling['enabled'] = True
    apply(sibling, 'sni-enable-second')
    for public, host in [(material[1]['certificatePEM'], 'business.test'), (second['certificatePEM'], 'second.test')]:
        sniprobe(public, host)
        sniprobe(public, host, 'frontend-wss')
    before = execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094'])
    for mode in ['frontend-fronting', 'frontend-unknown-sni', 'frontend-empty-sni']:
        sniprobe(material[1]['certificatePEM'], mode=mode)
    sniprobe(second['certificatePEM'], 'second.test', peer=denied, success=False)
    assert execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']) == before, 'denied SNI contacted upstream'
    replacement = post('http/tls/material', {'certificate': 'container-frontend-cert-0', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']})
    approve(sniset(0, staged_first=replacement), 'sni-atomic-replacement')
    sniprobe(material[0]['certificatePEM'])
    sniprobe(second['certificatePEM'], 'second.test')
    sniprobe(material[1]['certificatePEM'], success=False)
    approve(sniset(0, enabled=False, lock=True), 'sni-stop-lock-all')
    locked = json.loads(request('/api/http/tls', opener=owner)[1])['items']
    assert next(i for i in locked if i['listen'] == spec['listen'])['materialAvailable'] is False
    sniprobe(material[0]['certificatePEM'], success=False)
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    assert state()['schema'] == 5
    sniprobe(material[0]['certificatePEM'], success=False)
    first_stage = post('http/tls/material', {'certificate': 'container-frontend-cert-0', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']})
    second_material = second_stage()
    approve(sniset(0, staged_first=first_stage, staged_second=second_material), 'sni-fresh-group-after-restart')
    sniprobe(material[0]['certificatePEM'])
    sniprobe(second['certificatePEM'], 'second.test', 'frontend-wss')
    container = dc('ps', '-q', 'happy').decode().strip()
    persisted = execute(['docker', 'exec', container, 'cat', '/var/lib/happy/state.json']).decode()
    assert 'PRIVATE KEY' not in persisted and second['keyPEM'] not in persisted
    approve(sniset(0, enabled=False, lock=True), 'sni-final-stop')
    print('PASS: two exact-SNI native product HTTPS/WSS identities on shared listener; complete review/cancel/approval, TLS-alert unknown/empty and HTTP421 fronting/source denial with zero upstream contacts; atomic rotation preserves sibling, stop locks both sources, Schema5 restart stays locked and fresh full-group approval restores; no real keys/trust/device/public port changes')

    # Explicit plaintext permission never follows from a TLS policy or forged headers.
    first_stage = post('http/tls/material', {'certificate': 'container-frontend-cert-0', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']})
    approve(dict(sniset(0, staged_first=first_stage, staged_second=second_stage()), httpHosts=[]), 'mixed-tls-only')
    sniprobe(material[0]['certificatePEM'], mode='frontend-http-denied')
    value = dict(sniset(0), httpHosts=['business.test'])
    plan = post('http/tls/preview', value)
    assert plan['tls']['httpHosts'] == ['business.test'] and plan['tls']['previousHTTPHosts'] == []
    post('http/tls/cancel', {'planId': plan['id']})
    sniprobe(material[0]['certificatePEM'], mode='frontend-http-denied')
    approve(value, 'mixed-explicit-domain')
    for mode in ['frontend-http', 'frontend-ws', 'frontend-https', 'frontend-wss', 'frontend-slow']:
        sniprobe(material[0]['certificatePEM'], mode=mode)
    before = execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094'])
    for mode in ['frontend-http-denied', 'frontend-malformed']:
        sniprobe(second['certificatePEM'], 'second.test', mode)
    sniprobe(material[0]['certificatePEM'], mode='frontend-http', peer=denied, success=False)
    assert execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']) == before
    approve(dict(sniset(0), httpHosts=['second.test']), 'mixed-change-domain')
    sniprobe(material[0]['certificatePEM'], mode='frontend-http-denied')
    sniprobe(second['certificatePEM'], 'second.test', 'frontend-http')
    approve(dict(sniset(0), httpHosts=[]), 'mixed-revoke')
    sniprobe(second['certificatePEM'], 'second.test', 'frontend-http-denied')
    sniprobe(material[0]['certificatePEM'])
    approve(dict(sniset(0), httpHosts=['business.test']), 'mixed-restore-explicit')
    # Restart never restores either transport from process-only key material.
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    assert state()['schema'] == 6
    sniprobe(material[0]['certificatePEM'], mode='frontend-http', success=False)
    sniprobe(material[0]['certificatePEM'], success=False)
    first_stage = post('http/tls/material', {'certificate': 'container-frontend-cert-0', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']})
    approve(dict(sniset(0, staged_first=first_stage, staged_second=second_stage()), httpHosts=['business.test']), 'mixed-fresh-after-restart')
    sniprobe(material[0]['certificatePEM'], mode='frontend-http')
    sniprobe(second['certificatePEM'], 'second.test', 'frontend-wss')
    # Explicit own-authority same-port HTTPS upgrade and per-path restrictions.
    upgrade = dict(sniset(0), httpHosts=[], redirectHosts=['business.test'])
    plan = post('http/tls/preview', upgrade)
    assert plan['tls']['redirectHosts'] == ['business.test']
    post('http/tls/cancel', {'planId': plan['id']})
    sniprobe(material[0]['certificatePEM'], mode='frontend-http')
    approve(upgrade, 'upgrade-domain')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade')
    before = execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094'])
    for mode in ['frontend-upgrade-ws-denied', 'frontend-upgrade-host-denied', 'frontend-upgrade-credentials']:
        sniprobe(material[0]['certificatePEM'], mode=mode)
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade', peer=denied, success=False)
    assert execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']) == before
    base = next(s for s in state()['services'] if s['name'] == spec['name'])
    for name, prefix, mode, query in [('container-path-deny', '/private', 'deny', ''), ('container-path-drop', '/drop', 'inherit', 'drop')]:
        child = dict(base, name=name, httpPathPrefix=prefix, httpPlaintext={'mode': mode, 'query': query})
        apply(child, name + '-create')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade-deny')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade-drop')
    child = next(s for s in state()['services'] if s['name'] == 'container-path-deny')
    apply(dict(child, enabled=False), 'upgrade-stop-path')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade-stopped')
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    assert state()['schema'] == 7
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade', success=False)
    first_stage = post('http/tls/material', {'certificate': 'container-frontend-cert-0', 'version': state()['version'], 'keyPEM': material[0]['keyPEM']})
    approve(dict(sniset(0, staged_first=first_stage, staged_second=second_stage()), httpHosts=[], redirectHosts=['business.test']), 'upgrade-fresh-after-restart')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade')
    sniprobe(material[0]['certificatePEM'], mode='frontend-upgrade-drop')
    print('PASS: actual same-port308 followed by root/name-verifying HTTPS, exact Unicode/path/raw-query/port and drop; cancel, source/Host/credentials/WS zero-contact refusal, stopped-prefix no fallback and Schema7 restart lock/fresh approval')
    short = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-short-material']))
    p = post('certificates/preview', {'name': 'container-mixed-expiring', 'pem': short['certificatePEM'], 'enabled': True})
    post('execute', {'planId': p['id'], 'key': 'mixed-expiry-public', 'confirm': True})
    staged = post('http/tls/material', {'certificate': 'container-mixed-expiring', 'version': state()['version'], 'keyPEM': short['keyPEM']})
    expiring = dict(sniset(0), httpHosts=[], redirectHosts=['business.test'])
    expiring['certificates'][0] = {'certificate': 'container-mixed-expiring', 'materialId': staged['id'], 'hosts': ['business.test']}
    approve(expiring, 'mixed-short-lifetime')
    sniprobe(short['certificatePEM'], mode='frontend-upgrade')
    sniprobe(short['certificatePEM'], mode='frontend-wss-expiry')
    sniprobe(short['certificatePEM'], mode='frontend-http', success=False)
    sniprobe(second['certificatePEM'], 'second.test', success=False)
    approve(dict(sniset(0, enabled=False, lock=True), redirectHosts=['business.test']), 'mixed-final-stop')
    sniprobe(material[0]['certificatePEM'], mode='frontend-http', success=False)
    sniprobe(second['certificatePEM'], 'second.test', 'frontend-wss', success=False)
    print('PASS: explicit same-port HTTP/WS + verified HTTPS/WSS; default/cancel/selected-domain/change/revoke/source/malformed-TLS zero-contact denial, parallel slow-peer deadline and actual certificate-expiry WSS close/HTTP+TLS denial; Schema6 restart locks both, fresh full-set approval restores, final stop destroys sources; no new host publication/trust/real credentials')

    # Exact internationalized domain: core-normalized configuration, same real TLS/route/upgrade.
    domain = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-material', 'xn--fsq.test']))
    raw_domain = '\u4f8b.TEST.'
    domain_spec = dict(base, name='container-idna', listen=address + ':18110', httpHost=raw_domain + ':18110', enabled=False)
    apply(domain_spec, 'idna-stopped')
    current = next(s for s in state()['services'] if s['name'] == 'container-idna')
    assert current['httpHost'] == 'xn--fsq.test:18110'
    assert request('/api/preview', dict(current, name='container-idna-alias', httpHost='XN--FSQ.TEST.:18110'), owner)[0] == 400
    plan = post('certificates/preview', {'name': 'container-idna-cert', 'pem': domain['certificatePEM'], 'enabled': True})
    post('execute', {'planId': plan['id'], 'key': 'idna-public', 'confirm': True})
    def domain_draft(staged=False):
        result = {'listen': current['listen'], 'version': state()['version'], 'enabled': True, 'httpHosts': [], 'redirectHosts': [raw_domain],
                  'certificates': [{'certificate': 'container-idna-cert', 'hosts': [raw_domain]}]}
        if staged:
            material_id = post('http/tls/material', {'certificate': 'container-idna-cert', 'version': result['version'], 'keyPEM': domain['keyPEM']})['id']
            result['certificates'][0]['materialId'] = material_id
        return result
    d = domain_draft(True)
    plan = post('http/tls/preview', d)
    assert plan['tls']['hosts'] == ['xn--fsq.test'] and plan['tls']['redirectHosts'] == ['xn--fsq.test']
    post('http/tls/cancel', {'planId': plan['id']})
    approve(d, 'idna-domain-approval')
    current = next(s for s in state()['services'] if s['name'] == current['name'])
    apply(dict(current, enabled=True), 'idna-enable')
    def domain_probe(mode, peer=trusted, success=True):
        result = subprocess.run(['docker', 'exec', '-i', peer, '/network-fixture', mode, current['listen'], 'xn--fsq.test:18110'], input=domain['certificatePEM'].encode(), capture_output=True, timeout=10)
        if success:
            assert result.returncode == 0 and result.stdout == b'fixture', ('owned IDNA probe failed', result.stderr[:350])
        else:
            assert result.returncode != 0, 'unapproved source reached IDNA listener'
    for mode in ['frontend-upgrade', 'frontend-https', 'frontend-wss', 'frontend-idna-alias']:
        domain_probe(mode)
    before = execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094'])
    domain_probe('frontend-upgrade', peer=denied, success=False)
    assert execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']) == before
    dc('stop', 'happy')
    dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    assert state()['schema'] == 7
    assert next(s for s in state()['services'] if s['name'] == current['name'])['httpHost'] == 'xn--fsq.test:18110'
    domain_probe('frontend-upgrade', success=False)
    approve(domain_draft(True), 'idna-fresh-after-restart')
    domain_probe('frontend-upgrade')
    domain_probe('frontend-wss')
    approve({'listen': current['listen'], 'version': state()['version'], 'enabled': False, 'lock': True}, 'idna-final-stop')
    domain_probe('frontend-https', success=False)
    assert 'PRIVATE KEY' not in json.dumps(state()) + dc('logs', '--no-color', 'happy').decode()
    print('PASS: exact IDNA raw-draft -> canonical save/review/certificate coverage/SNI; equivalent route conflict, real HTTP308-to-verifyingHTTPS/Unicode path/query/port and WSS, ASCII case/terminal-dot Host/SNI alias, source zero-contact denial, Schema7 restart locks and fresh approved pairing restores, final stop; no DNS lookup/trust/real identity change')

    # Single-label wildcard is a new Schema8 flow, on an internal-only listener.
    wild_material = [json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'frontend-material', h])) for h in ['*.xn--fsq.test', 'api.xn--fsq.test']]
    denied_details = json.loads(execute(['docker', 'inspect', denied]))[0]
    denied_ip = next(n['IPAddress'] for n in denied_details['NetworkSettings']['Networks'].values() if n['IPAddress'])
    wild = dict(base, name='container-wildcard', listen=address + ':18111', httpHost='*.\u4f8b.TEST.:18111', enabled=False)
    wild['network'] = dict(wild['network'], sourceCIDRs=[source + '/32', denied_ip + '/32'])
    exact = dict(base, name='container-wildcard-exact', listen=address + ':18111', httpHost='API.\u4f8b.TEST.:18111', httpPathPrefix='/fixture', enabled=False)
    apply(wild, 'wildcard-stopped'); apply(exact, 'wildcard-exact-stopped')
    for i, m in enumerate(wild_material):
        plan = post('certificates/preview', {'name': 'container-wildcard-cert-' + str(i), 'pem': m['certificatePEM'], 'enabled': True})
        post('execute', {'planId': plan['id'], 'key': 'wildcard-public-' + str(i), 'confirm': True})
    def wildcard_draft(stage=False, enabled=True):
        d = {'listen': wild['listen'], 'version': state()['version'], 'enabled': enabled, 'lock': not enabled,
             'httpHosts': [], 'redirectHosts': ['*.\u4f8b.TEST.', 'API.\u4f8b.TEST.'], 'certificates': []}
        for i, host in enumerate(['*.\u4f8b.TEST.', 'API.\u4f8b.TEST.']):
            row = {'certificate': 'container-wildcard-cert-' + str(i), 'hosts': [host]}
            if stage:
                row['materialId'] = post('http/tls/material', {'certificate': row['certificate'], 'version': d['version'], 'keyPEM': wild_material[i]['keyPEM']})['id']
            d['certificates'].append(row)
        return d
    d = wildcard_draft(True)
    plan = post('http/tls/preview', d)
    assert plan['tls']['hosts'] == ['*.xn--fsq.test', 'api.xn--fsq.test']
    post('http/tls/cancel', {'planId': plan['id']})
    approve(d, 'wildcard-full-set')
    for service in [wild, exact]:
        saved = next(s for s in state()['services'] if s['name'] == service['name'])
        apply(dict(saved, enabled=True), service['name'] + '-enable')
    def wildcard_probe(host='foo.xn--fsq.test', mode='frontend-https', peer=trusted, index=0, success=True):
        result = subprocess.run(['docker', 'exec', '-i', peer, '/network-fixture', mode, wild['listen'], host + ':18111'], input=wild_material[index]['certificatePEM'].encode(), capture_output=True, timeout=18 if mode == 'frontend-wss-expiry' else 10)
        if success:
            assert result.returncode == 0 and result.stdout == b'fixture', ('owned wildcard peer failed', mode, host, result.stderr[-300:])
        else:
            assert result.returncode != 0, 'wildcard selected an unauthorized source/material/path'
    for mode in ['frontend-https', 'frontend-wss', 'frontend-upgrade', 'frontend-idna-alias']:
        wildcard_probe(mode=mode)
    wildcard_probe('api.xn--fsq.test', index=1)
    wildcard_probe('api.xn--fsq.test', index=0, success=False)
    wildcard_probe(peer=denied)
    before = execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094'])
    wildcard_probe('api.xn--fsq.test', peer=denied, index=1, success=False)
    assert execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']) == before
    current_exact = next(s for s in state()['services'] if s['name'] == exact['name'])
    apply(dict(current_exact, enabled=False), 'wildcard-exact-stop')
    wildcard_probe('api.xn--fsq.test', index=1, success=False)
    wildcard_probe('bar.xn--fsq.test')
    apply(dict(current_exact, enabled=True), 'wildcard-exact-resume')
    d = dict(wildcard_draft(), httpHosts=['*.\u4f8b.TEST.'], redirectHosts=[])
    approve(d, 'wildcard-plaintext-only-pattern')
    wildcard_probe(mode='frontend-http'); wildcard_probe('api.xn--fsq.test', mode='frontend-http', index=1, success=False)
    dc('stop', 'happy'); dc('start', '--wait', '--wait-timeout', '45', 'happy')
    assert request('/api/state', opener=owner)[0] == 401
    owner = login({'username': 'docker-owner', 'password': secret})
    assert state()['schema'] == 8
    wildcard_probe(success=False); wildcard_probe(mode='frontend-http', success=False)
    approve(wildcard_draft(True), 'wildcard-fresh-after-restart')
    wildcard_probe(mode='frontend-upgrade'); wildcard_probe('api.xn--fsq.test', index=1)
    approve({'listen': wild['listen'], 'version': state()['version'], 'enabled': False, 'lock': True}, 'wildcard-final-stop')
    wildcard_probe(success=False); wildcard_probe(mode='frontend-http', success=False)
    assert 'PRIVATE KEY' not in json.dumps(state()) + dc('logs', '--no-color', 'happy').decode()
    print('PASS: Schema8 single-label IDNA wildcard actual private HTTPS/WSS/308 concrete authority, explicit exact certificate priority, wildcard-allowed peer cannot inherit exact source permission (zero upstream), stopped exact no fallback, expression-only plaintext, restart locked/fresh full approval and stop. Synthetic internal network only; no host publication/trust/DNS/real credentials.')
