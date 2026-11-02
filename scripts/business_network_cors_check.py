"""Exact-origin CORS with owned private peers and measured target requests."""
import base64
import gzip
import json
import subprocess


def probe(execute, peer, spec, origin=None, method='GET', extra=None, path='/fixture-cors'):
    headers = dict(extra or {})
    if origin is not None:
        headers['Origin'] = [origin]
    return json.loads(execute(['docker', 'exec', peer, '/network-fixture', 'http-cors',
                              spec['listen'], spec['network']['httpAuthority'], path,
                              json.dumps({'method': method, 'headers': headers})]))


def assert_response(execute, peer, spec, origin, status):
    result = probe(execute, peer, spec, origin)
    assert result['status'] == status, result
    if status == 200:
        assert result['headers']['Access-Control-Allow-Origin'] == [origin], result
        assert not result['headers'].get('Access-Control-Allow-Credentials'), result
        exposed = ', '.join(sorted(name.lower() for name in spec['httpCORS'].get('exposeHeaders', [])))
        assert result['headers'].get('Access-Control-Expose-Headers', []) == ([exposed] if exposed else []), result
        assert result['headers']['X-Public'] == ['dynamic-public'] and result['headers']['X-Fixed'] == ['fixed-public'], result
        assert result['headers']['X-Unlisted'] == ['unlisted'] and result['headers']['Cache-Control'] == ['public, max-age=60'], result
        assert result['body'] == 'first-last' and result['trailers']['X-Checksum'] == ['retained'], result
        assert not any(name.lower().startswith('access-control-') for name in result['trailers']), result
        vary = ','.join(result['headers'].get('Vary', [])).lower()
        assert 'origin' in vary and 'accept-encoding' in vary, result
    else:
        assert not result['headers'].get('Access-Control-Allow-Origin'), result
    return result


def check(execute, request, owner, trusted, denied, address, target, source):
    def apply(spec, key):
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        plan = json.loads(raw)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
    def count():
        return int(execute(['docker', 'exec', trusted, '/network-fixture', 'http', target + ':19094', target + ':19094', '/cors-count']))
    origin = 'https://reader.example'
    spec = {'name': 'private-cors', 'kind': 'http', 'listen': address + ':18088', 'target': target + ':80', 'enabled': True,
            'httpCORS': {'origins': [origin], 'methods': ['GET', 'POST'], 'requestHeaders': ['content-type', 'x-public'], 'exposeHeaders': ['ETag', 'X-Fixed', 'X-Public']},
            'httpResponseHeaders': [{'name': 'X-Fixed', 'value': 'fixed-public'}],
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'], 'targetCIDR': target + '/32', 'httpAuthority': '127.0.0.1:18088'}}
    before = count()
    apply(spec, 'cors-create')
    assert count() == before, 'approval contacted HTTP target'
    preflight = {'Access-Control-Request-Method': ['POST'], 'Access-Control-Request-Headers': ['Content-Type, X-Public']}
    result = probe(execute, trusted, spec, origin, 'OPTIONS', preflight)
    assert result['status'] == 204 and result['headers']['Access-Control-Allow-Origin'] == [origin] and not result['headers'].get('Access-Control-Expose-Headers'), result
    assert result['headers']['Access-Control-Max-Age'] == ['0'] and result['headers']['Cache-Control'] == ['no-store'], result
    assert not result['headers'].get('Access-Control-Allow-Credentials') and count() == before, result
    vary = ','.join(result['headers'].get('Vary', [])).lower()
    assert all(v in vary for v in ['origin', 'access-control-request-method', 'access-control-request-headers']), result
    assert_response(execute, trusted, spec, origin, 200)
    for value, method, headers in [('https://denied.example', 'GET', {}), (origin, 'DELETE', {}), (origin, 'GET', {'Cookie': ['ordinary=synthetic']}), (origin, 'GET', {'Authorization': ['Bearer synthetic']}), (origin, 'OPTIONS', {'Access-Control-Request-Method': ['GET'], 'Access-Control-Request-Headers': ['Authorization']})]:
        before = count()
        result = probe(execute, trusted, spec, value, method, headers)
        assert result['status'] >= 400 and not result['headers'].get('Access-Control-Allow-Origin') and not result['headers'].get('Access-Control-Expose-Headers') and count() == before, result
    before = count()
    result = subprocess.run(['docker', 'exec', denied, '/network-fixture', 'http-cors', spec['listen'], spec['network']['httpAuthority'], '/fixture-cors', json.dumps({'method': 'GET', 'headers': {'Origin': [origin]}})], capture_output=True, timeout=5)
    assert result.returncode != 0 and (b'EOF' in result.stderr or b'connection reset by peer' in result.stderr), result.stderr[-300:]
    assert count() == before, 'denied socket source produced an upstream fixture request'
    before = count()
    result = probe(execute, trusted, spec)
    assert result['status'] == 200 and result['body'] == 'first-last' and count() == before + 1, result
    assert not any(name.lower().startswith('access-control-') for name in result['headers']) and not any(name.lower().startswith('access-control-') for name in result['trailers']), result
    assert result['trailers']['X-Checksum'] == ['retained'] and 'origin' in ','.join(result['headers']['Vary']).lower(), result
    status, raw = request('/api/preview', dict(spec, httpCORS=dict(spec['httpCORS'], origins=['https://changed.example'])), owner)
    assert status != 200 and json.loads(raw)['code'] == 'http_request_policy_change_requires_restart', raw
    for name in ['*', 'Set-Cookie', 'Authorization', 'X-Access-Token', 'X-Client-Secret', 'X-Happy-Session']:
        status, raw = request('/api/preview', dict(spec, httpCORS=dict(spec['httpCORS'], exposeHeaders=[name])), owner)
        assert status != 200 and json.loads(raw)['code'] == 'invalid_http_cors_policy', raw
    status, raw = request('/api/preview', dict(spec, httpCORS=dict(spec['httpCORS'], exposeHeaders=['X-Public'])), owner)
    assert status != 200 and json.loads(raw)['code'] == 'http_request_policy_change_requires_restart', raw
    apply(dict(spec, enabled=False), 'cors-http-stop')
    off = dict(spec, enabled=False)
    del off['httpCORS']
    apply(off, 'cors-expose-disable-policy')
    apply(dict(off, enabled=True), 'cors-expose-legacy-start')
    legacy = probe(execute, trusted, off, origin)
    assert legacy['status'] == 200 and legacy['headers']['Access-Control-Allow-Origin'] == ['*'] and legacy['headers']['Access-Control-Expose-Headers'] == ['*'], legacy
    assert legacy['headers']['X-Fixed'] == ['fixed-public'], legacy
    apply(off, 'cors-expose-legacy-stop')

    root = execute(['docker', 'exec', trusted, '/network-fixture', 'root', target + ':19094']).decode()
    secure = dict(spec, target=target + ':443', upstreamScheme='https', tlsRootPEM=root, tlsServerName='private-fixture.invalid')
    apply(secure, 'cors-https-start')
    assert_response(execute, trusted, secure, origin, 200)
    compressed = probe(execute, trusted, secure, origin, path='/fixture-gzip')
    direct = probe(execute, trusted, dict(secure, listen=target + ':80'), None, path='/fixture-gzip')
    assert compressed['headers']['Content-Encoding'] == ['gzip'] and compressed['headers']['Content-Length'] == direct['headers']['Content-Length'], compressed
    assert compressed['bodyBase64'] == direct['bodyBase64'] and gzip.decompress(base64.b64decode(compressed['bodyBase64'])) == b'exact compressed public payload'
    print('PASS: CORS private HTTP80/verifiedHTTPS443 exact-origin/credential-free local preflight, Vary/no-store, measured zero upstream fixture requests for preflight/denials/source, selected dynamic/fixed/ETag exposure, sensitive/reserved policy refusal, upstream wildcard/credential/trailer suppression, no-Origin vary, off restores upstream Expose, approved stop/TLS-restart and gzip wire preservation; process restart checked by caller')
    return secure
