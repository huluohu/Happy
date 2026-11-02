"""Owned private peers: actual HTTP/HTTPS header bytes, trailers and approval lifecycle."""
import json
import base64
import gzip
import subprocess


def probe(execute, peer, spec, value):
    result = json.loads(execute(['docker', 'exec', peer, '/network-fixture', 'http-response',
                               spec['listen'], spec['network']['httpAuthority'], '/fixture-response']))
    assert result['status'] == 200, result
    assert result['headers']['X-Demo'] == [value], result
    assert result['headers']['X-Other'] == ['one', 'two'], result
    assert result['body'] == 'first-last', result
    assert not result['trailers'].get('X-Demo'), result
    assert result['trailers']['X-Checksum'] == ['retained'], result
    assert result['trailers']['Set-Cookie'] == ['ordinary=public'], result


def check(execute, request, owner, trusted, denied, address, target, source):
    def apply(spec, key):
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        plan = json.loads(raw)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
    authority = '127.0.0.1:18087'
    base = {'name': 'private-headers', 'kind': 'http', 'listen': address + ':18087',
            'target': target + ':80', 'enabled': True,
            'httpResponseHeaders': [{'name': 'X-Demo', 'value': 'approved-public'}],
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'],
                        'targetCIDR': target + '/32', 'httpAuthority': authority}}
    apply(base, 'headers-http-create')
    probe(execute, trusted, base, 'approved-public')
    denied_result = subprocess.run(['docker', 'exec', denied, '/network-fixture', 'http-response', base['listen'], authority, '/fixture-response'], capture_output=True, timeout=5)
    if denied_result.returncode:
        assert b'EOF' in denied_result.stderr or b'connection reset by peer' in denied_result.stderr, denied_result.stderr[-300:]
    else:
        denied_response = json.loads(denied_result.stdout)
        assert denied_response['status'] != 200 and not denied_response['headers'].get('X-Demo'), denied_response
    for name in ['Set-Cookie', 'Content-Length', 'Connection', 'X-Happy-Session', 'Access-Control-Allow-Origin']:
        status, raw = request('/api/preview', dict(base, httpResponseHeaders=[{'name': name, 'value': 'public'}]), owner)
        assert status != 200 and json.loads(raw)['code'] == 'invalid_response_header_policy', raw
    changed = dict(base, httpResponseHeaders=[{'name': 'X-Demo', 'value': 'updated-public'}])
    status, raw = request('/api/preview', changed, owner)
    assert status != 200 and json.loads(raw)['code'] == 'http_request_policy_change_requires_restart', raw
    apply(dict(base, enabled=False), 'headers-http-stop')
    apply(dict(changed, enabled=False), 'headers-update-stopped')
    root = execute(['docker', 'exec', trusted, '/network-fixture', 'root', target + ':19094']).decode()
    secure = dict(changed, target=target + ':443', upstreamScheme='https', tlsRootPEM=root,
                  tlsServerName='private-fixture.invalid')
    apply(secure, 'headers-https-start')
    probe(execute, trusted, secure, 'updated-public')
    direct = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'http-response', target + ':80', target + ':80', '/fixture-gzip']))
    compressed = json.loads(execute(['docker', 'exec', trusted, '/network-fixture', 'http-response', secure['listen'], authority, '/fixture-gzip']))
    assert compressed['status'] == 200 and compressed['headers']['X-Demo'] == ['updated-public'], compressed
    assert compressed['headers']['Content-Encoding'] == ['gzip'], compressed
    assert compressed['headers']['Content-Length'] == direct['headers']['Content-Length'], compressed
    assert compressed['bodyBase64'] == direct['bodyBase64'], 'compressed wire bytes changed'
    assert gzip.decompress(base64.b64decode(compressed['bodyBase64'])) == b'exact compressed public payload'

    print('PASS: private HTTP80/verifiedHTTPS443 fixed single response header; unchanged gzip wire bytes/length and multivalues/body, trailer override blocked, ordinary trailer preserved, management cookie filtered, denied source/local error, reserved policy and live edit denied; approved stop/update; restart checked by caller')
    return secure
