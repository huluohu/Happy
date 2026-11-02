"""Synthetic private HTTPS/WS integration; never reads real identities or keys."""
import json
import subprocess
import select
import time


def check(execute, request, owner, trusted, denied, address, target, source):
    def probe(mode, endpoint, authority=None, success=True, peer=trusted):
        cmd = ['docker', 'exec', peer, '/network-fixture', mode, endpoint]
        if authority:
            cmd.append(authority)
        result = subprocess.run(cmd, capture_output=True, timeout=8)
        if success:
            assert result.returncode == 0, (mode, result.stderr[-250:])
            return result.stdout.decode()
        assert result.returncode != 0, 'secure private source/origin unexpectedly allowed'

    root = probe('root', target + ':19094')
    expired_root = probe('expired-root', target + ':19094')
    assert root.startswith('-----BEGIN CERTIFICATE-----')
    assert 'PRIVATE KEY' not in root + expired_root
    def observed():
        return probe('security-count', target + ':19094')
    def preview(spec):
        before = observed()
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        assert observed() == before, 'private TLS preview contacted target'
        return json.loads(raw)
    def apply(spec, key):
        plan = preview(spec)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        return plan, status, json.loads(raw)

    base = {'kind': 'http', 'enabled': True, 'listen': address + ':18084', 'target': target + ':19093',
            'upstreamScheme': 'https', 'tlsRootPEM': root, 'tlsServerName': 'private-fixture.invalid',
            'webSocket': True, 'webSocketMaxSeconds': 2,
            'httpResponseHeaders': [{'name': 'X-Demo', 'value': 'approved-public'}],
            'httpCORS': {'origins': ['https://reader.example', 'http://' + address + ':18084'], 'methods': ['GET'], 'requestHeaders': [], 'exposeHeaders': ['X-Public']},
            'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'],
                'targetCIDR': target + '/32'}}
    for name, patch in [('untrusted', {'tlsRootPEM': ''}), ('wrong-name', {'tlsServerName': 'wrong.invalid'}),
                        ('expired', {'target': target + ':19095', 'tlsRootPEM': expired_root})]:
        spec = dict(base, name='private-tls-' + name, **patch)
        plan, status, reply = apply(spec, 'tls-rejected-' + name)
        assert status == 200 and reply['status'] == 'failed' and reply['code'] == 'tls_target_unverified', reply
        # The failed approval is spent; receipt replay must not redial.
        before = observed()
        _, replay = request('/api/execute', {'planId': plan['id'], 'key': 'tls-rejected-' + name, 'confirm': True}, owner)
        assert json.loads(replay)['id'] == reply['id'], 'failed job receipt changed'
        code, _ = request('/api/execute', {'planId': plan['id'], 'key': 'tls-rejected-new-' + name, 'confirm': True}, owner)
        assert code != 200, 'spent approval accepted a new execution key'
        assert observed() == before, 'failed TLS replay redialed target'
        probe('http', spec['listen'], success=False)
    spec = dict(base, name='private-https')
    _, status, reply = apply(spec, 'private-https-start')
    assert status == 200 and reply['status'] == 'succeeded', reply
    assert probe('http', spec['listen']) == 'fixture'
    assert probe('ws', spec['listen']) == 'fixture'
    before = observed()
    probe('ws-bad-origin', spec['listen'], success=False)
    probe('ws', spec['listen'], success=False, peer=denied)
    assert observed() == before, 'denied upgrade reached TLS target'
    assert probe('ws-expiry', spec['listen']) == 'fixture'
    # Keep expiry and administrative stop independently observable: the stop
    # watcher has a15s deadline and 5s post-approval wait, well below this30s life.
    spec = dict(spec, webSocketMaxSeconds=30)
    _, status, reply = apply(spec, 'private-https-long-life')
    assert status == 200 and reply['status'] == 'succeeded', reply
    # Stop must terminate a live upgraded stream, not merely refuse new TCP.
    stop_started = time.monotonic()
    watcher = subprocess.Popen(['docker','exec',trusted,'/network-fixture','ws-stop',spec['listen']], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert select.select([watcher.stdout], [], [], 5)[0], 'owned WS readiness timed out'
        assert watcher.stdout.readline() == b'ready\n'
        stopped = dict(spec, enabled=False)
        _, status, reply = apply(stopped, 'private-https-stop')
        assert status == 200 and reply['status'] == 'succeeded', reply
        stdout, stderr = watcher.communicate(timeout=5)
        assert watcher.returncode == 0 and stdout == b'fixture', stderr[-250:]
        assert time.monotonic()-stop_started < 8, 'stop proof exceeded bound below natural lifetimes'
    finally:
        if watcher.poll() is None:
            watcher.terminate()
            try:
                watcher.wait(timeout=2)
            except subprocess.TimeoutExpired:
                watcher.kill()
                watcher.wait()
    probe('ws', spec['listen'], success=False)
    _, status, reply = apply(spec, 'private-https-restart')
    assert status == 200 and reply['status'] == 'succeeded', reply
    assert probe('ws', spec['listen']) == 'fixture'
    print('PASS: private HTTPS trust/name/expiry failures, no-contact preview, spent approval replay, verified bytes, secure-upstream WebSocket frames/origin/source/expiry/stop/re-enable; synthetic keys remain peer-local')
    return spec
