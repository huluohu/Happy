"""Actual host loopback -> fixed adapter -> approved Happy private service."""
import base64
import copy
import hashlib
import http.client as http_client
import json
import socket
import time


def check(execute, dc, request, login, secret, owner, trusted, denied, address, target, secure_spec, new_peer):
    ingress = dc('ps', '-q', 'ingress').decode().strip()
    details = json.loads(execute(['docker', 'inspect', ingress]))[0]
    assert details['Config']['User'] == '10001:10001'
    assert details['HostConfig']['ReadonlyRootfs'] and not details['HostConfig']['Privileged']
    assert 'ALL' in details['HostConfig']['CapDrop']
    assert not details['Mounts'], 'adapter must not receive state or secrets'
    networks = details['NetworkSettings']['Networks']
    assert not any(n.endswith('_default') for n in networks), 'adapter joined management'
    transport_network = next(n for n in networks if n.endswith('_ingress_transport'))
    assert not any(n.endswith('_business') for n in networks), 'adapter joined backend network'
    ingress_network = next(n for n in networks if n.endswith('_ingress'))
    assert networks[transport_network]['IPAddress'] == '172.30.86.3'
    assert networks[ingress_network]['IPAddress'] == '172.30.87.2'
    assert json.loads(execute(['docker','network','inspect',ingress_network]))[0]['Options']['com.docker.network.bridge.enable_ip_masquerade'] == 'false'
    mappings = [v for values in details['NetworkSettings']['Ports'].values() if values for v in values]
    assert len(mappings) == 1 and mappings[0]['HostIp'] == '127.0.0.1'
    port = int(mappings[0]['HostPort'])
    authority = f'photos.example.test:{port}'
    assert list(details['NetworkSettings']['Ports']) == [str(port) + '/tcp']
    dc('exec','-T','ingress','haproxy','-c','-q','-f','/usr/local/etc/haproxy/haproxy.cfg')
    def observed():
        return (execute(['docker','exec',trusted,'/network-fixture','count',target+':19094']),
                execute(['docker','exec',trusted,'/network-fixture','security-count',target+':19094']))
    def http(path='/app/fixture', method='GET', host=None):
        connection = http_client.HTTPConnection('127.0.0.1', port, timeout=2)
        try:
            connection.request(method, path, headers={'Host': host or authority,
                'Cookie': 'happy_session=synthetic; happy-login-intent=synthetic', 'X-Happy-Session': 'synthetic',
                'Forwarded':'for=untrusted','X-Forwarded-For':'203.0.113.9','X-Forwarded-Host':authority,
                'X-Forwarded-Proto':'https','X-Real-IP':'198.51.100.2','X-Original-URL':'/api/state'})
            response = connection.getresponse()
            body = response.read(4097)
            assert len(body) <= 4096
            assert not response.getheader('Set-Cookie')
            return response.status, body
        except (OSError, http_client.HTTPException):
            return 0, b''
        finally:
            connection.close()
    def preview(spec):
        before = observed()
        status, raw = request('/api/preview', spec, owner)
        assert status == 200, raw
        assert observed() == before, 'ingress preview contacted backend'
        return json.loads(raw)
    def apply(spec, key):
        plan = preview(spec)
        status, raw = request('/api/execute', {'planId': plan['id'], 'key': key, 'confirm': True}, owner)
        assert status == 200 and json.loads(raw)['status'] == 'succeeded', raw
    def echo_tcp():
        stream = socket.create_connection(('127.0.0.1',port), timeout=2)
        stream.settimeout(2)
        stream.sendall(b'fixture')
        with stream.makefile('rb') as reader:
            assert reader.read(7) == b'fixture'
        return stream
    def closed(stream, reader=None):
        stream.settimeout(5)
        started = time.monotonic()
        try:
            assert (reader.read(1) if reader else stream.recv(1)) == b'', 'authorized stream remained open'
        except ConnectionResetError:
            pass
        assert time.monotonic() - started < 5
    def ws(origin=None, expected=101, host=None):
        ws_authority = host or authority
        stream = socket.create_connection(('127.0.0.1',port),timeout=2)
        stream.settimeout(5)
        reader = stream.makefile('rb')
        key = 'dGhlIHNhbXBsZSBub25jZQ=='
        stream.sendall((f'GET /app/socket HTTP/1.1\r\nHost: {ws_authority}\r\nOrigin: {origin or "http://"+ws_authority}\r\nX-Forwarded-Proto: https\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nCookie: happy_session=synthetic; happy-login-intent=synthetic\r\nX-Happy-Session: synthetic\r\n\r\n').encode())
        try:
            first = reader.readline(4097)
            assert len(first) <= 4096 and int(first.split()[1]) == expected, first
            headers = {}
            for _ in range(32):
                line = reader.readline(4097)
                assert line and len(line) <= 4096
                if line == b'\r\n':
                    break
                name,value = line.decode().split(':',1)
                headers[name.lower()] = value.strip()
            else:
                raise AssertionError('unbounded WS headers')
            if expected == 101:
                assert headers['sec-websocket-accept'] == base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                assert 'set-cookie' not in headers
                mask = bytes([1,2,3,4])
                stream.sendall(bytes([0x81,0x87])+mask+bytes(v^mask[i%4] for i,v in enumerate(b'fixture')))
                assert reader.read(9) == b'\x81\x07fixture'
                return stream,reader
        except BaseException:
            reader.close();stream.close();raise
        reader.close();stream.close()

    spec = {'name':'loopback-ingress','kind':'tcp','enabled':True,'listen':f'172.30.86.2:{port}',
            'target':target+':19090','network':{'mode':'private-v1','sourceCIDRs':['172.30.86.3/32'],'targetCIDR':target+'/32'}}
    before = observed()
    assert http()[0] == 0, 'adapter bypassed absent approval'
    plan = preview(spec)
    assert http()[0] == 0
    assert request('/api/cancel',{'planId':plan['id']},owner)[0] == 200
    assert request('/api/execute',{'planId':plan['id'],'key':'cancelled-ingress','confirm':True},owner)[0] != 200
    assert observed() == before
    apply(spec,'ingress-tcp-start')
    stream = echo_tcp()
    apply(dict(spec,enabled=False),'ingress-tcp-stop')
    closed(stream);stream.close()
    spec = copy.deepcopy(secure_spec)
    spec.update(name='loopback-ingress',listen=f'172.30.86.2:{port}',webSocketMaxSeconds=2)
    spec.update(httpHost=authority,httpPreserveHost=True,httpForwardHeaders='socket-v1',httpPathPrefix='/app',httpStripPrefix=True)
    spec['network'] = {'mode':'private-v1','sourceCIDRs':['172.30.86.3/32'],'targetCIDR':target+'/32'}
    apply(spec,'ingress-http-start')
    assert http() == (200,b'fixture')
    code,raw = http('/app/fixture-headers')
    assert code == 200 and json.loads(raw) == {'host':authority,'for':'172.30.86.3','forwardedHost':authority,
        'proto':'http','realIP':'','originalURL':'','forwarded':''}, raw
    # Independently approved rule on the same physical listener/adapter mapping.
    sibling = copy.deepcopy(spec)
    other_authority = f'other.example.test:{port}'
    sibling.update(name='ingress-sibling', httpHost=other_authority, webSocketMaxSeconds=30)
    apply(sibling, 'ingress-sibling-start')
    assert http(host=other_authority) == (200,b'fixture')
    code, raw = http('/app/fixture-headers', host=other_authority)
    assert code == 200 and json.loads(raw)['host'] == other_authority
    sibling_stream, sibling_reader = ws(host=other_authority)
    apply(dict(sibling, enabled=False), 'ingress-sibling-stop')
    closed(sibling_stream, sibling_reader)
    sibling_reader.close(); sibling_stream.close()
    assert http(host=other_authority)[0] == 503, 'stopped sibling lost reservation'
    assert http() == (200,b'fixture'), 'stopping sibling closed shared listener'
    redirect_authority = f'redirect.example.test:{port}'
    redirect_spec = {'name':'ingress-redirect','kind':'http','enabled':True,'listen':spec['listen'],
        'target':target+':19090','httpAction':'redirect','httpRedirectURL':'http://'+target+':19090/fixed/{PATH}?view=public',
        'httpRedirectStatus':302,'httpRedirectQuery':'drop','httpHost':redirect_authority,
        'network':{'mode':'private-v1','sourceCIDRs':['172.30.86.3/32'],'targetCIDR':target+'/32'}}
    def redirect_probe(credentials=False, path='/source?private=synthetic'):
        connection=http_client.HTTPConnection('127.0.0.1',port,timeout=2)
        try:
            headers={'Host':redirect_authority,'X-Forwarded-Host':'untrusted.invalid'}
            if credentials:headers['Cookie']='ordinary=synthetic'
            connection.request('GET',path,headers=headers)
            response=connection.getresponse();body=response.read(4097)
            return response.status,response.getheader('Location'),body
        finally:connection.close()
    before=observed()
    apply(redirect_spec,'ingress-redirect-start')
    assert observed()==before, 'redirect Execute dialed TCP destination'
    assert redirect_probe()==(302,'http://'+target+':19090/fixed/source?view=public',b'')
    assert observed()==before, 'redirect response dialed destination'
    for bad_path in ['/a%2fb','/%252fadmin','/a/../admin']:
        assert redirect_probe(path=bad_path)[0:2]==(400,None), 'bad encoding bypassed host127 redirect path validation'
    assert redirect_probe(True)[0:2]==(403,None)
    assert observed()==before
    apply(dict(redirect_spec,enabled=False),'ingress-redirect-stop')
    assert redirect_probe()[0:2]==(503,None), 'stopped redirect fell back'
    assert http()==(200,b'fixture'), 'redirect stop closed proxy sibling'
    before = observed()
    assert http(host='wrong.invalid')[0] == 421
    assert http(host=f'photos.example.test:{port+1}')[0] == 421
    assert http('127.0.0.1:16666',method='CONNECT')[0] == 405
    assert http('http://127.0.0.1:16666/api/state')[0] == 400
    ws(origin='http://wrong.invalid',expected=403)
    ws(origin='https://'+authority,expected=403)
    assert observed() == before, 'invalid request reached TLS target'
    assert http('/api/auth/mode')[0] == 404, 'business endpoint exposed management route'
    assert http('/app/api/auth/mode')[0] == 404, 'upstream path dispatched into management handler'
    # A peer with only adapter-side networks has no backend bridge access.
    outsider,_ = new_peer('ingress-outsider','idle',ingress_network)
    execute(['docker','network','connect',transport_network,outsider])
    import subprocess
    for endpoint in [f'172.30.87.2:{port}', f'172.30.86.3:{port}', f'172.30.86.2:{port}']:
        before = observed()
        denied_result = subprocess.run(['docker','exec',outsider,'/network-fixture','http',endpoint,authority,'/app/fixture'],capture_output=True,timeout=5)
        assert denied_result.returncode != 0 and observed() == before, 'unauthorized peer crossed adapter/source boundary'
    def verify_boundaries(phase):
        management_details = json.loads(execute(['docker','inspect',dc('ps','-q','happy').decode().strip()]))[0]
        command = management_details['Config']['Cmd']
        management_port = command[command.index('-listen')+1].rsplit(':',1)[1]
        management_results = []
        for interface in [address, '172.30.89.2', '172.30.86.2']:
            denied_result = subprocess.run(['docker','exec',outsider,'/network-fixture','admin',interface+':'+management_port,'127.0.0.1:'+management_port],capture_output=True,timeout=5)
            management_results.append({'target':interface,'returncode':denied_result.returncode,'stdout':denied_result.stdout.decode(errors='replace')})
        before = observed()
        direct = subprocess.run(['docker','exec',outsider,'/network-fixture','tcp',target+':19090'],capture_output=True,timeout=5)
        after = observed()
        from pathlib import Path
        diagnostic = {'returncode': direct.returncode, 'stdout': direct.stdout.decode(errors='replace'), 'stderr': direct.stderr.decode(errors='replace'),
            'before': [v.decode() for v in before], 'after': [v.decode() for v in after], 'management':management_results, 'phase':phase,
            'networks': json.loads(execute(['docker','inspect',outsider]))[0]['NetworkSettings']['Networks'],
            'routes': execute(['docker','exec',outsider,'/bin/cat','/proc/net/route']).decode()}
        destination = Path(__file__).resolve().parent.parent/'bin/business-network/ingress-route-diagnostic.json'
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(diagnostic,indent=2)+'\n')
        assert all(v['returncode'] != 0 for v in management_results), ('untrusted management route', management_results)
        assert direct.returncode != 0 and after == before, ('adapter-side backend boundary', direct.returncode, before, after)
    verify_boundaries('before-restart')
    stream,reader = ws()
    start = time.monotonic();closed(stream,reader)
    assert time.monotonic()-start >= 1, 'expiry closed before configured lifetime'
    reader.close();stream.close()
    spec['webSocketMaxSeconds'] = 30
    apply(spec,'ingress-long-life')
    stop_started = time.monotonic()
    stream,reader = ws()
    time.sleep(2.2)  # Prove the prior2s lifetime is no longer in effect.
    mask = bytes([1,2,3,4])
    stream.sendall(bytes([0x81,0x87])+mask+bytes(v^mask[i%4] for i,v in enumerate(b'fixture')))
    assert reader.read(9) == b'\x81\x07fixture', 'stream not live immediately before stop'
    apply(dict(spec,enabled=False),'ingress-http-stop')
    closed(stream,reader);reader.close();stream.close()
    assert time.monotonic()-stop_started < 8, 'stop proof exceeded bound below both natural lifetimes'
    assert http()[0] == 0
    apply(spec,'ingress-http-reenable')
    pending = preview(dict(spec,enabled=False))
    dc('stop','happy');dc('start','--wait','--wait-timeout','45','happy')
    owner = login({'username':'docker-owner','password':secret})
    assert request('/api/execute',{'planId':pending['id'],'key':'ingress-stale-after-restart','confirm':True},owner)[0] != 200
    assert http() == (200,b'fixture')
    assert http(host=other_authority)[0] == 503, 'restart lost stopped match reservation'
    verify_boundaries('after-happy-restart')
    dc('stop','ingress');assert http()[0] == 0
    dc('start','ingress')
    deadline = time.monotonic()+8
    while http()[0] != 200:
        assert time.monotonic() < deadline, 'owned adapter failed restart'
        time.sleep(0.1)
    assert http() == (200,b'fixture')
    verify_boundaries('after-adapter-restart')
    print('PASS: actual host127 TCP and independently approved shared-listener business domains/port/prefix -> verified HTTPS/WS through fixed adapter; canonical preserved upstream Host and actual adapter-only XFF/http Proto replace forged headers; cancel/source/unknown Host/wrong port/Origin/CONNECT/absoluteURI/management denial, secret filtering, independent expiry/stop, pending approval invalidation and adapter/Happy restart')
