"""Only invoked by the owned disposable Compose lifecycle test."""
import json
import subprocess
import shutil
import tempfile
import time
from pathlib import Path


def check(execute, dc, request, login, image, binary, project, container, secret, ingress=False, backend_dns_only=False, backend_ipv6_only=False):
    binary = Path(binary).resolve()
    assert binary.is_file()
    details = json.loads(execute(['docker', 'inspect', container]))[0]
    networks = details['NetworkSettings']['Networks']
    business = [(name, value) for name, value in networks.items() if name.endswith('_business')]
    assert len(business) == 1
    network, own = business[0]
    assert json.loads(execute(['docker', 'network', 'inspect', network]))[0]['Internal']
    address = own['IPAddress']
    peers = []
    fixture_image = project + '-peer:local'
    architecture = json.loads(execute(['docker', 'image', 'inspect', image]))[0]['Architecture']
    assert architecture in ['arm64', 'amd64']
    platform = 'linux/' + architecture
    # Execute image-local bytes. A macOS bind-mounted Linux executable can hang
    # before exec on this macOS VM file sharing runtime; never rely on that mount.
    with tempfile.TemporaryDirectory(prefix='happy-network-peer-') as context:
        shutil.copy2(binary,Path(context)/'network-fixture')
        execute(['docker','build','--platform',platform,'--network','none','-t',fixture_image,'-f','-',context],
                ('FROM '+image+'\nCOPY network-fixture /network-fixture\n').encode())
    def peer(label, mode, selected_network=None):
        joined = selected_network or network
        name = project + '-' + label
        execute(['docker', 'run', '--platform', platform, '-d', '--name', name, '--network', joined,
                 '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                 '--pids-limit', '32', '--memory', '64m', '--user', '10001:10001',
                 '--no-healthcheck', '--entrypoint', '/network-fixture', fixture_image, mode])
        peers.append(name)
        return name, json.loads(execute(['docker', 'inspect', name]))[0]['NetworkSettings']['Networks'][joined]['IPAddress']
    def stun_peer():
        name = project + '-stun-loopback'
        execute(['docker','run','--platform',platform,'-d','--name',name,'--network','container:'+container,
                 '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                 '--pids-limit','32','--memory','64m','--user','10001:10001','--no-healthcheck',
                 '--entrypoint','/network-fixture',fixture_image,'stun-peer'])
        peers.append(name)
        for _ in range(30):
            raw=execute(['docker','logs',name]).decode().strip()
            if raw:
                return name,json.loads(raw)['server']
            time.sleep(.1)
        raise AssertionError('owned namespace STUN fixture not ready')
    def client(name, kind, endpoint, success=True, authority=None):
        command = ['docker', 'exec', name, '/network-fixture', kind, endpoint]
        if authority:
            command.append(authority)
        result = subprocess.run(command, capture_output=True, timeout=5)
        if success:
            assert result.returncode == 0 and result.stdout == b'fixture', (kind, result.stderr[-300:])
        else:
            assert result.returncode != 0, 'denied source reached upstream'
    try:
        upstream, target = peer('upstream', 'serve-ipv6' if backend_ipv6_only else 'serve-standard')
        trusted, source = peer('trusted', 'idle')
        denied, _ = peer('denied', 'idle')
        time.sleep(0.2)
        owner = login({'username': 'docker-owner', 'password': secret})
        if backend_dns_only:
            decoy, decoy_ip = peer('dns-decoy','serve-ipv6' if backend_ipv6_only else 'serve-standard')
            ranges=json.loads(execute(['docker','network','inspect',network]))[0]['IPAM']['Config']
            prefix=next(r['Subnet'] for r in ranges if ':' not in r['Subnet'])
            target6=decoy6=prefix6=None
            if backend_ipv6_only:
                target6=json.loads(execute(['docker','inspect',upstream]))[0]['NetworkSettings']['Networks'][network]['GlobalIPv6Address']
                decoy6=json.loads(execute(['docker','inspect',decoy]))[0]['NetworkSettings']['Networks'][network]['GlobalIPv6Address']
                prefix6=next(r['Subnet'] for r in ranges if ':' in r['Subnet'])
                assert target6 and decoy6 and json.loads(execute(['docker','network','inspect',network]))[0]['EnableIPv6']
            from business_network_backend_dns_check import check as check_backend_dns
            check_backend_dns(execute, dc, request, login, secret, trusted, denied, address, target, source, prefix, decoy_ip, backend_ipv6_only, target6, prefix6, decoy6)
            return

        assert json.loads(request('/api/state', opener=owner)[1])['canConfigurePrivateNetwork'] is True
        def counts():
            return execute(['docker', 'exec', trusted, '/network-fixture', 'count', target + ':19094']).decode()
        assert counts() == '0,0,0'
        management_port=details['Config']['Cmd'][details['Config']['Cmd'].index('-listen')+1].rsplit(':',1)[1]
        # Forge the correct Host: Host/Origin checks are not network isolation.
        for peer_name in [trusted,denied]:
            client(peer_name,'admin',address+':'+management_port,False,'127.0.0.1:'+management_port)
            management_address=next(v['IPAddress'] for n,v in networks.items() if n.endswith('_default'))
            client(peer_name,'admin',management_address+':'+management_port,False,'127.0.0.1:'+management_port)
        print('PASS: host loopback management works; business peers cannot reach auth/mode on either interface using forged canonical Host')
        from access_log_check import enable as enable_access, verify as verify_access
        enable_access(request, owner)
        for kind, port, remote in [('tcp', 18081, 19090), ('http', 18082, 19091), ('udp', 18083, 19092)]:
            spec = {'name': 'private-' + kind, 'kind': kind, 'enabled': True,
                    'listen': f'{address}:{port}', 'target': f'{target}:{remote}',
                    'network': {'mode': 'private-v1', 'sourceCIDRs': [source + '/32'], 'targetCIDR': target + '/32'}}
            authority = '127.0.0.1:18082' if kind == 'http' else None
            if authority:
                spec['network']['httpAuthority'] = authority
            before = counts()
            status, raw = request('/api/preview', spec, owner)
            assert status == 200, raw
            plan = json.loads(raw)
            assert counts() == before, 'preview contacted private target'
            client(trusted, kind, spec['listen'], False, authority)
            assert request('/api/execute', {'planId': plan['id'], 'key': 'private-' + kind, 'confirm': True}, owner)[0] == 200
            client(trusted, kind, spec['listen'], True, authority)
            before = counts()
            client(denied, kind, spec['listen'], False, authority)
            assert counts() == before, 'denied source contacted upstream (including spoofed XFF)'
            changed = json.loads(json.dumps(spec))
            changed['network']['sourceCIDRs'] = [target + '/32']
            assert request('/api/preview', changed, owner)[0] == 409, 'live policy changed'
            spec['enabled'] = False
            status, raw = request('/api/preview', spec, owner)
            assert status == 200
            assert request('/api/execute', {'planId': json.loads(raw)['id'], 'key': 'stop-' + kind, 'confirm': True}, owner)[0] == 200
            client(trusted, kind, spec['listen'], False, authority)
            # Enable with a new approval, then restart the same private address.
            spec['enabled'] = True
            status, raw = request('/api/preview', spec, owner)
            assert status == 200
            assert request('/api/execute', {'planId': json.loads(raw)['id'], 'key': 'restart-' + kind, 'confirm': True}, owner)[0] == 200
        from stun_check import check as check_stun
        check_stun(request,owner,stun_peer)
        from scheduler_check import enable as enable_schedule, verify as verify_schedule
        enable_schedule(request, owner)
        from business_network_secure_check import check as check_secure
        secure_spec = check_secure(execute, request, owner, trusted, denied, address, target, source)
        from business_network_proxy_check import check as check_proxy
        check_proxy(execute, request, owner, trusted, denied, address, target, source)
        from business_network_headers_check import check as check_headers
        header_spec = check_headers(execute, request, owner, trusted, denied, address, target, source)
        from business_network_cors_check import check as check_cors
        cors_spec = check_cors(execute, request, owner, trusted, denied, address, target, source)
        from business_network_redirect_check import check as check_redirect
        redirect_spec = check_redirect(execute, request, owner, trusted, denied, address, target, source)
        if ingress:
            from business_network_ingress_check import check as check_ingress
            check_ingress(execute, dc, request, login, secret, owner, trusted, denied, address, target, secure_spec, peer)
        if details['NetworkSettings']['Ports'].get('18084/tcp'):
            from business_network_publication_check import check as probe_publication
            probe_publication(details, secure_spec, lambda: execute(['docker', 'exec', trusted, '/network-fixture', 'security-count', target + ':19094']))
        from business_network_frontend_tls_check import check as check_frontend_tls
        check_frontend_tls(execute, dc, request, login, secret, trusted, denied, address, target, source)
        dc('stop', 'happy')
        dc('start', '--wait', '--wait-timeout', '45', 'happy')
        for kind, port in [('tcp',18081),('http',18082),('udp',18083)]:
            client(trusted,kind,f'{address}:{port}',True,'127.0.0.1:18082' if kind=='http' else None)
            client(denied,kind,f'{address}:{port}',False,'127.0.0.1:18082' if kind=='http' else None)
        assert execute(['docker','exec',trusted,'/network-fixture','http',redirect_spec['listen']]) == b'/fixture-path/fixture?fixed=public', 'path template not restored after restart'
        client(denied, 'http', redirect_spec['listen'], False)
        from business_network_cors_check import assert_response as assert_cors_response
        assert_cors_response(execute, trusted, cors_spec, 'https://reader.example', 200)
        from business_network_headers_check import probe as probe_headers
        probe_headers(execute, trusted, header_spec, 'updated-public')
        client(trusted, 'ws', secure_spec['listen'])
        client(denied, 'ws', secure_spec['listen'], False)
        log_owner = login({'username': 'docker-owner', 'password': secret})
        state=json.loads(request('/api/state',opener=log_owner)[1])
        assert state['runtime']['container-stun']=='stun_configured', 'STUN startup created a listener'
        verify_access(request, log_owner, dc, secret)
        verify_schedule(request, log_owner, dc, login, secret)
        publication = 'explicit host127 ingress adapter verified' if ingress else ('loopback-only mapping observed; positive host ingress pending' if details['NetworkSettings']['Ports'].get('18084/tcp') else 'no host business ports')
        print('PASS: internal private TCP/HTTP/UDP and secure WebSocket bytes, no-contact previews, real socket source denial, spoofed headers rejected, stop-first policy, disabled listeners and restart ACL persistence; ' + publication)
    finally:
        failures=[]
        for name in reversed(peers):
            try:
                execute(['docker','rm','-f',name])
            except (AssertionError,subprocess.TimeoutExpired):
                failures.append(name)
        try:
            execute(['docker','image','rm',fixture_image])
        except (AssertionError,subprocess.TimeoutExpired):
            failures.append(fixture_image)
        assert not failures,'owned peer cleanup not confirmed: '+','.join(failures)
