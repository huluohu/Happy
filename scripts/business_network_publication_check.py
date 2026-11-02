"""Observe an owned loopback mapping, without weakening the network policy."""
import json
import http.client
import socket
from pathlib import Path


def check(details, spec, counts):
    mappings = details['NetworkSettings']['Ports']['18084/tcp']
    assert len(mappings) == 1 and mappings[0]['HostIp'] == '127.0.0.1'
    endpoint = ('127.0.0.1', int(mappings[0]['HostPort']))
    before = counts()
    result = 'no HTTP response'
    try:
        with socket.create_connection(endpoint, timeout=2) as stream:
            stream.settimeout(2)
            stream.sendall(('GET /fixture HTTP/1.1\r\nHost: ' + spec['listen'] + '\r\nConnection: close\r\n\r\n').encode())
            response = http.client.HTTPResponse(stream)
            response.begin()
            assert response.status >= 400, 'host ingress unexpectedly returned a successful business status'
            body = response.read(4097)
            assert len(body) <= 4096, 'unbounded publication probe response'
            assert b'fixture' not in body, 'host ingress unexpectedly returned a successful business response'
            result = 'HTTP ' + str(response.status)
    except (OSError, http.client.HTTPException) as error:
        result = type(error).__name__
    assert counts() == before, 'rejected publication contacted plaintext upstream'
    observation = {'scope': 'only this disposable mapping; not all engines or remote ingress',
                   'managementGuard': details['Config']['Cmd'],
                   'hostMapping': mappings, 'privateListener': spec['listen'],
                   'networks': {name: {'address': value['IPAddress'], 'gateway': value['Gateway']}
                                for name, value in details['NetworkSettings']['Networks'].items()},
                   'result': result, 'supportedDirectIngress': False,
                   'note': 'Mapping declaration is not positive ingress qualification. Management policy was not broadened.'}
    output = Path(__file__).resolve().parent.parent / 'bin/business-network/loopback-publication-observation.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(observation, indent=2) + '\n')
    print('OBSERVATION: explicit 127.0.0.1 business mapping did not produce an approved path; positive host ingress remains pending, management policy unchanged')
