"""Regression for a fragmented successful response on an owned loopback socket."""
import contextlib
import io
import socket
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path
from business_network_publication_check import check


class PublicationProbeTests(unittest.TestCase):
    def test_fragmented_success_is_not_reported_as_unsupported(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            def serve():
                with listener.accept()[0] as connection:
                    connection.settimeout(2)
                    connection.recv(4096)
                    connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n')
                    time.sleep(0.1)
                    try:
                        connection.sendall(b'fixture')
                    except OSError:
                        pass
            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            details = {'Config': {'Cmd': []}, 'NetworkSettings': {'Ports': {
                '18084/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(port)}]}, 'Networks': {}}}
            try:
                # Connection count can remain unchanged on an existing upstream;
                # an actual successful HTTP response must reject a negative claim.
                with patch.object(Path, 'write_text'), contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(AssertionError):
                        check(details, {'listen': '10.77.0.2:18084'}, lambda: '0')
            finally:
                worker.join(timeout=3)
                self.assertFalse(worker.is_alive(), 'owned responder did not exit')


if __name__ == '__main__':
    unittest.main()
