#!/usr/bin/env python3
"""Synthetic CAs, RAM-only keys, real TLS via MemoryBIO. No listener or DNS."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

spec = importlib.util.spec_from_file_location("frontend", Path(__file__).with_name("confirm-native-frontend-pair.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def issue(host, parent=None):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(parent[0].subject if parent else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(hours=1))
         .add_extension(x509.BasicConstraints(ca=parent is None, path_length=None), True))
    if parent:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
    return b.sign(parent[1] if parent else key, hashes.SHA256()), key


def pem(pair):
    return pair[0].public_bytes(serialization.Encoding.PEM)


def pin(pair):
    return pair[0].fingerprint(hashes.SHA256()).hex()


def handshake(ctx, pair, host):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fd = os.memfd_create("synthetic-frontend-tls", os.MFD_CLOEXEC)
    try:
        material = pem(pair) + pair[1].private_bytes(serialization.Encoding.PEM,
                                                     serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption())
        assert os.write(fd, material) == len(material)
        server.load_cert_chain("/proc/self/fd/" + str(fd))
    finally:
        os.close(fd)
    observed = []
    server.sni_callback = lambda sock, name, context: observed.append(name)
    ci, co, si, so = [ssl.MemoryBIO() for _ in range(4)]
    client = ctx.wrap_bio(ci, co, server_hostname=host)
    peer = server.wrap_bio(si, so, server_side=True)
    for _ in range(10):
        for party, output, inbound in ((client, co, si), (peer, so, ci)):
            try:
                party.do_handshake()
            except ssl.SSLWantReadError:
                pass
            if output.pending:
                inbound.write(output.read())
        if client.version() and peer.version():
            assert observed == [host]
            return client
    raise AssertionError("TLS handshake incomplete")


class Frontend(unittest.TestCase):
    def setUp(self):
        self.a, self.b = issue("reviewed A"), issue("reviewed B")
        self.old = issue("a.fixture.test", self.a)
        self.new = issue("a.fixture.test", self.a)
        self.other = issue("b.fixture.test", self.b)
        self.profile = dict(version=1, listen="127.0.0.1:19443", sites=[
            dict(host="b.fixture.test", tlsInput="/never/read-b", leafSHA256=pin(self.other)),
            dict(host="a.fixture.test", tlsInput="/never/read-a", leafSHA256=pin(self.old),
                 renewalPolicy="/never/renew", http01="127.0.0.1:19080", mappingDirectory="/never/map")])
        self.observed = []
        self.served = [self.new, self.other]

    def run_check(self, *, override=None, extra=(), changed=None, accept=False):
        raw = json.dumps(self.profile).encode()
        inputs = {"/private/profile": raw, "/private/a": pem(self.a), "/private/b": pem(self.b)}
        opts = {"profile": "/private/profile", "profile-sha256": sha256(raw).hexdigest(),
                "renewed-host": "a.fixture.test", "expect-leaf-sha256": pin(self.new),
                "renewed-ca": "/private/a", "sibling-ca": "/private/b",
                "renewed-ca-sha256": sha256(pem(self.a)).hexdigest(),
                "sibling-ca-sha256": sha256(pem(self.b)).hexdigest()}
        argv = [v for k, value in {**opts, **(override or {})}.items() for v in ("--"+k, value)]
        self.observed.clear()

        def dial(ctx, host, port):
            self.assertEqual(port, 19443)
            self.observed.append(host)
            if changed:
                inputs[changed] += b" "
            return app.leaf(handshake(ctx, self.served[len(self.observed)-1], host))

        def read(path, limit):
            self.assertIn(path, inputs)
            return inputs[path], "same fixture"

        out = io.StringIO()
        with patch.object(app, "read_private", side_effect=read), patch.object(app, "dial", side_effect=dial), \
                patch.object(app.socket, "socket", side_effect=AssertionError("no real socket")), redirect_stdout(out):
            self.assertEqual(app.main(argv + list(extra)), 0 if accept else 1)
        if accept:
            self.assertEqual(self.observed, ["a.fixture.test", "b.fixture.test"])
            self.assertEqual(json.loads(out.getvalue()), {"status":"pair_observed_sequentially",
                             "renewedLeafSHA256":pin(self.new), "siblingLeafSHA256":pin(self.other)})
        else:
            self.assertEqual(json.loads(out.getvalue()), {"status":"not_confirmed"})

    def test_two_real_handshakes_both_site_orders(self):
        self.run_check(accept=True)
        self.profile["sites"].reverse()
        self.run_check(accept=True)

    def test_still_old_and_unrelated_sibling_change(self):
        self.served = [self.old, self.other]
        self.run_check()
        self.assertEqual(len(self.observed), 1)
        self.served = [self.new, issue("b.fixture.test", self.b)]
        self.run_check()
        self.assertEqual(len(self.observed), 2)

    def test_valid_pin_wrong_host_or_issuer(self):
        for pair in [issue("wrong.fixture.test", self.a), issue("a.fixture.test", self.b)]:
            self.served = [pair, self.other]
            self.run_check(override={"expect-leaf-sha256":pin(pair)})
            self.assertEqual(len(self.observed), 1)

    def test_no_dial_on_wrong_approval(self):
        for option, value in [("profile-sha256","e"*64), ("renewed-host","b.fixture.test"),
                              ("expect-leaf-sha256",pin(self.old)), ("expect-leaf-sha256",pin(self.other)),
                              ("renewed-ca-sha256","e"*64), ("sibling-ca-sha256","e"*64)]:
            self.run_check(override={option:value})
            self.assertFalse(self.observed)
        self.run_check(extra=["--renewed-host","a.fixture.test"])
        self.assertFalse(self.observed)

    def test_scope_rejected_before_dial(self):
        for value in ("0.0.0.0:19443", "127.0.0.1:443", "localhost:19443", "127.0.0.1:19080"):
            self.profile["listen"] = value
            self.run_check()
            self.assertFalse(self.observed)
        self.profile["listen"] = "127.0.0.1:19443"
        self.profile["sites"][0].update(renewalPolicy="/never/also", http01="127.0.0.1:19081")
        self.run_check()
        self.assertFalse(self.observed)

    def test_dial_uses_fixed_loopback_only(self):
        with patch.object(app.socket, "getaddrinfo", side_effect=AssertionError("DNS")), \
                patch.object(app.socket, "socket") as sock, patch.object(app, "leaf", return_value="ok"), \
                patch.object(app.ssl, "SSLContext") as ctx:
            conn = sock.return_value.__enter__.return_value
            self.assertEqual(app.dial(ctx, "a.fixture.test", 19443), "ok")
            sock.assert_called_once_with(app.socket.AF_INET, app.socket.SOCK_STREAM)
            conn.connect.assert_called_once_with(("127.0.0.1", 19443))
            ctx.wrap_socket.assert_called_once_with(conn, server_hostname="a.fixture.test")
            conn.send.assert_not_called()
            conn.sendall.assert_not_called()

    def test_malformed_and_ambiguous_inputs(self):
        raw = json.dumps(self.profile).encode()
        with self.assertRaises(ValueError):
            app.targets(b'{"version":1,' + raw[1:], None)
        with self.assertRaises(ValueError):
            app.context(pem(self.a) + pem(self.b))
        with self.assertRaises(ValueError):
            app.context(pem(self.new))

    def test_input_change_withholds_success(self):
        for path in ("/private/profile", "/private/a", "/private/b"):
            self.run_check(changed=path)


class PrivateInput(unittest.TestCase):
    def test_read_only_exact_private_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "approved"
            path.write_bytes(b"reviewed")
            path.chmod(0o600)
            self.assertEqual(app.read_private(str(path), 8)[0], b"reviewed")
            with self.assertRaises(ValueError):
                app.read_private(str(path), 7)
            alias = Path(folder) / "alias"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                app.read_private(str(alias), 8)
            path.chmod(0o640)
            with self.assertRaises(ValueError):
                app.read_private(str(path), 8)
            path.chmod(0o600)
            os.link(path, Path(folder) / "linked")
            with self.assertRaises(ValueError):
                app.read_private(str(path), 8)
            self.assertEqual(path.read_bytes(), b"reviewed")


if __name__ == "__main__":
    unittest.main()
