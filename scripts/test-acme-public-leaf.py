#!/usr/bin/env python3
"""Offline synthetic public chains; no service, network or persisted key."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID

TOOL = Path(__file__).resolve().with_name("acme-public-leaf.py")
HOST = "management.fixture.test"


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def issue(key, name, parent=None, *, names=(HOST,), ca=False, usage=EKU.SERVER_AUTH, days=0):
    now = datetime.now(timezone.utc) + timedelta(days=days)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    obj = (x509.CertificateBuilder().subject_name(subject).serial_number(x509.random_serial_number())
           .public_key(key.public_key()).not_valid_before(now - timedelta(hours=1))
           .not_valid_after(now + timedelta(hours=1))
           .issuer_name(parent[0].subject if parent else subject)
           .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        obj = (obj.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
               .add_extension(x509.ExtendedKeyUsage([usage]), False))
    return obj.sign(parent[1] if parent else key, hashes.SHA256())


class PublicLeaf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = issue(root_key, "Offline issuer", ca=True)
        cls.chain = pem(root)
        cls.parent = (root, root_key)
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.leaf = issue(cls.key, HOST, cls.parent)

    def run_tool(self, data, *, cert=None, host=HOST, extra=(), accept=False):
        argv = [sys.executable, "-I", "-B", str(TOOL), "--host", host,
                "--expect-leaf-sha256", pin(cert or self.leaf), *extra]
        r = subprocess.run(argv, input=data, capture_output=True, timeout=4)
        if accept:
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, pem(self.leaf))
            self.assertEqual(r.stderr, b"")
        else:
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, b"")
            self.assertNotIn(b"PRIVATE_FIXTURE", r.stderr)

    def test_single_preflight_pem(self):
        self.run_tool(pem(self.leaf), accept=True)
        self.run_tool((pem(self.leaf) + self.chain).replace(b"\n", b"\r\n"), accept=True)

    def test_no_partial_result_or_wrong_issuer(self):
        first = pem(self.leaf)
        other = issue(ec.generate_private_key(ec.SECP256R1()), "Offline issuer", ca=True)
        for data in (b"", first + first, self.chain + first, first + pem(other),
                     b"PRIVATE_FIXTURE" + first, first + b"x" * 99000,
                     first + b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
                     first + b"-----BEGIN PRIVATE KEY-----\nPRIVATE_FIXTURE\n-----END PRIVATE KEY-----\n"):
            self.run_tool(data)

    def test_exact_host_identity_validity_and_pin(self):
        first = pem(self.leaf)
        self.run_tool(first, host="other.fixture.test")
        self.run_tool(first, cert=issue(self.key, HOST, self.parent))
        self.run_tool(first, extra=["--host", HOST])
        for options in ({"days": -2}, {"days": 2}, {"usage": EKU.CLIENT_AUTH},
                        {"names": [HOST, "extra.test"]}, {"names": ["*.fixture.test"]}):
            cert = issue(self.key, HOST, self.parent, **options)
            self.run_tool(pem(cert), cert=cert)


if __name__ == "__main__":
    unittest.main()
