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


def issue(key, name, parent=None, *, names=(HOST,), ca=False, usage=EKU.SERVER_AUTH,
          days=0, lifetime=1, path_length=None, restrict=None):
    now = datetime.now(timezone.utc) + timedelta(days=days)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    obj = (x509.CertificateBuilder().subject_name(subject).serial_number(x509.random_serial_number())
           .public_key(key.public_key()).not_valid_before(now - timedelta(hours=1))
           .not_valid_after(now + timedelta(hours=lifetime))
           .issuer_name(parent[0].subject if parent else subject)
           .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
               (parent[1] if parent else key).public_key()), False)
           .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True))
    if restrict:
        obj = obj.add_extension(x509.NameConstraints([x509.DNSName(restrict)], None), True)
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
            self.assertEqual(r.stdout, pem(cert or self.leaf))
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

    def check_pair(self, previous, new, issuers, *, accept=False, flags=None):
        options = ("--renewed-from-leaf-sha256", pin(previous),
                   "--expect-root-sha256", pin(issuers[-1]))
        self.run_tool(b"".join(map(pem, [previous, new, *issuers])), cert=new,
                      extra=options if flags is None else flags, accept=accept)

    def test_resumed_key_and_validity_continuity(self):
        new = issue(self.key, HOST, self.parent, lifetime=2)
        self.check_pair(self.leaf, new, [self.parent[0]], accept=True)
        self.check_pair(new, self.leaf, [self.parent[0]])
        self.check_pair(self.leaf, issue(ec.generate_private_key(ec.SECP256R1()),
                                         HOST, self.parent, lifetime=2), [self.parent[0]])
        for kwargs in ({"days": -1}, {"days": 1}, {"names": ("other.test",)},
                       {"usage": EKU.CLIENT_AUTH}):
            self.check_pair(issue(self.key, HOST, self.parent, **kwargs), new, [self.parent[0]])

    def test_resumed_requires_every_independent_pin(self):
        new = issue(self.key, HOST, self.parent, lifetime=2)
        old_flag = ("--renewed-from-leaf-sha256", pin(self.leaf))
        root_flag = ("--expect-root-sha256", pin(self.parent[0]))
        for options in (old_flag, root_flag, old_flag + root_flag + root_flag,
                        old_flag + ("--expect-root-sha256", pin(new)),
                        ("--renewed-from-leaf-sha256", pin(new)) + root_flag):
            self.check_pair(self.leaf, new, [self.parent[0]], flags=options)
        self.run_tool(pem(self.leaf) + pem(new) + self.chain,
                      extra=old_flag + root_flag)
        self.run_tool(pem(new) + self.chain, cert=new, extra=old_flag + root_flag)
        self.run_tool(pem(self.leaf) + pem(new) + self.chain + b"PRIVATE_FIXTURE",
                      cert=new, extra=old_flag + root_flag)

    def test_resumed_full_server_path_not_only_adjacent_signatures(self):
        for restriction in (None, "other.test"):
            key = ec.generate_private_key(ec.SECP256R1())
            ca = issue(key, "Intermediate", self.parent, ca=True, restrict=restriction)
            old = issue(self.key, HOST, (ca, key))
            new = issue(self.key, HOST, (ca, key), lifetime=2)
            self.check_pair(old, new, [ca, self.parent[0]], accept=restriction is None)
            self.check_pair(old, new, [ca])
            self.check_pair(old, new, [self.parent[0]])

    def test_resumed_rejects_excess_intermediate_depth(self):
        key = ec.generate_private_key(ec.SECP256R1())
        ca = issue(key, "No subordinate CA", self.parent, ca=True, path_length=0)
        sub_key = ec.generate_private_key(ec.SECP256R1())
        sub = issue(sub_key, "Subordinate", (ca, key), ca=True)
        previous = issue(self.key, HOST, (sub, sub_key))
        candidate = issue(self.key, HOST, (sub, sub_key), lifetime=2)
        self.check_pair(previous, candidate, [sub, ca, self.parent[0]])

    def test_resumed_rejects_expired_root_and_short_curve(self):
        key = ec.generate_private_key(ec.SECP256R1())
        root = issue(key, "Expired issuer", ca=True, days=-2)
        old = issue(self.key, HOST, (root, key))
        new = issue(self.key, HOST, (root, key), lifetime=2)
        self.check_pair(old, new, [root])
        weak = ec.generate_private_key(ec.SECP224R1())
        self.check_pair(issue(weak, HOST, self.parent),
                        issue(weak, HOST, self.parent, lifetime=2), [self.parent[0]])


if __name__ == "__main__":
    unittest.main()
