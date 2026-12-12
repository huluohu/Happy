#!/usr/bin/env python3
"""Extract one pinned, current public leaf from stdin for acme-renewal-preflight.

Use an independently approved SHA-256 of the first certificate's DER, not a
digest derived from this input. This tool does not establish trust, inspect
the ledger, contact a CA, issue a certificate, or confirm deployment.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import re
import sys
import warnings

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
except ImportError:
    sys.exit("An existing trusted Python cryptography installation is required.")


def public_chain(raw):
    # Consume the whole input before emitting anything. A generic PEM reader
    # can silently skip an unwanted leading, trailing or interleaved block.
    begin, end = b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----"
    if not raw or len(raw) > 96 << 10:
        raise ValueError
    remaining = raw.replace(b"\r\n", b"\n").strip(b" \t\n")
    chain, seen, total = [], set(), 0
    while remaining:
        if not remaining.startswith(begin) or len(chain) == 5:
            raise ValueError
        body, marker, tail = remaining[len(begin):].partition(b"\n" + end)
        if not marker or (tail and tail[:1] not in b" \t\n"):
            raise ValueError
        payload = body.replace(b"\n", b"")
        der = base64.b64decode(payload, validate=True)
        total += len(der)
        if (not der or len(der) > 16 << 10 or total > 64 << 10 or der in seen
                or base64.b64encode(der) != payload):
            raise ValueError
        seen.add(der)
        cert = x509.load_der_x509_certificate(der)
        if cert.public_bytes(Encoding.DER) != der:
            raise ValueError
        if chain:
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError
            try:
                if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                    raise ValueError
            except x509.ExtensionNotFound:
                pass
            chain[-1].verify_directly_issued_by(cert)
        chain.append(cert)
        remaining = tail.strip(b" \t\n")
    if not chain:
        raise ValueError
    return chain


def selected_leaf(raw, host, pin):
    if (not re.fullmatch("[0-9a-f]{64}", pin) or len(host) > 253 or "." not in host
            or any(not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in host.split("."))):
        raise ValueError
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError
    leaf = public_chain(raw)[0]
    now = datetime.now(timezone.utc)
    if (hashlib.sha256(leaf.public_bytes(Encoding.DER)).hexdigest() != pin
            or leaf.subject.public_bytes() == leaf.issuer.public_bytes()
            or not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc
            or list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
            != [x509.DNSName(host)]):
        raise ValueError
    try:
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
    except x509.ExtensionNotFound:
        pass
    try:
        usages = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if EKU.SERVER_AUTH not in usages and EKU.ANY_EXTENDED_KEY_USAGE not in usages:
            raise ValueError
    except x509.ExtensionNotFound:
        pass
    return leaf.public_bytes(Encoding.PEM)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--host", action="append", required=True)
    parser.add_argument("--expect-leaf-sha256", action="append", required=True)
    args = parser.parse_args(argv)
    if len(args.host) != 1 or len(args.expect_leaf_sha256) != 1 or sys.stdin.isatty():
        parser.error("provide each option once and redirect a public PEM chain to stdin")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            data = selected_leaf(sys.stdin.buffer.read((96 << 10) + 1),
                                 args.host[0], args.expect_leaf_sha256[0])
    except Exception:
        # Neither parser diagnostics nor unexpected input belong in a receipt.
        sys.exit("Public chain, current leaf, host or independent fingerprint not confirmed.")
    if sys.stdout.buffer.write(data) != len(data):
        sys.exit("Public PEM output incomplete.")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main(sys.argv[1:])
