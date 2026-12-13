#!/usr/bin/env python3
"""Extract one pinned, current public leaf from stdin for acme-renewal-preflight.

By default extract the first public certificate without establishing trust.
For same-key renewal verification supply both additional pins. Input order:
old leaf, new leaf, common intermediates, self-signed root. Output: new leaf.
Use only independently approved SHA-256 pins of public DER certificates.
Never reads a ledger, contacts a CA, issues or installs certificates.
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


def public_chain(raw, *, paired=False):
    # Consume the whole input before emitting anything. A generic PEM reader
    # can silently skip an unwanted leading, trailing or interleaved block.
    begin, end = b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----"
    if not raw or len(raw) > 96 << 10:
        raise ValueError
    remaining = raw.replace(b"\r\n", b"\n").strip(b" \t\n")
    chain, seen, total = [], set(), 0
    while remaining:
        if not remaining.startswith(begin) or len(chain) == 5 + int(paired):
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
        if len(chain) > int(paired):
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
    if not chain or (paired and len(chain) < 3):
        raise ValueError
    return chain


def check_leaf(leaf, host, pin, now):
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


def check_renewal(previous, candidate, issuers, host, root_pin, now):
    # Import lazily: the original extraction path need not depend on a
    # path verifier. Never fall back to adjacency or the system trust store.
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import PublicFormat
    from cryptography.x509.verification import PolicyBuilder, Store

    if not issuers or candidate.not_valid_after_utc <= previous.not_valid_after_utc:
        raise ValueError
    root = issuers[-1]
    if (hashlib.sha256(root.public_bytes(Encoding.DER)).hexdigest() != root_pin
            or root.subject != root.issuer):
        raise ValueError
    for cert in (previous, candidate, *issuers):
        key = cert.public_key()
        if not ((isinstance(key, ec.EllipticCurvePublicKey)
                 and key.curve.name in {"secp256r1", "secp384r1", "secp521r1"})
                or (isinstance(key, rsa.RSAPublicKey)
                    and 2048 <= key.key_size <= 8192 and key.public_numbers().e == 65537)):
            raise ValueError
        if (not cert.not_valid_before_utc <= now < cert.not_valid_after_utc
                or cert.signature_hash_algorithm.name not in {"sha256", "sha384", "sha512"}):
            raise ValueError
    root.verify_directly_issued_by(root)

    def spki(cert):
        return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    if spki(previous) != spki(candidate):
        raise ValueError
    verifier = (PolicyBuilder().store(Store([root])).time(now)
                .build_server_verifier(x509.DNSName(host)))
    for leaf in (previous, candidate):
        if verifier.verify(leaf, issuers[:-1]) != [leaf, *issuers]:
            raise ValueError


def selected_leaf(raw, host, pin, old_pin=None, root_pin=None):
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
    paired = old_pin is not None or root_pin is not None
    if paired and not all(re.fullmatch("[0-9a-f]{64}", p or "") for p in (old_pin, root_pin)):
        raise ValueError
    chain = public_chain(raw, paired=paired)
    now = datetime.now(timezone.utc)
    leaf = chain[1] if paired else chain[0]
    check_leaf(leaf, host, pin, now)
    if paired:
        check_leaf(chain[0], host, old_pin, now)
        check_renewal(chain[0], leaf, chain[2:], host, root_pin, now)
    return leaf.public_bytes(Encoding.PEM)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--host", action="append", required=True)
    parser.add_argument("--expect-leaf-sha256", action="append", required=True)
    parser.add_argument("--renewed-from-leaf-sha256", action="append", default=[])
    parser.add_argument("--expect-root-sha256", action="append", default=[])
    args = parser.parse_args(argv)
    if (len(args.renewed_from_leaf_sha256) != len(args.expect_root_sha256)
            or len(args.expect_root_sha256) > 1):
        parser.error("provide both renewal options once or omit both")
    if len(args.host) != 1 or len(args.expect_leaf_sha256) != 1 or sys.stdin.isatty():
        parser.error("provide each option once and redirect a public PEM chain to stdin")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            data = selected_leaf(sys.stdin.buffer.read((96 << 10) + 1),
                                 args.host[0], args.expect_leaf_sha256[0],
                                 *args.renewed_from_leaf_sha256, *args.expect_root_sha256)
    except Exception:
        # Neither parser diagnostics nor unexpected input belong in a receipt.
        sys.exit("Public chain, current leaf, host or independent fingerprint not confirmed.")
    if sys.stdout.buffer.write(data) != len(data):
        sys.exit("Public PEM output incomplete.")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main(sys.argv[1:])
