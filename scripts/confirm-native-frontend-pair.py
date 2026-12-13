#!/usr/bin/env python3
"""Linux: confirm a v1 HTTP-01 frontend pair with two fresh local TLS handshakes.

Run as the owner, in the frontend network namespace. Provide the reviewed
--profile and two public single-CA PEM files (0600, parent 0700), each with
its independent file SHA-256. --renewed-host must be the sole renewal site.
--expect-leaf-sha256 is the independently approved new leaf DER SHA-256,
never a digest obtained from this listener. No orders, fallback, HTTP or DNS.
Sequential observations do not show simultaneous availability or upstream health.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


def need(ok):
    if not ok:
        raise ValueError("not_confirmed")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def absolute(name):
    p = Path(name)
    need(p.anchor == "/" and p.name and ".." not in p.parts and str(p) == name and "\0" not in name)
    return p


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_private(path, limit):
    p = absolute(path)
    directory = os.open("/", os.O_DIRECTORY | os.O_PATH)
    try:
        for part in p.parts[1:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH, dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        need(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700)
        info = os.stat(p.name, dir_fd=directory, follow_symlinks=False)
        need(info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_ISREG(info.st_mode)
             and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= limit)
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME, dir_fd=directory)
        with os.fdopen(fd, "rb") as src:
            need(stamp(os.fstat(fd)) == stamp(info))
            data = src.read(limit + 1)
            need(len(data) == info.st_size and stamp(os.fstat(fd)) == stamp(info)
                 == stamp(os.stat(p.name, dir_fd=directory, follow_symlinks=False)))
        return data, (stamp(parent), stamp(info))
    finally:
        os.close(directory)


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs))
    return result


def port(address):
    m = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{3,4})", address)
    need(m and 1024 <= int(m[1]) <= 65535)
    return int(m[1])


def targets(data, args):
    profile = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    need(isinstance(profile, dict) and set(profile) == {"version", "listen", "sites"}
         and type(profile["version"]) is int and profile["version"] == 1
         and isinstance(profile["sites"], list) and len(profile["sites"]) == 2)
    number = port(profile["listen"])
    files = {args.profile, args.renewed_ca, args.sibling_ca}
    sites = {}
    for site in profile["sites"]:
        required = {"host", "tlsInput", "leafSHA256"}
        need(isinstance(site, dict) and required <= set(site) and all(isinstance(v, str) for v in site.values()))
        host = site["host"]
        need(0 < len(host) <= 253 and "." in host and not host.endswith(".localhost")
             and re.search("[a-z]", host.split(".")[-1])
             and all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))
             and re.fullmatch("[0-9a-f]{64}", site["leafSHA256"]))
        renewing = host == args.renewed_host
        need(renewing not in sites)
        if renewing:
            required.update(("renewalPolicy", "http01"))
            need(required <= set(site) <= required | {"mappingDirectory"} and port(site["http01"]) != number)
        else:
            need(set(site) == required)
        for key in ("tlsInput", "renewalPolicy", "mappingDirectory"):
            if key in site:
                absolute(site[key])
                need(site[key] not in files)
                files.add(site[key])
        sites[renewing] = (host, site["leafSHA256"])
    need(args.expect_leaf_sha256 not in (sites[True][1], sites[False][1]))
    return number, ((sites[True][0], args.expect_leaf_sha256), sites[False])


def context(data):
    ca = x509.load_pem_x509_certificate(data)
    need(ca.public_bytes(Encoding.PEM) == data.replace(b"\r\n", b"\n")
         and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    try:
        need(ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign)
    except x509.ExtensionNotFound:
        pass
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name = False
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_verify_locations(cadata=ca.public_bytes(Encoding.DER))
    return ctx


def leaf(peer):
    need(not peer.session_reused)
    raw = peer.getpeercert(binary_form=True)
    need(raw)
    return digest(raw)


def dial(ctx, host, number):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect(("127.0.0.1", number))
        with ctx.wrap_socket(conn, server_hostname=host) as peer:
            return leaf(peer)


def check(args):
    need(sys.platform == "linux" and os.geteuid() != 0)
    sources = [(args.profile, 16384, args.profile_sha256),
               (args.renewed_ca, 32768, args.renewed_ca_sha256),
               (args.sibling_ca, 32768, args.sibling_ca_sha256)]
    need(all(re.fullmatch("[0-9a-f]{64}", pin) for pin in [args.expect_leaf_sha256] + [s[2] for s in sources]))
    def snapshot():
        values = []
        for name, limit, pin in sources:
            data, identity = read_private(name, limit)
            need(digest(data) == pin)
            values.append((data, identity))
        return values

    approved = snapshot()
    number, sites = targets(approved[0][0], args)
    contexts = [context(data) for data, _ in approved[1:]]
    for ctx, (host, expected) in zip(contexts, sites):
        need(snapshot() == approved)
        need(dial(ctx, host, number) == expected)
    need(snapshot() == approved)
    return {"status":"pair_observed_sequentially", "renewedLeafSHA256":sites[0][1], "siblingLeafSHA256":sites[1][1]}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("not_confirmed")


def main(argv=None):
    p = Parser(description=__doc__, allow_abbrev=False)
    for option in ("profile", "profile-sha256", "renewed-host", "expect-leaf-sha256",
                   "renewed-ca", "renewed-ca-sha256", "sibling-ca", "sibling-ca-sha256"):
        p.add_argument("--"+option, action="append", required=True)
    try:
        args = p.parse_args(argv)
        for key, values in vars(args).items():
            need(len(values) == 1)
            setattr(args, key, values[0])
        result = check(args)
    except Exception:
        print(json.dumps({"status":"not_confirmed"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
