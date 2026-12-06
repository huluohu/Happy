#!/usr/bin/env python3
"""Wire witness for the exact command, with an owned UDP authority only."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

OWNER = "_acme-challenge.app.example.test"
TARGET = "_acme-challenge.auth.example.test"


def wire(name):
    return b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\x00"


def serve(sock, mode):
    query, client = sock.recvfrom(513)
    ident, flags, q, a, ns, ar = struct.unpack("!6H", query[:12])
    assert (flags, q, a, ns, ar) == (0, 1, 0, 0, 0)
    question = wire(OWNER) + struct.pack("!HH", 5, 1)
    assert query[12:] == question
    name = TARGET if mode != "wrong" else "invalid.example.test"
    value = wire(name)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(value)) + value
    flags = {"non-authoritative": 0x8000, "truncated": 0x8600}.get(mode, 0x8400)
    answers = 2 if mode == "extra" else 1
    sock.sendto(struct.pack("!6H", ident, flags, 1, answers, 0, 0) + question + answer * answers, client)
    sock.settimeout(.28)
    try:
        sock.recvfrom(513)
        raise AssertionError("the command sent more than one DNS query")
    except TimeoutError:
        pass


def exchange(binary, family, host, name, mode):
    with socket.socket(family, socket.SOCK_DGRAM) as sock, ThreadPoolExecutor(max_workers=1) as pool:
        sock.bind((host, 0))
        sock.settimeout(2.5)
        port = sock.getsockname()[1]
        endpoint = f"[{host}]:{port}" if family == socket.AF_INET6 else f"{host}:{port}"
        witness = pool.submit(serve, sock, mode)
        p = subprocess.run([binary, "acme-dns-alias-check", f"--name={name}", f"--alias={TARGET}", f"--server={endpoint}"],
                           text=True, capture_output=True, timeout=4)
        witness.result(timeout=3)
        if mode == "valid":
            assert p.returncode == 0, p.stderr
            assert json.loads(p.stdout) == dict(scope="loopback-authoritative", name=name, owner=OWNER, alias=TARGET)
        else:
            assert p.returncode != 0 and not p.stdout and "no_exact_answer" in p.stderr, p


def main():
    binary = str(Path(sys.argv[1]).resolve())
    for proto, ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        exchange(binary, proto, ip, "app.example.test", "valid")
        exchange(binary, proto, ip, "*.app.example.test", "valid")
    for mode in ("wrong", "non-authoritative", "truncated", "extra"):
        exchange(binary, socket.AF_INET, "127.0.0.1", "app.example.test", mode)
    for name, server, alias in (
        ("*.*.app.example.test", "127.0.0.1:15353", TARGET),
        ("APP.example.test", "127.0.0.1:15353", TARGET),
        ("app.example.test", "192.0.2.1:15353", TARGET),
        ("app.example.test", "127.0.0.1:15353", OWNER),
    ):
        p = subprocess.run([binary, "acme-dns-alias-check", "--name="+name, "--alias="+alias, "--server="+server],
                           capture_output=True, text=True, timeout=4)
        assert p.returncode != 0 and not p.stdout and "_usage" in p.stderr, p
    print("PASS actual IPv4/IPv6 local authority; apex and wildcard verification; wrong targets and inexact responses refused; one query")


if __name__ == "__main__":
    main()
