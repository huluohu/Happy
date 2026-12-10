#!/usr/bin/env python3
"""Independent UDP/TCP Binding witnesses against exact local fixtures only."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from zlib import crc32

COOKIE = 0x2112A442


def response(family, peer, request, case):
    assert len(request) == 28 and struct.unpack("!HHI", request[:8]) == (1, 8, COOKIE)
    assert struct.unpack("!HHI", request[20:]) == (0x8028, 4, crc32(request[:20]) ^ 0x5354554E)
    tx = request[8:20]
    if case == "redirect":
        attribute = struct.pack("!HHBBBB", 9, 4, 0, 0, 3, 0)
        return struct.pack("!HHI", 0x0111, len(attribute), COOKIE) + tx + attribute
    addr = socket.inet_pton(family, peer[0])
    mask = struct.pack("!I", COOKIE) + tx
    mapped = struct.pack("!HHBBH", 0x20, 4 + len(addr), 0, 2 if family == socket.AF_INET6 else 1,
                         peer[1] ^ (COOKIE >> 16))
    mapped += bytes(a ^ b for a, b in zip(addr, mask))
    base = struct.pack("!HHI", 0x0101, len(mapped) + 8, COOKIE) + tx + mapped
    checksum = crc32(base) ^ 0x5354554E
    return base + struct.pack("!HHI", 0x8028, 4, checksum ^ (1 if case == "bad-fingerprint" else 0))


def fixture(server, family, protocol, case):
    if protocol == "tcp":
        conn, peer = server.accept()
        with conn, conn.makefile("rb") as stream:
            conn.settimeout(3)
            reply = response(family, peer, stream.read(28), case)
            conn.sendall(reply[:7])
            conn.sendall(reply[7:])
            assert not stream.read(1), "more than one TCP request"
    else:
        request, peer = server.recvfrom(2049)
        message = response(family, peer, request, case)
        if case != "stall":
            server.sendto(message, peer)
        server.settimeout(2.15 if case == "stall" else .25)
        try:
            unexpected, _ = server.recvfrom(2049)
            raise AssertionError(f"unexpected second UDP request: {len(unexpected)} bytes")
        except TimeoutError:
            pass
    return f"[{peer[0]}]:{peer[1]}" if family == socket.AF_INET6 else f"{peer[0]}:{peer[1]}"


def exchange(binary, folder, family, protocol, case, ip, scope, pin=False, show_local=False):
    sock_type = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, sock_type) as server, ThreadPoolExecutor(max_workers=1) as pool:
        server.bind((ip, 0))
        server.settimeout(3)
        if protocol == "tcp":
            server.listen(1)
        port = server.getsockname()[1]
        endpoint = f"[{ip}]:{port}" if family == socket.AF_INET6 else f"{ip}:{port}"
        peer = pool.submit(fixture, server, family, protocol, case)
        cmd = [binary, "stun-diagnose", f"--scope={scope}", f"--transport={protocol}", f"--server={endpoint}"]
        if pin:
            cmd.append(f"--source={ip}")
        if show_local:
            cmd.append("--show-local")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=4, cwd=folder)
        if case == "good":
            assert result.returncode == 0, result.stderr
        target = peer.result(timeout=4)
        if case == "good":
            observed = json.loads(result.stdout)
            assert observed["mapped"] == target and observed["attempts"] == 1 and observed["fingerprint"] is True
            assert observed["transport"] == protocol and observed["scope"] == scope
            assert (observed.get("local") == target) if pin or show_local else ("local" not in observed)
        else:
            expected = {"redirect": "stun_redirect_unsupported", "bad-fingerprint": "stun_protocol", "stall": "stun_timeout"}[case]
            assert result.returncode != 0 and not result.stdout and expected in result.stderr, result


def monitor_fixture(server, family, changed):
    peers, transactions = [], []
    count = 3 if changed else 2
    replay = None
    for i in range(count):
        request, peer = server.recvfrom(2049)
        peers.append(peer)
        transactions.append(request[8:20])
        reported = list(peer)
        if changed and i == 2:
            reported[1] = (reported[1] % 65535) + 1
        reply = response(family, reported, request, "good")
        if changed and i == 1:
            continue
        if changed and i == 2:
            server.sendto(replay, peer)
        server.sendto(reply, peer)
        replay = reply
    assert len(set(peers)) == 1, "UDP source changed between observations"
    assert len(set(transactions)) == count, "one sample reused another transaction"
    server.settimeout(.25)
    try:
        server.recvfrom(2049)
        raise AssertionError("monitor sent more packets than requested")
    except TimeoutError:
        pass
    return peers[0]


def monitor_exchange(binary, folder, family, ip, changed, show_local=False, pin=False):
    with socket.socket(family, socket.SOCK_DGRAM) as server, ThreadPoolExecutor(max_workers=1) as pool:
        server.bind((ip, 0))
        server.settimeout(7)
        port = server.getsockname()[1]
        endpoint = f"[{ip}]:{port}" if family == socket.AF_INET6 else f"{ip}:{port}"
        witness = pool.submit(monitor_fixture, server, family, changed)
        count = 3 if changed else 2
        cmd = [binary, "stun-diagnose", "--scope=loopback", "--transport=udp",
               f"--server={endpoint}", f"--count={count}", "--interval=2s"]
        if show_local:
            cmd.append("--show-local")
        if pin:
            cmd.append(f"--source={ip}")
        run = subprocess.run(cmd,
                             capture_output=True, text=True, timeout=10, cwd=folder)
        assert run.returncode == 0, run.stderr
        peer = witness.result(timeout=8)
        mapped = f"[{peer[0]}]:{peer[1]}" if family == socket.AF_INET6 else f"{peer[0]}:{peer[1]}"
        result = json.loads(run.stdout)
        assert (result.get("local") == mapped) if show_local or pin else ("local" not in result)
        assert result["observed"] == 2 and result["intervalSeconds"] == 2
        assert result["timedOut"] == (1 if changed else 0)
        assert result["mappingChanges"] == (1 if changed else 0)
        rows = result["samples"]
        assert [row["sample"] for row in rows] == list(range(1, count + 1))
        assert rows[0]["mapped"] == mapped and rows[0]["comparison"] == "initial"
        assert rows[-1]["fingerprint"] is True and rows[-1]["comparison"] == ("changed" if changed else "same")
        assert rows[-1]["status"] == "observed" and ((rows[-1]["mapped"] != mapped) == changed)
        if changed:
            assert rows[1]["status"] == "timeout" and "mapped" not in rows[1] and "comparison" not in rows[1]


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="happy-stun-diagnose-") as folder:
        for family, ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            for protocol in ("udp", "tcp"):
                exchange(binary, folder, family, protocol, "good", ip, "loopback")
                exchange(binary, folder, family, protocol, "good", ip, "loopback", pin=True)
                exchange(binary, folder, family, protocol, "good", ip, "loopback", show_local=True)
        for protocol in ("udp", "tcp"):
            for case in ("redirect", "bad-fingerprint"):
                exchange(binary, folder, socket.AF_INET, protocol, case, "127.0.0.1", "loopback")
        exchange(binary, folder, socket.AF_INET, "udp", "stall", "127.0.0.1", "loopback")
        for tail in (
                ["--scope=public", "--transport=tcp", "--server=127.0.0.1:3478", "--show-local"],
                ["--scope=private", "--transport=udp", "--server=169.254.169.254:3478"],
                ["--scope=public", "--transport=tcp", "--server=example.invalid:3478"],
                ["--scope=loopback", "--transport=udp", "--transport=tcp"],
                ["--scope=loopback", "--transport=udp", "--server=127.0.0.1:3478", "--show-local", "--show-local"],
                ["--scope=loopback", "--transport=udp", "--server=127.0.0.1:3478", "--show-local=false"],
                ["--scope=loopback", "--transport=udp", "--server=127.0.0.1:3478", "--source=::1"],
                ["--scope=loopback", "--transport=tcp", "--server=127.0.0.1:3478", "--source=10.0.0.3"]):
            r = subprocess.run([binary, "stun-diagnose", *tail], capture_output=True, text=True, timeout=3, cwd=folder)
            assert r.returncode and not r.stdout and ("stun_invalid" in r.stderr or "stun_diagnose_usage" in r.stderr), r
        monitor_exchange(binary, folder, socket.AF_INET, "127.0.0.1", changed=True, show_local=True)
        monitor_exchange(binary, folder, socket.AF_INET6, "::1", changed=False)
        monitor_exchange(binary, folder, socket.AF_INET6, "::1", changed=False, show_local=True, pin=True)
        if len(sys.argv) > 2:
            for protocol in ("udp", "tcp"):
                exchange(binary, folder, socket.AF_INET, protocol, "good", sys.argv[2], "private")
        assert not list(Path(folder).iterdir()), "diagnostic created on-disk state"
    print("TCP/UDP IPv4 and IPv6 loopback Binding, one-request limits, redirect/fingerprint refusals and same-socket observations and opt-in local endpoints verified")


if __name__ == "__main__":
    main()
