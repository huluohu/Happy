#!/usr/bin/env python3
"""Open real TCP sockets and test Happy's loopback Binding diagnostic."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

COOKIE = 0x2112A442


def exchange(binary, family, case, private_dir):
    address = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    with socket.socket(family) as listener:
        listener.bind((address, 0))
        listener.listen()
        listener.settimeout(2)
        peer = []
        errors = []

        def server():
            try:
                with listener.accept()[0] as conn:
                    conn.settimeout(2)
                    host, port, *_ = conn.getpeername()
                    peer.append(f"[{host}]:{port}" if family == socket.AF_INET6 else f"{host}:{port}")
                    stream = conn.makefile("rb")
                    request = stream.read(28)
                    if len(request) != 28 or struct.unpack("!HHI", request[:8]) != (1, 8, COOKIE):
                        raise RuntimeError("expected a Binding request with fingerprint")
                    tx = request[8:20]
                    if case == "stall":
                        conn.settimeout(4)
                    elif case == "oversize":
                        conn.sendall(struct.pack("!HHI", 0x0101, 4096, COOKIE) + tx)
                    else:
                        ip = socket.inet_pton(family, host)
                        mask = struct.pack("!I", COOKIE) + tx
                        payload = struct.pack("!HHBBH", 0x20, 4 + len(ip), 0,
                                              2 if family == socket.AF_INET6 else 1, port ^ (COOKIE >> 16))
                        payload += bytes(a ^ b for a, b in zip(ip, mask))
                        header = struct.pack("!HHI", 0x0101, len(payload) + 8, COOKIE) + tx
                        answer = header + payload
                        answer += struct.pack("!HHI", 0x8028, 4, zlib.crc32(answer) ^ 0x5354554e)
                        for cut in (answer[:3], answer[3:11], answer[11:20], answer[20:]):
                            conn.sendall(cut)
                            time.sleep(.02)
                    if stream.read(1):
                        raise RuntimeError("diagnostic retransmitted over TCP")
            except Exception as err:
                errors.append(err)

        worker = threading.Thread(target=server)
        worker.start()
        port = listener.getsockname()[1]
        endpoint = f"[{address}]:{port}" if family == socket.AF_INET6 else f"{address}:{port}"
        result = subprocess.run([str(binary), "stun-tcp-local", endpoint], text=True,
                                capture_output=True, timeout=4, cwd=private_dir)
        worker.join(3)
        if not any(peer):
            raise RuntimeError(f"Happy never opened the selected TCP endpoint: {result.stderr}")
        if worker.is_alive() or errors:
            raise RuntimeError(f"TCP witness failed: {errors}")
        if case in ("oversize", "stall"):
            expect = "stun_protocol" if case == "oversize" else "stun_timeout"
            assert result.returncode != 0 and not result.stdout and expect in result.stderr
            return
        assert result.returncode == 0, result.stderr
        observed = json.loads(result.stdout)
        assert observed["mapped"] == peer[0] and observed["attempts"] == 1
        assert observed["transport"] == "tcp" and observed["scope"] == "loopback-only" and observed["fingerprint"] is True


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="happy-stun-local-") as private_dir:
        for family in (socket.AF_INET, socket.AF_INET6):
            exchange(binary, family, "fragmented", private_dir)
        exchange(binary, socket.AF_INET, "oversize", private_dir)
        exchange(binary, socket.AF_INET, "stall", private_dir)
        denied = subprocess.run([str(binary), "stun-tcp-local", "192.0.2.1:3478"], text=True,
                                capture_output=True, timeout=2, cwd=private_dir)
        assert denied.returncode != 0 and "stun_invalid" in denied.stderr and not denied.stdout
        assert not list(Path(private_dir).iterdir()), "diagnostic created on-disk state"
    print("IPv4 and IPv6: fragmented TCP Binding replies report the actual source; oversized, stalled, and non-loopback cases rejected")



if __name__ == "__main__":
    main()
