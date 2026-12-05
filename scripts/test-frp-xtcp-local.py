"""Witness Happy's native XTCP route using only temporary, owned loopback peers."""
import contextlib
import hashlib
import os
import pathlib
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

LOOPBACK = "127.0.0.1"
COOKIE = 0x2112A442
PORT_WAIT = 6
FALLBACK_SECONDS = 3.5


def bind_local(socktype=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET, socktype)
    sock.bind((LOOPBACK, 0))
    if socktype == socket.SOCK_STREAM:
        sock.listen(16)
    return sock


def responder(sock, second, deny, seen):
    while True:
        try:
            request, (ip, source_port) = sock.recvfrom(128)
            if len(request) < 20 or request[:2] != b"\x00\x01" or request[4:8] != struct.pack("!I", COOKIE):
                continue
            seen.set()
            if deny.is_set():
                continue
            mapped = struct.pack("!HHBBHI", 0x20, 8, 0, 1, source_port ^ (COOKIE >> 16),
                                 int.from_bytes(socket.inet_aton(ip), "big") ^ COOKIE)
            if second:
                mapped += struct.pack("!HHBBH4s", 0x802c, 8, 0, 1, second.getsockname()[1],
                                      socket.inet_aton(LOOPBACK))
            sock.sendto(struct.pack("!HHI", 0x0101, len(mapped), COOKIE) + request[8:20] + mapped,
                        (ip, source_port))
        except OSError:
            return


def target(sock, requests):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        try:
            with conn:
                conn.settimeout(2)
                data = conn.recv(512)
                if data:
                    requests.append(data)
                    conn.sendall(b"happy-xtcp-witness:" + data)
        except OSError:
            pass


def witness(happy, frps, frpc):
    with tempfile.TemporaryDirectory(prefix="happy-xtcp-fixture-") as tmp, contextlib.ExitStack() as resources:
        cwd = pathlib.Path(tmp)
        token, visitor_secret = secrets.token_hex(32), secrets.token_hex(32)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=5)

        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-days", "1", "-subj", "/CN=owned-loopback-fixture", "-keyout", "ca-key.pem", "-out", "ca.pem")
        creds = {}
        for role, usage in (("relay", "serverAuth"), ("connector", "clientAuth"), ("visitor", "clientAuth")):
            sub = cwd / role
            sub.mkdir(mode=0o700)
            creds[role] = sub
            key, leaf = str(sub / "role-key.pem"), str(sub / "role-cert.pem")
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=" + role, "-keyout", key, "-out", role + ".csr")
            ext = cwd / (role + ".ext")
            ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage="
                           + usage + "\nsubjectAltName=IP:" + LOOPBACK + "\n")
            openssl("x509", "-req", "-in", role + ".csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
                    "-CAcreateserial", "-days", "1", "-out", leaf, "-extfile", str(ext))
            for name, data in (("ca.pem", (cwd / "ca.pem").read_bytes()),
                               ("token", token.encode()), ("visitor-secret", visitor_secret.encode())):
                (sub / name).write_bytes(data)
            for file in sub.iterdir():
                file.chmod(0o600)
        primary = resources.enter_context(bind_local(socket.SOCK_DGRAM))
        alternate = resources.enter_context(bind_local(socket.SOCK_DGRAM))
        backend = resources.enter_context(bind_local())
        with bind_local() as control_reservation, bind_local() as visitor_reservation:
            control, access = control_reservation.getsockname()[1], visitor_reservation.getsockname()[1]
        deny, first_seen, alternate_seen = threading.Event(), threading.Event(), threading.Event()
        requests = []
        for f, args in ((responder, (primary, alternate, deny, first_seen)),
                        (responder, (alternate, None, deny, alternate_seen)),
                        (target, (backend, requests))):
            threading.Thread(target=f, args=args, daemon=True).start()

        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=4)

        def launch(role, label, *additional):
            exe = frps if role == "relay" else frpc
            digest = hashlib.sha256(exe.read_bytes()).hexdigest()
            log = resources.enter_context(open(cwd / (label + ".log"), "wb"))
            cmd = [str(happy), "frp-peer", "--mode=xtcp-local", "--role=" + role, "--binary=" + str(exe),
                   "--sha256=" + digest, "--control-ip=" + LOOPBACK, "--control-port=" + str(control),
                   "--credentials=" + str(creds[role]), *additional]
            proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                    env={"PATH": "/usr/bin:/bin", "LANG": "C"})
            resources.callback(stop, proc)
            end = time.monotonic() + PORT_WAIT
            while time.monotonic() < end and proc.poll() is None:
                if "process started" in (cwd / (label + ".log")).read_text(errors="replace"):
                    return proc
                time.sleep(0.025)
            raise AssertionError(f"{label} failed to start: " + (cwd / (label + ".log")).read_text(errors="replace"))

        def ready(port):
            end = time.monotonic() + PORT_WAIT
            while time.monotonic() < end:
                try:
                    with socket.create_connection((LOOPBACK, port), timeout=0.1):
                        return
                except OSError:
                    time.sleep(0.025)
            raise AssertionError(f"owned loopback port {port} was not listening")

        def request(data, deadline):
            with socket.create_connection((LOOPBACK, access), timeout=deadline) as conn:
                conn.sendall(data)
                reply = bytearray()
                while len(reply) < len(data) + len(b"happy-xtcp-witness:"):
                    piece = conn.recv(512)
                    if not piece:
                        break
                    reply.extend(piece)
                assert reply == b"happy-xtcp-witness:" + data, reply

        stun = "--stun-port=" + str(primary.getsockname()[1])
        relay = launch("relay", "relay")
        ready(control)
        connector = launch("connector", "connector", stun, "--target-port=" + str(backend.getsockname()[1]))
        first = launch("visitor", "visitor-direct", stun, "--visitor-port=" + str(access))
        ready(access)
        start = time.monotonic()
        request(b"direct-\x00\xff", 2.8)
        direct_time = time.monotonic() - start
        assert direct_time < FALLBACK_SECONDS and alternate_seen.is_set(), direct_time
        stop(first)
        deny.set()
        first_seen.clear()
        alternate_seen.clear()
        second = launch("visitor", "visitor-fallback", stun, "--visitor-port=" + str(access))
        ready(access)
        start = time.monotonic()
        request(b"fallback-\xff\x00", 7)
        fallback_time = time.monotonic() - start
        assert fallback_time >= FALLBACK_SECONDS - 0.03 and first_seen.is_set() and not alternate_seen.is_set()
        assert requests == [b"direct-\x00\xff", b"fallback-\xff\x00"], requests
        assert all(p.poll() is None for p in (relay, connector, second))
        print(f"Happy native loopback: XTCP exact bytes ({direct_time:.2f}s), "
              f"STCP fallback exact bytes with STUN unavailable ({fallback_time:.2f}s), no duplicate requests")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: test-frp-xtcp-local.py HAPPY FRPS FRPC")
    witness(*(pathlib.Path(p).resolve(strict=True) for p in sys.argv[1:]))
