#!/usr/bin/env python3
"""End-to-end witness for exact Happy binary and official frp binaries."""
import hashlib
import http.client
import http.server
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

happy, frps, frpc = map(lambda x: str(Path(x).resolve()), sys.argv[1:4])
mode = sys.argv[4] if len(sys.argv) > 4 else "tcp"
addr = "127.0.0.1"
fixture = b"happy FRP product CLI through the official pair\0\xff\n"
def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/owned-witness":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(fixture)))
        self.end_headers()
        self.wfile.write(fixture)
    def log_message(self, *_): pass

def free_port():
    with socket.socket() as reservation:
        reservation.bind((addr, 0))
        return reservation.getsockname()[1]

def assert_closed(port):
    for _ in range(60):
        try:
            with socket.create_connection((addr, port), .1):
                pass
        except OSError:
            return
        time.sleep(.06)
    raise RuntimeError("supervised listener did not close")

def child_pid(parent, role):
    ids = subprocess.run(
        ["ps", "-o", "pid=", "--ppid", str(parent)], text=True, capture_output=True
    ).stdout.split()
    for candidate in ids:
        try:
            argv = (Path("/proc") / candidate / "cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if len(argv) >= 3 and argv[2] == (role + ".toml").encode():
            return int(candidate)
    return None


def verify_traffic(p, log, relay, replacement_role=None, previous=None):
    deadline = time.monotonic() + 9
    while time.monotonic() < deadline:
        if p.poll() is not None:
            log.seek(0)
            raise RuntimeError("Happy ended early: " + log.read())
        if replacement_role and child_pid(p.pid, replacement_role) in (None, previous):
            time.sleep(.07)
            continue
        try:
            c = http.client.HTTPConnection(addr, relay, timeout=.5)
            try:
                c.request("GET", "/owned-witness")
                response = c.getresponse()
                if response.status == 200 and response.read() == fixture:
                    print("Happy supervised FRP", mode, "exact HTTP payload", hashlib.sha256(fixture).hexdigest())
                    return
            finally:
                c.close()
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.07)
    log.seek(0)
    raise RuntimeError("traffic never reached the target: " + log.read())


with tempfile.TemporaryDirectory(prefix="happy-frp-product-witness-") as tmp, http.server.ThreadingHTTPServer((addr,0),Target) as target:
    threading.Thread(target=target.serve_forever, daemon=True).start()
    ctl, relay = free_port(), free_port()
    while relay == ctl:
        relay = free_port()
    args = [happy, "frp-local", f"--frps-binary={frps}", f"--frpc-binary={frpc}",
            f"--frps-sha256={digest(frps)}", f"--frpc-sha256={digest(frpc)}",
            f"--control-port={ctl}", f"--relay-port={relay}", f"--target-port={target.server_port}"]
    if mode != "tcp":
        args.append("--mode="+mode)
    env = dict(os.environ, TMPDIR=tmp)
    for attempt in range(2):
        with open(Path(tmp)/"happy.log", "w+") as log:
            p = subprocess.Popen(args, cwd=tmp, env=env, stdout=log, stderr=log)
            try:
                verify_traffic(p, log, relay)
                for role in ("frpc", "visitor") if mode == "stcp" else ("frpc",):
                    old = child_pid(p.pid, role)
                    assert old is not None
                    os.kill(old, signal.SIGKILL)
                    verify_traffic(p, log, relay, role, old)
                    print("Recovered after", role, "exit in the same Happy process")
            finally:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                    try: p.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                        raise RuntimeError("Happy did not join child lifecycles")
            if p.returncode != 0: raise RuntimeError(f"Happy stop code {p.returncode}")
            assert_closed(relay)
            assert_closed(ctl)
            if list(Path(tmp).glob("happy-private-frp-*")):
                raise RuntimeError("temporary TLS/token/binaries retained")
    with open(Path(tmp)/"repeated-fault.log", "w+") as log:
        p = subprocess.Popen(args, cwd=tmp, env=env, stdout=log, stderr=log)
        try:
            verify_traffic(p, log, relay)
            for attempt in range(4):
                old = child_pid(p.pid, "frpc")
                assert old is not None
                os.kill(old, signal.SIGKILL)
                if attempt < 3:
                    verify_traffic(p, log, relay, "frpc", old)
            if p.wait(timeout=4) == 0:
                raise RuntimeError("restart budget exhaustion reported success")
            log.seek(0)
            if "frp_local_frpc_restart_limit" not in log.read():
                raise RuntimeError("restart budget exhaustion was not explicit")
        finally:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                p.wait(timeout=4)
    assert_closed(relay)
    assert_closed(ctl)
    if list(Path(tmp).glob("happy-private-frp-*")):
        raise RuntimeError("connector budget exhaustion left temporary custody")
    print("Fourth connector failure stops the session and removes listeners and credentials")
    wrong = [item if not item.startswith("--frpc-sha256=") else "--frpc-sha256="+"0"*64 for item in args]
    denied = subprocess.run(wrong, cwd=tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=6)
    if denied.returncode == 0 or denied.stdout or b"frp_local_binary_unavailable" not in denied.stderr:
        raise RuntimeError("mismatched FRP executable was not safely refused")
    assert_closed(ctl)
    assert_closed(relay)
    if list(Path(tmp).glob("happy-private-frp-*")):
        raise RuntimeError("rejected executable left temporary custody")
    print("wrong executable SHA-256 rejected before listener admission")
    target.shutdown()
    print("Happy stopped both listeners and removed temporary material; a new run relayed again")
