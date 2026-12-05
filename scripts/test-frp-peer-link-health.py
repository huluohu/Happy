#!/usr/bin/env python3
"""Opaque bytes only; owned ON-HOST relay/connector path; not a two-host witness."""
import http.client
import http.server
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

source = Path(__file__).with_name("test-frp-separate-peers.py")
spec = importlib.util.spec_from_file_location("happy_owned_tcp", source)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def trial(mode, profile):
    dropped = threading.Event()
    closed = threading.Event()
    traffic = []
    connections = []
    lock = threading.Lock()

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            traffic.append(self.path)
            body = b"Happy role recovery\x00\xff" + self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    class Bridge(socketserver.ThreadingTCPServer):
        daemon_threads = True

    class Pipe(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection((base.CONTROL_IP, control_port), 2) as upstream:
                upstream.settimeout(None)
                with lock:
                    marker = len(connections)
                    connections.append(self.request)

                def copy(src, dest):
                    try:
                        while chunk := src.recv(32768):
                            if not dropped.is_set():
                                dest.sendall(chunk)
                    except OSError:
                        pass
                    finally:
                        try:
                            dest.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                part = threading.Thread(target=copy, args=(self.request, upstream), daemon=True)
                part.start()
                try:
                    copy(upstream, self.request)
                finally:
                    part.join(3)
                    if marker == 0:
                        closed.set()

    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer((base.HOST, 0), Target) as target:
        with base.reserve(base.CONTROL_IP) as ctl, base.reserve(base.HOST) as entry:
            control_port, entry_port = ctl.getsockname()[1], entry.getsockname()[1]
        with Bridge((base.CONTROL_IP, 0), Pipe) as gate:
            gate_port = gate.server_address[1]
            assert len({gate_port, control_port, entry_port, target.server_port}) == 4
            workers = [threading.Thread(target=svc.serve_forever, daemon=True) for svc in (gate, target)]
            for worker in workers:
                worker.start()

            root = Path(tmp)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            token, visitor_secret = secrets.token_hex(32), secrets.token_hex(32)
            children = []

            def begin(role, ctl_port):
                where = base.credentials(root, role, base.CONTROL_IP if role == "relay" else None)
                (where / "token").write_text(token)
                if mode == "stcp" and role != "relay":
                    (where / "visitor-secret").write_text(visitor_secret)
                for path in where.iterdir():
                    path.chmod(0o600)
                frp = base.FRPS if role == "relay" else base.FRPC
                args = [base.HAPPY, "frp-peer", f"--mode={mode}", f"--role={role}", f"--binary={frp}",
                        f"--sha256={base.digest(frp)}", f"--control-ip={base.CONTROL_IP}",
                        f"--control-port={ctl_port}", f"--credentials={where}", f"--link-health={profile}"]
                if mode == "tcp":
                    args.append(f"--relay-port={entry_port}")
                if role == "connector":
                    args.append(f"--target-port={target.server_port}")
                if role == "visitor":
                    args.append(f"--visitor-port={entry_port}")
                proc = subprocess.Popen(args, env={**os.environ, "TMPDIR": str(runtime)},
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                children.append(proc)
                return proc

            def serve(nonce):
                path = "/" + nonce
                c = http.client.HTTPConnection(base.HOST, entry_port, timeout=.4)
                try:
                    c.request("GET", path)
                    result = c.getresponse()
                    return result.status == 200 and result.read() == b"Happy role recovery\x00\xff" + path.encode()
                except (http.client.HTTPException, OSError):
                    return False
                finally:
                    c.close()

            def child_pid(p):
                assert p.poll() is None
                out = subprocess.run(["ps", "-o", "pid=", "--ppid", str(p.pid)], check=True, text=True, capture_output=True)
                raw = out.stdout.split()
                assert len(raw) == 1
                return int(raw[0])

            def stop(p):
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                out, err = p.communicate(timeout=5)
                assert p.returncode == 0 and "process started" in out and not err, (p.returncode, out, err)
                assert token not in out and visitor_secret not in out

            try:
                begin("relay", control_port)
                base.eventually(lambda: base.can_connect(base.CONTROL_IP, control_port), 5)
                begin("connector", gate_port)
                if mode == "stcp":
                    begin("visitor", control_port)
                nonce = secrets.token_hex(6)
                base.eventually(lambda: serve("before-" + nonce), 10)
                identities = [child_pid(p) for p in children]
                assert not closed.is_set()
                start = time.monotonic()
                dropped.set()
                assert not serve("lost-" + nonce)
                assert [child_pid(p) for p in children] == identities
                if profile == "standard":
                    assert not closed.wait(13.5), "old connection closed within standard-mode comparison window"
                    dropped.clear()
                    print(f"{mode} standard: original opaque bridge connection stayed open after 14 s loss", flush=True)
                    return
                assert closed.wait(19), "existing control path not retired by FRP"
                detected = time.monotonic() - start
                assert [child_pid(p) for p in children] == identities
                assert "/lost-" + nonce not in traffic
                dropped.clear()
                start = time.monotonic()
                base.eventually(lambda: serve("after-" + nonce), 25)
                recovered = time.monotonic() - start
                assert [child_pid(p) for p in children] == identities
                assert "/before-" + nonce in traffic and "/after-" + nonce in traffic and "/lost-" + nonce not in traffic
                print(f"{mode} fast: retired blackholed control after {detected:.2f}s; fresh exact payload after {recovered:.2f}s restoration; all role and child PIDs unchanged", flush=True)
            finally:
                dropped.clear()
                for proc in reversed(children):
                    stop(proc)
                gate.shutdown()
                target.shutdown()
                for worker in workers:
                    worker.join(2)
                assert not list(runtime.iterdir()), "runtime material should be removed"


if __name__ == "__main__":
    for transport in ("tcp", "stcp"):
        for _ in range(2):
            trial(transport, "fast")
    trial("tcp", "standard")
