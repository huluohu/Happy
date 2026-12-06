#!/usr/bin/env python3
"""Native test: three independent Happy roles, same-host loopback only."""
import importlib.util
from pathlib import Path

previous = Path(__file__).with_name("test-frp-separate-peers.py")
spec = importlib.util.spec_from_file_location("owned_tcp_fixture", previous)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

import http.client
import http.server
import os
import secrets
import shlex
import signal
import subprocess
import tempfile
import threading
import time


def run_trial():
    visits = []
    release_held_request = threading.Event()
    release_rotation_request = threading.Event()

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            visits.append(self.path)
            if self.path in ("/hold-open", "/hold-before-rotation"):
                self.send_response(200)
                self.send_header("Content-Length", "16")
                self.end_headers()
                self.wfile.write(b"x")
                self.wfile.flush()
                (release_held_request if self.path == "/hold-open" else release_rotation_request).wait(8)
                return
            body = b"STCP separate visitor \x00\xff " + self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    seen = []

    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer((base.HOST, 0), Target) as target:
        root = Path(tmp)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        target_thread = threading.Thread(target=target.serve_forever, daemon=True)
        target_thread.start()
        token, shared_secret, next_secret = (secrets.token_hex(32) for _ in range(3))
        roles = ("relay", "connector", "visitor", "bad-secret", "legacy-client")
        dirs = {}
        for label in roles:
            location = base.credentials(root, label, base.CONTROL_IP if label == "relay" else None)
            dirs[label] = location
            (location / "token").write_text(token)
            if label not in ("relay", "legacy-client"):
                (location / "visitor-secret").write_text(secrets.token_hex(32) if label == "bad-secret" else shared_secret)
            for path in location.iterdir():
                path.chmod(0o600)
        (root / "owned-ca-key.pem").unlink()
        with base.reserve(base.CONTROL_IP) as a, base.reserve(base.HOST) as b, base.reserve(base.HOST) as c:
            ctl, visitor, forbidden_data = a.getsockname()[1], b.getsockname()[1], c.getsockname()[1]
        assert len({ctl, visitor, forbidden_data, target.server_port}) == 4
        env = {**os.environ, "TMPDIR": str(runtime)}

        refusal_log = root / "tcp-negative.log"
        tracing_binary = root / "owned-frpc-trace"
        tracing_binary.write_text(f"""#!/bin/sh
set -eu
test "$(sha256sum {shlex.quote(base.FRPC)} | cut -d ' ' -f1)" = {base.digest(base.FRPC)}
test "$#" -eq 2 && test "$1" = "-c" && test "$2" = "peer.toml"
umask 077
sed '/^log.disablePrintColor = true/a log.to = "{refusal_log}"' "$2" > "$2.test"
mv "$2.test" "$2"
exec {shlex.quote(base.FRPC)} "$@"
""")
        tracing_binary.chmod(0o700)

        def start(role, label, mode="stcp"):
            binary = base.FRPS if role == "relay" else base.FRPC
            if label == "legacy-client":
                binary = tracing_binary
            cmd = [base.HAPPY, "frp-peer", f"--mode={mode}", f"--role={role}", f"--binary={binary}",
                   f"--sha256={base.digest(binary)}", f"--control-ip={base.CONTROL_IP}",
                   f"--control-port={ctl}", f"--credentials={dirs[label]}"]
            if role == "connector":
                cmd.append(f"--target-port={target.server_port}")
            if role == "visitor":
                cmd.append(f"--visitor-port={visitor}")
            if mode == "tcp":
                cmd.append(f"--relay-port={forbidden_data}")
            p = subprocess.Popen(cmd, cwd=tmp, env=env, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
            seen.append(p)
            return p

        def stop(p):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
            output, errors = p.communicate(timeout=4)
            assert p.returncode == 0 and "process started" in output and not errors, (output, errors)
            assert all(x not in output for x in (token, shared_secret, next_secret))

        def replace_secret(path, secret):
            # Same private directory makes the replacement one rename.
            with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as staged:
                os.fchmod(staged.fileno(), 0o600)
                staged.write(secret)
            Path(staged.name).replace(path)

        def request(nonce):
            path = "/" + nonce
            conn = http.client.HTTPConnection(base.HOST, visitor, timeout=.55)
            try:
                conn.request("GET", path)
                response = conn.getresponse()
                return response.status == 200 and response.read() == b"STCP separate visitor \x00\xff " + path.encode()
            except (OSError, http.client.HTTPException):
                return False
            finally:
                conn.close()

        try:
            relay = start("relay", "relay")
            base.eventually(lambda: base.can_connect(base.CONTROL_IP, ctl), 6)
            assert not base.can_connect(base.HOST, ctl)
            assert not base.can_connect(base.HOST, visitor)
            connector = start("connector", "connector")
            primary = start("visitor", "visitor")
            base.eventually(lambda: request("initial"), 9)
            original = dirs["visitor"] / "visitor-secret"
            alternate = dirs["visitor"] / "same-material.tmp"
            alternate.write_text(shared_secret)
            alternate.chmod(0o600)
            alternate.replace(original)
            time.sleep(.75)
            assert request("unchanged-private-credential") and primary.poll() is None
            held = http.client.HTTPConnection(base.HOST, visitor, timeout=5)
            try:
                held.request("GET", "/hold-open")
                response = held.getresponse()
                assert response.status == 200 and response.read(1) == b"x"
                original.unlink()
                completed, errors = primary.communicate(timeout=4)
                assert primary.returncode != 0 and "frp_peer_credentials_revoked" in errors, (completed, errors)
                assert shared_secret not in completed + errors and token not in completed + errors
                try:
                    data = response.read()
                except (OSError, http.client.HTTPException):
                    pass
                else:
                    assert len(data) < 15, "old Visitor completed its outstanding request"
            finally:
                held.close()
                release_held_request.set()
            assert relay.poll() is None and connector.poll() is None
            assert not request("visitor-withdrawn") and "/visitor-withdrawn" not in visits
            with original.open("x") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(shared_secret)
            primary = start("visitor", "visitor")
            base.eventually(lambda: request("explicit-restart-after-withdrawal"), 9)
            stop(primary)
            base.eventually(lambda: not base.can_connect(base.HOST, visitor), 3)
            assert not base.can_connect(base.CONTROL_IP, visitor)
            wrong = start("visitor", "bad-secret")
            base.eventually(lambda: base.can_connect(base.HOST, visitor), 6)
            for _ in range(4):
                assert not request("wrong-secret")
            assert "/wrong-secret" not in visits
            stop(wrong)
            primary = start("visitor", "visitor")
            base.eventually(lambda: request("correct-after-wrong"), 9)
            wrong_mode = start("connector", "legacy-client", "tcp")
            # The connector carries an independently valid client certificate
            # and the same token. STCP cannot admit its ordinary TCP proxy.
            base.eventually(lambda: refusal_log.exists() and
                            "happy_stcp_proxy_not_admitted" in refusal_log.read_text(), 5)
            for _ in range(8):
                assert not base.can_connect(base.HOST, forbidden_data)
                assert not base.can_connect(base.CONTROL_IP, forbidden_data)
                assert wrong_mode.poll() is None
                time.sleep(.06)
            stop(wrong_mode)
            assert request("same-authority-still-live")
            assert not base.can_connect(base.CONTROL_IP, visitor)

            # Rotation at the connector excludes old visitor installations,
            # not just the one that locally withdrew its credential above.
            connector_key = dirs["connector"] / "visitor-secret"
            held = http.client.HTTPConnection(base.HOST, visitor, timeout=5)
            try:
                held.request("GET", "/hold-before-rotation")
                response = held.getresponse()
                assert response.status == 200 and response.read(1) == b"x"
                replace_secret(connector_key, next_secret)
                completed, errors = connector.communicate(timeout=4)
                assert connector.returncode != 0 and "frp_peer_credentials_revoked" in errors
                assert all(key not in completed + errors for key in (token, shared_secret, next_secret))
                try:
                    data = response.read()
                except (ConnectionError, http.client.IncompleteRead):
                    pass
                else:
                    assert len(data) < 15, "old key completed its outstanding request after rotation"
            finally:
                held.close()
                release_rotation_request.set()
            assert relay.poll() is None and primary.poll() is None
            assert not request("connector-awaiting-explicit-restart")
            connector = start("connector", "connector")
            # First prove readiness of the new key, then exercise the old one
            # against a known-live connector in a separate Visitor instance.
            stop(primary)
            replace_secret(original, next_secret)
            primary = start("visitor", "visitor")
            base.eventually(lambda: request("new-credential-ready"), 12)
            stop(primary)
            replace_secret(original, shared_secret)
            old = start("visitor", "visitor")
            base.eventually(lambda: base.can_connect(base.HOST, visitor), 6)
            for _ in range(4):
                assert not request("old-credential-after-rotation")
            assert "/old-credential-after-rotation" not in visits
            assert "/connector-awaiting-explicit-restart" not in visits
            stop(old)
            replace_secret(original, next_secret)
            primary = start("visitor", "visitor")
            base.eventually(lambda: request("rotated-authority-live"), 12)
            stop(relay)
            assert not request("relay-stopped") and "/relay-stopped" not in visits
            replacement = start("relay", "relay")
            base.eventually(lambda: request("fresh-after-restart"), 12)
            assert connector.poll() is None and primary.poll() is None
            assert not base.can_connect(base.CONTROL_IP, visitor)
            stop(primary)
            stop(connector)
            stop(replacement)
            for port, host in ((ctl, base.CONTROL_IP), (visitor, base.HOST), (forbidden_data, base.HOST)):
                assert not base.can_connect(host, port)
            assert not list(runtime.iterdir())
            assert (dirs["connector"] / "visitor-secret").read_text() == next_secret
            print("three separate STCP roles; wrong Visitor secret and ordinary TCP registration refused; payload via Visitor only; existing Visitor stream closed when credentials withdrawn; connector key rotation closes old stream and excludes old key; fresh request after explicit restarts")
        finally:
            release_held_request.set()
            release_rotation_request.set()
            for p in seen:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                    try:
                        p.communicate(timeout=4)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.communicate()
            target.shutdown()
            target_thread.join(2)


if __name__ == "__main__":
    for _ in range(2):
        run_trial()
