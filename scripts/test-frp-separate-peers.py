#!/usr/bin/env python3
"""Independent same-host witness for Happy relay/connector role separation."""
import hashlib
import http.client
import http.server
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HAPPY, FRPS, FRPC = (str(Path(x).resolve()) for x in sys.argv[1:4])
HOST = "127.0.0.1"
CONTROL_IP = "127.0.0.2"


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def reserve(host):
    sock = socket.socket()
    sock.bind((host, 0))
    return sock


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def credentials(root, label, host):
    ca = root / "owned-ca.pem"
    ca_key = root / "owned-ca-key.pem"
    if not ca.exists():
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", ca_key, "-out", ca, "-days", "1", "-subj", "/CN=Private FRP fixture CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    result = root / label
    result.mkdir(mode=0o700)
    leaf, key = result / "role-cert.pem", result / "role-key.pem"
    shutil.copyfile(ca, result / "ca.pem")
    req, usage = root / "leaf.req", root / "leaf.ext"
    usage.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
                     ("extendedKeyUsage=serverAuth\nsubjectAltName=IP:" + host + "\n" if host
                      else "extendedKeyUsage=clientAuth\n"))
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key, "-out", req, "-subj", "/CN=Happy-owned-" + label)
    openssl("x509", "-req", "-in", req, "-CA", ca, "-CAkey", ca_key, "-set_serial",
            str(secrets.randbits(80)+1), "-days", "1", "-out", leaf, "-extfile", usage)
    return result


def eventually(check, duration):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.065)
    raise AssertionError("deadline expired while waiting for condition")


def can_connect(host, port):
    try:
        with socket.create_connection((host, port), .15):
            return True
    except OSError:
        return False


def run_trial():
    seen = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            body = b"Happy independent FRP roles \x00\xff" + self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer((HOST, 0), Target) as target:
        root = Path(tmp)
        private_tmp = root / "runtime"
        private_tmp.mkdir(mode=0o700)
        thread = threading.Thread(target=target.serve_forever, daemon=True)
        thread.start()
        relay_creds = credentials(root, "relay-credentials", CONTROL_IP)
        cn_creds = credentials(root, "connector-credentials", None)
        mismatch_creds = credentials(root, "invalid-relay-credentials", HOST)
        bad_token = root / "bad-token-connector"
        shutil.copytree(cn_creds, bad_token)
        wrong_root = root / "alternative-authority"
        wrong_root.mkdir(mode=0o700)
        foreign = credentials(wrong_root, "foreign-connector", None)
        token = secrets.token_hex(32)
        for folder, value in ((relay_creds, token), (cn_creds, token), (mismatch_creds, token),
                              (bad_token, secrets.token_hex(32)), (foreign, token)):
            (folder / "token").write_text(value)
            for entry in folder.iterdir():
                entry.chmod(0o600)
        ca_key = root / "owned-ca-key.pem"
        ca_key.unlink()
        (wrong_root / ca_key.name).unlink()
        with reserve(CONTROL_IP) as control_res, reserve(HOST) as relay_res:
            ctl, relay = control_res.getsockname()[1], relay_res.getsockname()[1]
        assert len({ctl, relay, target.server_port}) == 3
        env = {**os.environ, "TMPDIR": str(private_tmp)}
        running = []

        def args(role, location, expected=None):
            binary = FRPS if role == "relay" else FRPC
            cmd = [HAPPY, "frp-peer", "--role=" + role, "--binary=" + binary,
                   "--sha256=" + (expected or digest(binary)), "--control-ip=" + CONTROL_IP,
                   f"--control-port={ctl}", f"--relay-port={relay}", f"--credentials={location}"]
            if role == "connector":
                cmd.append(f"--target-port={target.server_port}")
            return cmd

        def start(role, location):
            proc = subprocess.Popen(args(role, location), cwd=tmp, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            running.append(proc)
            return proc

        def observe(pid):
            result = subprocess.run(["ps", "-o", "pid=", "--ppid", str(pid)],
                                    text=True, capture_output=True)
            assert result.returncode in (0, 1) and not result.stderr
            ids = result.stdout.split()
            return int(ids[0]) if len(ids) == 1 else 0

        def stop(proc):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=4)
            assert proc.returncode == 0 and "process started" in stdout and not stderr, (stdout, stderr)
            assert token not in stdout

        def body_matches(path):
            conn = http.client.HTTPConnection(HOST, relay, timeout=.3)
            try:
                conn.request("GET", path)
                response = conn.getresponse()
                return response.status == 200 and response.read() == b"Happy independent FRP roles \x00\xff" + path.encode()
            except (OSError, http.client.HTTPException):
                return False
            finally:
                conn.close()

        try:
            for creds, expected_digest, error in ((mismatch_creds, None, "frp_peer_credentials_invalid"),
                                                    (relay_creds, "0"*64, "frp_local_binary_unavailable")):
                p = subprocess.run(args("relay", creds, expected_digest), cwd=tmp, env=env, capture_output=True,
                                   text=True, timeout=5, start_new_session=True)
                assert p.returncode and not p.stdout and error in p.stderr and token not in p.stderr, p.stderr
                assert not can_connect(CONTROL_IP, ctl)
            # Valid-looking symlinked token must be refused before binding.
            alias = root / "alias-credentials"
            shutil.copytree(relay_creds, alias)
            (alias / "token").unlink()
            (alias / "token").symlink_to(relay_creds / "token")
            p = subprocess.run(args("relay", alias), cwd=tmp, env=env, capture_output=True, text=True,
                               timeout=5)
            assert p.returncode and "frp_peer_credentials_invalid" in p.stderr
            assert not can_connect(CONTROL_IP, ctl)
            first = start("relay", relay_creds)
            eventually(lambda: can_connect(CONTROL_IP, ctl), 5)
            assert not can_connect(HOST, ctl) and not can_connect(CONTROL_IP, relay)
            for denied in (bad_token, foreign):
                bad = start("connector", denied)
                eventually(lambda: observe(bad.pid), 3)
                # The listener is only created by a completed registration.
                end = time.monotonic() + 1.3
                while time.monotonic() < end:
                    assert not can_connect(HOST, relay), denied.name
                    assert bad.poll() is None
                    time.sleep(.06)
                stop(bad)
            connector = start("connector", cn_creds)
            eventually(lambda: body_matches("/before"), 9)
            child = observe(connector.pid)
            assert child
            assert not can_connect(CONTROL_IP, relay)
            stop(first)
            eventually(lambda: not can_connect(HOST, relay), 3)
            assert not body_matches("/while-relay-down") and "/while-relay-down" not in seen
            restarted = start("relay", relay_creds)
            assert restarted.pid != first.pid
            eventually(lambda: body_matches("/fresh-after"), 12)
            assert connector.poll() is None and observe(connector.pid) == child
            assert "/while-relay-down" not in seen
            stop(connector)
            stop(restarted)
            assert not can_connect(CONTROL_IP, ctl) and not can_connect(HOST, relay)
            assert not list(private_tmp.iterdir())
            assert (cn_creds / "token").read_text() == token and (relay_creds / "token").read_text() == token
            print("pin, permissions, distinct bindings, mTLS + token refused alternatives; exact TCP bytes before/after relay restart; same connector PID")
        finally:
            for proc in running:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    try:
                        proc.communicate(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.communicate()
            target.shutdown()
            thread.join(2)


if __name__ == "__main__":
    for _ in range(2):
        run_trial()
