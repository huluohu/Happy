#!/usr/bin/env python3
"""Native Linux witness: loss of the Happy supervisor must close real STCP data."""
import contextlib
import http.client
import http.server
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import subprocess
import tempfile
import threading
import time

spec = importlib.util.spec_from_file_location(
    "owned_peer_fixture", Path(__file__).with_name("test-frp-separate-peers.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
BODY = b"owned isolated FRP target\x00\xff"


def run_trial():
    release = threading.Event()
    visits = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            visits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            if self.path == "/held-before-crash":
                self.wfile.write(BODY[:1])
                self.wfile.flush()
                release.wait(10)
                return
            self.wfile.write(BODY)

        def log_message(self, *_):
            pass

    with contextlib.ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
        target = cleanup.enter_context(http.server.ThreadingHTTPServer((base.HOST, 0), Target))
        threading.Thread(target=target.serve_forever, daemon=True).start()
        cleanup.callback(target.shutdown)
        cleanup.callback(release.set)
        token, secret = secrets.token_hex(32), secrets.token_hex(32)
        for role in ("relay", "connector", "visitor"):
            folder = base.credentials(root, role, base.CONTROL_IP if role == "relay" else None)
            (folder / "token").write_text(token)
            if role != "relay":
                (folder / "visitor-secret").write_text(secret)
            for entry in folder.iterdir():
                entry.chmod(0o600)
        (root / "owned-ca-key.pem").unlink()
        with base.reserve(base.CONTROL_IP) as peer, base.reserve(base.HOST) as local:
            control, visitor = peer.getsockname()[1], local.getsockname()[1]

        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        def start(role, options):
            exe = base.FRPS if role == "relay" else base.FRPC
            proc = subprocess.Popen(
                [base.HAPPY, "frp-peer", "--mode=stcp", f"--role={role}", f"--binary={exe}",
                 f"--sha256={base.digest(exe)}", f"--credentials={root / role}",
                 f"--control-ip={base.CONTROL_IP}", f"--control-port={control}", *options],
                env={**os.environ, "TMPDIR": str(root)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cleanup.callback(stop, proc)
            return proc

        def get(path):
            con = http.client.HTTPConnection(base.HOST, visitor, timeout=.8)
            try:
                con.request("GET", path)
                response = con.getresponse()
                return response.status == 200 and response.read() == BODY
            except (OSError, http.client.HTTPException):
                return False
            finally:
                con.close()

        def expect_transfer(path):
            end = time.monotonic() + 18
            while time.monotonic() < end:
                if get(path):
                    return
                time.sleep(.2)
            raise AssertionError("an approved fresh request did not reach the owned target")

        def owned_child(parent):
            result = []
            for proc in Path("/proc").iterdir():
                if not proc.name.isdigit():
                    continue
                try:
                    status = (proc / "stat").read_text().rsplit(")", 1)[1].split()
                    if int(status[1]) == parent and (proc / "exe").resolve().parent.parent == root:
                        result.append(proc)
                except (OSError, ValueError, IndexError):
                    continue
            assert len(result) == 1, result
            return result[0]

        def reap_if_orphaned(child):
            # Only the exact test child's executable in this temporary tree.
            try:
                if (child / "exe").resolve().parent.parent == root:
                    os.kill(int(child.name), signal.SIGKILL)
            except OSError:
                pass

        relay = start("relay", [])
        connector = start("connector", [f"--target-port={target.server_port}"])
        supervisor = start("visitor", [f"--visitor-port={visitor}"])
        expect_transfer("/before-supervisor-crash")
        child = owned_child(supervisor.pid)
        cleanup.callback(reap_if_orphaned, child)

        con = http.client.HTTPConnection(base.HOST, visitor, timeout=4)
        cleanup.callback(con.close)
        con.request("GET", "/held-before-crash")
        response = con.getresponse()
        assert response.status == 200 and response.read(1) == BODY[:1]
        supervisor.kill()
        assert supervisor.wait(4) == -signal.SIGKILL
        try:
            response.read(1)
        except (ConnectionResetError, BrokenPipeError, http.client.IncompleteRead):
            pass
        else:
            assert response.isclosed(), "the existing target flow survived supervisor death"
        for _ in range(3):
            assert not get("/crashed-visitor"), "new traffic still forwarded after supervisor death"
            time.sleep(.25)
        assert "/crashed-visitor" not in visits and visits.count("/held-before-crash") == 1
        assert relay.poll() is None and connector.poll() is None
        start("visitor", [f"--visitor-port={visitor}"])
        expect_transfer("/only-after-explicit-restart")
        assert "/only-after-explicit-restart" in visits
        print("PASS supervisor SIGKILL ends held STCP flow, blocks new traffic, and requires an explicit restart")


if __name__ == "__main__":
    run_trial()
