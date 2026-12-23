"""Disposable local fixture only; synthetic credentials, never a user secret."""
import argparse
import http.cookiejar
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("--append", action="store_true")
parser.add_argument("--executable", required=True, help="path to a happy binary for the disposable fixture")
args = parser.parse_args()

password = "calm redaction witness stones"

with tempfile.TemporaryDirectory(prefix="happy-audit-fixture-") as data:
    os.chmod(data, 0o700)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = "http://127.0.0.1:%d" % port
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

    def post(path, body):
        request = urllib.request.Request(base + "/api/" + path, data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json", "Origin": base,
                                                  "Authorization": "Bearer SYNTHETIC_HEADER_DO_NOT_EXPORT"})
        try:
            with opener.open(request, timeout=3) as response:
                data = response.read(65537)
                if len(data) > 65536:
                    raise RuntimeError("Fixture response exceeds bound")
                return data, response.headers
        except urllib.error.HTTPError as err:
            raise RuntimeError("%s -> %s %s" % (path, err.code, err.read(200))) from None

    proc = subprocess.Popen([args.executable, "--data=" + data, "--listen=127.0.0.1:%d" % port],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            assert proc.poll() is None, "fixture Happy stopped early"
            try:
                opener.open(base + "/health/ready", timeout=2)
                break
            except (urllib.error.URLError, OSError):
                time.sleep(0.08)
        else:
            raise AssertionError("fixture readiness not observed")
        opener.open(base + "/api/auth/mode", timeout=2).read()
        post("setup", {"username": "audit-fixture", "displayName": "Audit fixture",
                       "password": password, "confirm": password})
        for index in range(1 if args.append else 30):
            name = "audit-later" if args.append else ("audit-alpha" if index % 2 == 0 else "audit-beta")
            spec = {"kind": "tcp", "name": name, "listen": "127.0.0.1:18110", "target": "127.0.0.1:19110", "enabled": False}
            plan = json.loads(post("preview", spec)[0])
            post("execute", {"planId": plan["id"], "key": plan["id"] + "-SYNTHETIC_KEY_DO_NOT_EXPORT", "confirm": True})
        page = json.loads(post("audit/query", {"limit": 25})[0])
        artifact, headers = post("audit/export", {"query": {"limit": 25, "cursor": page["cursor"]}, "locale": "zh-Hans"})
        for marker in [b"SYNTHETIC_", b"Authorization", b"audit-fixture", b"calm redaction witness stones"]:
            if marker in artifact:
                raise RuntimeError("Redaction failure in isolated fixture")
        print("Actual API: rows=%d next=%s export=%s redaction=PASS" % (len(page["entries"]), bool(page.get("nextCursor")), headers.get("Content-Type")))
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
