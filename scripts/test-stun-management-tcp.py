#!/usr/bin/env python3
"""Owned Linux loopback witness for the real Happy management TCP STUN path."""
import binascii
import http.cookiejar
import json
import os
from pathlib import Path
import queue
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


def main(executable):
    observed = queue.Queue()
    active = threading.Event()

    class Reflector(socketserver.BaseRequestHandler):
        def handle(self):
            active.set()
            self.request.settimeout(2)
            with self.request.makefile("rb") as incoming:
                data = incoming.read(28)
            assert len(data) == 28 and struct.unpack("!HHI", data[:8]) == (1, 8, 0x2112A442)
            assert struct.unpack("!II", data[20:]) == (0x80280004, binascii.crc32(data[:20]) ^ 0x5354554E)
            host, port = self.client_address
            received = (host, port)
            ip = bytes(a ^ b for a, b in zip(socket.inet_aton(host), data[4:8]))
            out = struct.pack("!HH", 0x101, 12) + data[4:20] + struct.pack("!HHBBH", 0x20, 8, 0, 1, port ^ 0x2112) + ip
            self.request.sendall(out[:11])
            self.request.sendall(out[11:])
            observed.put(received)

    with tempfile.TemporaryDirectory(prefix="happy-stun-owned-") as name, socketserver.TCPServer(("127.0.0.1", 0), Reflector) as peer:
        data = Path(name)
        origin_port = socket.socket()
        with origin_port:
            origin_port.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(origin_port.getsockname()[1])
        origin = "http://" + address
        server = threading.Thread(target=peer.serve_forever, daemon=True)
        server.start()
        proc = None
        client = None

        def request(path, body=None, status=200):
            payload = None if body is None else json.dumps(body).encode()
            req = urllib.request.Request(origin + path, data=payload, headers={"Origin": origin, "Content-Type": "application/json"})
            try:
                res = client.open(req, timeout=2)
            except urllib.error.HTTPError as err:
                res = err
            with res:
                raw = res.read()
                assert res.status == status, (path, res.status)
                if raw and "application/json" in res.headers.get("Content-Type", ""):
                    return json.loads(raw)
                return raw

        def start():
            nonlocal proc, client
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            proc = subprocess.Popen([executable, "--data=" + name, "--listen=" + address], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                assert proc.poll() is None, "native Happy stopped early"
                try:
                    request("/health/ready")
                    break
                except (urllib.error.URLError, AssertionError):
                    time.sleep(0.08)
            else:
                raise AssertionError("Happy readiness not observed")
            request("/api/auth/mode")

        def stop():
            if proc and proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        try:
            start()
            # A fresh deployment is in setup mode: the witness creates its own
            # owner on the setup page's endpoint, which issues the session.
            request("/api/setup", {"username": "stun-witness", "displayName": "STUN witness",
                                   "password": "calm tcp witness stones",
                                   "confirm": "calm tcp witness stones"})
            assert b"<html" in request("/")
            profile = {"kind": "stun", "name": "test-tcp", "enabled": True, "stun": {"server": "127.0.0.1:" + str(peer.server_address[1]), "transport": "tcp", "attempts": 1, "timeoutMs": 1500}}
            assert request("/api/preview", {**profile, "stun": {**profile["stun"], "attempts": 2}}, 400)
            plan = request("/api/preview", profile)
            request("/api/execute", {"planId": plan["id"], "key": "owned-config", "confirm": True})
            p = request("/api/stun/probe-preview", {"name": profile["name"]})
            assert p["after"]["stun"] == profile["stun"]
            call = {"planId": p["id"], "key": "owned-probe", "confirm": True}
            request("/api/stun/probe-execute", {**call, "confirm": False}, 400)
            assert not active.wait(0.1)
            dispatched = request("/api/stun/probe-execute", call)
            sock = observed.get(timeout=3)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                result = request("/api/stun/probe-result", {"jobId": dispatched["id"]})
                if result["status"] != "running":
                    break
                time.sleep(0.02)
            assert result["id"] == dispatched["id"] and result["status"] == "succeeded"
            receipt = result["stun"]
            assert receipt["scope"] == "loopback-only" and receipt["transport"] == "tcp" and receipt["attempts"] == 1
            assert receipt["mapped"] == "%s:%s" % sock
            assert request("/api/stun/probe-execute", call)["id"] == result["id"]
            stop()
            start()
            request("/api/login", {"username": "stun-witness", "password": "calm tcp witness stones"})
            assert request("/api/stun/probe-result", {"jobId": result["id"]})["stun"] == receipt
            assert request("/api/stun/probe-preview", {"name": profile["name"]})["after"]["stun"] == profile["stun"]
            assert observed.empty()
            print("PASS native Happy: passive preview, explicit confirmation, real TCP Binding, exact observed source, one receipt and persisted TCP result after restart")
        finally:
            stop()
            peer.shutdown()
            server.join(2)


if __name__ == "__main__":
    main(os.path.realpath(sys.argv[1]))
