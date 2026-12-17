"""Proof against the shipped init hook using only owned local listeners."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


INIT = Path(__file__).resolve().parents[1]/"files/happy.init"
SERVER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl
import sys
import time

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"status":"ready"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

address, key, cert = sys.argv[1:]
if address == "none":
    print("0", flush=True)
    time.sleep(15)
else:
    with HTTPServer((address, 0), Handler) as server:
        if key:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        print(server.server_port, flush=True)
        server.serve_forever()
"""
JSONFILTER = """
import json
import sys
args = sys.argv[1:]
assert len(args) == 4 and args[0] == "-s" and args[2] == "-e", args
instance = json.loads(args[1])["happy"]["instances"]["instance1"]
keys = {"@.happy.instances.instance1.running": "running", "@.happy.instances.instance1.pid": "pid"}
print(json.dumps(instance[keys[args[3]]]))
"""
PROBE = """
import ssl
import sys
import urllib.request
transport, port, ca = sys.argv[1:]
handlers = [urllib.request.ProxyHandler({})]
if transport == "https":
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
with urllib.request.build_opener(*handlers).open(f"{transport}://127.0.0.1:{port}/health/ready", timeout=2) as response:
    assert response.status == 200 and response.read() == b'{"status":"ready"}'
"""
CALLBACK = """
. "$1"
happy_service_context() { enabled=1; port="$PORT"; management_transport="$TRANSPORT"; data="$FIXTURE"; happy_plan=original; }
happy_same_plan() { :; }
happy_https_plan() { :; }
_procd_status() { [ "$*" = "happy instance1" ] && printf 'running\n'; }
happy_split_query() {
    if [ -n "$AFTER" ] && [ -f "$FIXTURE/probed" ]; then
        printf '%s\n' "$AFTER"
    else
        printf '%s\n' "$MANAGER"
    fi
}
jsonfilter() {
    if [ -n "$STOCK_ROOT" ]; then
        "$STOCK_ROOT/lib/ld-musl-x86_64.so.1" --library-path "$STOCK_ROOT/lib:$STOCK_ROOT/usr/lib" \
            "$STOCK_ROOT/usr/bin/jsonfilter" "$@"
    else
        "$PYTHON" -IB "$FIXTURE/jsonfilter.py" "$@"
    fi
}
awk() {
    if [ -n "$STOCK_ROOT" ]; then
        "$STOCK_ROOT/lib/ld-musl-x86_64.so.1" --library-path "$STOCK_ROOT/lib:$STOCK_ROOT/usr/lib" \
            "$STOCK_ROOT/bin/busybox" awk "$@"
    else
        command awk "$@"
    fi
}
happy_probe() {
    "$PYTHON" -IB "$FIXTURE/probe.py" "$TRANSPORT" "$PORT" "$CA" || return 1
    : > "$FIXTURE/probed"
}
health
"""


@contextmanager
def server(address="127.0.0.1", key="", cert=""):
    with subprocess.Popen([sys.executable, "-IB", "-c", SERVER, address, str(key), str(cert)],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as child:
        try:
            yield child, child.stdout.readline().strip()
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=3)


@unittest.skipUnless(sys.platform == "linux", "uses owned Linux proc/listener descriptors")
class ListenerReadiness(unittest.TestCase):
    def fixture(self, folder):
        # Only replace the installed executable pathname, never proc data.
        selected = Path(sys.executable).resolve()
        if any(c.isspace() or c in "'\"\\$;" for c in str(selected)):
            self.skipTest("unsafe fixture executable pathname")
        (folder/"happy.init").write_text(INIT.read_text().replace("/usr/sbin/happy", str(selected)))
        (folder/"probe.py").write_text(PROBE)
        (folder/"jsonfilter.py").write_text(JSONFILTER)

    def health(self, fixture, child, port, transport, ca, *, after=None):
        def reply(process):
            return json.dumps({"happy": {"instances": {"instance1": {"running": True, "pid": process.pid}}}})
        env = {"PATH": "/usr/bin:/bin", "PORT": port, "FIXTURE": str(fixture), "TRANSPORT": transport,
               "CA": str(ca), "MANAGER": reply(child), "AFTER": reply(after) if after is not None else "",
               "PYTHON": sys.executable, "STOCK_ROOT": os.environ.get("HAPPY_OPENWRT_STOCK_TEST_ROOT", "")}
        if env["STOCK_ROOT"]:
            root = Path(env["STOCK_ROOT"])
            shell = [str(root/"lib/ld-musl-x86_64.so.1"), "--library-path", f"{root}/lib:{root}/usr/lib",
                     str(root/"bin/busybox"), "ash"]
        else:
            shell = ["/bin/sh"]
        return subprocess.run([*shell, "-c", CALLBACK, "owned-health", str(fixture/"happy.init")],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12)

    def verify_protocol(self, transport):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.fixture(folder)
            ca = key = ""
            if transport == "https":
                openssl = shutil.which("openssl")
                if openssl is None:
                    self.skipTest("openssl required for an owned private TLS fixture")
                key, ca = folder/"server.key", folder/"management-ca.pem"
                subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                                "-nodes", "-days", "1", "-subj", "/CN=owned-OpenWrt-fixture",
                                "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(ca)],
                               check=True, capture_output=True, timeout=10)
            with server("127.0.0.1", key, ca) as (listener, port), server("none") as (unbound, _):
                self.assertTrue(port)
                got = self.health(folder, listener, port, transport, ca)
                self.assertEqual(got.returncode, 0, got.stderr)
                self.assertTrue((folder/"probed").is_file())
                (folder/"probed").unlink()
                # Same managed executable, process alive, wrong listener owner.
                got = self.health(folder, unbound, port, transport, ca)
                self.assertNotEqual(got.returncode, 0, "reported a foreign responder ready")
                self.assertFalse((folder/"probed").exists())
                self.assertIsNone(listener.poll())
                client = subprocess.run([sys.executable, "-IB", str(folder/"probe.py"),
                                         transport, port, str(ca)], capture_output=True, timeout=5)
                self.assertEqual(client.returncode, 0, client.stderr)
                got = self.health(folder, listener, port, transport, ca, after=unbound)
                self.assertNotEqual(got.returncode, 0, "lost instance during real probe")
                self.assertTrue((folder/"probed").is_file())
                self.assertIsNone(listener.poll())

    def test_owned_http_and_foreign_responder(self):
        self.verify_protocol("http")

    def test_owned_https_and_foreign_responder(self):
        self.verify_protocol("https")

    def test_wildcard_is_not_literal_loopback_admission(self):
        with tempfile.TemporaryDirectory() as tmp, server("0.0.0.0") as (listener, port):
            folder = Path(tmp)
            self.fixture(folder)
            got = self.health(folder, listener, port, "http", "")
            self.assertNotEqual(got.returncode, 0, "reported a wildcard-owned listener ready")
            self.assertFalse((folder/"probed").exists())
