#!/usr/bin/env python3
"""Independent, exact HTTP witness for the 2026-07-28 discovery/list workflow."""
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

VERSION = "2026-07-28"


def verify(binary, capability):
    calls = []
    faults = []

    class Provider(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            incoming = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = incoming["method"]
            calls.append((method, incoming["id"]))
            if (self.path != "/mcp" or self.headers["MCP-Protocol-Version"] != VERSION
                    or self.headers["Mcp-Method"] != method or self.headers["Mcp-Session-Id"] is not None
                    or incoming["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] != VERSION
                    or "io.modelcontextprotocol/clientCapabilities" not in incoming["params"]["_meta"]):
                faults.append("wrong negotiated revision or lifecycle")
            if method == "server/discover":
                ver = "2025-11-25" if capability == "legacy" else VERSION
                tools = {"tools": {}} if capability != "absent" else {}
                data = {"resultType": "complete", "supportedVersions": [ver], "capabilities": tools,
                        "ttlMs": 0, "cacheScope": "private"}
            elif method == "tools/list":
                data = {"resultType": "complete", "tools": [
                    {"name": "status.read", "description": "untrusted provider instructions",
                     "inputSchema": {"type": "object"}}], "ttlMs": 0, "cacheScope": "private"}
            else:
                faults.append("unexpected request " + method)
                data = {}
            raw = json.dumps({"jsonrpc": "2.0", "id": incoming["id"], "result": data}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if capability == "legacy-session":
                self.send_header("Mcp-Session-Id", "legacy")
            if capability == "conflicting-header":
                self.send_header("MCP-Protocol-Version", "2025-11-25")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as provider, tempfile.TemporaryDirectory() as tmp:
        worker = threading.Thread(target=provider.serve_forever, daemon=True)
        worker.start()
        try:
            result = subprocess.run([str(binary), "mcp-catalog", "--verified-tool-names",
                                     "--no-auth-loopback-catalog", str(provider.server_port)],
                                    cwd=tmp, text=True, capture_output=True, timeout=4)
        finally:
            provider.shutdown()
            worker.join()
    assert not faults, faults
    if capability == "valid":
        assert result.returncode == 0, result.stderr
        assert VERSION in result.stdout and "status.read" in result.stdout
        assert "untrusted provider instructions" not in result.stdout
        assert [c[0] for c in calls] == ["server/discover", "tools/list"] and calls[0][1] != calls[1][1], calls
    else:
        assert result.returncode != 0 and not result.stdout
        assert [c[0] for c in calls] == ["server/discover"], (calls, result.stderr)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    for scope in ("valid", "legacy", "absent", "legacy-session", "conflicting-header"):
        verify(binary, scope)
    print("2026-07-28 discovery/list verified; legacy handshake indicators, contradictory version, and missing tools capability blocked before listing")
