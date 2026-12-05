"""Independent wire + controlling-terminal witness for the exact Happy binary."""
import contextlib
import errno
import http.server
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time

VERSION = "2026-07-28"
NAME = "test.fixture_version"
METHODS = ["server/discover", "tools/list", "tools/call"]


def trial(binary, mode):
    seen, problems = [], []

    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method = req["method"]
                seen.append(method)
                assert self.path == "/mcp"
                assert self.headers["MCP-Protocol-Version"] == VERSION
                assert self.headers["Mcp-Method"] == method
                assert self.headers["Cache-Control"] == "no-store"
                assert "Mcp-Session-Id" not in self.headers and "Authorization" not in self.headers
                assert req["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] == VERSION
                assert [6, 7, 8][len(seen)-1] == req["id"]
                if method == METHODS[0]:
                    result = dict(resultType="complete", supportedVersions=[VERSION], capabilities={"tools": {}},
                                  instructions="UNTRUSTED_PROVIDER_INSTRUCTIONS")
                elif method == METHODS[1]:
                    result = dict(resultType="complete", tools=[dict(name=NAME,
                                  inputSchema={"type": "object", "additionalProperties": False},
                                  annotations={"readOnlyHint": mode != "write"})])
                elif method == METHODS[2]:
                    assert req["params"]["name"] == self.headers["Mcp-Name"] == NAME
                    assert req["params"]["arguments"] == {}
                    assert set(req["params"]) == {"name", "arguments", "_meta"}
                    if mode == "dropped":
                        self.close_connection = True
                        return
                    result = dict(resultType="complete", isError=False,
                                  content=[dict(type="text", text="exact fixture ✓\nsecond line")])
                else:
                    raise AssertionError(method)
                body = json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (AssertionError, KeyError, ValueError, IndexError) as exc:
                problems.append(repr(exc))
                self.send_error(500)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as provider, tempfile.TemporaryDirectory() as cwd:
        thread = threading.Thread(target=provider.serve_forever, daemon=True)
        thread.start()
        args = [binary, "mcp-catalog", "--call-reviewed-local-tool", NAME,
                "--no-auth-loopback-catalog", str(provider.server_port)]
        try:
            if mode == "pipe":
                p = subprocess.run(args, input="CALL invalid\n", text=True, capture_output=True, cwd=cwd,
                                   start_new_session=True, timeout=6)
                transcript, status = p.stdout + p.stderr, p.returncode
                assert "requires_controlling_terminal" in transcript, transcript
            else:
                pid, fd = pty.fork()
                if pid == 0:
                    os.chdir(cwd)
                    os.execv(binary, args)
                buf, answered = b"", False
                deadline = time.monotonic() + 8
                try:
                    while time.monotonic() < deadline:
                        if not select.select([fd], [], [], min(0.2, max(0, deadline-time.monotonic())))[0]:
                            continue
                        try:
                            part = os.read(fd, 8192)
                        except OSError as e:
                            if e.errno == errno.EIO:
                                break
                            raise
                        if not part:
                            break
                        buf += part
                        if not answered and (m := re.search(rb"Type (CALL [0-9a-f]{16}) to authorize", buf)):
                            assert not seen
                            os.write(fd, (b"N" if mode == "cancel" else m.group(1)) + b"\n")
                            answered = True
                    else:
                        raise AssertionError("terminal deadline")
                    assert answered, buf
                    _, status = os.waitpid(pid, 0)
                    status = os.waitstatus_to_exitcode(status)
                    pid = None
                    transcript = buf.decode()
                finally:
                    os.close(fd)
                    if pid is not None:
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
            assert not problems, problems
            assert seen == {"pipe": [], "cancel": [], "write": METHODS[:2]}.get(mode, METHODS), (mode, seen)
            assert (status == 0) == (mode == "success"), transcript
            assert "UNTRUSTED_PROVIDER_INSTRUCTIONS" not in transcript
            if mode == "success":
                assert 'Provider text (untrusted): "exact fixture ✓\\nsecond line"' in transcript, transcript
            if mode == "dropped":
                assert "no_confirmed_text_result_not_retried" in transcript, transcript
            assert not os.listdir(cwd), os.listdir(cwd)
            print(mode, seen, "passed")
        finally:
            provider.shutdown()
            thread.join()


if __name__ == "__main__":
    for _ in range(2):
        for scenario in ("success", "pipe", "cancel", "write", "dropped"):
            trial(os.path.abspath(sys.argv[1]), scenario)
