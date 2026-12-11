#!/usr/bin/env python3
"""Verify one expected service through an existing native Linux MCP grant."""
import argparse
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time

VERSION = "2026-07-28"
TOOL = "happy.services.read"
LIMIT = 64 * 1024


def call(proc, request_id, method, extra, deadline):
    params = {"_meta": {
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    }, **extra}
    envelope = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    proc.stdin.write(json.dumps(envelope).encode() + b"\n")
    proc.stdin.flush()
    raw = bytearray()
    while not raw.endswith(b"\n"):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
            raise ValueError("response timeout")
        chunk = os.read(proc.stdout.fileno(), min(4096, LIMIT + 1 - len(raw)))
        if not chunk:
            raise ValueError("incomplete response")
        raw.extend(chunk)
        if len(raw) > LIMIT:
            raise ValueError("response too large")
    value = json.loads(raw)
    if value.get("jsonrpc") != "2.0" or value.get("id") != request_id:
        raise ValueError("unexpected response")
    return value["result"]


def check(credential, expected):
    if sys.platform != "linux":
        return False
    # No executable option, lookup through PATH, client code or arbitrary tool.
    # The operator puts this helper alongside their trusted Happy executable.
    happy = Path(__file__).resolve().with_name("happy")
    cutoff = time.monotonic() + 6
    with subprocess.Popen(
        [str(happy), "--mcp-stdio", "--mcp-credential-file", credential],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            discover = call(proc, 1, "server/discover", {}, cutoff)
            if VERSION not in discover["supportedVersions"]:
                return False
            listed = call(proc, 2, "tools/list", {}, cutoff)
            if [tool["name"] for tool in listed["tools"]] != [TOOL]:
                return False
            result = call(proc, 3, "tools/call", {"name": TOOL, "arguments": {}}, cutoff)
            if result.get("isError") is not False:
                return False
            rows = result["structuredContent"]["services"]
            if len(rows) != 1 or rows[0]["name"] != expected:
                return False
            proc.stdin.close()
            return proc.wait(timeout=max(0, cutoff - time.monotonic())) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credential", required=True)
    parser.add_argument("--expect-service", required=True)
    args = parser.parse_args()
    if not Path(args.credential).is_absolute() or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", args.expect_service
    ):
        parser.error("an absolute credential file and a single service alias are required")
    try:
        ok = check(args.credential, args.expect_service)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError):
        ok = False
    if not ok:
        print("mcp_read_check_unconfirmed", file=sys.stderr)
        return 1
    print("mcp_read_check_ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
