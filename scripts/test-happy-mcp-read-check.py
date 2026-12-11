#!/usr/bin/env python3
"""Small subprocess contract check for the native read-only operator helper."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HELPER = Path(__file__).resolve().with_name("happy-mcp-read-check.py")
# A fixture for the helper's process contract, not an MCP server or grant authority.
STUB = r"""
import json,os,stat,sys
assert sys.argv[1:3]==['--mcp-stdio','--mcp-credential-file'] and len(sys.argv)==4
assert all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0,1))
mode = open(sys.argv[3]).read()
discovery={"supportedVersions":["2026-07-28"]}
tools={"tools":[{"name":"happy.services.read"}]}
r={"isError":False,"structuredContent":{"services":[{"name":"alpha"}]}}
for expected, result in (("server/discover",discovery),("tools/list",tools),("tools/call",r)):
    q=json.loads(sys.stdin.readline())
    assert q["method"] == expected
    if expected=="tools/call":
        assert q["params"]["name"]=="happy.services.read" and q["params"]["arguments"]=={}
        if mode=="denied": result={"isError":True}
        if mode=="extra": result["structuredContent"]["services"].append({"name":"beta"})
    print(json.dumps({"jsonrpc":"2.0","id":q["id"],"result":result}),flush=True)
assert not sys.stdin.readline()
"""


@unittest.skipUnless(sys.platform == "linux", "native Linux check")
class ReadCheck(unittest.TestCase):
    def test_exact_alias_and_refusal_outputs(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            runner = d / HELPER.name
            shutil.copyfile(HELPER, runner)
            happy = d / "happy"
            happy.write_text(f"#!{sys.executable}\n" + STUB)
            happy.chmod(0o700)
            credential = d / "credential"
            fd = os.open(credential, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
            for mode, alias, allowed in (
                ("allowed", "alpha", True), ("allowed", "beta", False),
                ("denied", "alpha", False), ("extra", "alpha", False),
            ):
                with self.subTest(mode=mode, alias=alias):
                    credential.write_text(mode)
                    p = subprocess.run(
                        [sys.executable, str(runner), "--credential", str(credential),
                         "--expect-service", alias],
                        capture_output=True, text=True, timeout=8,
                    )
                    self.assertEqual(
                        (p.returncode, p.stdout, p.stderr),
                        (0, "mcp_read_check_ok\n", "") if allowed else
                        (1, "", "mcp_read_check_unconfirmed\n"),
                    )


if __name__ == "__main__":
    unittest.main()
