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
def row(name):
    return {"name":name,"kind":"tcp","enabled":True,"runtime":"running"}
r={"isError":False,"structuredContent":{"services":[row("alpha")]}}
for expected, result in (("server/discover",discovery),("tools/list",tools),("tools/call",r)):
    q=json.loads(sys.stdin.readline())
    assert q["method"] == expected
    if expected=="tools/call":
        assert q["params"]["name"]=="happy.services.read" and q["params"]["arguments"]=={}
        if mode=="denied": result={"isError":True}
        if mode=="extra": result["structuredContent"]["services"].append(row("beta"))
        if mode in ("extra-three","duplicate","malformed","reverse","invalid-name","malformed-enabled","max"):
            rosters = {
                "extra-three": ["alpha", "beta", "gamma"],
                "duplicate": ["alpha", "alpha", "beta"],
                "malformed": ["alpha", None],
                "reverse": ["beta", "alpha"],
                "invalid-name": ["alpha", "beta/other"],
                "malformed-enabled": ["alpha", "beta"],
                "max": [f"service{i:02d}" for i in range(32)],
            }
            result["structuredContent"]["services"] = [
                row(name) if name is not None else [] for name in rosters[mode]
            ]
            if mode=="malformed-enabled":
                result["structuredContent"]["services"][1]["enabled"]=1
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

    def test_full_exact_roster_refuses_overlap_extra_missing_and_duplicate(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            runner = directory / HELPER.name
            shutil.copyfile(HELPER, runner)
            happy = directory / "happy"
            happy.write_text(f"#!{sys.executable}\n" + STUB)
            happy.chmod(0o700)
            credential = directory / "credential"
            credential.touch(mode=0o600)
            for mode, wanted, allowed in (
                ("extra", ["alpha", "beta"], True),
                ("reverse", ["alpha", "beta"], True),
                ("reverse", ["beta", "alpha"], True),
                ("allowed", ["alpha", "beta"], False),
                ("extra", ["alpha", "gamma"], False),
                ("extra-three", ["alpha", "beta"], False),
                ("duplicate", ["alpha", "beta"], False),
                ("malformed", ["alpha", "beta"], False),
                ("invalid-name", ["alpha", "beta"], False),
                ("malformed-enabled", ["alpha", "beta"], False),
                ("max", [f"service{i:02d}" for i in range(32)], True),
                ("denied", ["alpha", "beta"], False),
            ):
                with self.subTest(mode=mode, wanted=wanted):
                    credential.write_text(mode)
                    argv = [sys.executable, str(runner), "--credential", str(credential)]
                    for alias in wanted:
                        argv.extend(("--expect-service", alias))
                    result = subprocess.run(argv, capture_output=True, text=True, timeout=8)
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr),
                        (0, "mcp_read_check_ok\n", "") if allowed else
                        (1, "", "mcp_read_check_unconfirmed\n"),
                    )

    def test_invalid_roster_is_refused_before_spawning_a_connector(self):
        # The connector would create a marker immediately if ever spawned.
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            runner = directory / HELPER.name
            shutil.copyfile(HELPER, runner)
            marker = directory / "connector-started"
            happy = directory / "happy"
            happy.write_text(f"#!{sys.executable}\nopen({str(marker)!r}, 'w').close()\n")
            happy.chmod(0o700)
            for aliases in (
                ["alpha", "alpha"],
                ["alpha/beta"],
                [f"service{i:02d}" for i in range(33)],
            ):
                with self.subTest(aliases=aliases):
                    argv = [
                        sys.executable, str(runner),
                        "--credential", str(directory / "unused-credential"),
                    ]
                    for alias in aliases:
                        argv.extend(("--expect-service", alias))
                    result = subprocess.run(argv, capture_output=True, text=True, timeout=8)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
