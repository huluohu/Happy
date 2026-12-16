"""Candidate observations from stock APK 3.0.5; no resolver/network/installation here."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1]/"check-apk-feed-candidate.py"
COMMIT = "a"*40
VERSION = "v1.2.3"
ORIGIN = f"https://raw.githubusercontent.com/huluohu/Happy/{COMMIT}/{VERSION}/25.12/"


class Candidate(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.query = self.root/"apk-query.json"

    def row(self, arch="x86_64"):
        source = ORIGIN+arch+"/"
        return {"name":"happy", "version":"1.2.3-r0", "arch":arch,
                "repositories":[source+"packages.adb"],
                "download-url":source+f"happy-1.2.3-r0-{arch}.apk"}

    def cli(self, raw, arch="x86_64", *, commit=COMMIT, release=VERSION, expect=False):
        self.query.write_bytes(raw if isinstance(raw, bytes) else json.dumps(raw).encode()+b"\n")
        before = self.query.read_bytes(), self.query.stat().st_ctime_ns
        result = subprocess.run([sys.executable, "-IBS", SCRIPT, "--query", self.query, "--arch", arch,
                                 "--feed-commit", commit, "--release", release], capture_output=True)
        self.assertEqual(result.returncode, 0 if expect else 2, (result.stdout, result.stderr))
        if expect:
            self.assertEqual(result.stdout, b"apk-index-candidate-matched no-install-authority\n")
        else:
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(str(self.root).encode(), result.stderr)
        self.assertEqual((self.query.read_bytes(), self.query.stat().st_ctime_ns), before)
        self.assertEqual(list(self.root.iterdir()), [self.query])

    def test_exact_cached_candidate_for_each_cpu(self):
        for arch in ("x86_64", "aarch64_generic"):
            with self.subTest(arch=arch):
                self.cli([self.row(arch)], arch, expect=True)

    def test_refuses_missing_ambiguous_or_different_candidate(self):
        row = self.row()
        for bad in ([], [row, row], [row, dict(row, version="1.2.4-r0")],
                    [dict(row, repositories=row["repositories"]+["https://other.test/packages.adb"])],
                    [dict(row, repositories=[ORIGIN.replace(COMMIT, "openwrt-feed").replace(VERSION, "stable")
                                            +"x86_64/packages.adb"])],
                    [{k: v for k, v in row.items() if k != "download-url"}],
                    [dict(row, **{"download-url":row["download-url"].replace("happy-", "other-")})],
                    [dict(row, **{"download-url":row["download-url"].replace(".apk", ".apk?mirror=1")})],
                    [self.row("aarch64_generic")], [dict(row, arch="noarch")], [dict(row, name="renamed")],
                    [dict(row, version="1.2.3-r1")], [{"query":"happy", "error":"no such package"}],
                    b"WARNING: opening cached repository\n"+json.dumps([row]).encode(),
                    json.dumps([row]).replace('"arch": ', '"arch": "x86_64", "arch": ').encode(),
                    b"["+(b" "*16384)+b"]"):
            with self.subTest(observation=str(bad)[:150]):
                self.cli(bad)
        self.cli([row], commit="0"*40)
        self.cli([row], commit="b"*40)
        self.cli([row], release="v1.2.4")
        self.cli([row], release="stable")
