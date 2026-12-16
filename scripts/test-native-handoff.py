"""Exercise the actual handoff and receiver against owned, non-executable fixtures."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("verify", HERE / "verify-packages.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
build = verify.build
SOURCE = dict(sourceCommit="a"*40, sourceTree="b"*40, sourceDateEpoch=1234)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Handoff(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "bin/packages"
        self.out.mkdir(parents=True)
        self.inv, self.helper = {}, {}
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            header = b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
            self.helper[arch] = header + b"helper"
            files = {name: b"fixture" for name in build.NATIVE_OFFLINE_HELP}
            files.update({"happy": header + b"product", "happy-native": self.helper[arch],
                          "happy.service.in": b"unit", build.MCP_CHECKER: b"checker",
                          build.RUNTIME_NOTICE_PREFIX + "LICENSE": b"notice"})
            rows = {name: dict(path=name, mode=0o755 if name in ("happy", "happy-native") else 0o644,
                               sha256=sha(data), size=len(data)) for name, data in files.items()}
            manifest = dict(SOURCE, format="happy-native-linux-v1", adapterABI=1, arch=arch, os="linux",
                            releaseId="candidate-" + SOURCE["sourceCommit"], releaseSequence=1,
                            files=list(rows.values()), upgradeFrom=[])
            files["manifest.json"] = build.json_bytes(manifest)
            native = self.out / f"happy-native-fixture-linux-{arch}.tar.gz"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name, raw in sorted(files.items()):
                    entry = tarfile.TarInfo(name)
                    entry.mode = rows[name]["mode"] if name in rows else 0o644
                    entry.size = len(raw)
                    archive.addfile(entry, io.BytesIO(raw))
                end = archive.offset
            # Go's tar.Writer closes with exactly two zero blocks. Python's
            # additional 10 KiB record padding can exceed the receiver limit.
            data = buf.getvalue()[:end + 1024]
            self.assertEqual(data[end:], bytes(1024))
            native.write_bytes(gzip.compress(data, mtime=0))
            self.inv[arch] = dict(product=rows.pop("happy"), helper=rows.pop("happy-native"),
                                  payloadFiles=list(rows.values()), compatibilityFiles=[], predecessors=[])
            (self.out / f"happy-fixture-linux-{arch}.tar.gz").write_bytes(files["happy"])
        self.evidence = build.evidence_dir(self.root, "fixture")
        self.evidence.mkdir(parents=True)
        for arch in self.inv:
            self.record(arch)
        build.write_checksums(self.root, "fixture", linux_only=True)
        build.write_checksums(self.root, "fixture", amd64_only=True)
        self.stdout = io.StringIO()

    def record(self, arch):
        (self.evidence / (arch + "-inventory.json")).write_bytes(build.json_bytes(self.inv[arch]))

    def run_verify(self, args, *, changed=False, fail=False, replace=False):
        # Only the build station's compiler, checkout, inventory and legacy
        # reader are substituted; rebuilt tar readback and both pins are real.
        def rebuild(command, **kw):
            self.assertEqual(kw.get("stdout"), subprocess.DEVNULL if "--native-handoff" in args else None)
            self.assertNotIn("stderr", kw)
            self.assertTrue(kw["check"])
            arch = Path(command[command.index("--inventory")+1]).name.split("-")[0]
            if fail and arch == "arm64":
                raise subprocess.CalledProcessError(17, command)
            shutil.copyfile(self.out / f"happy-native-fixture-linux-{arch}.tar.gz", command[-1])
            if replace and arch == "arm64":
                (self.out / "happy-native-fixture-linux-amd64.tar.gz").write_bytes(b"changed")

        end = dict(SOURCE, sourceTree="c"*40) if changed else SOURCE
        with contextlib.chdir(self.root), patch.object(sys, "argv", ["verify-packages.py", *args]), \
                patch.object(build, "source_identity", side_effect=[SOURCE, end]), \
                patch.object(build, "inventory", side_effect=lambda r, v, a, s: self.inv[a]), \
                patch.object(verify, "verify_legacy", side_effect=lambda p, h: {"happy": h}), \
                patch.object(build, "tracked_mcp_checker", return_value=b"checker"), \
                patch.object(subprocess, "run", side_effect=rebuild), contextlib.redirect_stdout(self.stdout):
            verify.main()

    @unittest.skipUnless(sys.platform == "linux", "Linux receiver")
    def test_pair_to_receiver(self):
        self.run_verify(["--native-handoff", "--linux-only", "fixture"])
        report = json.loads(self.stdout.getvalue())
        self.assertEqual(report["sourceCommit"], SOURCE["sourceCommit"])
        self.assertEqual(report["sourceTree"], SOURCE["sourceTree"])
        self.assertNotIn(str(self.root), self.stdout.getvalue())
        self.assertFalse(report["approved"])
        self.assertEqual([r["arch"] for r in report["artifacts"]], ["amd64", "arm64"])
        for row in report["artifacts"]:
            arch = row["arch"]
            bundle = self.out / row["bundle"]
            self.assertEqual(row["bundleSHA256"], sha(bundle.read_bytes()))
            self.assertEqual(row["helperSHA256"], sha(self.helper[arch]))
            dest = self.root / arch
            dest.mkdir(0o700)
            result = subprocess.run([sys.executable, "-IB", str(HERE / "receive-native-helper.py"),
                "--arch", arch, "--bundle", str(bundle), "--bundle-sha256", row["bundleSHA256"],
                "--helper-sha256", row["helperSHA256"], "--directory", str(dest)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((dest / "happy-native").read_bytes(), self.helper[arch])


    def test_desktop_uses_same_six_archives_but_emits_only_two_native_pins(self):
        for arch in ("amd64", "arm64"):
            (self.out / f"happy-fixture-darwin-{arch}.tar.gz").write_bytes(f"darwin fixture {arch}".encode())
        build.write_checksums(self.root, "fixture")
        checksums = (self.out / "SHA256SUMS").read_bytes()
        original = set(self.out.iterdir())
        self.assertEqual(len(checksums.splitlines()), 6)
        self.run_verify(["--native-handoff", "--desktop", "fixture"])
        receipt = self.stdout.getvalue()
        report = json.loads(receipt)
        self.assertEqual(receipt, json.dumps(report, sort_keys=True) + "\n")
        self.assertEqual(set(report), {"format", "approved", "sourceCommit", "sourceTree", "artifacts"})
        self.assertEqual(report["format"], "happy-native-review-v1")
        self.assertIs(report["approved"], False)
        self.assertEqual(report["sourceCommit"], SOURCE["sourceCommit"])
        self.assertEqual(report["sourceTree"], SOURCE["sourceTree"])
        self.assertNotIn(str(self.root), receipt)
        self.assertEqual([row["arch"] for row in report["artifacts"]], ["amd64", "arm64"])
        for row in report["artifacts"]:
            self.assertEqual(set(row), {"arch", "bundle", "bundleSHA256", "helperSHA256"})
            self.assertEqual(row["bundle"], f'happy-native-fixture-linux-{row["arch"]}.tar.gz')
            self.assertEqual(row["bundleSHA256"], sha((self.out / row["bundle"]).read_bytes()))
            self.assertEqual(row["helperSHA256"], sha(self.helper[row["arch"]]))
        self.assertEqual(set(self.out.iterdir()), original)
        self.assertEqual((self.out / "SHA256SUMS").read_bytes(), checksums)

    def test_single_and_legacy_output(self):
        self.run_verify(["--native-handoff", "--linux-amd64", "fixture"])
        rows = json.loads(self.stdout.getvalue())["artifacts"]
        self.assertEqual([r["arch"] for r in rows], ["amd64"])
        self.stdout = io.StringIO()
        self.run_verify(["--linux-only", "fixture"])
        self.assertIn("Native lifecycle NOT RUN.", self.stdout.getvalue())

    def test_no_partial_output(self):
        args = ["--native-handoff", "--linux-only", "fixture"]
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_verify(args, fail=True)
        with self.assertRaisesRegex(ValueError, "Source changed"):
            self.run_verify(args, changed=True)
        self.inv["arm64"]["helper"]["sha256"] = self.inv["amd64"]["helper"]["sha256"]
        self.record("arm64")
        with self.assertRaisesRegex(ValueError, "different helper"):
            self.run_verify(args)
        self.assertEqual(self.stdout.getvalue(), "")

    def test_first_archive_changed_during_second_rebuild(self):
        with self.assertRaisesRegex(ValueError, "archives changed before handoff"):
            self.run_verify(["--native-handoff", "--linux-only", "fixture"], replace=True)
        self.assertEqual(self.stdout.getvalue(), "")

    def test_explicit_mode_only(self):
        for args in (["--native-handoff", "fixture"], ["--native-handoff"]*2 + ["--linux-only", "fixture"]):
            with self.assertRaises(ValueError):
                self.run_verify(args)
        self.assertEqual(self.stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
