"""Only synthetic, non-installable QDK inputs. No builder, signer or target."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
package = runpy.run_path(str(HERE.parents[2]/"scripts/test-join-platform-cohort.py"))["single_qpkg"]


class VerifyPair(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.args = {"pair":str(self.root/"qnap-pair.json"), "revision":"a"*40, "tree":"b"*40,
                     "version":"1.0", "minimum-qts":"5.1.0"}
        self.make()

    def make(self, change=None):
        record = dict(source=self.args["revision"], tree=self.args["tree"], artifacts=[], binaries={})
        for arch, target, machine in (("amd64", "x86_64", 62), ("arm64", "arm_64", 183)):
            elf = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")
            raw = package(arch, elf, changed=change if arch == "arm64" else None)
            name = f"Happy_1.0_{target}.qpkg"
            (self.root/name).write_bytes(raw)
            record["binaries"][arch] = self.args[arch+"-sha256"] = sha256(elf).hexdigest()
            record["artifacts"].append(dict(platform="qnap", architecture=arch, path="/absent/"+name,
                                            qdkFormat="native-fresh-pair-v1", sha256=sha256(raw).hexdigest()))
        data = json.dumps(record).encode()
        Path(self.args["pair"]).write_bytes(data)
        self.args["receipt-sha256"] = sha256(data).hexdigest()

    def invoke(self, *extra, success=False):
        argv = ["--"+k+"="+v for k,v in self.args.items()]
        def snapshot():
            return {p.name:(p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes()) for p in self.root.iterdir()}
        before = snapshot()
        proc = subprocess.run([sys.executable, "-IBS", HERE/"build-pair.py", "--verify", *argv, *extra],
                              cwd=self.root, capture_output=True, timeout=15, env={"PATH":"/nonexistent"})
        self.assertEqual(snapshot(), before)
        if success:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(str(self.root).encode(), proc.stdout)
            self.assertNotIn(b"/absent/", proc.stdout)
            return json.loads(proc.stdout)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"")

    def test_received_unsigned_pair_only(self):
        report = self.invoke(success=True)
        self.assertEqual(report["receiptSHA256"], self.args["receipt-sha256"])
        self.assertEqual(report["binaries"], {a:self.args[a+"-sha256"] for a in ("amd64","arm64")})
        self.assertEqual(set(report["packagesSHA256"]), {"amd64","arm64"})
        for field in ("signatureVerified","releaseApproved","runtimeVerified","installed"):
            self.assertIs(report[field], False)

    def test_pins_are_independent_and_not_repeatable(self):
        for key in self.args:
            with self.subTest(key=key):
                self.invoke("--"+key, self.args[key])
                if key != "pair":
                    original = self.args[key]
                    self.args[key] = {"minimum-qts":"5.2.0","version":"1.1"}.get(key, "e"*len(original))
                    self.invoke()
                    self.args[key] = original
        self.invoke("--verify")
        self.invoke("--output", str(self.root/"never"))

    def test_controls_both_actual_packages_and_directory(self):
        for change in ("minimum", "qinstall.sh", "./Happy.sh"):
            self.make(change)
            self.invoke()
        self.make()
        arm = self.root/"Happy_1.0_arm_64.qpkg"
        arm.write_bytes((self.root/"Happy_1.0_x86_64.qpkg").read_bytes())
        self.invoke()
        self.make()
        (self.root/"extra").write_bytes(b"x")
        self.invoke()
        (self.root/"extra").unlink()
        arm.unlink()
        self.invoke()


if __name__ == "__main__":
    unittest.main()
