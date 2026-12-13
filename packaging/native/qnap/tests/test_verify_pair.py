"""Only synthetic, non-installable QDK inputs. No builder, signer or target."""
import gzip
from hashlib import sha256
import io
import tarfile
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

    def make(self, change=None, *, packed=None):
        record = dict(source=self.args["revision"], tree=self.args["tree"], artifacts=[], binaries={})
        for arch, target, machine in (("amd64", "x86_64", 62), ("arm64", "arm_64", 183)):
            elf = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")
            elf, payload = packed[arch] if packed else (elf, None)
            raw = package(arch, elf, changed=change if arch == "arm64" else None, payload=payload)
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

    def packed_pair(self, blocks):
        fixture = runpy.run_path(str(HERE/"tests/test_prepare_qdk_project.py"))["ProjectFixture"]
        builder = runpy.run_path(str(HERE/"build-qpkg.py"))
        pair = {}
        for arch, target, machine in (("amd64", "x86_64", 62), ("arm64", "arm_64", 183)):
            f = fixture()
            self.addCleanup(f.doCleanups)
            f.setUp()
            f.elf(machine)
            f.put("THIRD_PARTY_NOTICES.md", b"N"*(512*blocks))
            result = f.call(f.pin(target, version="1.0", minimumQTS="5.1.0"))
            self.assertEqual(result.returncode, 0, result.stderr)
            roster = json.loads(result.stdout)["files"]
            out = f.root/"data.tar.gz"
            builder["pack_data"](f.project, roster, target, out)
            payload = out.read_bytes()
            builder["verify_payload"](payload, roster)
            raw = gzip.decompress(payload)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                last = tar.getmembers()[-1]
                end = last.offset_data + ((last.size+511)//512)*512
            self.assertEqual((end, len(raw), len(raw)-end),
                             {8:(9216, 10240, 1024), 9:(9728, 20480, 10752)}[blocks])
            self.assertEqual(raw[end:], bytes(len(raw)-end))
            pair[arch] = ((f.stage/"happy").read_bytes(), payload)
        return pair

    def test_production_ustar_eof_spans_record(self):
        for blocks in (8, 9):
            pair = self.packed_pair(blocks)
            self.make(packed=pair)
            self.invoke(success=True)
            for arch, (elf, payload) in pair.items():
                raw = gzip.decompress(payload)
                bad = (raw[:9216]+bytes(10752),) if blocks == 8 else (
                    raw+bytes(512), raw[:-1]+b"X", raw[:9728]+bytes(512))
                for i, data in enumerate(bad):
                    with self.subTest(arch=arch, blocks=blocks, case=i):
                        # Repin the wrapper and receipt so that rejection is on inner bytes.
                        self.make(packed={**pair, arch:(elf, gzip.compress(data, mtime=0))})
                        self.invoke()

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
