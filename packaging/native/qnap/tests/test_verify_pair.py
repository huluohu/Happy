"""Only synthetic, non-installable QDK inputs. Only opt-in pinned qbuild; no signer or target."""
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

    def make(self, change=None, *, packed=None, wrappers=None):
        record = dict(source=self.args["revision"], tree=self.args["tree"], artifacts=[], binaries={})
        for arch, target, machine in (("amd64", "x86_64", 62), ("arm64", "arm_64", 183)):
            elf = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")
            elf, payload = packed[arch] if packed else (elf, None)
            raw = package(arch, elf, changed=change if arch == "arm64" else None, payload=payload)
            if wrappers:
                span = len(raw) - 1024 - len(payload) - 100
                self.assertEqual(len(wrappers[arch]), span)
                raw = raw[:1024]+wrappers[arch]+raw[1024+span:]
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

    def reviewed_pair(self, actor):
        # Only inert inputs. Prepare both real project rosters and payloads;
        # use the existing synthetic outer QDK envelope, never run qbuild.
        fixture = runpy.run_path(str(HERE/"tests/test_prepare_qdk_project.py"))["ProjectFixture"]
        archive = runpy.run_path(str(HERE.parents[2]/"scripts/test-join-platform-cohort.py"))["archive"]
        builder = runpy.run_path(str(HERE/"build-qpkg.py"))
        qdk = builder["qdk"]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        flags = ["--review-dir", str(root)]
        pair, wrappers = {}, {}
        for arch, target, machine in (("amd64", "x86_64", 62), ("arm64", "arm_64", 183)):
            f = fixture()
            self.addCleanup(f.doCleanups)
            f.setUp()
            f.elf(machine)
            product = (f.stage/"happy").read_bytes()
            if actor:
                f.put(qdk.ACTOR_HOOK, (HERE/"Happy.sh").read_bytes())
                f.put(qdk.ACTOR_HELPER, product+b"inert actor")
            files = {p.name:sha256(p.read_bytes()).hexdigest() for p in f.stage.iterdir()}
            pin = f.pin(target, version="1.0", minimumQTS="5.1.0", files=files,
                        format=qdk.ACTOR_FORMAT if actor else qdk.FORMAT)
            (root/target).mkdir()
            (root/target/"review.json").write_bytes(f.review.read_bytes())
            flags += ["--"+target+"-review-sha256", pin]
            got = f.call(pin)
            self.assertEqual(got.returncode, 0, got.stderr)
            data = f.root/"data.tar.gz"
            builder["pack_data"](f.project, json.loads(got.stdout)["files"], target, data)
            pair[arch] = (product, data.read_bytes())
            control = {".":None, "built_info":b"time = 20261201\n", "qinstall.sh":b"installer",
                       "qpkg.cfg":(f.project/"qpkg.cfg").read_bytes(), "package_routines":f.routines}
            wrappers[arch] = archive({"control.tar.gz":archive(control, modes={"qinstall.sh":0o755})}, "w:")
        self.make(packed=pair, wrappers=wrappers)
        return flags

    def test_current_guard_with_official_qbuild(self):
        # Both test ELFs and service are inert. Only qbuild is run.
        import argparse
        import os
        import re
        deb = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not deb:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned QDK 2.5.4 asset")
        fixture = runpy.run_path(str(HERE/"tests/test_prepare_qdk_project.py"))["ProjectFixture"]
        builder = runpy.run_path(str(HERE/"build-qpkg.py"))
        archive = runpy.run_path(str(HERE.parents[2]/"scripts/test-join-platform-cohort.py"))["archive"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        builder["vendor"](Path(deb), work)
        script = work/"usr/share/QDK/scripts/qinstall.sh"
        installer = ["--qdk-installer", str(script)]
        flags = ["--review-dir", str(work)]
        receipts = json.loads(Path(self.args["pair"]).read_bytes())
        original = {}
        for row, target, machine in zip(receipts["artifacts"], ("x86_64", "arm_64"), (62, 183)):
            f = fixture()
            f.setUp()
            self.addCleanup(f.doCleanups)
            f.elf(machine)
            review = work/target/"review.json"
            review.parent.mkdir()
            pin = f.pin(target, version="1.0", minimumQTS="5.1.0")
            review.write_bytes(f.review.read_bytes())
            flags += ["--"+target+"-review-sha256", pin]
            arch = row["architecture"]
            product = sha256((f.stage/"happy").read_bytes()).hexdigest()
            self.args[arch+"-sha256"] = receipts["binaries"][arch] = product
            output = f.root/(target+".qpkg")
            builder["build"](argparse.Namespace(input=f.stage, review=review, review_sha256=pin,
                             qdk_deb=Path(deb), qdk_arch=target, output=output))
            original[arch] = output.read_bytes()

        def transfer(change):
            for row in receipts["artifacts"]:
                raw = original[row["architecture"]]
                if change == "header" and row["architecture"] == "arm64":
                    raw = raw.replace(b"install Happy 1.0.", b"install Happy 1.1.", 1)
                    self.assertNotEqual(raw, original["arm64"])
                elif change == "installer":
                    start = int(re.search(rb"\nscript_len=([0-9]+)", raw)[1])
                    size = int(re.search(rb"\$script_len \+ ([0-9]+)\)", raw)[1])
                    controls = builder["read_controls"](raw[start:start+size])
                    controls["qinstall.sh"] = b"# inert replacement\n"
                    inner = archive({".":None, "built_info":b"time = 20261201\n", **controls},
                                    modes={"qinstall.sh":0o755})
                    outer = archive({"control.tar.gz":inner}, "w:")
                    self.assertLessEqual(len(outer), size)
                    raw = raw[:start]+outer.ljust(size, b"\0")+raw[start+size:]
                (self.root/Path(row["path"]).name).write_bytes(raw)
                row["sha256"] = sha256(raw).hexdigest()
            receipt = json.dumps(receipts).encode()
            Path(self.args["pair"]).write_bytes(receipt)
            self.args["receipt-sha256"] = sha256(receipt).hexdigest()

        for change in ("installer", "header"):
            with self.subTest(change=change):
                transfer(change)
                # A whole-file pin over these bytes and matching input reviews
                # do not prove the installer or full header is the current one.
                self.invoke(*flags, success=True)
                self.invoke(*flags, *installer)
        transfer(None)
        self.invoke(*installer)
        self.invoke(*flags, *installer, *installer)
        self.invoke(*flags, "--qdk-installer", str(work/"qinstall.sh"))
        report = self.invoke(*flags, *installer, success=True)
        self.assertEqual(report["status"], "unsigned-pair-current-guard-only")
        self.assertEqual(report["guardedInstallerSHA256"], sha256((work/"qinstall.sh").read_bytes()).hexdigest())
        for field in ("signatureVerified", "installed", "runtimeVerified", "releaseApproved"):
            self.assertIs(report[field], False)

        # Replacing an already verified member with identical bytes during
        # second-pass header checks must still invalidate this snapshot.
        from unittest.mock import patch
        tool = runpy.run_path(str(HERE/"build-pair.py"))
        args = tool["parse"](["--verify", *["--"+k+"="+v for k,v in self.args.items()], *flags, *installer])
        first = self.root/Path(receipts["artifacts"][0]["path"]).name
        verify = tool["builder"].verify_header

        def replace(*argv):
            verify(*argv)
            if "arm_64/bin/happy" in argv[1]:
                alternate = work/"other"
                alternate.write_bytes(first.read_bytes())
                alternate.replace(first)
        with patch.object(tool["builder"], "verify_header", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "handoff changed"):
                tool["verify_received"](args)

    def test_match_each_original_review_without_builder_inputs(self):
        for actor in (False, True):
            flags = self.reviewed_pair(actor)
            received = Path(flags[1])
            before = {p:p.read_bytes() for p in received.glob("*/review.json")}
            self.assertEqual(self.invoke(success=True)["status"], "unsigned-pair-content-only")
            report = self.invoke(*flags, success=True)
            self.assertEqual(report["status"], "unsigned-pair-reviewed-inputs-only")
            self.assertIs(report["localActorIncluded"], actor)
            for field in ("signatureVerified", "installed", "runtimeVerified", "releaseApproved"):
                self.assertIs(report[field], False)
            self.assertEqual(before, {p:p.read_bytes() for p in received.glob("*/review.json")})
            self.invoke(*flags[:-2])
            self.invoke(*flags[2:])
            self.invoke(*flags, *flags[:2])
            self.invoke(*flags, *flags[-2:])
            self.invoke(*flags[:3], flags[5], flags[4], flags[3])
            self.invoke(*flags[:-1], "f"*64)

    def test_consistent_pair_does_not_replace_independent_approval(self):
        ordinary = self.reviewed_pair(False)
        actor = self.reviewed_pair(True)
        self.invoke(*ordinary)
        approved = {p:p.read_bytes() for p in Path(actor[1]).glob("*/review.json")}
        for item in ("package_routines", "Happy.sh", "THIRD_PARTY_NOTICES.md",
                     "Happy-local-actor.sh", "happy-qnap-owned-start", "happy", "tree", "qdkArch",
                     "version", "minimumQTS"):
            with self.subTest(item=item):
                wrong = actor.copy()
                for i, target in ((3, "x86_64"), (5, "arm_64")):
                    file = Path(actor[1])/target/"review.json"
                    row = json.loads(file.read_bytes())
                    if item in row["files"]:
                        row["files"][item] = "d"*64
                    else:
                        row[item] = {"tree":"c"*40, "qdkArch":"arm_64", "version":"1.1",
                                     "minimumQTS":"5.2.0"}[item]
                    raw = json.dumps(row).encode()
                    file.write_bytes(raw)
                    wrong[i] = sha256(raw).hexdigest()
                self.invoke(*wrong)
                for path, data in approved.items():
                    path.write_bytes(data)
        self.invoke(*actor, success=True)
        self.reviewed_pair(False)
        self.invoke(*actor)
        self.invoke(*ordinary, success=True)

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
