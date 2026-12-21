"""Synthetic, non-runnable ELF excerpts and case bytes. No compatibility execution."""
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
TOOL = HERE/"verify-native-forward-traces.py"
FORWARD = runpy.run_path(str(HERE/"build-native-forward-v1.py"))
FORWARD2 = runpy.run_path(str(HERE/"build-native-forward-v2.py"))


def digest(raw):
    return sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


class Received(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def make(self, arch="amd64", fault="", abi2=False):
        product = b"\x7fELF\x02\x01"+bytes(12)+(62 if arch == "amd64" else 183).to_bytes(2, "little")
        helper = product+b"helper"
        before = self.root/"previous.json"
        out = self.root/"received.tar.gz"
        release = "forward-v2-"+"c"*40 if abi2 else "forward-v1-"+"5"*48
        files = {name:name.encode() for name in ("README.md", "happy.service.in", "THIRD_PARTY_NOTICES.md",
                 "docs/rollback.md", "docs/local-identity.md", "docs/password-policy.md",
                 "core.cdx.json", "web.cdx.json", "licenses/notice")}
        files.update({"happy":product+b"previous", "happy-native":helper+b"old"})

        def records():
            return [dict(path=k, sha256=digest(v), size=len(v), mode=0o755 if k in ("happy","happy-native")
                         else 0o644) for k,v in sorted(files.items())]

        old = dict(format="happy-native-linux-v1", adapterABI=1, releaseId="previous", releaseSequence=3,
                   sourceCommit="a"*40, sourceTree="b"*40, os="linux", arch=arch, goVersion="go1.27.4",
                   isa="v1" if arch=="amd64" else "v8.0", cgoEnabled=False,
                   stateReadSchemas=[*range(1,13),16,17,18], stateWriteCeiling=18,
                   cliProfile=FORWARD["PROFILE"], files=records(), upgradeFrom=[])
        if abi2:
            old.update(format="happy-native-linux-v2", adapterABI=2, cliProfile="happy-native-restart-v2",
                       stateReadSchemas=[*range(1,13), *range(16,29), *range(31,37)], stateWriteCeiling=36)
        previous = digest(files["happy"])
        previous_helper = digest(files["happy-native"])
        before.write_bytes(encode(old))
        files.update({"happy":product, "happy-native":helper})
        cases = []
        for name in (FORWARD2 if abi2 else FORWARD)["CASES"]:
            raw = b"synthetic "+(b"shared" if fault=="shared" else name.encode())
            pin = digest(raw)
            cases.append(dict(name=name, result="pass", traceSHA256=pin))
            path = "compatibility/traces/"+pin+".log"
            files[path] = raw
        if fault == "missing":
            del files[path]
        if fault == "changed":
            files[path] = b"other recorded bytes"
        if fault == "extra":
            files["compatibility/traces/"+digest(b"x")+".log"] = b"x"
        if fault == "duplicate":
            cases[0]["name"] = cases[1]["name"]
        if fault == "failed":
            cases[0]["result"] = "skip"
        proof = dict(format="happy-forward-evidence-v1",
                     old=dict(sourceCommit="a"*40, sourceTree="b"*40, binarySHA256=previous, cliProfile=old["cliProfile"]),
                     new=dict(sourceCommit="c"*40, sourceTree="d"*40, binarySHA256=digest(product), cliProfile=old["cliProfile"]),
                     os="linux", arch=arch, fixtureSuite="native-forward-v1", fixtureSourceTree="e"*40,
                     executionKind="actual-binaries", execution=dict(runner="fixture", os="linux", kernel="test", arch=arch),
                     cases=cases, verdict="pass")
        if abi2:
            proof = dict(arch=arch,
                         candidate=dict(binarySHA256=digest(product), cliProfile=old["cliProfile"],
                                        helperSHA256=digest(helper), sourceCommit="c"*40, sourceTree="d"*40),
                         candidateReleaseId=release, cases=cases, execution=proof["execution"],
                         executionKind="actual-binaries", fixtureSourceTree="e"*40,
                         fixtureSuite="native-forward-v2", format="happy-native-forward-evidence-v2",
                         old=dict(binarySHA256=previous, cliProfile=old["cliProfile"],
                                  helperSHA256=previous_helper, sourceCommit="a"*40, sourceTree="b"*40),
                         oldManifestSHA256=digest(before.read_bytes()), oldReleaseId="previous",
                         os="linux", verdict="pass")
        if fault == "wrong-helper" and abi2:
            proof["candidate"]["helperSHA256"] = previous_helper
        if fault == "old-pin" and abi2:
            proof["oldManifestSHA256"] = "9"*64
        if fault == "old":
            proof["old"]["sourceCommit"] = "f"*40
        if fault == "new":
            proof["candidate" if abi2 else "new"]["sourceTree"] = "f"*40
        evidence = encode(proof)+(b"\n" if fault=="noncanonical" else b"")
        files["compatibility/"+previous+"/"+digest(product)+".json"] = evidence
        relation = dict(releaseId="different" if fault=="relation" else "previous", binarySHA256=previous,
                        compatibilityEvidenceSHA256=digest(evidence))
        manifest = encode(dict(old, format="happy-native-linux-forward-v2" if abi2 else old["format"],
                               sourceCommit="c"*40, sourceTree="d"*40, releaseId=release,
                               releaseSequence=5 if fault=="sequence" else 4, adapterABI=1 if abi2 and fault=="abi" else 2 if abi2 or fault=="abi" else 1,
                               stateWriteCeiling=36 if abi2 else 19, stateReadSchemas=old["stateReadSchemas"]+([] if abi2 else [19]),
                               files=records(), upgradeFrom=[relation]))
        files["manifest.json"] = manifest
        with tarfile.open(out,"w:gz",format=tarfile.USTAR_FORMAT) as tar:
            for row in records():
                item = tarfile.TarInfo(row["path"])
                item.mode, item.size = row["mode"], row["size"]
                tar.addfile(item, io.BytesIO(files[item.name]))
        return {"previous":str(before), "previous-sha256":digest(before.read_bytes()), "arch":arch,
                "previous-id":"previous", "release-id":release, "sequence":"4",
                "bundle":str(out), "bundle-sha256":digest(out.read_bytes()), "helper-sha256":digest(helper),
                "manifest-sha256":digest(manifest), "evidence-sha256":digest(evidence)}

    def invoke(self, args, *extra, ok=False):
        cmd = [sys.executable,"-IBS",str(TOOL),*["--"+k+"="+v for k,v in args.items()],*extra]
        before = {f.name:f.read_bytes() for f in self.root.iterdir()}
        result = subprocess.run(cmd, capture_output=True, cwd=self.root, env={"PATH":"/nonexistent"}, timeout=5)
        self.assertEqual(before, {f.name:f.read_bytes() for f in self.root.iterdir()})
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            reply = json.loads(result.stdout)
            self.assertEqual(reply["cases"], 7 if "--abi2" in extra else 8)
            self.assertFalse(reply["upgradeAuthorized"] or reply["runtimeVerified"] or reply["ancestryVerified"])
            self.assertNotIn(b"synthetic", result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"Traceback", result.stderr)

    def test_abi2_requires_explicit_profile_and_all_case_pins(self):
        for arch in ("amd64", "arm64"):
            args = self.make(arch, abi2=True)
            self.invoke(args)
            self.invoke(args, "--abi2", ok=True)
        for fault in ("missing", "changed", "extra", "duplicate", "shared", "failed", "old", "new",
                      "relation", "sequence", "abi", "old-pin", "wrong-helper", "noncanonical"):
            with self.subTest(fault=fault):
                self.invoke(self.make(fault=fault, abi2=True), "--abi2")

    def test_abi2_only_stages_exact_approved_helper(self):
        target = self.root/"private"
        target.mkdir(0o700)
        for fault in ("wrong-helper", ""):
            args = self.make(fault=fault, abi2=True)
            cmd = [sys.executable, "-IBS", str(TOOL), "--abi2", "--stage-helper-directory="+str(target),
                   *["--"+k+"="+v for k,v in args.items()]]
            reply = subprocess.run(cmd, cwd=self.root, env={"PATH":"/nonexistent"}, capture_output=True, timeout=5)
            if fault:
                self.assertNotEqual(reply.returncode, 0)
                self.assertEqual(list(target.iterdir()), [])
            else:
                self.assertEqual(reply.returncode, 0, reply.stderr)
                info = json.loads(reply.stdout)
                self.assertEqual(info["stagedHelper"]["status"], "helper_staged_not_executed")
                self.assertEqual(info["stagedHelper"]["helperSHA256"], args["helper-sha256"])
                self.assertFalse(info["upgradeAuthorized"])
                self.assertEqual([name.name for name in target.iterdir()], ["happy-native"])
                self.assertEqual(digest((target/"happy-native").read_bytes()), args["helper-sha256"])

    def test_forward_helper_staged_only_after_complete_review(self):
        for arch in ("amd64", "arm64"):
            target = self.root/arch
            target.mkdir(0o700)
            flag = "--stage-helper-directory="+str(target)

            def stage(args, *extra, ok=False):
                result = subprocess.run([sys.executable, "-IBS", TOOL, flag,
                                         *["--"+k+"="+v for k,v in args.items()], *extra],
                                        capture_output=True, cwd=self.root, timeout=5)
                if not ok:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(result.stdout)
                    return
                self.assertEqual(result.returncode, 0, result.stderr)
                row = json.loads(result.stdout)
                self.assertFalse(row["upgradeAuthorized"] or row["runtimeVerified"])
                self.assertEqual(row["stagedHelper"]["status"], "helper_staged_not_executed")
                self.assertEqual(row["stagedHelper"]["helperSHA256"], args["helper-sha256"])

            stage(self.make(arch, fault="changed"))
            args = self.make(arch)
            stage(args, flag)
            stage(dict(args, **{"previous-sha256":"0"*64}))
            self.assertEqual(list(target.iterdir()), [])
            stage(args, ok=True)
            helper = target/"happy-native"
            self.assertEqual(list(target.iterdir()), [helper])
            self.assertEqual(helper.stat().st_mode & 0o777, 0o500)
            self.assertEqual(digest(helper.read_bytes()), args["helper-sha256"])
            original = helper.stat().st_ino
            stage(args)
            self.assertEqual(helper.stat().st_ino, original)

    def test_predecessor_swap_during_forward_handoff(self):
        import os
        from unittest.mock import patch
        entry = runpy.run_path(str(TOOL))
        fsync = os.fsync
        for late in (False, True):
            args = self.make()
            target = self.root/str(late)
            target.mkdir(0o700)
            path = Path(args["previous"])
            replacement = self.root/"other"
            replacement.write_bytes(path.read_bytes())

            def swap(fd):
                fsync(fd)
                if (target/"happy-native").exists() == late and replacement.exists():
                    replacement.replace(path)

            argv = [str(TOOL), "--stage-helper-directory="+str(target), *["--"+k+"="+v for k,v in args.items()]]
            with patch.object(sys, "argv", argv), patch.object(os, "fsync", swap), self.assertRaises(SystemExit):
                entry["main"]()
            self.assertFalse(replacement.exists())
            self.assertEqual((target/"happy-native").exists(), late)

    def test_relocated_both_targets_and_shared_log(self):
        for arch in ("amd64","arm64"):
            self.invoke(self.make(arch),ok=True)
        self.invoke(self.make(fault="shared"),ok=True)

    def test_independent_pins_and_sequence(self):
        args = self.make()
        for key in args:
            if key.endswith("-sha256") or key in ("previous-id","release-id","arch","sequence"):
                with self.subTest(key=key):
                    self.invoke({**args,key:{"arch":"arm64","sequence":"5"}.get(key,"0"*64)})
        self.invoke(args,"--sequence=4")

    def test_inconsistent_resealed_inputs(self):
        for fault in ("missing","changed","extra","duplicate","failed","old","new","noncanonical",
                      "relation","sequence","abi"):
            with self.subTest(fault=fault):
                self.invoke(self.make(fault=fault))

    def test_changed_archive_or_predecessor(self):
        for key in ("bundle","previous"):
            args = self.make()
            with Path(args[key]).open("ab") as stream:
                stream.write(b" ")
            self.invoke(args)


if __name__ == "__main__":
    unittest.main()
