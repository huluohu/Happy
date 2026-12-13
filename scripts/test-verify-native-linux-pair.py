"""Synthetic, non-executable ELF fragments and private local archives only."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
TOOL = HERE/"verify-native-linux-pair.py"
native = runpy.run_path(str(HERE/"native-packages.py"))
archive = runpy.run_path(str(HERE/"test-join-platform-cohort.py"))["archive"]


def digest(data):
    return sha256(data).hexdigest()


class Transfer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.evidence = self.root/"native-evidence/happy-v1"
        self.evidence.mkdir(parents=True)
        self.args = dict(directory=str(self.root), version="v1", revision="a"*40, tree="b"*40)
        self.make("amd64")
        self.make("arm64")

    def make(self, arch, *, epoch=100, unit=b"unit", abi=1, sequence=1, crossed=False, changed=False):
        isa = "GOAMD64" if arch == "amd64" else "GOARM64"
        env = native["target_environment"]("linux", arch)
        source = dict(sourceCommit=self.args["revision"], sourceTree=self.args["tree"])
        target = dict(source, arch=arch, os="linux", isa=env[isa], goVersion="go1.27.4", cgoEnabled=False)
        inventory = dict(format="happy-native-inventory-v1", sourceDateEpoch=epoch, predecessors=[],
                         compatibilityFiles=[], payloadFiles=[])
        manifest = dict(target, format="happy-native-linux-v1", adapterABI=abi, cliProfile="happy-060bf561-v1",
                        releaseId="candidate-"+source["sourceCommit"], releaseSequence=sequence, upgradeFrom=[], files=[])
        files = {}
        for kind, name in (("product","happy"), ("helper","happy-native")):
            machine = 62 if (arch == "amd64") != crossed else 183
            raw = b"\x7fELF\x02\x01"+bytes(12)+machine.to_bytes(2, "little")+name.encode()
            pin = self.args[arch+"-"+kind+"-sha256"] = digest(raw)
            files[name] = raw
            manifest["files"].append(dict(path=name, sha256=pin, size=len(raw), mode=0o755))
            package = "./"+native["PROGRAM_PATHS"][kind].split("/",2)[2]
            settings = {key:env[key] for key in ("GOOS","GOARCH","CGO_ENABLED",isa)}
            settings.update({"vcs":"git","vcs.modified":"false","vcs.revision":source["sourceCommit"]})
            old = "/producer-not-present/"+arch+"/"+name
            record = dict(source, kind=kind, format="happy-native-build-verification-v1",
                          scope="compile-and-metadata-only", sourceDateEpoch=epoch, environment=env,
                          exit=0, sha256=pin, size=len(raw), goVersion=target["goVersion"], path=old,
                          command=["sh","scripts/go.sh","build","-trimpath","-buildvcs=true","-ldflags",
                                   "-s -w","-o",old,package], buildSettings=settings)
            encoded = json.dumps(record).encode()
            (self.evidence/(arch+"-"+kind+".json")).write_bytes(encoded)
            inventory[kind] = dict(target, sha256=pin, path=old, verificationSHA256=digest(encoded))
        meta = dict(path="happy.service.in", size=len(unit), mode=0o644, sha256=digest(unit))
        manifest["files"].append(meta)
        inventory["payloadFiles"].append(dict(meta, sourcePath="/producer-not-present/happy.service.in"))
        files["happy.service.in"] = b"edit" if changed else unit
        raw = archive({"manifest.json":json.dumps(manifest).encode(), **files})
        encoded = json.dumps(inventory).encode()
        (self.evidence/(arch+"-inventory.json")).write_bytes(encoded)
        (self.root/f"happy-native-v1-linux-{arch}.tar.gz").write_bytes(raw)
        self.args[arch+"-archive-sha256"] = digest(raw)
        self.args[arch+"-inventory-sha256"] = digest(encoded)

    def invoke(self, *extra, success=False):
        def snapshot():
            return {p:(p.stat().st_ino,p.stat().st_ctime_ns) for p in self.root.rglob("*")}
        before = snapshot()
        argv = ["--"+k+"="+v for k,v in self.args.items()]
        result = subprocess.run([sys.executable, "-IBS", TOOL, *argv, *extra], cwd=self.root,
                                capture_output=True, timeout=10, env={"PATH":"/nonexistent"})
        self.assertEqual(before, snapshot())
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(str(self.root).encode(), result.stdout)
            self.assertNotIn(b"/producer-not-present", result.stdout)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_relocated_pair_without_producer_or_engine(self):
        report = self.invoke(success=True)
        self.assertEqual(report["status"], "linux-pair-content-only")
        for key in ("signatureVerified","releaseApproved","installationApproved","upgradeApproved","dockerBuildAuthorized"):
            self.assertIs(report[key], False)
        for arch in ("amd64","arm64"):
            self.assertEqual(report["products"][arch], self.args[arch+"-product-sha256"])

    def test_every_pin_required_once_and_matches(self):
        for key in self.args:
            if key == "directory":
                continue
            original = self.args[key]
            with self.subTest(key=key):
                self.invoke("--"+key, original)
                self.args[key] = "f"*len(original)
                self.invoke()
                self.args[key] = original

    def test_same_commit_different_release_or_shared_bytes(self):
        for options in (dict(abi=2),dict(sequence=2),dict(epoch=101),dict(unit=b"else"),
                        dict(crossed=True),dict(changed=True)):
            with self.subTest(options=options):
                self.make("arm64", **options)
                self.invoke()

    def test_swapped_or_changed_inputs(self):
        left, right = [self.root/f"happy-native-v1-linux-{a}.tar.gz" for a in ("amd64","arm64")]
        left.write_bytes(right.read_bytes())
        self.invoke()
        self.make("amd64")
        (self.evidence/"arm64-product.json").write_bytes(b"{}")
        self.invoke()
        self.make("arm64")
        (self.evidence/"arm64-inventory.json").unlink()
        self.invoke()

    def test_same_bytes_replaced_after_first_read(self):
        tool = runpy.run_path(str(TOOL))
        args = tool["parse"](["--"+k+"="+v for k,v in self.args.items()])
        first = self.evidence/"amd64-inventory.json"
        original = tool["cohort"]["artifact"]
        def inspect(*argv):
            proof = original(*argv)
            if proof["architecture"] == "arm64":
                tmp = first.with_suffix(".new")
                tmp.write_bytes(first.read_bytes())
                tmp.replace(first)
            return proof
        with patch.dict(tool["cohort"], artifact=inspect), self.assertRaises(ValueError):
            tool["verify"](args)


if __name__ == "__main__":
    unittest.main()
