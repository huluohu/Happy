"""Synthetic Go records and helper compile; real QDK project generation only."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_prepare_qdk_project as fixture

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pair", HERE/"prepare-native-pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)


class NativePair(unittest.TestCase):
    def setUp(self):
        f = fixture.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.root = f.root/"checkout"
        self.args = argparse.Namespace(native_version="v1", version="1.0.0", minimum_qts="5.2.0",
            vendor_dir=f.stage, output=f.root/"pair", with_local_actor=False)
        self.source = dict(sourceCommit=fixture.REV, sourceTree=fixture.TREE, sourceDateEpoch=1)
        self.enterContext(patch.object(pair, "ROOT", self.root))
        self.identity = self.enterContext(patch.object(pair.native, "source_identity", return_value=self.source))
        compiler = "go"+(HERE.parents[2]/".go-version").read_text().strip()
        self.helper_role = "happy.local/happy/packaging/native/qnap/owned-start"
        self.extra = ""

        def metadata(argv, **kwargs):
            self.assertEqual(argv[:4], ["sh","scripts/go.sh","version","-m"])
            exe = Path(argv[-1])
            isa = "GOAMD64=v1" if exe.read_bytes()[18] == 62 else "GOARM64=v8.0"
            arch = "amd64" if isa.startswith("GOAMD64") else "arm64"
            role = "happy.local/happy/cmd/happy" if exe.name == "happy" else self.helper_role
            return (f"binary: {compiler}\n\tpath\t{role}\n\tbuild\tGOOS=linux\n\tbuild\tGOARCH={arch}\n"
                    f"\tbuild\tCGO_ENABLED=0\n\tbuild\t{isa}\n\tbuild\tvcs=git\n\tbuild\tvcs.modified=false\n"
                    f"\tbuild\tvcs.revision={fixture.REV}\n"+(self.extra if exe.name != "happy" else ""))
        self.enterContext(patch.object(pair.native,"metadata_output",side_effect=metadata))
        for selector, arch, machine in (("x86_64","amd64",62),("arm_64","arm64",183)):
            f.elf(machine)
            exe = self.root/"bin/packages"/f"happy-v1-linux-{arch}"/"happy"
            exe.parent.mkdir(parents=True)
            (f.stage/"happy").rename(exe)
            exe.chmod(0o755)
            pin = fixture.digest(exe.read_bytes())
            setattr(self.args, selector, pin)
            record = pair.native.record_path(self.root,"v1",arch,"product")
            record.parent.mkdir(parents=True, exist_ok=True)
            _, settings = pair.native.build_metadata(exe,"linux",arch,self.source,"product")
            record.write_text(json.dumps(dict(format="happy-native-build-verification-v1",kind="product",
                scope="compile-and-metadata-only", **self.source, path=str(exe), sha256=pin, size=exe.stat().st_size,
                goVersion=compiler, buildSettings=settings, command=["fixture"],
                environment=pair.native.target_environment("linux",arch), exit=0)))

        def compile_helper(cmd, **kwargs):
            self.assertEqual(cmd[:5], ["sh","scripts/go.sh","-C","packaging/native/qnap/owned-start","build"])
            self.assertIn("-buildvcs=true",cmd)
            self.assertEqual(kwargs["env"]["GOFLAGS"],"")
            self.assertEqual(kwargs["env"]["GOWORK"],"off")
            arch = kwargs["env"]["GOARCH"]
            exe = self.root/"bin/packages"/f"happy-v1-linux-{arch}"/"happy"
            Path(cmd[cmd.index("-o")+1]).write_bytes(exe.read_bytes()+b"helper")
        self.compile = self.enterContext(patch.object(pair.subprocess,"check_call",side_effect=compile_helper))

    def test_explicit_actor_and_default_enter_real_project_tool(self):
        for actor in (False, True):
            self.args.with_local_actor = actor
            out = self.args.output = self.f.root/("local" if actor else "ordinary")
            pair.prepare(self.args)
            self.assertEqual(self.compile.call_count, 2 if actor else 0)
            for target in ("x86_64","arm_64"):
                proposed = out/target/"review.json"
                files = out/target/"input"
                extra = {"Happy-local-actor.sh","happy-qnap-owned-start"} if actor else set()
                expected = {f.name:fixture.digest(f.read_bytes()) for f in files.iterdir()}
                self.assertEqual(set(expected),fixture.REQUIRED | extra)
                self.assertEqual(expected["happy"],getattr(self.args,target))
                self.assertEqual((files/"Happy.sh").read_bytes(),self.f.service)
                raw = proposed.read_bytes()
                self.assertEqual(json.loads(raw)["files"],expected)
                project = out/(target+"-project")
                cmd = [sys.executable,"-IB",str(fixture.TOOL),"--input",str(files),
                       "--review",str(proposed),"--review-sha256",fixture.digest(raw),
                       "--output",str(project),"--qbuild-output",str(out/(target+"-future"))]
                result = subprocess.run(cmd, capture_output=True, check=True)
                self.assertFalse(json.loads(result.stdout)["qbuildExecuted"])
                self.assertEqual((project/"shared/Happy-local-actor.sh").exists(),actor)
                self.assertEqual((project/target/"bin/happy-qnap-owned-start").exists(),actor)
                self.assertEqual((project/"shared/Happy.sh").read_bytes(),self.f.service)

    def test_wrong_source_profile_and_elf_are_refused(self):
        args = self.args
        args.with_local_actor = True
        with patch.object(args,"arm_64",args.x86_64), self.assertRaises(ValueError):
            pair.prepare(args)
        self.compile.assert_not_called()
        for field, bad in [("helper_role","happy.local/happy/cmd/happy"),
                           ("extra","\tbuild\t-tags=qnap_owned_fixture\n")]:
            with patch.object(self,field,bad), self.assertRaises(ValueError):
                pair.prepare(args)
            self.assertFalse(args.output.exists())
        self.identity.side_effect = [self.source, dict(self.source,sourceTree="f"*40)]
        with self.assertRaises(ValueError):
            pair.prepare(args)
        self.assertFalse(args.output.exists())

    def test_vendor_hook_cannot_be_actor_and_private_files_are_not_packaged(self):
        (self.f.stage/"Happy.sh").write_bytes((HERE/"Happy.sh").read_bytes())
        with self.assertRaises(ValueError):
            pair.prepare(self.args)
        (self.f.stage/"Happy.sh").write_bytes(self.f.service)
        self.f.put("owner.json",b"not a package input")
        with self.assertRaises(ValueError):
            pair.prepare(self.args)
        self.assertFalse(self.args.output.exists())

    def test_vendor_directory_replaced_mid_read_is_not_a_reviewable_snapshot(self):
        vendor = self.f.stage
        saved = self.f.root/"original"
        replacement = self.f.root/"replacement"
        replacement.mkdir()
        for file in vendor.iterdir():
            (replacement/file.name).write_bytes(file.read_bytes()+b"\n")
        original = pair.qdk.read_regular
        observed = []

        def swap_after_first(name, fd, limit):
            raw = original(name, fd, limit)
            if Path(name).name in {"Happy.sh", "package_routines", "THIRD_PARTY_NOTICES.md"}:
                observed.append((fd, raw))
                if len(observed) == 1:
                    vendor.rename(saved)
                    replacement.rename(vendor)
            return raw

        with patch.object(pair.qdk, "read_regular", side_effect=swap_after_first):
            with self.assertRaisesRegex(ValueError, "input directory changed"):
                pair.prepare(self.args)
        self.assertEqual(len(observed), 3)
        self.assertIsNotNone(observed[0][0])
        self.assertEqual(len({fd for fd,_ in observed}), 1)
        self.assertEqual({raw for _,raw in observed}, {p.read_bytes() for p in saved.iterdir()})
        self.compile.assert_not_called()
        self.identity.assert_not_called()
        self.assertFalse(self.args.output.exists())

    def test_vendor_member_changed_after_its_read_is_rejected(self):
        original = pair.qdk.read_regular

        def change_earlier_member(name, fd, limit):
            raw = original(name, fd, limit)
            if name == "package_routines":
                (self.f.stage/"Happy.sh").write_bytes(self.f.service+b"\n")
            return raw

        with patch.object(pair.qdk, "read_regular", side_effect=change_earlier_member):
            with self.assertRaisesRegex(ValueError, "input member changed"):
                pair.prepare(self.args)
        self.compile.assert_not_called()
        self.identity.assert_not_called()
        self.assertFalse(self.args.output.exists())
