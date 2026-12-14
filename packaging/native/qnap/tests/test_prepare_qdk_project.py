"""Offline vendor source-layout contract; no qbuild, QTS or executable payload."""
import ctypes
import hashlib
import importlib.util
from contextlib import ExitStack
from unittest.mock import patch
import json
from pathlib import Path
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "prepare-qdk-project.py"
REQUIRED = {"happy", "Happy.sh", "package_routines", "THIRD_PARTY_NOTICES.md"}
REV, TREE = "a"*40, "b"*40


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class ProjectFixture(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.stage = self.root/"in"
        self.stage.mkdir()
        self.project = self.root/"project"
        self.qpkg_dir = self.root/"future-build"
        self.review = self.root/"review.json"
        self.service = (b'#!/bin/sh\ncase "$1" in\n'
                        b'start|stop|remove) exit 73;;\n*) exit 1;;\nesac\n')
        self.routines = (b'pkg_pre_install() { return 73; }\npkg_post_install() { return 73; }\n'
                         b"PKG_PRE_REMOVE='false'\n")
        self.put("Happy.sh",self.service)
        self.put("package_routines",self.routines)
        self.put("THIRD_PARTY_NOTICES.md",b"review fixture only\n")
        self.elf(62)

    def put(self, name, raw):
        (self.stage/name).write_bytes(raw)

    def elf(self, machine, *, load=True):
        hdr = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI",2,machine,1) + bytes(40))
        entry = 0x400078
        data = b"inert product fixture"
        struct.pack_into("<QQ",hdr,24,entry,64)
        struct.pack_into("<HHH",hdr,52,64,56,1)
        ph = struct.pack("<IIQQQQQQ", 1 if load else 3, 5, 120, entry, 0, len(data), len(data), 4096)
        self.put("happy",bytes(hdr)+ph+data)

    def pin(self, target="x86_64", **changes):
        row = dict(format="happy-qdk-project-input-v1", revision=REV, tree=TREE,
                   qdkArch=target,version="0.1.2",minimumQTS="5.2.0",
                   storage="application-state-and-user-files-outside-package-root",
                   files={name:digest((self.stage/name).read_bytes())
                          for name in REQUIRED if (self.stage/name).is_file()})
        row.update(changes)
        raw=json.dumps(row).encode()
        self.review.write_bytes(raw)
        return digest(raw)

    def call(self,pin,**options):
        return subprocess.run([sys.executable,"-IB",str(TOOL),"--input",str(self.stage),
                               "--review",str(self.review),"--review-sha256",pin,
                               "--output",str(options.get("project",self.project)),
                               "--qbuild-output",str(options.get("qpkg_dir",self.qpkg_dir))],
                              capture_output=True,text=True,timeout=7)

    def refusal(self,pin,reason):
        result = self.call(pin)
        self.assertEqual((result.returncode,result.stdout),(1,""),result.stderr)
        self.assertIn(reason,result.stderr)
        self.assertFalse(self.project.exists())

    def test_only_publish_complete_project_and_never_remove_another_build(self):
        spec = importlib.util.spec_from_file_location("project", TOOL)
        qdk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qdk)
        review = qdk.review(self.review, self.pin())
        files = qdk.approved_inputs(self.stage, review)
        real = hashlib.file_digest
        for fault in ("failed-read", "replacement", "empty", "occupied", "unavailable"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.root) as work:
                target = Path(work)/"project"
                displaced = Path(work)/"previous"
                observed = []

                def readback(*args):
                    if not observed:
                        observed.append(target.exists())
                        if fault in ("replacement", "empty", "occupied"):
                            if target.exists():
                                target.rename(displaced)
                            target.mkdir()
                            if fault != "empty":
                                (target/"other").write_bytes(b"other build")
                        if fault in ("failed-read", "replacement"):
                            raise OSError("fixture readback failed")
                    return real(*args)

                with patch.object(hashlib, "file_digest", side_effect=readback), ExitStack() as stack:
                    if fault == "unavailable":
                        stack.enter_context(patch("ctypes.CDLL", return_value=object()))
                    with self.assertRaises(OSError):
                        qdk.write_project(target, self.qpkg_dir, self.stage, files, review)
                if fault in ("replacement", "occupied"):
                    self.assertEqual((target/"other").read_bytes(), b"other build")
                    self.assertEqual(os.listdir(target), ["other"])
                elif fault == "empty":
                    self.assertEqual(os.listdir(target), [])
                else:
                    self.assertFalse(target.exists())
                if fault != "unavailable":
                    self.assertEqual(observed, [False])
                self.assertEqual(os.listdir(work), ["project"] if target.exists() else [])
                self.assertFalse(self.qpkg_dir.exists())
                self.assertEqual(qdk.approved_inputs(self.stage, review), files)

    def test_interrupted_publish_and_foreign_draft_content_are_preserved(self):
        spec = importlib.util.spec_from_file_location("project", TOOL)
        qdk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qdk)
        review = qdk.review(self.review, self.pin())
        files = qdk.approved_inputs(self.stage, review)
        real = ctypes.CDLL(None, use_errno=True).renameat2

        def interrupted(*args):
            self.assertEqual(real(*args), 0)
            raise InterruptedError("interrupted after publication")

        with patch("ctypes.CDLL") as lib, self.assertRaises(InterruptedError):
            lib.return_value.renameat2.side_effect = interrupted
            qdk.write_project(self.project, self.qpkg_dir, self.stage, files, review)
        self.assertEqual((self.project/"x86_64/bin/happy").read_bytes(), files["happy"])
        self.assertEqual(len([p for p in self.project.rglob("*") if p.is_file()]), 6)

        def other(*args):
            draft, = self.root.glob(".happy-qdk-*")
            (draft/"shared/other").write_bytes(b"other build")
            raise OSError("fixture failure")

        with patch.object(hashlib, "file_digest", side_effect=other), self.assertRaises(OSError):
            qdk.write_project(self.root/"next", self.qpkg_dir, self.stage, files, review)
        draft, = self.root.glob(".happy-qdk-*")
        self.assertEqual((draft/"shared/other").read_bytes(), b"other build")
        self.assertFalse((self.root/"next").exists())
        self.assertFalse(self.qpkg_dir.exists())

    def test_last_change_or_failed_sync_never_confirms_or_removes_a_published_project(self):
        spec = importlib.util.spec_from_file_location("project", TOOL)
        qdk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qdk)
        review = qdk.review(self.review, self.pin())
        files = qdk.approved_inputs(self.stage, review)
        rename = ctypes.CDLL(None, use_errno=True).renameat2
        sync = os.fsync
        for fault in ("root", "parent", "file", "directory", "extra", "sync-parent", "sync-draft", "sync-file"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.root) as work:
                parent = Path(work)/"out"
                parent.mkdir()
                target = parent/"project"
                published = []
                synced = []

                def change(*args):
                    self.assertEqual(rename(*args), 0)
                    published.append(target)
                    if fault in ("parent", "root"):
                        original = target if fault == "root" else parent
                        original.rename(Path(work)/"kept")
                        original.mkdir()
                        (original/"other").write_bytes(b"other build")
                        published[0] = Path(work)/"kept" if fault == "root" else Path(work)/"kept/project"
                    elif fault == "file":
                        (target/"qpkg.cfg").write_bytes(b"changed")
                    elif fault == "directory":
                        (target/"shared").chmod(0o700 if (target/"shared").stat().st_mode & 4 else 0o750)
                    elif fault == "extra":
                        (target/"other").write_bytes(b"other build")
                    return 0

                def durability(fd):
                    kind = "parent" if published else ("draft" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
                    synced.append(kind)
                    if fault == "sync-" + kind:
                        raise OSError("fixture sync failure")
                    sync(fd)

                with patch("ctypes.CDLL") as lib, patch.object(os, "fsync", side_effect=durability):
                    lib.return_value.renameat2.side_effect = change
                    if fault in ("sync-draft", "sync-file"):
                        with self.assertRaisesRegex(OSError, "fixture sync failure"):
                            qdk.write_project(target, self.qpkg_dir, self.stage, files, review)
                        self.assertFalse(published)
                        self.assertEqual(os.listdir(parent), [])
                        continue
                    with self.assertRaisesRegex(OSError, "publication not confirmed"):
                        qdk.write_project(target, self.qpkg_dir, self.stage, files, review)
                self.assertEqual(synced.count("file"), 6)
                self.assertIn("draft", synced)
                self.assertEqual(synced[-1], "parent")
                self.assertEqual((published[0]/"x86_64/bin/happy").read_bytes(), files["happy"])
                if fault in ("parent", "root", "extra"):
                    self.assertEqual(((parent if fault == "parent" else target)/"other").read_bytes(), b"other build")
                self.assertFalse(self.qpkg_dir.exists())

    def test_duplicate_project_options_do_not_stage_even_when_last_matches(self):
        pin = self.pin()
        for name in ("input","review","review-sha256","output","qbuild-output"):
            for same in (False, True):
                with self.subTest(name=name, same=same):
                    out = self.root/(name+str(same))
                    options = {"input":str(self.stage), "review":str(self.review), "review-sha256":pin,
                               "output":str(out), "qbuild-output":str(self.qpkg_dir)}
                    first = ["--"+name, options[name]] if same else ["--"+name+"=other-input"]
                    argv = [arg for k,v in options.items() for arg in ("--"+k,v)]
                    result = subprocess.run([sys.executable,"-IB",str(TOOL),*first,*argv],
                                            capture_output=True,text=True,timeout=7)
                    self.assertEqual((result.returncode,result.stdout),(2,""),result.stderr)
                    self.assertIn("--"+name+" supplied more than once", result.stderr)
                    self.assertNotIn("other-input",result.stderr)
                    self.assertFalse(out.exists())
                    self.assertFalse(self.qpkg_dir.exists())

    def test_actual_project_roster_and_vendor_argv_for_both_architectures(self):
        for selector,machine in (("x86_64",62),("arm_64",183)):
            with self.subTest(selector=selector):
                project=self.root/selector
                self.elf(machine)
                result=self.call(self.pin(selector),project=project)
                self.assertEqual(result.returncode,0,result.stderr)
                proof=json.loads(result.stdout)
                self.assertIs(proof["freshGuardRequired"],True)
                self.assertFalse(proof["qbuildExecuted"])
                self.assertFalse(proof["packageBuilt"])
                self.assertFalse(proof["installationVerified"])
                self.assertEqual(proof["qbuildArgv"],["qbuild","--root",str(project),"--build-arch",selector,
                                                     "--build-dir",str(self.qpkg_dir)])
                actual={p.relative_to(project).as_posix():p for p in project.rglob("*") if p.is_file()}
                self.assertEqual(set(actual),{"qpkg.cfg","package_routines","shared/Happy.sh",
                                             "shared/share/happy/THIRD_PARTY_NOTICES.md",
                                             selector+"/bin/happy",selector+"/share/source.json"})
                self.assertEqual(proof["files"],{key:digest(p.read_bytes()) for key,p in actual.items()})
                self.assertEqual(actual[selector+"/bin/happy"].read_bytes(),(self.stage/"happy").read_bytes())
                self.assertIn(b'QPKG_SERVICE_PROGRAM="Happy.sh"',actual["qpkg.cfg"].read_bytes())
                self.assertIn(b'QTS_MINI_VERSION="5.2.0"',actual["qpkg.cfg"].read_bytes())
                info=json.loads(actual[selector+"/share/source.json"].read_bytes())
                self.assertEqual(info,dict(revision=REV,tree=TREE,sha256=digest((self.stage/"happy").read_bytes())))
                self.assertTrue(actual["shared/Happy.sh"].stat().st_mode & stat.S_IXUSR)
                self.assertFalse(self.qpkg_dir.exists())

    def test_missing_modified_malformed_or_placeholder_hooks_do_not_stage(self):
        approved=self.pin()
        self.put("Happy.sh",b"#!/bin/sh\nexit 0\n")
        self.refusal(approved,"approved bytes")
        self.refusal(self.pin(),"placeholder")
        self.put("Happy.sh",b"#!/bin/sh\ncase \"$1\" in\n")
        self.refusal(self.pin(),"shell syntax")
        (self.stage/"Happy.sh").unlink()
        self.refusal(self.pin(),"roster")

    def test_wrong_architecture_nonloadable_and_ambiguous_storage_refused(self):
        self.refusal(self.pin("arm_64"),"ELF")
        self.elf(62,load=False)
        self.refusal(self.pin(),"ELF")
        self.elf(62)
        self.refusal(self.pin(storage="app-under-package"),"storage")
        self.refusal(self.pin(version="12345678901"),"version")

    def test_proof_is_not_a_request_to_execute_lifecycle_or_build(self):
        sentinel=self.root/"must-not-be-created"
        self.put("Happy.sh",f"#!/bin/sh\n: > '{sentinel}'\nexit 73\n".encode())
        result=self.call(self.pin())
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(sentinel.exists())

    def test_rejects_unapproved_mounts_extra_and_duplicate_review(self):
        self.refusal("0"*64,"review")
        self.put("userdata",b"do not package")
        self.refusal(self.pin(),"roster")
        (self.stage/"userdata").unlink()
        self.pin()
        raw = self.review.read_bytes().replace(b'{"format"',b'{"format":"unexpected","format"',1)
        self.review.write_bytes(raw)
        self.refusal(digest(raw),"duplicate")

    def test_existing_output_unchanged_and_symlink_not_followed(self):
        pin=self.pin()
        target=self.root/"destination"
        (self.stage/"Happy.sh").rename(target)
        (self.stage/"Happy.sh").symlink_to(target)
        self.refusal(pin,"unsafe")
        (self.stage/"Happy.sh").unlink()
        self.put("Happy.sh",self.service)
        self.project.mkdir()
        sentinel=self.project/"keep"
        sentinel.write_bytes(b"keep")
        self.assertNotEqual(self.call(self.pin()).returncode,0)
        self.assertEqual({p.name for p in self.project.iterdir()},{"keep"})

    def test_vendor_service_cannot_be_the_local_actor_even_without_actor_members(self):
        # The ordinary project has no helper binary or inherited actor channel.
        self.put("Happy.sh",(TOOL.parent/"Happy.sh").read_bytes())
        for target,machine in (("x86_64",62),("arm_64",183)):
            with self.subTest(target=target):
                self.elf(machine)
                self.refusal(self.pin(target),"local actor hook is not a vendor lifecycle hook")

    def test_explicit_local_actor_profile_stages_helper_without_replacing_vendor_hook(self):
        helper = "happy-qnap-owned-start"
        self.put(helper, (self.stage/"happy").read_bytes())
        self.put("Happy-local-actor.sh",(TOOL.parent/"Happy.sh").read_bytes())
        names = REQUIRED | {helper,"Happy-local-actor.sh"}
        pins = {key:digest((self.stage/key).read_bytes()) for key in names}
        self.refusal(self.pin(format="happy-qdk-project-local-actor-input-v1", files=pins),"distinct")
        self.put(helper, (self.stage/"happy").read_bytes()+b"actor")
        pins[helper] = digest((self.stage/helper).read_bytes())
        r = self.call(self.pin(format="happy-qdk-project-local-actor-input-v1", files=pins))
        self.assertEqual(r.returncode,0,r.stderr)
        proof=json.loads(r.stdout)
        self.assertIs(proof["localActorLauncherStaged"],True)
        self.assertIs(proof["appCenterVerified"],False)
        self.assertEqual((self.project/"shared/Happy.sh").read_bytes(),self.service)
        self.assertEqual((self.project/"shared/Happy-local-actor.sh").read_bytes(),(TOOL.parent/"Happy.sh").read_bytes())
        self.assertEqual((self.project/"x86_64/bin"/helper).read_bytes(),(self.stage/helper).read_bytes())
        self.assertEqual(proof["files"]["x86_64/bin/"+helper],pins[helper])
        self.assertFalse((self.project/"shared/actor.json").exists())

    def test_local_actor_profile_rejects_unapproved_or_cross_arch_helper(self):
        helper = "happy-qnap-owned-start"
        self.elf(183)
        self.put(helper,(self.stage/"happy").read_bytes())
        self.elf(62)
        self.put("Happy-local-actor.sh",(TOOL.parent/"Happy.sh").read_bytes())
        pins={key:digest((self.stage/key).read_bytes()) for key in REQUIRED|{helper,"Happy-local-actor.sh"}}
        self.refusal(self.pin(format="happy-qdk-project-local-actor-input-v1",files=pins),"ELF")
        self.put(helper,b"replacement")
        self.refusal(self.pin(format="happy-qdk-project-local-actor-input-v1",files=pins),"approved bytes")
