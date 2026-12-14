"""Bounded synthetic SPK structure fixtures. No DSM, signing, or execution."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

ENTRY = Path(__file__).resolve().parents[1] / "build-spk.py"
HOOKS = ("preinst", "postinst", "preuninst", "postuninst", "preupgrade", "postupgrade", "start-stop-status")
REV, TREE = "a"*40, "b"*40


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def image(size):
    def chunk(name, raw):
        return struct.pack(">I", len(raw)) + name + raw + struct.pack(">I", zlib.crc32(name + raw))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes((size + 1)*size))) + chunk(b"IEND", b""))


class BuildSPK(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.stage = self.base/"stage"
        self.stage.mkdir()
        (self.stage/"conf").mkdir()
        (self.stage/"scripts").mkdir()
        self.out = self.base/"happy.spk"
        self.review = self.base/"review.json"
        self.put("INFO", b'package="Happy"\nversion="0.1.2-7"\narch="geminilake"\nos_min_ver="7.2-72806"\nmaintainer="Happy Team"\ndescription="Happy fixture"\n')
        self.put("conf/privilege", b'{"defaults":{"run-as":"package"}}\n')
        self.put("PACKAGE_ICON.PNG", image(64))
        self.put("PACKAGE_ICON_256.PNG", image(256))
        for hook in HOOKS:
            data = b"#!/bin/sh\n# inert fixture, never execute\nexit 73\n"
            if hook == "start-stop-status":
                data = b'#!/bin/sh\ncase "$1" in\nstatus) exit 4;;\n*) exit 73;;\nesac\n'
            self.put("scripts/"+hook, data, 0o755)
        self.payload()

    def put(self, path, data, mode=0o644):
        f = self.stage/path
        f.write_bytes(data)
        f.chmod(mode)

    def payload(self, machine=62, *, extra=None):
        header = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 2,machine,1) + bytes(40))
        entry = 0x400078
        struct.pack_into("<QQ", header, 24, entry, 64)
        struct.pack_into("<HHH", header, 52, 64, 56, 1)
        segment = b"synthetic non-running candidate"
        self.program = bytes(header) + struct.pack("<IIQQQQQQ",1,5,120,entry,0,len(segment),len(segment),4096) + segment
        files = [("bin/happy", self.program, 0o755),
                 ("share/source.json", json.dumps(dict(revision=REV,tree=TREE,sha256=sha(self.program))).encode(), 0o644)]
        if extra:
            files.append(extra)
        with tarfile.open(self.stage/"package.tgz", "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name, b, mode in files:
                m = tarfile.TarInfo(name)
                m.size,m.mode = len(b),mode
                tar.addfile(m,io.BytesIO(b))

    def pin(self):
        files = {p.relative_to(self.stage).as_posix():sha(p.read_bytes())
                 for p in self.stage.rglob("*") if p.is_file()}
        raw = json.dumps(dict(format="happy-synology-spk-input-v1", package="Happy",version="0.1.2-7",
                             dsmArch="geminilake",minimumDSM="7.2-72806",elfArch="amd64",
                             revision=REV,tree=TREE,binarySHA256=sha(self.program),files=files)).encode()
        self.review.write_bytes(raw)
        return sha(raw)

    def run_build(self, pin, *, output=None):
        return subprocess.run([sys.executable,"-IB",str(ENTRY),"--stage",str(self.stage),
                               "--review",str(self.review),"--review-sha256",pin,
                               "--output",str(output or self.out)],capture_output=True,text=True,timeout=8)

    def refused(self, pin, reason):
        result = self.run_build(pin)
        self.assertEqual((result.returncode,result.stdout),(1,""),result.stderr)
        self.assertIn(reason,result.stderr)
        self.assertFalse(self.out.exists())

    def test_deterministic_full_archive_readback_and_unsigned_scope(self):
        pin=self.pin()
        result=self.run_build(pin)
        self.assertEqual(result.returncode,0,result.stderr)
        report=json.loads(result.stdout)
        self.assertFalse(report["signed"])
        self.assertFalse(report["installationVerified"])
        self.assertEqual(report["sha256"],sha(self.out.read_bytes()))
        with tarfile.open(self.out,"r:") as tar:
            rows={m.name:m for m in tar}
            self.assertEqual({n for n,m in rows.items() if m.isdir()},{"conf","scripts"})
            for n,m in rows.items():
                if not m.isdir():
                    self.assertEqual(tar.extractfile(m).read(),(self.stage/n).read_bytes())
                    self.assertEqual(m.mode,0o755 if n.startswith("scripts/") else 0o644)
        again=self.base/"repeat.spk"
        self.assertEqual(self.run_build(pin,output=again).returncode,0)
        self.assertEqual(self.out.read_bytes(),again.read_bytes())

    def test_recover_retained_package_without_stage_or_toolchain(self):
        pin = self.pin()
        self.assertEqual(self.run_build(pin).returncode, 0)
        original = self.out.read_bytes()
        recovered = self.base/"recovered.spk"
        self.stage.rename(self.base/"offline")

        def recover(package_pin, review_pin=pin, arch="geminilake"):
            return subprocess.run([sys.executable, "-IB", str(ENTRY), "--retained-spk", str(self.out),
                "--retained-sha256", package_pin, "--retained-dsm-arch", arch, "--review", str(self.review),
                "--review-sha256", review_pin, "--output", str(recovered)], capture_output=True, timeout=8)

        approved = sha(original)
        for result in (recover("0"*64), recover(approved, "0"*64), recover(approved, arch="x86_64")):
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(recovered.exists())
        for changed in (original+b"trailing", original.replace(b"exit 73", b"exit 72")):
            self.out.write_bytes(changed)
            self.assertNotEqual(recover(sha(changed)).returncode, 0)
            self.assertFalse(recovered.exists())
        self.out.write_bytes(original)
        result = recover(approved)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["sha256"], approved)
        self.assertEqual(recovered.read_bytes(), original)
        self.assertNotEqual(recover(approved).returncode, 0)
        self.assertEqual(self.out.read_bytes(), original)

    def generated(self, *, version="0.1.2-7"):
        for hook in HOOKS:
            command = f'exec /usr/bin/python3 -IBS - {hook} {sha(self.program)} '
            if version:
                command += version+" "
            raw = ('#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\n'+command+
                   '"$@" <<\'HAPPY_PY\'\npass\nHAPPY_PY\n')
            self.put("scripts/"+hook, raw.encode(), 0o755)

    def test_fresh_generated_stage_keeps_package_data_build_floor(self):
        spec = importlib.util.spec_from_file_location("floor_stage", ENTRY.with_name("prepare-stage.py"))
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        for target, machine in (("geminilake", 62), ("rtd1619b", 183)):
            self.payload(machine)
            binary = self.base/target
            binary.write_bytes(self.program)
            binary.chmod(0o755)
            root = self.base/(target+"-stage")
            args = ["--binary", str(binary), "--binary-sha256", sha(self.program),
                    "--revision", REV, "--tree", TREE, "--icons", str(self.stage),
                    "--version", "0.1.2-7", "--dsm-arch", target, "--output", str(root),
                    "--minimum-dsm"]
            stage.main(args+["7.0-40314"])
            path = root/"stage"
            review = root/"review.json"
            record = json.loads(review.read_bytes())
            original = (path/"INFO").read_bytes()
            for floor in ("7.0-40314", "7.0-40313", "7.0-40000"):
                with self.subTest(target=target, floor=floor):
                    info = original.replace(b"7.0-40314", floor.encode())
                    (path/"INFO").write_bytes(info)
                    record["minimumDSM"] = floor
                    record["files"]["INFO"] = sha(info)
                    review.write_bytes(stage.encode(record))
                    pin = sha(review.read_bytes())
                    output = self.base/(target+"-"+floor+".spk")
                    base = [sys.executable, "-IB", str(ENTRY), "--review", str(review),
                            "--review-sha256", pin, "--output", str(output)]
                    fresh = subprocess.run(base+["--stage", str(path)], capture_output=True, timeout=10)
                    if floor == "7.0-40314":
                        self.assertEqual(fresh.returncode, 0, fresh.stderr)
                        self.assertEqual(sha(output.read_bytes()), json.loads(fresh.stdout)["sha256"])
                        continue
                    self.assertEqual((fresh.returncode, fresh.stdout), (1,b""), fresh.stderr)
                    self.assertIn(b"40314", fresh.stderr)
                    self.assertFalse(output.exists())
                    # A preserved release may still be reconstituted exactly.
                    retained = output.with_suffix(".prior.spk")
                    content = stage.SPK.read_stage(path, record)
                    digest = stage.SPK.assemble(retained, content)
                    replay = subprocess.run(base+["--retained-spk", str(retained),
                        "--retained-sha256", digest, "--retained-dsm-arch", target],
                        capture_output=True, timeout=10)
                    self.assertEqual(replay.returncode, 0, replay.stderr)
                    self.assertEqual(output.read_bytes(), retained.read_bytes())

    def test_manual_stage_does_not_inherit_generated_package_data_floor(self):
        self.put("INFO", (self.stage/"INFO").read_bytes().replace(b"7.2-72806", b"7.0-40000"))
        self.pin()
        self.review.write_bytes(self.review.read_bytes().replace(b"7.2-72806", b"7.0-40000"))
        result = self.run_build(sha(self.review.read_bytes()))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_generated_maintenance_matches_original_hooks_in_both_modes(self):
        self.generated()
        spec = importlib.util.spec_from_file_location("spk", ENTRY)
        spk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(spk)
        for name, body in (("lifecycle.py", b"pass # unrelated\n"), ("configure-launch.py", b"pass\n")):
            self.payload(extra=("share/happy/maintenance/"+name, body, 0o644))
            pin = self.pin()
            # Simulate an independently reviewed archive from the older
            # assembler. Both submitted digests genuinely match its bytes.
            content = spk.read_stage(self.stage, spk.review_input(self.review, pin))
            archive = self.base/(name+".spk")
            digest = spk.assemble(archive, content)
            with self.subTest(entry="stage", member=name):
                self.refused(pin, "lifecycle")
            with self.subTest(entry="retained", member=name):
                output = self.base/(name+"-copy.spk")
                result = subprocess.run([sys.executable, "-IB", str(ENTRY),
                    "--retained-spk", str(archive), "--retained-sha256", digest,
                    "--retained-dsm-arch", "geminilake", "--review", str(self.review),
                    "--review-sha256", pin, "--output", str(output)],
                    capture_output=True, text=True, timeout=8)
                self.assertEqual((result.returncode,result.stdout), (1,""), result.stderr)
                self.assertIn("lifecycle", result.stderr)
                self.assertFalse(output.exists())
                self.assertEqual(sha(archive.read_bytes()), digest)

    def test_generated_legacy_current_and_mixed_hooks(self):
        self.generated(version="")
        self.assertEqual(self.run_build(self.pin(), output=self.base/"old.spk").returncode, 0)
        self.generated()
        self.payload(extra=("share/happy/maintenance/lifecycle.py", b"pass\n", 0o644))
        self.assertEqual(self.run_build(self.pin(), output=self.base/"new.spk").returncode, 0)
        self.put("scripts/preinst", b"#!/bin/sh\nexit 73\n", 0o755)
        self.refused(self.pin(), "lifecycle")

    def test_missing_or_replaced_reviewed_hook_refuses(self):
        pin=self.pin()
        self.put("scripts/start-stop-status",b"#!/bin/sh\nexit 0\n",0o755)
        self.refused(pin,"approved bytes")
        self.refused(self.pin(),"placeholder")
        (self.stage/"scripts/start-stop-status").unlink()
        self.refused(self.pin(),"roster")

    def test_invalid_payload_and_dsm_stage_metadata_refuse(self):
        self.payload(183)
        self.refused(self.pin(),"ELF")
        self.payload(extra=("../not-owned",b"private",0o644))
        self.refused(self.pin(),"unsafe payload member")
        self.payload()
        self.put("conf/privilege",b'{"defaults":{"run-as":"root"}}\n')
        self.refused(self.pin(),"privilege_invalid")

    def test_wrong_icon_and_unexpected_input_refuse(self):
        self.put("PACKAGE_ICON.PNG",image(256))
        self.refused(self.pin(),"icon")
        self.put("PACKAGE_ICON.PNG",image(64))
        self.put("scripts/not-a-dsm-hook",b"unexpected")
        self.refused(self.pin(),"roster")

    def test_does_not_follow_a_reviewed_hook_replaced_by_a_symlink_or_fifo(self):
        pin = self.pin()
        hook = self.stage/"scripts/postinst"
        other = self.base/"same-bytes"
        other.write_bytes(hook.read_bytes())
        hook.unlink()
        hook.symlink_to(other)
        self.refused(pin,"unsafe_input")
        hook.unlink()
        os.mkfifo(hook, 0o755)
        self.refused(pin,"unsafe_input")

    def test_interrupted_spk_publication_remains_recoverable_without_stage(self):
        pin = self.pin()
        # Exit the CLI exactly when its output exists but before the
        # private workspace can be unwound, including by finalizers.
        script = """
import os, runpy, sys, tempfile
original = tempfile.TemporaryDirectory.__exit__
def cut(work, *args):
    if os.path.isfile(sys.argv[-1]):
        os._exit(79)
    return original(work, *args)
tempfile.TemporaryDirectory.__exit__ = cut
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        cut = subprocess.run([sys.executable, "-IBS", "-c", script, str(ENTRY), "--stage", str(self.stage),
                              "--review", str(self.review), "--review-sha256", pin, "--output", str(self.out)],
                             capture_output=True, timeout=8)
        self.assertEqual(cut.returncode, 79, cut.stderr)
        self.stage.rename(self.base/"offline")
        source = self.out.read_bytes()
        output = self.base/"retained.spk"

        def recover():
            return subprocess.run([sys.executable, "-IBS", str(ENTRY), "--retained-spk", str(self.out),
                                   "--retained-sha256", sha(source), "--retained-dsm-arch", "geminilake",
                                   "--review", str(self.review), "--review-sha256", pin, "--output", str(output)],
                                  capture_output=True, timeout=8)

        result = recover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), source)
        for path in (self.out, output):
            info = path.lstat()
            self.assertEqual((info.st_nlink, info.st_mode & 0o7777), (1, 0o600))
        output.rename(self.base/"complete.spk")
        os.link(self.out, self.base/"foreign-link")
        refused = recover()
        self.assertEqual(refused.returncode, 1)
        self.assertIn(b"unsafe_input", refused.stderr)
        self.assertFalse(output.exists())

    def test_spk_late_competitor_is_not_replaced(self):
        spec = importlib.util.spec_from_file_location("spk", ENTRY)
        spk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(spk)
        reviewed = spk.review_input(self.review, self.pin())
        content = spk.read_stage(self.stage, reviewed)
        publish = spk.publish_spk

        def competing_output(candidate, destination):
            self.assertEqual(candidate.stat().st_mode & 0o7777, 0o600)
            self.assertFalse(destination.exists())
            destination.write_bytes(b"other")
            publish(candidate, destination)

        with patch.object(spk, "publish_spk", side_effect=competing_output) as race:
            with self.assertRaises(FileExistsError):
                spk.assemble(self.out, content)
            race.assert_called_once()
        self.assertEqual(self.out.read_bytes(), b"other")

    def test_published_spk_must_still_be_the_read_back_file(self):
        spec = importlib.util.spec_from_file_location("spk", ENTRY)
        spk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(spk)
        reviewed = spk.review_input(self.review, self.pin())
        content = spk.read_stage(self.stage, reviewed)
        publish = spk.publish_spk

        for change in ("replace", "truncate", "rewrite", "link", "mode", "move"):
            with self.subTest(change=change):
                out = self.base/(change+".spk")
                saved = self.base/(change+".saved")
                evidence = {}

                def interrupted(candidate, destination):
                    publish(candidate, destination)
                    if change in ("replace", "move"):
                        destination.rename(saved)
                        if change == "replace":
                            destination.write_bytes(saved.read_bytes())
                            destination.chmod(0o600)
                    elif change == "truncate":
                        destination.write_bytes(b"short")
                    elif change == "rewrite":
                        with destination.open("r+b") as stream:
                            stream.write(b"X")
                    elif change == "mode":
                        destination.chmod(0o644)
                    else:
                        os.link(destination, saved)
                    for p in (out, saved):
                        if p.exists():
                            evidence[p] = (spk.META.stamp(p.lstat()), sha(p.read_bytes()))

                with patch.object(spk, "publish_spk", side_effect=interrupted) as race:
                    with self.assertRaises((OSError, ValueError)):
                        spk.assemble(out, content)
                    race.assert_called_once()
                self.assertTrue(evidence)
                self.assertEqual(evidence, {p: (spk.META.stamp(p.lstat()), sha(p.read_bytes()))
                                            for p in (out, saved) if p.exists()})

    def test_no_clobber_and_bad_review_pin(self):
        pin=self.pin()
        self.refused("0"*64,"review")
        inside = self.stage/"inside.spk"
        self.assertIn("outside the stage",self.run_build(pin,output=inside).stderr)
        self.assertFalse(inside.exists())
        self.out.write_bytes(b"already here")
        got=self.run_build(pin)
        self.assertNotEqual(got.returncode,0)
        self.assertEqual(self.out.read_bytes(),b"already here")

    def test_single_stage_publication_and_retry_after_readback_failure(self):
        spec = importlib.util.spec_from_file_location("single_stage", ENTRY.with_name("prepare-stage.py"))
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        output = self.base/"proposal"
        binary = self.base/"happy"
        binary.write_bytes(self.program)
        binary.chmod(0o755)
        args = ["--binary", str(binary), "--binary-sha256", sha(self.program),
                "--revision", REV, "--tree", TREE, "--icons", str(self.stage),
                "--version", "0.1.2-7", "--dsm-arch", "geminilake",
                "--minimum-dsm", "7.2-72806", "--output", str(output)]

        def refuse():
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
                stage.main(args)
            self.assertEqual(failure.exception.code, 1)

        with patch.object(stage.SPK, "read_stage", side_effect=OSError("readback failed")) as read:
            refuse()
            read.assert_called_once()
        self.assertFalse(output.exists())
        original = stage.SPK.regular_at

        def short_review(name, *rest):
            return b"{" if Path(name).name == "review.json" else original(name, *rest)

        with patch.object(stage.SPK, "regular_at", side_effect=short_review):
            refuse()
        self.assertFalse(output.exists())
        self.assertFalse(list(self.base.glob(".happy-dsm-stage-*")))
        stage.main(args)
        raw = (output/"review.json").read_bytes()
        stage.SPK.read_stage(output/"stage", json.loads(raw))
        refuse()
        self.assertEqual((output/"review.json").read_bytes(), raw)

        other = self.base/"other"
        args[-1] = str(other)
        publish = stage.publish

        def competing_output(proposal, destination):
            self.assertFalse(destination.exists())
            destination.mkdir()
            publish(proposal, destination)

        with patch.object(stage, "publish", side_effect=competing_output) as race:
            refuse()
            race.assert_called_once()
        self.assertEqual(list(other.iterdir()), [])
