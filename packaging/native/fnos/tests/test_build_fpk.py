"""Exercise the real native project path without invoking a vendor tool."""
import gzip
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(HERE / "tests/test_stage_project.py"))


class ArchiveTail(unittest.TestCase):
    def test_readback_requires_full_gzip_and_tar_end(self):
        check = runpy.run_path(str(HERE / "build-fpk.py"))["check_members"]
        # Both layers pass through this reader. Keep every reviewed member
        # byte-identical; only damage bytes past the final member.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
            item = tarfile.TarInfo("manifest")
            item.size = 1
            tar.addfile(item, io.BytesIO(b"x"))
        body = buf.getvalue()[:1024]
        valid = gzip.compress(body + bytes(1024))

        def read(data):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                return check(archive, {}, {"manifest": 64})

        for raw in (valid, gzip.compress(buf.getvalue())):
            self.assertEqual(read(raw), {"manifest": b"x"})
        for label, raw in (
            ("truncated gzip", valid[:-8]),
            ("wrong gzip CRC", valid[:-8] + bytes([valid[-8] ^ 1]) + valid[-7:]),
            ("missing tar end", gzip.compress(body)),
            ("one zero block", gzip.compress(body + bytes(512))),
            ("partial padding", gzip.compress(body + bytes(1025))),
            ("garbage after members", gzip.compress(body + b"x" + bytes(1023))),
            ("trailing data", valid + gzip.compress(b"unexpected")),
        ):
            with self.subTest(label=label), self.assertRaises((OSError, EOFError, ValueError, tarfile.TarError)):
                read(raw)


class BuildFPK(unittest.TestCase):
    def setUp(self):
        self.cmd = runpy.run_path(str(HERE / "build-fpk.py"))
        self.project = fixture["Project"]()
        self.project.setUp()
        self.addCleanup(self.project.doCleanups)
        self.record = {"sha256": fixture["sha"](self.project.elf)}
        self.source = {"sourceCommit": "1" * 40, "sourceTree": "2" * 40}

    def release(self):
        # Only Git/Go provenance is synthetic. Use production staging,
        # readback, paths, cohort validation and filesystem publication.
        root = self.project.root
        packages = root/"bin/packages"
        packages.mkdir(parents=True, exist_ok=True)
        self.bundle = packages/"happy-native-v1-linux-amd64.tar.gz"
        self.project.args[0].rename(self.bundle)
        self.output = packages/"happy-fnos-v1-1.2.3"
        self.args = ("v1", self.source["sourceCommit"], self.project.args[1], *self.project.args[3:7], root/"fnpack")
        tools = HERE.parents[2]/"scripts"
        native = runpy.run_path(str(tools/"native-packages.py"))
        native.update(source_identity=lambda *_: self.source, verified_program=lambda *_: self.record)
        self.cohort = runpy.run_path(str(tools/"verify-platform-cohort.py"))
        scripts = {"native-packages.py":native, "verify-platform-cohort.py":self.cohort}
        self.build = self.cmd["build"]
        self.enterContext(patch.dict(self.build.__globals__, ROOT=root))
        original = runpy.run_path
        self.enterContext(patch.object(runpy, "run_path", side_effect=lambda path:
            scripts.get(Path(path).name) or original(path)))

    def pack_fixture(self, tool, staged):
        # A local test archive, not the vendor executable.
        with tarfile.open(staged/"app.tgz", "w:gz", format=tarfile.USTAR_FORMAT) as app:
            for item in sorted((staged/"app").iterdir()):
                app.add(item, arcname=item.name)
        checksum = hashlib.md5((staged/"app.tgz").read_bytes(), usedforsecurity=False).hexdigest()
        with (staged/"manifest").open("a") as out:
            out.write("checksum="+checksum+"\n")
        package = staged/"fixture.fpk"
        items = sorted(staged.iterdir())
        with tarfile.open(package, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for item in items:
                if item.name != "app":
                    tar.add(item, arcname=item.name)
        return package

    def check_output(self, receipt):
        row, = receipt["artifacts"]
        self.assertEqual(Path(row["path"]), self.output/"Happy-1.2.3-x86-unsigned.fpk")
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {"Happy.lock.json", "fnos.json", Path(row["path"]).name})
        raw = (self.output/"fnos.json").read_bytes()
        self.assertEqual(json.loads(raw),receipt)
        linux = dict(platform="linux", architecture="amd64", path=str(self.bundle), sha256=self.args[2])
        self.cohort["verify_fnos_receipt"](dict(receipt,artifacts=[linux,row]), fixture["sha"](raw))

    def test_linux_only_output_under_shared_umask_supports_fpk(self):
        # Run the real package entry up to the SBOM step, before any compiler.
        root = self.project.root
        (root/"scripts").mkdir()
        (root/"scripts/web_build_sbom.py").write_text("raise SystemExit(17)\n")
        result = subprocess.run(["sh", str(HERE.parents[2]/"scripts/package.sh"), "--linux-only", "v1"],
                                cwd=root, umask=0o002, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.release()
        with patch.dict(self.build.__globals__, pack=self.pack_fixture):
            self.check_output(self.build(*self.args))
        for path in (root/"bin", root/"bin/packages"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

    def test_reject_then_retry_identical_inputs(self):
        self.release()
        with self.assertRaises(FileNotFoundError):
            self.build(*self.args)
        self.assertFalse(os.path.lexists(self.output))
        with patch.dict(self.build.__globals__, pack=self.pack_fixture):
            def failed_publish(stage, output):
                self.assertEqual(len(list(stage.iterdir())), 3)
                self.assertEqual(output, self.output)
                raise OSError("publication failed")
            with patch.dict(self.build.__globals__, publish=failed_publish):
                with self.assertRaisesRegex(OSError,"publication failed"):
                    self.build(*self.args)
            self.assertFalse(os.path.lexists(self.output))
            self.check_output(self.build(*self.args))

    def test_empty_destination_race_never_replaces_a_directory(self):
        self.release()
        def race(*args):
            self.output.mkdir()
            self.original = self.output.stat().st_ino
            return self.pack_fixture(*args)
        with patch.dict(self.build.__globals__, pack=race), self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.assertEqual(self.output.stat().st_ino, self.original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_concurrent_publisher_and_existing_output_untouched(self):
        self.release()
        def concurrent(*args):
            self.assertFalse(os.path.lexists(self.output))
            with patch.dict(self.build.__globals__, pack=self.pack_fixture):
                self.winner = self.build(*self.args)
            self.before = {p.name:p.stat().st_ino for p in self.output.iterdir()}
            return self.pack_fixture(*args)
        with patch.dict(self.build.__globals__, pack=concurrent), self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.check_output(self.winner)
        with self.assertRaises(FileExistsError):
            self.build(*self.args)
        self.assertEqual({p.name:p.stat().st_ino for p in self.output.iterdir()},self.before)

    def test_native_stage_is_bound_to_both_build_record_and_git_tree(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        self.assertEqual(json.loads((self.project.out / "Happy.lock.json").read_bytes()), lock)
        self.assertEqual(lock["members"]["app/bin/happy"]["sha256"], self.record["sha256"])
        self.assertIn("app/libexec/configure-launch.py", lock["members"])
        self.assertIn("cmd/main", lock["members"])
        for field in ("sourceCommit", "sourceTree"):
            with self.assertRaises(ValueError):
                self.cmd["match"](lock, dict(self.source, **{field: "3" * 40}), self.record)
        with self.assertRaises(ValueError):
            self.cmd["match"](lock, self.source, {"sha256": "f" * 64})

    def test_no_unpinned_or_non_executable_packer(self):
        launch = self.cmd["pack"]
        with tempfile.TemporaryDirectory() as tmp, patch("subprocess.run") as command:
            binary = Path(tmp) / "fnpack"
            binary.write_bytes(b"inert input")
            for mode in (0o400, 0o500):
                binary.chmod(mode)
                with self.assertRaises(ValueError):
                    launch(binary, Path(tmp))
            command.assert_not_called()

    def test_manifest_must_preserve_all_release_settings(self):
        fields = self.cmd["manifest"]
        config = self.cmd["project"]["metadata"]("1.2.3")["manifest"]
        checksum = hashlib.md5(b"compressed bytes", usedforsecurity=False).hexdigest()
        expected = (config + "checksum=" + checksum + "\n").encode()
        fields(expected, "1.2.3", checksum)
        for changed in (expected.replace(b"Happy", b"Other"), expected + b"service_port=88\n",
                        expected + b"appname=Happy\n", expected.replace(checksum.encode(), b"0" * 32)):
            with self.assertRaises(ValueError):
                fields(changed, "1.2.3", checksum)

    def test_readback_checks_staged_application_members_including_actual_hooks(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        staged = self.project.out / "Happy"
        for root in ("app", "cmd"):
            directory = staged / root
            expected = {name[len(root) + 1:]: pin for name, pin in lock["members"].items()
                        if name.startswith(root + "/")}
            # Exercise the member reader with the small real staged files;
            # no vendor or purported FPK output is produced.
            for changed in (False, True):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                    for member in sorted(directory.iterdir()):
                        tar.add(member, arcname=member.name)
                data.seek(0)
                with tarfile.open(fileobj=data, mode="r:gz") as archive:
                    if changed:
                        pin = "bin/happy" if root == "app" else "main"
                        modified = {**expected, pin: dict(expected[pin], mode=0o644)}
                        with self.assertRaises(ValueError):
                            self.cmd["check_members"](archive, modified, {})
                    else:
                        self.assertEqual(self.cmd["check_members"](archive, expected, {}), {})
