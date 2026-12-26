#!/usr/bin/env python3
"""Packaging entry-point checks; no compiler, tar writer or installer runs."""
import hashlib
import importlib.util
import os
import sys
from unittest.mock import patch
from pathlib import Path
import subprocess
import tempfile
import unittest


ENTRY = Path(__file__).with_name("package.sh")
TARGETS = (
    "happy-fixture-linux-amd64.tar.gz",
    "happy-fixture-linux-arm64.tar.gz",
    "happy-fixture-darwin-amd64.tar.gz",
    "happy-fixture-darwin-arm64.tar.gz",
    "happy-native-fixture-linux-amd64.tar.gz",
    "happy-native-fixture-linux-arm64.tar.gz",
)


SPEC = importlib.util.spec_from_file_location("verify_packages", ENTRY.with_name("verify-packages.py"))
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
build = verify.build
LINUX = TARGETS[:2] + TARGETS[4:]


class PackageOutputPreflight(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.packages = self.root / "bin/packages"
        self.packages.mkdir(parents=True)
        self.packages.parent.chmod(0o750)
        self.packages.chmod(0o750)
        self.sums = self.packages / "SHA256SUMS"
        self.sums.write_bytes(b"previous candidate manifest\n")
        self.marker = self.root / "build-entered"
        fake = self.tools / "python3"
        self.wrapper = '#!/bin/sh\nif [ "$1" = -IB ]; then exec "$TEST_PYTHON" "$@"; fi\n'
        fake.write_text(self.wrapper + ': > "$MARKER"\nexit 17\n')
        fake.chmod(0o700)
        self.env = {**os.environ, "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
                    "TEST_PYTHON": sys.executable, "MARKER": str(self.marker), "TMPDIR": str(self.root)}

    def invoke(self, *args):
        return subprocess.run(["sh", str(ENTRY.resolve()), *(args or ("fixture",))], cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=4)

    def assert_refusal(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Package artifact name already occupied", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")

    def test_all_existing_candidate_outputs_are_preserved_before_build(self):
        for name in TARGETS:
            with self.subTest(name=name):
                path = self.packages / name
                path.write_bytes(b"prior verified candidate")
                self.assert_refusal()
                self.assertEqual(path.read_bytes(), b"prior verified candidate")
                path.unlink()

    def test_linux_only_reserves_both_linux_pairs_before_entering_builder(self):
        for name in LINUX:
            with self.subTest(name=name):
                path = self.packages / name
                path.write_bytes(b"previous Linux candidate")
                result = self.invoke("--linux-only", "fixture")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(name, result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(path.read_bytes(), b"previous Linux candidate")
                path.unlink()
        for name in TARGETS[2:4]:
            (self.packages / name).write_bytes(b"unrelated Darwin archive")
        self.assertEqual(self.invoke("--linux-only", "fixture").returncode, 17)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")

    def test_default_refuses_all_four_stale_stages_before_touching_any_target(self):
        for number, name in enumerate(TARGETS[:4]):
            with self.subTest(name=name):
                version = f"candidate-{number}"
                stage = self.packages / name.removesuffix(".tar.gz").replace("fixture", version)
                stage.mkdir()
                old = stage / "rollback.md"
                old.write_bytes(b"previous rollback instructions")
                before = set(self.packages.iterdir())
                result = self.invoke(version)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(stage.name, result.stderr)
                self.assertIn("fresh VERSION", result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(set(self.packages.iterdir()), before)
                self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")
                self.assertEqual(old.read_bytes(), b"previous rollback instructions")

    def test_implicit_default_version_checks_darwin_without_following_stage_link(self):
        stage = self.packages / "happy-candidate-local-darwin-arm64"
        stage.symlink_to(self.root / "absent")
        result = subprocess.run(["sh", str(ENTRY.resolve())], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=4)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(stage.name, result.stderr)
        self.assertTrue(stage.is_symlink())
        self.assertFalse(self.marker.exists())

    def test_default_keeps_normal_permissions_and_ignores_unrelated_stages(self):
        for name in TARGETS[:4]:
            stage = self.packages / name.removesuffix(".tar.gz")
            stage.mkdir()
            stage.chmod(0o770)
        self.packages.chmod(0o770)
        for name in ("happy-previous-linux-amd64", "happy-fixture-freebsd-arm64"):
            (self.packages / name).mkdir()
            (self.packages / name / "old").touch()
        self.assertEqual(self.invoke("fixture").returncode, 17)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.packages.stat().st_mode & 0o777, 0o770)
        for name in TARGETS[:4]:
            stage = self.packages / name.removesuffix(".tar.gz")
            self.assertEqual(stage.stat().st_mode & 0o777, 0o770)

    def test_linux_only_refuses_stale_product_stages_before_either_build(self):
        other = self.root / "unrelated"
        other.mkdir()
        old = self.packages / "SHA256SUMS.linux"
        old.write_bytes(b"previous Linux manifest")
        for arch in ("amd64", "arm64"):
            for kind in ("stale", "link", "broken", "file", "writable"):
                version = f"{kind}-{arch}"
                stage = self.packages / f"happy-{version}-linux-{arch}"
                with self.subTest(stage=stage.name):
                    if kind == "stale":
                        stage.mkdir()
                        (stage / "obsolete.conf").write_bytes(b"previous candidate")
                    elif kind in ("link", "broken"):
                        stage.symlink_to(other if kind == "link" else other / "missing")
                    elif kind == "file":
                        stage.write_bytes(b"previous file")
                    else:
                        stage.mkdir()
                        stage.chmod(0o770)
                    before = set(self.packages.iterdir())
                    result = self.invoke("--linux-only", version)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(stage.name, result.stderr)
                    self.assertIn("fresh VERSION", result.stderr)
                    self.assertFalse(self.marker.exists())
                    self.assertEqual(old.read_bytes(), b"previous Linux manifest")
                    self.assertEqual(set(self.packages.iterdir()), before)
                    self.assertEqual(list(other.iterdir()), [])
                    if kind == "stale":
                        self.assertEqual((stage / "obsolete.conf").read_bytes(), b"previous candidate")
                    elif kind == "writable":
                        self.assertEqual(stage.stat().st_mode & 0o777, 0o770)
                    elif kind == "file":
                        self.assertEqual(stage.read_bytes(), b"previous file")
                    else:
                        self.assertTrue(stage.is_symlink())

    def test_linux_only_allows_clean_owned_empty_stages_and_unrelated_products(self):
        for name in LINUX[:2]:
            (self.packages / name.removesuffix(".tar.gz")).mkdir(mode=0o700)
        for name in ("happy-older-linux-amd64", "happy-fixture-darwin-arm64"):
            (self.packages / name).mkdir()
            (self.packages / name / "old").touch()
        self.assertEqual(self.invoke("--linux-only", "fixture").returncode, 17)
        self.assertTrue(self.marker.exists())

    def test_linux_only_rejects_unsafe_existing_directories_without_changing_them(self):
        for path in (self.packages, self.packages.parent):
            for mode in (0o770, 0o707, 0o500):
                with self.subTest(path=path, mode=mode):
                    path.chmod(mode)
                    result = self.invoke("--linux-only", "fixture")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertFalse(self.marker.exists())
                    self.assertEqual(path.stat().st_mode & 0o777, mode)
                    path.chmod(0o750)
            saved = path.with_name("original")
            path.rename(saved)
            path.symlink_to(saved)
            self.assertEqual(self.invoke("--linux-only", "fixture").returncode, 1)
            self.assertTrue(path.is_symlink())
            path.unlink()
            path.write_bytes(b"existing")
            self.assertEqual(self.invoke("--linux-only", "fixture").returncode, 1)
            self.assertEqual(path.read_bytes(), b"existing")
            path.unlink()
            saved.rename(path)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.invoke("--linux-only", "fixture").returncode, 17)
        self.assertEqual(self.packages.stat().st_mode & 0o777, 0o750)
        self.packages.chmod(0o770)
        self.assertEqual(self.invoke("fixture").returncode, 17)
        self.assertEqual(self.packages.stat().st_mode & 0o777, 0o770)

    def test_linux_only_replaced_bin_cannot_redirect_packages_creation(self):
        other = self.root / "unrelated"
        other.mkdir()
        # Interpose just before the real mkdir syscall in the shell preflight.
        (self.root / "race.py").write_text("""
import os, sys

def swap(event, args):
    if event == "os.mkdir" and args[0] in ("bin/packages", "packages"):
        os.rename("bin", "original")
        os.symlink("unrelated", "bin")

sys.addaudithook(swap)
exec(sys.stdin.read())
""")
        (self.tools / "python3").write_text(self.wrapper.replace('exec "$TEST_PYTHON" "$@"', 'shift 2; exec "$TEST_PYTHON" -IB race.py "$@"')
                                           + ': > "$MARKER"\nexit 17\n')
        result = self.invoke("--linux-only", "fixture")
        self.assertTrue((self.root / "bin").is_symlink())
        self.assertEqual(list(other.iterdir()), [])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("clean private checkout", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual((self.root / "original/packages/SHA256SUMS").read_bytes(),
                         b"previous candidate manifest\n")

    def test_real_shell_target_order_and_checksum_mode_reach_the_expected_commands(self):
        # Record arguments at process boundaries. No Go compiler, package or
        # distribution is produced, and the actual entry-point loops run.
        (self.root / "scripts").mkdir()
        (self.root / "scripts/go.sh").write_text("exit 0\n")
        (self.tools / "python3").write_text(self.wrapper + 'printf "%s\\n" "$*" >> "$MARKER"\n')
        for tool in ("cp", "tar"):
            path = self.tools / tool
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o700)
        for flag, targets in (([], TARGETS[:4]), (["--linux-only"], TARGETS[:2]),
                              (["--linux-amd64"], TARGETS[:1])):
            with self.subTest(flag=flag):
                self.marker.write_text("")
                version = "single" if flag == ["--linux-amd64"] else ("fresh" if flag else "fixture")
                result = self.invoke(*flag, version)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = self.marker.read_text().splitlines()
                expected = []
                for name in targets:
                    directory = name.removesuffix(".tar.gz").replace("fixture", version)
                    system, arch = directory.rsplit("-", 2)[1:]
                    expected.append(f"scripts/native-packages.py product {version} bin/packages/{directory}/happy {system} {arch}")
                self.assertEqual([line for line in lines if " product " in line], expected)
                self.assertEqual(lines[-2:], [
                    " ".join(["scripts/native-packages.py", "native",
                              *(flag if flag == ["--linux-amd64"] else []), version]),
                    " ".join(["scripts/native-packages.py", "checksums", *flag, version]),
                ])

    def test_amd64_only_reserves_exact_pair_before_build(self):
        for name in (LINUX[1], LINUX[3]):
            (self.packages / name).write_bytes(b"unrelated")
        self.assertEqual(self.invoke("--linux-amd64", "fixture").returncode, 17)
        self.marker.unlink()
        for name in (LINUX[0], LINUX[2]):
            path = self.packages / name
            path.write_bytes(b"occupied")
            self.assertEqual(self.invoke("--linux-amd64", "fixture").returncode, 1)
            self.assertFalse(self.marker.exists())
            self.assertEqual(path.read_bytes(), b"occupied")
            path.unlink()
        # ARM64 is a valid independent mode; the occupied ARM64 archive,
        # rather than argument parsing, must reject this particular request.
        arm64_args = ("--linux-arm64", "fixture")
        version, mode = build.package_selection(list(arm64_args))
        self.assertEqual(version, "fixture")
        self.assertEqual(mode, {"linux_only": False, "amd64_only": False, "arm64_only": True})
        result = self.invoke(*arm64_args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"Package artifact name already occupied: bin/packages/{LINUX[1]}", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual((self.packages / LINUX[1]).read_bytes(), b"unrelated")
        for args in (("--linux-amd64",), ("--linux-amd64", "--linux-only"),
                     ("--linux-amd64", "fixture", "extra"), ("--linux-arm64", "--linux-amd64")):
            self.assertNotEqual(self.invoke(*args).returncode, 0)
            self.assertFalse(self.marker.exists())
            with self.assertRaises(ValueError):
                build.package_selection(list(args))

    def test_mode_is_explicit_and_closed_before_build_or_verification(self):
        for args in (("-l",), ("--linux-only",), ("--linux", "fixture"), ("--linux",),
                     ("--linux-only", "--linux-only"), ("--linux-only", ""),
                     ("fixture", "--linux-only"), ("fixture", "extra"),
                     ("--linux-only", "fixture", "extra")):
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke(*args).returncode, 0)
                self.assertFalse(self.marker.exists())
                with self.assertRaises(ValueError):
                    build.package_request(list(args))
        self.assertEqual(build.package_request(["fixture"]), ("fixture", False))
        self.assertEqual(build.package_request(["--linux-only", "fixture"]), ("fixture", True))

    def test_dangling_name_is_preserved(self):
        path = self.packages / TARGETS[-1]
        path.symlink_to(self.root / "not-created")
        self.assert_refusal()
        self.assertTrue(path.is_symlink())
        self.assertFalse(path.exists())

    def test_unused_version_reaches_standard_builder(self):
        other = self.packages / "happy-previous-linux-amd64.tar.gz"
        other.write_bytes(b"untouched")
        self.assertEqual(self.invoke().returncode, 17)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(other.read_bytes(), b"untouched")
        self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")


class LinuxPackageRoster(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.packages = self.root / "bin/packages"
        self.packages.mkdir(parents=True)
        for name in LINUX:
            (self.packages / name).write_bytes(name.encode())
        self.linux_sums = self.packages / "SHA256SUMS.linux"

    def prepare_product_frontend(self):
        # The real product recorder verifies the embedded Vite inputs (the
        # web's and the console's own) even when this fixture replaces the
        # compiler and metadata readback.
        dist = self.root / "web/dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_bytes(
            b'<script type="module" src="/assets/app.js"></script>'
            b'<link rel="stylesheet" href="/assets/app.css"><div id="app"></div>')
        (dist / "assets/app.js").write_bytes(b"export {};\n")
        (dist / "assets/app.css").write_bytes(b"#app{display:block}\n")
        console = self.root / "console/dist"
        (console / "assets").mkdir(parents=True)
        (console / "index.html").write_bytes(
            b'<script type="module" src="/app/assets/app.js"></script>'
            b'<link rel="stylesheet" href="/app/assets/app.css"><div id="app"></div>')
        (console / "assets/app.js").write_bytes(b"export {};\n")
        (console / "assets/app.css").write_bytes(b"#app{display:block}\n")

    def test_amd64_only_operator_checks_exact_native_and_portable_pair(self):
        build.write_checksums(self.root, "fixture", linux_only=True)
        previous = self.linux_sums.read_bytes()
        for name in (LINUX[1], LINUX[3]):
            (self.packages / name).unlink()
        with patch.object(build, "ROOT", self.root), patch.object(
                sys, "argv", ["native-packages.py", "checksums", "--linux-amd64", "fixture"]):
            build.main()
        self.assertEqual(self.linux_sums.read_bytes(), previous)
        sums = self.packages / "SHA256SUMS.linux-amd64"
        self.assertEqual(sorted(line.split("  ")[1] for line in sums.read_text().splitlines()),
                         sorted([LINUX[0], LINUX[2]]))
        source = {"sourceCommit": "1" * 40}
        with patch.object(sys, "argv", ["verify-packages.py", "--linux-amd64", "fixture"]), \
             patch.object(Path, "cwd", return_value=self.root), \
             patch.object(build, "source_identity", return_value=source), \
             patch.object(verify, "verify_legacy", side_effect=lambda path, checksum: {"happy": checksum}), \
             patch.object(verify, "verify_native") as check, patch("builtins.print"):
            verify.main()
            check.assert_called_once_with(self.root, "fixture", "amd64", source,
                                          {"happy": hashlib.sha256(LINUX[0].encode()).hexdigest()},
                                          hashlib.sha256(LINUX[2].encode()).hexdigest(),
                                          web_pins=set())
            with patch.object(sys, "argv", ["verify-packages.py", "--linux-only", "fixture"]), \
                    self.assertRaises(ValueError):
                verify.main()
            sums.write_bytes(previous)
            with self.assertRaises(ValueError):
                verify.main()
            check.assert_called_once()
        with self.assertRaises(ValueError):
            build.archive_names("fixture", linux_only=True, amd64_only=True)

    def test_native_evidence_replacement_during_metadata_readback(self):
        self.prepare_product_frontend()
        source = dict(sourceCommit="1" * 40, sourceTree="2" * 40, sourceDateEpoch=123)
        metadata = ("go-fixture", {})
        for arch in ("amd64", "arm64"):
            for kind in ("product", "helper"):
                with self.subTest(arch=arch, kind=kind):
                    program = (self.packages / f"happy-fixture-linux-{arch}/happy" if kind == "product"
                               else self.root / f"bin/native-helper/happy-native-fixture-linux-{arch}")
                    program.parent.mkdir(parents=True, exist_ok=True)
                    program.write_bytes(f"{arch}-{kind}".encode())
                    with patch.object(build, "ROOT", self.root), \
                         patch.object(build, "source_identity", return_value=source), \
                         patch.object(subprocess, "run"), patch.object(build, "build_metadata", return_value=metadata):
                        build.build_program(program, "linux", arch, kind, "fixture")

                    path = build.record_path(self.root, "fixture", arch, kind)
                    raw = path.read_bytes() + b"\n"
                    path.write_bytes(raw)  # The digest must bind raw bytes, not re-encoded JSON.
                    args = self.root, "fixture", arch, kind, source
                    with patch.object(build, "build_metadata", return_value=metadata):
                        item = build.verified_program(*args)
                    self.assertEqual(item["verificationSHA256"], hashlib.sha256(raw).hexdigest())

                    replacement = path.with_suffix(".next")
                    other = build.json_bytes(dict(build.closed_json(path), sourceTree="3" * 40))
                    replacement.write_bytes(other)

                    def publish_other_record(*_):
                        os.replace(replacement, path)
                        return metadata

                    with patch.object(build, "build_metadata", side_effect=publish_other_record), \
                            self.assertRaisesRegex(ValueError, "Build evidence changed during verification"):
                        build.verified_program(*args)
                    self.assertEqual(path.read_bytes(), other)

    def test_amd64_only_keeps_real_program_records_without_an_arm_build(self):
        self.prepare_product_frontend()
        version = "fixture"
        source = dict(sourceCommit="1" * 40, sourceTree="2" * 40, sourceDateEpoch=123)
        product = self.packages / "happy-fixture-linux-amd64/happy"
        product.parent.mkdir()
        (self.packages / LINUX[2]).unlink()
        arm = self.packages / LINUX[3]
        before = arm.read_bytes()

        # Stub compiler, metadata extraction, payload assembly and archive
        # writer; keep real on-disk program records, rechecks and publication.
        def compile_program(command, *, cwd, env, check):
            self.assertEqual((env["GOOS"], env["GOARCH"]), ("linux", "amd64"))
            Path(command[command.index("-o") + 1]).write_bytes(command[-1].encode())

        def records(root, label, arch, expected):
            self.assertEqual((root, label, arch, expected), (self.root, version, "amd64", source))
            return {k: build.verified_program(root, label, arch, k, expected) for k in ("product", "helper")}

        def bundle(path, expected, output):
            self.assertEqual(build.closed_json(path), records(self.root, version, "amd64", expected))
            output.write_bytes(b"controlled writer")

        with patch.object(build, "ROOT", self.root), patch.object(build, "source_identity", return_value=source), \
             patch.object(build, "build_metadata", return_value=("go-fixture", {})), \
             patch.object(subprocess, "run", side_effect=compile_program) as compiler, \
             patch.object(build, "inventory", side_effect=records), patch.object(build, "build_bundle", side_effect=bundle), \
             patch.object(sys, "argv", ["native-packages.py", "native", "--linux-amd64", version]):
            build.build_program(product, "linux", "amd64", "product", version)
            with patch.object(build, "source_identity", return_value=dict(source, sourceTree="3" * 40)), \
                    self.assertRaisesRegex(ValueError, "source/epoch differs"):
                build.main()
            self.assertEqual(compiler.call_count, 1)
            build.main()
            self.assertEqual(compiler.call_count, 2)
            self.assertEqual((self.packages / LINUX[2]).read_bytes(), b"controlled writer")
            self.assertEqual(arm.read_bytes(), before)
            self.assertFalse(build.record_path(self.root, version, "arm64", "helper").exists())
            with self.assertRaises(ValueError):
                build.native_bundles(version, approved_amd64="4" * 64, amd64_only=True)

    def test_linux_checksums_are_exact_separate_and_preserve_six_archive_default(self):
        self.assertEqual(sum(build.archive_names("fixture"), []), list(TARGETS))
        portable, native = build.archive_names("fixture", linux_only=True)
        self.assertEqual(portable + native, list(LINUX))
        with self.assertRaises(ValueError):
            build.archive_names("fixture", linux_only="yes")
        build.write_checksums(self.root, "fixture", linux_only=True)
        hashes = verify.verify_checksums(self.packages, portable + native, native, linux_only=True)
        self.assertEqual(hashes, {name: hashlib.sha256(name.encode()).hexdigest() for name in LINUX})
        previous = self.linux_sums.read_bytes()
        for name in TARGETS[2:4]:
            (self.packages / name).write_bytes(name.encode())
        build.write_checksums(self.root, "fixture")
        self.assertEqual(self.linux_sums.read_bytes(), previous)
        default = self.packages / "SHA256SUMS"
        full = default.read_bytes()
        self.assertEqual(set(verify.verify_checksums(self.packages, TARGETS, native)), set(TARGETS))
        build.write_checksums(self.root, "fixture", linux_only=True)
        self.assertEqual(default.read_bytes(), full)
        for bad in (full, previous.split(b"\n", 1)[1], previous + previous, b"0" * 64 + previous[64:]):
            self.linux_sums.write_bytes(bad)
            with self.assertRaises(ValueError):
                verify.verify_checksums(self.packages, portable + native, native, linux_only=True)
        self.linux_sums.unlink()
        with self.assertRaises((OSError, ValueError)):
            verify.verify_checksums(self.packages, portable + native, native, linux_only=True)

    def test_verifier_preserves_both_native_evidence_and_portable_hash_handoffs(self):
        build.write_checksums(self.root, "fixture", linux_only=True)
        source = {"sourceCommit": "1" * 40}
        with patch.object(sys, "argv", ["verify-packages.py", "--linux-only", "fixture"]), \
             patch.object(Path, "cwd", return_value=self.root), \
             patch.object(build, "source_identity", return_value=source), \
             patch.object(verify, "verify_legacy", side_effect=lambda path, checksum: {"happy": checksum}), \
             patch.object(verify, "verify_native") as check, patch("builtins.print"):
            verify.main()
            self.assertEqual(check.call_count, 2)
            for i, arch in enumerate(("amd64", "arm64")):
                self.assertEqual(check.call_args_list[i].args, (
                    self.root, "fixture", arch, source, {"happy": hashlib.sha256(LINUX[i].encode()).hexdigest()},
                    hashlib.sha256(LINUX[i + 2].encode()).hexdigest()))
            with patch.object(sys, "argv", ["verify-packages.py", "fixture"]), self.assertRaises(ValueError):
                verify.main()
        # Real native verifier must still refuse an absent inventory.
        with self.assertRaises(FileNotFoundError):
            verify.verify_native(self.root, "fixture", "amd64", source, {})


if __name__ == "__main__":
    unittest.main()
