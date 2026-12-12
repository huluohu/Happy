import hashlib
import importlib.util
from types import SimpleNamespace
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ENTRY = Path(__file__).resolve().parents[1] / "build-input-preflight.py"
EXPECTED = [
    "--package", "HappyFixture", "--version", "1.2.3-4",
    "--dsm-arch", "geminilake", "--minimum-dsm", "7.2-72806",
]
INFO = b'''package="HappyFixture"
version="1.2.3-4"
arch="geminilake"
os_min_ver="7.2-72806"
maintainer="Fixture Maintainer"
description="Local fixture, not a package"
'''
PRIVILEGE = b'{"defaults":{"run-as":"package"}}\n'


class BuildInputTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name) / 'stage'
        self.stage.mkdir()
        (self.stage / 'conf').mkdir()
        self.info = self.stage / 'INFO'
        self.privilege = self.stage / 'conf/privilege'
        self.info.write_bytes(INFO)
        self.privilege.write_bytes(PRIVILEGE)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-IB", str(ENTRY), str(self.stage), *EXPECTED, *args],
                              capture_output=True, text=True, timeout=4)

    def result(self, expected, *args):
        got = self.cli(*args)
        self.assertEqual(got.returncode, expected, got.stderr)
        self.assertEqual(got.stderr, "")
        return json.loads(got.stdout)

    def test_explicit_package_account_metadata_only(self):
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (self.info, self.privilege)}
        got = self.result(0)
        self.assertEqual(got["status"], "metadata_match")
        self.assertEqual(got["scope"], "staged_metadata_only")
        self.assertFalse(got["packageBuilt"])
        self.assertFalse(got["installationVerified"])
        self.assertEqual(got["sha256"]["INFO"], hashlib.sha256(INFO).hexdigest())
        self.assertEqual(got["sha256"]["conf/privilege"], hashlib.sha256(PRIVILEGE).hexdigest())
        self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before})

    def test_wrong_target_or_ambiguous_info_refused(self):
        for body, reason in [
            (INFO.replace(b'geminilake', b'v1000'), "target_mismatch"),
            (INFO.replace(b'geminilake', b'noarch'), "info_invalid"),
            (INFO + b'arch="geminilake"\n', "info_invalid"),
            (INFO + b'echo should-not-run\n', "info_invalid"),
            (INFO.replace(b'Fixture Maintainer', b'$(touch invented-file)'), "info_invalid"),
            (INFO.replace(b'7.2-72806', b'6.2-25426'), "info_invalid"),
        ]:
            with self.subTest(body=body):
                self.info.write_bytes(body)
                self.assertEqual(self.result(1)["reason"], reason)

    def test_required_display_fields_cannot_be_blank(self):
        for original in (b"Fixture Maintainer", b"Local fixture, not a package"):
            for blank in (" ", " \t ", "\u3000"):
                with self.subTest(field=original, blank=blank):
                    self.info.write_bytes(INFO.replace(original, blank.encode("utf-8")))
                    self.assertEqual(self.result(1)["reason"], "info_invalid")
        localized = INFO.replace(b"Fixture Maintainer", " 大喜维护团队 ".encode())
        self.info.write_bytes(localized)
        self.assertEqual(self.result(0)["sha256"]["INFO"], hashlib.sha256(localized).hexdigest())

    def test_vendor_style_multiline_description_preserves_raw_info_digest(self):
        body = INFO.replace(b'Local fixture, not a package',
                            '大喜管理工具。\n\n  Files and HTTPS management.'.encode())
        self.info.write_bytes(body)
        got = self.result(0)
        self.assertEqual(got["sha256"]["INFO"], hashlib.sha256(body).hexdigest())
        self.assertEqual(self.info.read_bytes(), body)
        self.assertFalse(got["installationVerified"])

    def test_multiline_does_not_expand_the_reviewed_info_profile(self):
        start = INFO.rsplit(b'description=', 1)[0]
        for tail in (
            b'description=" \n \t\n"\n',
            b'description="unterminated\nnext line\n',
            b'description="normal\n$(not-literal)\n"\n',
            b'description="normal\n`not-literal`\n"\n',
            b'description="normal\n\\not-literal\n"\n',
            b'description="normal\n\x01not-printable\n"\n',
            b'description="normal\nother=\"value\"\n"\n',
            b'description="normal\nend"; echo nope\n',
            b'description="normal\nend"\narch="geminilake"\n',
            b'description="normal\nend"\nprecheckstartstop="yes"\n',
        ):
            with self.subTest(tail=tail):
                self.info.write_bytes(start + tail)
                self.assertEqual(self.result(1)["reason"], "info_invalid")
        self.info.write_bytes(INFO.replace(b'Fixture Maintainer', b'Fixture\nMaintainer'))
        self.assertEqual(self.result(1)["reason"], "info_invalid")

    def test_rejects_extra_info_fields_not_safe_for_narrow_profile(self):
        for field in (b'precheckstartstop="yes"', b'install_replace_packages="other"',
                      b'dsmuidir="ui"', b'unknown="value"'):
            with self.subTest(field=field):
                self.info.write_bytes(INFO + field + b"\n")
                self.assertEqual(self.result(1)["reason"], "info_invalid")

    def test_architecture_receipt_is_literal_only(self):
        result = self.result(0)
        self.assertEqual(result["architectureValidation"], "literal_match_only")
        self.assertFalse(result["dsmCompatibilityVerified"])

    def test_optional_payload_pin_binds_dsm_arch_and_exact_bytes(self):
        for target, machine in (("x86_64", 62), ("geminilake", 62), ("armv8", 183), ("rtd1619b", 183)):
            with self.subTest(target=target), tempfile.TemporaryDirectory(dir=self.stage.parent) as scope:
                stage = Path(scope)
                (stage / "conf").mkdir()
                (stage / "conf/privilege").write_bytes(PRIVILEGE)
                (stage / "INFO").write_bytes(INFO.replace(b"geminilake", target.encode()))
                binary = stage / "package/bin/happy"
                binary.parent.mkdir(parents=True)
                header = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00" + machine.to_bytes(2, "little") + b"\x01\0\0\0"
                inert = b"owned synthetic Happy fixture"
                absent = header.ljust(64, b"\0") + inert
                ehdr = bytearray(header.ljust(64, b"\0"))
                entry = 0x400078  # program bytes start at file offset 64 + 56
                struct.pack_into("<QQ", ehdr, 24, entry, 64)
                struct.pack_into("<HHH", ehdr, 52, 64, 56, 1)
                phdr = struct.pack("<IIQQQQQQ", 1, 5, 120, entry, 0, len(inert), len(inert), 4096)
                raw = bytes(ehdr) + phdr + inert
                binary.write_bytes(raw)
                binary.chmod(0o755)
                pin = hashlib.sha256(raw).hexdigest()
                args = [*EXPECTED]
                args[args.index("geminilake")] = target
                def check(expected, digest):
                    result = subprocess.run([sys.executable, "-IB", str(ENTRY), str(stage), *args,
                                             "--payload-sha256", digest], capture_output=True, text=True, timeout=4)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    return json.loads(result.stdout)
                valid = check(0, pin)
                self.assertEqual(valid["payload"]["sha256"], pin)
                self.assertEqual(valid["architectureValidation"], "staged_elf_machine_match")
                self.assertFalse(valid["dsmCompatibilityVerified"])
                self.assertEqual(binary.read_bytes(), raw)
                self.assertEqual(check(1, "f" * 64)["reason"], "payload_sha_mismatch")
                for invalid in (absent, raw[:68] + (4).to_bytes(4, "little") + raw[72:]):
                    binary.write_bytes(invalid)
                    self.assertEqual(check(1, hashlib.sha256(invalid).hexdigest())["reason"],
                                     "payload_elf_layout_invalid")
                binary.write_bytes(raw)
                for mode in (0o4755, 0o2755, 0o645, 0o650):
                    with self.subTest(mode=oct(mode)):
                        binary.chmod(mode)
                        self.assertEqual(check(1, pin)["reason"], "unsafe_input")
                for mode in (0o500, 0o700, 0o755):
                    with self.subTest(mode=oct(mode)):
                        binary.chmod(mode)
                        self.assertEqual(check(0, pin)["payload"]["sha256"], pin)
                other = 183 if machine == 62 else 62
                swapped = raw[:18] + other.to_bytes(2, "little") + raw[20:]
                binary.write_bytes(swapped)
                self.assertEqual(check(1, hashlib.sha256(swapped).hexdigest())["reason"], "payload_arch_mismatch")
                binary.unlink()
                (stage / "other").write_bytes(raw)
                binary.symlink_to(stage / "other")
                self.assertEqual(check(1, pin)["reason"], "unsafe_input")

    def test_pinned_payload_does_not_mask_stable_metadata_refusal(self):
        pin = ("--payload-sha256", "a" * 64)
        self.assertFalse((self.stage / "package").exists())
        self.info.write_bytes(INFO.replace(b"geminilake", b"rtd1619b"))
        self.assertEqual(self.result(1, *pin)["reason"], "target_mismatch")
        self.info.write_bytes(INFO)
        self.privilege.write_bytes(b'{"defaults":{"run-as":"root"}}')
        self.assertEqual(self.result(1, *pin)["reason"], "privilege_invalid")
        self.privilege.write_bytes(PRIVILEGE)
        self.assertEqual(self.result(1, *pin)["reason"], "unsafe_input")
        self.assertFalse((self.stage / "package").exists())

    def test_pinned_payload_does_not_bypass_final_metadata_recheck(self):
        spec = importlib.util.spec_from_file_location("syno_stage", ENTRY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def read_and_change_metadata(*_args):
            self.info.write_bytes(INFO.replace(b"geminilake", b"rtd1619b"))
            return {"testOnly": True}, []

        module.checked_payload = read_and_change_metadata
        args = SimpleNamespace(stage=str(self.stage), package="HappyFixture", version="1.2.3-4",
                               dsm_arch="geminilake", minimum_dsm="7.2-72806", payload_sha256="a" * 64)
        with self.assertRaisesRegex(module.Refusal, "^unsafe_input$"):
            module.check_stage(args)

    def test_stage_identity_is_rechecked_after_metadata_reads(self):
        spec = importlib.util.spec_from_file_location("syno_stage", ENTRY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.read_bounded

        def swap_after_read(fd, name):
            result = original(fd, name)
            if name == "privilege":
                (self.stage / "conf").rename(self.stage / "prior-conf")
                (self.stage / "conf").mkdir()
                self.privilege.write_bytes(PRIVILEGE)
            return result

        module.read_bounded = swap_after_read
        args = SimpleNamespace(stage=str(self.stage), package="HappyFixture", version="1.2.3-4",
                               dsm_arch="geminilake", minimum_dsm="7.2-72806")
        with self.assertRaisesRegex(module.Refusal, "^unsafe_input$"):
            module.check_stage(args)

    def test_no_root_overrides_duplicate_json_or_resources(self):
        for body in [
            b'{"defaults":{"run-as":"root"}}',
            b'{"defaults":{"run-as":"package","run-as":"package"}}',
            b'{"defaults":{"run-as":"package"},"ctrl-script":[{"action":"start","run-as":"root"}]}',
        ]:
            self.privilege.write_bytes(body)
            self.assertEqual(self.result(1)["reason"], "privilege_invalid")
        self.privilege.write_bytes(PRIVILEGE)
        (self.stage / "conf/resource").write_text("{}")
        self.assertEqual(self.result(1)["reason"], "resource_not_supported")

    def test_fifo_is_refused_before_any_data_open(self):
        self.info.unlink()
        os.mkfifo(self.info)
        self.assertEqual(self.result(1)["reason"], "unsafe_input")

        spec = importlib.util.spec_from_file_location("syno_stage", ENTRY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = SimpleNamespace(stage=str(self.stage), package="HappyFixture", version="1.2.3-4",
                               dsm_arch="geminilake", minimum_dsm="7.2-72806")
        original = os.open

        def observe(name, flags, *rest, **kwargs):
            if name == "INFO":
                self.assertEqual(flags & os.O_PATH, os.O_PATH)
            return original(name, flags, *rest, **kwargs)

        with patch.object(module.os, "open", side_effect=observe):
            with self.assertRaisesRegex(module.Refusal, "^unsafe_input$"):
                module.check_stage(args)

    def test_metadata_name_swap_cannot_turn_pinned_read_into_fifo_open(self):
        spec = importlib.util.spec_from_file_location("syno_stage", ENTRY)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = SimpleNamespace(stage=str(self.stage), package="HappyFixture", version="1.2.3-4",
                               dsm_arch="geminilake", minimum_dsm="7.2-72806")
        original = os.open
        prior = self.stage / "prior-info"
        swapped = []

        def swap_after_inspection(name, flags, *rest, **kwargs):
            if not swapped and isinstance(name, str) and name.startswith("/proc/self/fd/"):
                self.info.rename(prior)
                os.mkfifo(self.info)
                swapped.append(True)
            return original(name, flags, *rest, **kwargs)

        with patch.object(module.os, "open", side_effect=swap_after_inspection):
            with self.assertRaisesRegex(module.Refusal, "^unsafe_input$"):
                module.check_stage(args)
        self.assertEqual(swapped, [True])
        self.assertEqual(prior.read_bytes(), INFO)

    def test_no_symlink_hardlink_or_unbounded_file(self):
        self.info.unlink()
        outside = self.stage.parent / "outside"
        outside.write_bytes(INFO)
        self.info.symlink_to(outside)
        self.assertEqual(self.result(1)["reason"], "unsafe_input")
        self.info.unlink()
        os.link(outside, self.info)
        self.assertEqual(self.result(1)["reason"], "unsafe_input")
        self.info.unlink()
        self.info.write_bytes(b"x" * 65537)
        self.assertEqual(self.result(1)["reason"], "unsafe_input")


class TargetArgumentContract(unittest.TestCase):
    def test_refuses_duplicate_or_abbreviated_target_before_stage_access(self):
        args = ["/happy-intentionally-absent-stage-proof", *EXPECTED]
        for tail in (("--package", "OtherFixture"), ("--version=2.2.3-4",),
                     ("--dsm-arch", "rtd1619b"), ("--minimum-dsm", "7.0-40000"),
                     ("--dsm-ar", "geminilake")):
            with self.subTest(tail=tail):
                got = subprocess.run([sys.executable, "-IB", str(ENTRY), *args, *tail],
                                     capture_output=True, text=True, timeout=3)
                self.assertEqual(got.returncode, 2, got.stderr)
                self.assertEqual(got.stdout, "")
        got = subprocess.run([sys.executable, "-IB", str(ENTRY), *args,
                              "--payload-sha256", "a" * 64, "--payload-sha256", "b" * 64],
                             capture_output=True, text=True, timeout=3)
        self.assertEqual(got.returncode, 2, got.stderr)
        self.assertEqual(got.stdout, "")
