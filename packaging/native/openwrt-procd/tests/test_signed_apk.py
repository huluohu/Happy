import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_stage import executable

script = Path(__file__).resolve().parents[1] / "build-signed-apk.py"
spec = importlib.util.spec_from_file_location("signed_apk", script)
apk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apk)


class SignedAPKPayload(unittest.TestCase):
    def test_factory_uci_requires_one_explicit_disabled_main(self):
        valid = b"config happy 'main'\n\toption enabled '0'\n"
        probes = (
            valid.replace(b"enabled '0'", b"enabled '1'"),
            valid + b"option enabled '0'\n",
        )
        self.assertEqual(apk.STAGE.disabled_factory_uci(valid), valid)
        for cfg in probes:
            with self.subTest(cfg=cfg):
                with self.assertRaises(ValueError):
                    apk.STAGE.disabled_factory_uci(cfg)

    def test_payload_is_disabled_root_modes_and_does_not_include_signing_or_state(self):
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            binary = scratch / "checked-linux-amd64"
            binary.write_bytes(executable(62))
            approved = hashlib.sha256(binary.read_bytes()).hexdigest()
            root = scratch / "package"
            apk.stage_payload(binary, approved, root)
            self.assertEqual((root / "usr/sbin/happy").read_bytes(), binary.read_bytes())
            self.assertEqual(os.stat(root / "usr/sbin/happy").st_mode & 0o777, 0o755)
            self.assertEqual(os.stat(root / "etc/init.d/happy").st_mode & 0o777, 0o755)
            self.assertIn("option enabled '0'", (root / "etc/config/happy").read_text())
            reader = root / "usr/libexec/happy/openwrt-split-uci.uc"
            self.assertTrue(reader.is_file())
            self.assertEqual(reader.stat().st_mode & 0o777, 0o644)
            self.assertIn("/usr/libexec/happy/openwrt-split-uci.uc\n",
                          (root / "lib/apk/packages/happy.list").read_text())

            self.assertEqual((root / "lib/apk/packages/happy.conffiles").read_text(), "/etc/config/happy\n")
            checksum = hashlib.sha256((root / "etc/config/happy").read_bytes()).hexdigest()
            self.assertEqual((root / "lib/apk/packages/happy.conffiles_static").read_text(),
                             "/etc/config/happy " + checksum + "\n")
            self.assertFalse((root / "etc/happy/state").exists())
            self.assertTrue((root / "usr/share/doc/happy/THIRD_PARTY_NOTICES.md").is_file())
            for p in root.rglob("*"):
                self.assertFalse(p.is_symlink())
                self.assertNotIn(p.suffix, (".pem", ".key", ".apk"))

    def test_retained_license_inventory_bytes_are_required_before_staging(self):
        for fault in ("missing-tree", "missing-member", "changed-member"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work:
                scratch = Path(work)
                source = scratch / "source"
                for rel in ("THIRD_PARTY_NOTICES.md", "docs/terminal/xterm-LICENSE.txt"):
                    target = source / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(apk.REPO / rel, target)
                if fault != "missing-tree":
                    tree = source / "docs/reference/licenses"
                    shutil.copytree(apk.REPO / "docs/reference/licenses", tree)
                    runtime = tree / "runtime"
                    modules = json.loads((runtime / "inventory.json").read_text())["modules"]
                    member = runtime / next(iter(next(iter(modules.values()))["files"]))
                    if fault == "missing-member":
                        member.unlink()
                    else:
                        member.write_bytes(member.read_bytes() + b"\nnot the retained notice\n")
                binary = scratch / "input"
                binary.write_bytes(executable(62))
                root = scratch / "package"
                with mock.patch.object(apk, "REPO", source):
                    with self.assertRaisesRegex(ValueError, "license"):
                        apk.stage_payload(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), root)
                self.assertFalse(root.exists())

    def test_rejects_wrong_hash_or_architecture_before_creating_output(self):
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            binary = scratch / "wrong"
            binary.write_bytes(executable(183))
            for approved in ("0" * 64, hashlib.sha256(binary.read_bytes()).hexdigest()):
                with self.subTest(approved=approved):
                    root = scratch / "package"
                    with self.assertRaises(ValueError):
                        apk.stage_payload(binary, approved, root)
                    self.assertFalse(root.exists())

    def test_arm64_payload_admits_only_exact_static_arm_elf(self):
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            for machine, target, permitted in ((183, "linux-arm64", True), (62, "linux-arm64", False),
                                                (183, "linux-amd64", False), (183, "aarch64_generic", False)):
                with self.subTest(elf=machine, target=target):
                    binary = scratch / "input"
                    binary.write_bytes(executable(machine))
                    pin = hashlib.sha256(binary.read_bytes()).hexdigest()
                    root = scratch / f"package-{machine}-{target}"
                    if not permitted:
                        with self.assertRaises(ValueError):
                            apk.stage_payload(binary, pin, root, target=target)
                        self.assertFalse(root.exists())
                        continue
                    apk.stage_payload(binary, pin, root, target=target)
                    self.assertEqual((root / "usr/sbin/happy").read_bytes(), binary.read_bytes())
                    doc = json.loads((root / "usr/share/doc/happy/manifest.json").read_text())
                    self.assertEqual(doc["target"], "linux-arm64")
                    self.assertEqual(doc["deviceQualification"], "not-run")

    def test_signing_key_storage_requires_owned_private_single_link(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            key = root / "key.pem"
            key.write_bytes(b"synthetic own signing input")
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                apk.read_signing_key(key)
            key.chmod(0o600)
            self.assertEqual(apk.read_signing_key(key), key.read_bytes())
            linked = root / "hardlink"
            linked.hardlink_to(key)
            with self.assertRaises(ValueError):
                apk.read_signing_key(key)
            linked.unlink()
            symlink = root / "symlink.pem"
            symlink.symlink_to(key)
            with self.assertRaises(ValueError):
                apk.read_signing_key(symlink)
