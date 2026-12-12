"""Build and inspect a synthetic payload, never run a QPKG or a hook."""
import argparse
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import test_prepare_qdk_project as fixture

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("builder", HERE/"build-qpkg.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class Build(unittest.TestCase):
    def setUp(self):
        f = fixture.ProjectFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.args = argparse.Namespace(input=f.stage, review=f.review, review_sha256=f.pin(),
                                       qdk_deb=f.root/"qdk.deb", qdk_arch="x86_64",
                                       output=f.root/"Happy.qpkg")
        self.args.qdk_deb.write_bytes(b"not the approved vendor package")

    def test_target_review_and_tool_pins(self):
        with patch.object(self.args, "qdk_arch", "arm_64"), self.assertRaisesRegex(ValueError, "target"):
            builder.build(self.args)
        with patch.object(self.args, "review_sha256", "a"*64), self.assertRaisesRegex(ValueError, "review"):
            builder.build(self.args)
        with self.assertRaisesRegex(ValueError, "QDK 2.5.4"):
            builder.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_no_replace_and_no_unapproved_elf(self):
        self.args.output.write_bytes(b"existing")
        with self.assertRaises(ValueError):
            builder.build(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"existing")
        self.args.output = self.f.root/"other.qpkg"
        self.f.elf(183)
        with self.assertRaisesRegex(ValueError, "approved bytes"):
            builder.build(self.args)
        self.assertFalse(self.args.output.exists())

    def test_official_vendor_both_targets_and_tamper(self):
        import io
        import os
        import tarfile
        deb = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not deb:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned local QDK 2.5.4 asset")
        self.args.qdk_deb = Path(deb)
        for target, machine in (("x86_64", 62), ("arm_64", 183)):
            with self.subTest(target=target):
                self.f.elf(machine)
                self.args.qdk_arch = target
                self.args.output = self.f.root/(target+".qpkg")
                if target == "arm_64":
                    self.f.put("Happy-local-actor.sh", (HERE/"Happy.sh").read_bytes())
                    self.f.put("happy-qnap-owned-start", (self.f.stage/"happy").read_bytes()+b"actor")
                    files = {p.name: fixture.digest(p.read_bytes()) for p in self.f.stage.iterdir()}
                    self.args.review_sha256 = self.f.pin(target, format=builder.qdk.ACTOR_FORMAT, files=files)
                else:
                    self.args.review_sha256 = self.f.pin(target)
                verify = builder.verify
                with patch.object(builder, "verify", wraps=verify) as observed:
                    digest = builder.build(self.args)
                raw, data, guarded, roster, version = observed.call_args.args
                self.assertEqual(self.args.output.read_bytes(), raw)
                self.assertEqual(digest, fixture.digest(raw))
                self.assertEqual(self.args.output.stat().st_mode & 0o777, 0o600)
                self.assertIn(b"happy_qdk_require_fresh_target", guarded)
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                    self.assertEqual(archive.extractfile("./bin/happy").read(), (self.f.stage/"happy").read_bytes())
                    self.assertEqual(archive.extractfile("./Happy.sh").read(), self.f.service)
                    if target == "arm_64":
                        self.assertEqual(archive.extractfile("./Happy-local-actor.sh").read(),
                                         (HERE/"Happy.sh").read_bytes())
                        self.assertEqual(archive.extractfile("./bin/happy-qnap-owned-start").read(),
                                         (self.f.stage/"happy-qnap-owned-start").read_bytes())
                with self.assertRaisesRegex(ValueError, "installer"):
                    verify(raw, data, guarded+b"changed", roster, version)
                with self.assertRaisesRegex(ValueError, "payload"):
                    verify(raw, b"x"+data[1:], guarded, roster, version)
                self.assert_target_header(raw, data, guarded, roster, version, target)

    def assert_target_header(self, raw, data, guarded, roster, version, target):
        # Exercise the generated outer script as bytes only. A changed CPU
        # also changes script_len; keep the control and data offsets valid.
        import re
        size = int(re.search(rb"\nscript_len=([0-9]+)\n", raw)[1])
        header = raw[:size]
        cpu, other = (b"x86_64", b"aarch64") if target == "x86_64" else (b"aarch64", b"x86_64")
        gate = b"arch_ok || wrong_arch"
        for kind, changed in (
            ("wrong CPU", header.replace(cpu, other)),
            ("commented", header.replace(gate, b"#"+gate[1:])),
            ("missing", header.replace(gate, b" "*len(gate))),
            ("late", header.replace(gate+b"\nfind_base", b"find_base\n"+gate)),
            ("wrong entry", header.replace(b"( cd $_EXTRACT_DIR && /bin/sh qinstall.sh ", b"# cd $_EXTRACT_DIR && /bin/sh qinstall.sh ")),
        ):
            self.assertNotEqual(header, changed)
            changed = changed.replace(f"script_len={size}".encode(), f"script_len={len(changed)}".encode())
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "QPKG header"):
                builder.verify(changed+raw[size:], data, guarded, roster, version)
