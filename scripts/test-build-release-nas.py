"""Run with python3 -IB scripts/test-build-release-nas.py; no network or signing."""
from pathlib import Path
from unittest.mock import patch
import json
from argparse import Namespace
import runpy
import tempfile
import unittest

nas = runpy.run_path(str(Path(__file__).with_name("build-release-nas.py")))
pins = {"amd64": "1"*64, "arm64": "2"*64}
source = {"sourceCommit": "a"*40, "sourceTree": "b"*40}
tag = "v1.2.3"


class NAS(unittest.TestCase):
    def test_unapproved_previews_and_publish(self):
        profile = {"dsmReadback": "staged-media-v2-read-only"}
        for publish, config in ((False, {}), (True, {}), (False, profile), (True, profile)):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                (folder/"bin/packages").mkdir(parents=True)
                (folder/"bin/packages/happy-native-v1.2.3-linux-amd64.tar.gz").write_bytes(b"fixture")
                (folder/"icons").mkdir()
                for name in ("ICON.PNG", "ICON_256.PNG"):
                    (folder/"icons"/name).write_bytes(b"icon")
                def producer(script, *args, **kw):
                    self.assertEqual(args.count("--stage-readback"), int(bool(config)))
                    if script == "synology/prepare-pair.py":
                        for arch in pins:
                            dst = args[-1]/arch
                            dst.mkdir(parents=True)
                            (dst/"review.json").write_text(json.dumps({"elfArch": arch}))
                    else:
                        self.fail("unapproved build invoked")
                with patch.dict(nas["assemble"].__globals__, {"produce": producer, "ROOT": folder}):
                    report = nas["assemble"](tag, folder, source, pins, config, folder/"icons", folder, publish)
                self.assertEqual(report.get("dsmReadback"), config.get("dsmReadback"))
                self.assertEqual(report["dsmBuild"], 1)
                self.assertEqual(set(report["blocked"]), {"dsm", "qnap", "fnos"})
                self.assertEqual(set(report["reviews"]["dsm"]), set(pins))
                self.assertFalse(report["artifacts"])

    def test_closed_approval_schema(self):
        good = dict(version=tag, source=source["sourceCommit"], dsmBuild=2, dsm=pins)
        parse = nas["approvals"]
        self.assertEqual(parse(json.dumps(good), tag, source), good)
        for diff in (dict(version="v1.2.2"), dict(source="f"*40), dict(dsmBuild=True),
                     dict(dsmBuild=0), dict(dsm={"amd64": pins["amd64"]}), dict(other="ignored")):
            with self.subTest(diff=diff), self.assertRaises(ValueError):
                parse(json.dumps(good | diff), tag, source)
        with self.assertRaises(ValueError):
            parse('{"version":"v1.2.3","version":"v1.2.3"}', tag, source)

    def test_readback_requires_exact_source_version_and_explicit_profile(self):
        base = dict(version=tag, source=source["sourceCommit"], dsmBuild=4)
        parse = nas["approvals"]
        self.assertNotIn("dsmReadback", parse(json.dumps(base), tag, source))
        profile = dict(base, dsmReadback="staged-media-v2-read-only")
        self.assertEqual(parse(json.dumps(profile), tag, source), profile)
        for change in (dict(version="v1.2.4"), dict(source="f"*40), dict(dsmReadback=True),
                       dict(dsmReadback="write"), dict(dsmReadback=None)):
            with self.assertRaises(ValueError):
                parse(json.dumps(profile | change), tag, source)

    def test_vendor_alone_or_fake_qpkg_never_enables_publishing(self):
        vendor = dict(repo="vendor/test", commit="c"*40, minimumQTS="5.1.0")
        preview = dict(version=tag, source=source["sourceCommit"], dsmBuild=2, vendor=vendor)
        qnap = dict(x86_64="1"*64, arm_64="2"*64)
        for review in (qnap, qnap | {"lifecycleReviewed": False}):
            with self.assertRaises(ValueError):
                nas["approvals"](json.dumps(preview | {"qnap": review}), tag, source)
        with self.assertRaisesRegex(ValueError, "placeholder"):
            nas["QDK"]["validate_hooks"](b"#!/bin/sh\nexit 0\n", b"")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root/"Happy_1.2.3_arm_64.qpkg"
            fake.write_bytes(b"not a package")
            with self.assertRaisesRegex(ValueError, "fresh canonical"):
                nas["main"](Namespace(output=root, version=tag, publish=True))
            self.assertEqual(fake.read_bytes(), b"not a package")

    def test_fnos_requires_unsigned_opt_in(self):
        fn = dict(archive="1"*64, small="2"*64, large="3"*64,
                  fnpackURL="https://developer.fnnas.com/tool")
        config = dict(version=tag, source=source["sourceCommit"], dsmBuild=2, fnos=fn)
        for value in (False, "true", 1):
            fn["allowUnsigned"] = value
            with self.assertRaises(ValueError):
                nas["approvals"](json.dumps(config), tag, source)
        fn["allowUnsigned"] = True
        self.assertEqual(nas["approvals"](json.dumps(config), tag, source), config)

    def test_missing_qnap_review_fails_only_publishing(self):
        report = {"blocked": {"qnap": "missing approved lifecycle"}}
        nas["gate"](report, False)
        with self.assertRaisesRegex(ValueError, "incomplete NAS"):
            nas["gate"](report, True)

    def test_wrong_approval_never_calls_builder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for target in pins:
                (root/target).mkdir()
                (root/target/"review.json").write_text("{}")
            with self.assertRaises(ValueError):
                nas["reviews"](root, pins, pins)

    def test_receipt_requires_exact_pair_and_product(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = {"amd64": "Happy-1.2.3-1-x86_64.spk", "arm64": "Happy-1.2.3-1-armv8.spk"}
            rows = []
            for arch, name in names.items():
                path = root/name
                path.write_bytes(arch.encode())
                rows.append(dict(platform="dsm", architecture=arch, path=str(path), sha256=nas["sha"](path)))
            receipt = dict(source=source["sourceCommit"], tree=source["sourceTree"], binaries=pins, artifacts=rows)
            sidecar = root/"dsm-pair.json"
            sidecar.write_text(json.dumps(receipt))
            self.assertEqual(set(nas["check"](root, "dsm", names, source, pins)), {*names.values(), sidecar.name})
            for diff in (dict(tree="f"*40), dict(binaries={}), dict(artifacts=rows[:1]), dict(artifacts=rows*2)):
                sidecar.write_text(json.dumps(receipt | diff))
                with self.assertRaises(ValueError):
                    nas["check"](root, "dsm", names, source, pins)
            sidecar.write_text(json.dumps(receipt))
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                nas["check"](root, "dsm", names, source, pins)


if __name__ == "__main__":
    unittest.main()
