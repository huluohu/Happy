"""Run with python3 -IB scripts/test-build-release-nas.py; no network or signing."""
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
import base64
import hashlib
import io
import json
from contextlib import redirect_stdout
from argparse import Namespace
import runpy
import tempfile
import unittest

nas = runpy.run_path(str(Path(__file__).with_name("build-release-nas.py")))
pins = {"amd64": "1"*64, "arm64": "2"*64}
source = {"sourceCommit": "a"*40, "sourceTree": "b"*40}
tag = "v1.2.3"

def review_lock(proposal):
    staged = nas["FNOS"]["project"]["package_owned"](tag[1:])
    members = {name: dict(mode=mode, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
               for name, (data, mode) in staged.items()}
    return dict(format="happy-fnos-project-v1", sourceCommit=source["sourceCommit"],
                sourceTree=source["sourceTree"], archiveSHA256=proposal["archive"], version=tag[1:],
                members={**members, "app/bin/happy": dict(sha256=pins["amd64"], bytes=64, mode=0o755),
                         "ICON.PNG": dict(sha256=proposal["small"], bytes=32, mode=0o644),
                         "ICON_256.PNG": dict(sha256=proposal["large"], bytes=32, mode=0o644)})


def lock_bytes(lock):
    return (json.dumps(lock, sort_keys=True, indent=2)+"\n").encode()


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
                    if script == "synology/prepare-pair.py":
                        self.assertEqual(args.count("--stage-readback"), int(bool(config)))
                        for arch in pins:
                            dst = args[-1]/arch
                            dst.mkdir(parents=True)
                            (dst/"review.json").write_text(json.dumps({"elfArch": arch}))
                    elif script == "fnos/build-fpk.py":
                        self.assertFalse(publish)
                        self.assertIn("--stage-only", args)
                        self.assertNotIn("--fnpack", args)
                        argv = dict(zip(args[1::2], args[2::2]))
                        proposal = dict(archive=argv["--sha256"], small=argv["--icon-sha256"],
                                        large=argv["--large-icon-sha256"])
                        args[-1].mkdir(mode=0o700)
                        (args[-1]/"Happy.lock.json").write_bytes(lock_bytes(review_lock(proposal)))
                    else:
                        self.fail("unapproved build invoked")
                with patch.dict(nas["assemble"].__globals__, {"produce": producer, "ROOT": folder}):
                    report = nas["assemble"](tag, folder, source, pins, config, folder/"icons", folder, publish)
                self.assertEqual(report.get("dsmReadback"), config.get("dsmReadback"))
                self.assertEqual(report["dsmBuild"], 1)
                self.assertEqual(set(report["blocked"]), {"dsm", "qnap", "fnos"})
                self.assertEqual(set(report["reviews"]["dsm"]), set(pins))
                self.assertFalse(report["artifacts"])

    def test_three_approved_platforms_build_concurrently_then_collect(self):
        work, output = Path("/private-work"), Path("/public-output")
        icons = work/"icons"
        vendor = dict(repo="vendor/test", commit="c"*40, minimumQTS="5.1.0")
        cfg = dict(dsm=pins, vendor=vendor, qnap={"x86_64": "1"*64, "arm_64": "2"*64},
                   fnos=dict(archive="d"*64, small="d"*64, large="d"*64, allowUnsigned=True))
        for failed in (False, True):
            with self.subTest(failed=failed):
                barrier = Barrier(3)
                built, checked = [], []
                def produce(script, *args):
                    platforms = {"synology/build-pair.py": "dsm", "qnap/build-pair.py": "qnap",
                                 "fnos/build-fpk.py": "fnos"}
                    if script not in platforms:
                        return
                    platform = platforms[script]
                    barrier.wait(timeout=2)
                    if failed and platform == "qnap":
                        raise ValueError("QPKG build refused")
                    built.append(platform)
                def check(root, platform, names, identity, binaries):
                    self.assertCountEqual(built, ["dsm", "qnap", "fnos"])
                    self.assertEqual(root, work/platform)
                    self.assertEqual(identity, source)
                    self.assertEqual(binaries, {"amd64": pins["amd64"]} if platform == "fnos" else pins)
                    checked.append(platform)
                    return {}
                def download(url, path, limit, digest=None):
                    if path.name == "fnpack":
                        self.assertEqual((url, limit, digest), (nas["FNPACK_URL"], 16 << 20, nas["FNPACK"]))
                with patch.dict(nas["assemble"].__globals__, {"produce": produce, "check": check,
                     "download": download, "reviews": lambda *args: {},
                     "native": {"archive_names": lambda version: (None, ["native.tar.gz"])},
                     "sha": lambda path: "d"*64}), patch.object(Path, "mkdir"), patch.object(Path, "chmod"):
                    if failed:
                        with self.assertRaisesRegex(ValueError, "QPKG build refused"):
                            nas["assemble"](tag, work, source, pins, cfg, icons, output, True)
                        self.assertEqual(checked, [])
                    else:
                        report = nas["assemble"](tag, work, source, pins, cfg, icons, output, True)
                        self.assertEqual(report["state"], "ready")
                        self.assertEqual(checked, ["dsm", "qnap", "fnos"])

    def test_parallel_preview_keeps_unapproved_platforms_read_only(self):
        work = Path("/private-work")
        calls = []
        cfg = {"dsmReadback": "staged-media-v2-read-only"}
        def produce(script, *args):
            calls.append((script, args))
        with patch.dict(nas["assemble"].__globals__, {"produce": produce, "reviews": lambda *args: {},
             "native": {"archive_names": lambda version: (None, ["native.tar.gz"])},
             "sha": lambda path: "d"*64,
             "bounded": lambda _, path, maximum: (lock_bytes(review_lock(
                 dict(archive="d"*64, small="d"*64, large="d"*64))), None)}):
            for publish in (False, True):
                calls.clear()
                report = nas["assemble"](tag, work, source, pins, cfg, work/"icons", work/"output", publish)
                self.assertEqual(set(report["blocked"]), {"dsm", "qnap", "fnos"})
                self.assertEqual(set(report["reviews"]), {"dsm", "fnos"})
                self.assertEqual(report["dsmReadback"], cfg["dsmReadback"])
                self.assertEqual(report["state"], "blocked")
                self.assertFalse(report["artifacts"])
                self.assertEqual(report["reviews"]["fnos"],
                                 dict(archive="d"*64, small="d"*64, large="d"*64))
                self.assertEqual([script for script, _ in calls].count("synology/prepare-pair.py"), 1)
                fnos = [args for script, args in calls if script == "fnos/build-fpk.py"]
                if publish:
                    self.assertEqual(fnos, [])
                    self.assertNotIn("fnosReviewProject", report)
                else:
                    meta = report["fnosReviewProject"]
                    original = lock_bytes(review_lock(report["reviews"]["fnos"]))
                    self.assertEqual(base64.b64decode(meta["lockBase64"], validate=True), original)
                    self.assertEqual(meta["lockSHA256"], hashlib.sha256(original).hexdigest())
                    self.assertEqual(meta["status"], "review_required")
                    self.assertEqual(fnos, [("--stage-only", "--native-version", tag, "--revision",
                                             source["sourceCommit"], "--sha256", "d"*64,
                                             "--version", tag[1:], "--icons", work/"icons",
                                             "--icon-sha256", "d"*64, "--large-icon-sha256", "d"*64,
                                             "--output", work/"fnos-review")])

    def test_preview_rejects_unbound_or_invalid_fnos_lock(self):
        proposal = dict(archive="d"*64, small="e"*64, large="f"*64)
        original = review_lock(proposal)
        raw = lock_bytes(original)
        damaged = {
            "source": lock_bytes(original | {"sourceCommit": "0"*40}),
            "tree": lock_bytes(original | {"sourceTree": "0"*40}),
            "archive": lock_bytes(original | {"archiveSHA256": "0"*64}),
            "version": lock_bytes(original | {"version": "1.2.2"}),
            "private metadata": lock_bytes(original | {"nativePath": "/synthetic-private"}),
            "stale ELF": lock_bytes(original | {"members": original["members"] | {
                "app/bin/happy": dict(sha256="0"*64, bytes=64, mode=0o755)}}),
            "stale icon": lock_bytes(original | {"members": original["members"] | {
                "ICON.PNG": dict(sha256="0"*64, bytes=32, mode=0o644)}}),
            "absolute path": lock_bytes(original | {"members": original["members"] | {
                "/synthetic-private": dict(sha256="0"*64, bytes=32, mode=0o644)}}),
            "duplicate field": raw.replace(b'{\n', b'{\n  "version": "1.2.3",\n', 1),
            "truncated": raw[:-4],
            "oversized": b" " * ((256 << 10) + 1),
        }
        obtain = nas["fnos_review_project"]
        for name, data in damaged.items():
            with self.subTest(name=name), patch.dict(obtain.__globals__,
                 {"bounded": lambda *args, **kw: (data, None)}), self.assertRaises(ValueError):
                obtain(Path("/private/Happy.lock.json"), source, tag[1:], proposal, pins["amd64"])

    def test_preview_requires_exact_fnos_lifecycle_resources(self):
        proposal = dict(archive="d"*64, small="e"*64, large="f"*64)
        roles = {"manifest", "config/privilege", "config/resource", "cmd/main",
                 "cmd/install_init", "cmd/install_callback", "cmd/upgrade_init",
                 "cmd/upgrade_callback", "cmd/uninstall_init", "cmd/uninstall_callback",
                 "cmd/config_init", "cmd/config_callback",
                 "app/libexec/happy-fnos-lifecycle.py", "app/libexec/owned-worker.py",
                 "app/libexec/installer-input-preflight.py", "app/libexec/configure-launch.py"}
        project = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                     "packaging/native/fnos/stage-project.py"))
        controls = {name: dict(mode=mode, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                    for name, (data, mode) in project["package_owned"](tag[1:]).items()}
        self.assertEqual(controls.keys(), roles)
        original = review_lock(proposal)
        original["members"].update(controls)

        def check(members):
            raw = lock_bytes(original | {"members": members})
            reader = nas["fnos_review_project"]
            with patch.dict(reader.__globals__, {"bounded": lambda *args, **kw: (raw, None)}):
                result = reader(Path("/private/Happy.lock.json"), source, tag[1:], proposal, pins["amd64"])
            self.assertEqual(base64.b64decode(result["lockBase64"], validate=True), raw)
            self.assertEqual(result["status"], "review_required")

        check(original["members"])
        for role in sorted(roles):
            member = original["members"][role]
            for change in ("omit", "sha256", "bytes", "mode"):
                with self.subTest(role=role, change=change), self.assertRaisesRegex(ValueError, "fnOS.*controls"):
                    members = original["members"].copy()
                    members.pop(role)
                    if change != "omit":
                        changed = {"sha256": "0"*64, "bytes": member["bytes"] + 1,
                                   "mode": 0o755 if member["mode"] == 0o644 else 0o644}[change]
                        members[role] = member | {change: changed}
                    check(members)
        for extra in ("cmd/unexpected", "app/libexec/extra.py", "config/extra"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "fnOS.*controls"):
                check(original["members"] | {extra: controls["manifest"]})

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

    def test_fnos_default_vendor_url_preserves_exact_approval(self):
        fn = dict(archive="1"*64, small="2"*64, large="3"*64, allowUnsigned=True)
        config = dict(version=tag, source=source["sourceCommit"], dsmBuild=2, fnos=fn)
        self.assertEqual(nas["approvals"](json.dumps(config), tag, source), config)
        self.assertEqual(nas["FNPACK_URL"], "https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64")
        for invalid in (None, "", "http://developer.fnnas.com/tool", "https://example.com/tool"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                nas["approvals"](json.dumps(config | {"fnos": fn | {"fnpackURL": invalid}}), tag, source)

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

    def test_fnos_authorization_follows_the_signing_decision(self):
        fn = dict(archive="1"*64, small="2"*64, large="3"*64)
        config = dict(version=tag, source=source["sourceCommit"], dsmBuild=2)
        # An unsigned package needs the unsigned distribution stated...
        with self.assertRaisesRegex(ValueError, "incomplete or malformed independent NAS approvals: fnos"):
            nas["approvals"](json.dumps(config | {"fnos": fn}), tag, source)
        self.assertEqual(nas["approvals"](json.dumps(config | {"fnos": fn | {"allowUnsigned": True}}), tag, source)["fnos"],
                         fn | {"allowUnsigned": True})
        # ...and a signed one must not carry it: the signature is the authorization.
        self.assertEqual(nas["approvals"](json.dumps(config | {"fnos": fn}), tag, source, signed=True)["fnos"], fn)
        with self.assertRaisesRegex(ValueError, "incomplete or malformed independent NAS approvals: fnos"):
            nas["approvals"](json.dumps(config | {"fnos": fn | {"allowUnsigned": True}}), tag, source, signed=True)

    def test_fnos_key_signs_the_package_and_names_it_signed(self):
        work, output = Path("/private-work"), Path("/public-output")
        cfg = dict(fnos=dict(archive="d"*64, small="d"*64, large="d"*64))
        key = Path("/private-keys/developer.key")
        seen = {}
        def produce(script, *args):
            if script == "fnos/build-fpk.py":
                seen["argv"] = args
        def check(root, platform, names, identity, binaries):
            if platform == "fnos":
                seen["names"] = names
            return {}
        with patch.dict(nas["assemble"].__globals__,
                        {"produce": produce, "check": check, "download": lambda *args, **kw: None,
                         "reviews": lambda *args: {},
                         "native": {"archive_names": lambda version: (None, ["native.tar.gz"])},
                         "sha": lambda path: "d"*64}), patch.object(Path, "mkdir"), patch.object(Path, "chmod"):
            report = nas["assemble"](tag, work, source, pins, cfg, work/"icons", output, True, fnos_key=key)
        self.assertNotIn("fnos", report["blocked"])
        self.assertEqual(seen["names"], {"amd64": "Happy-1.2.3-x86.fpk"})
        self.assertEqual(seen["argv"][seen["argv"].index("--key") + 1], str(key))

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

    def test_one_attempt_prints_every_mismatching_dsm_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            actual = {}
            for target in pins:
                (root/target).mkdir()
                (root/target/"review.json").write_text(json.dumps({"elfArch": target}))
                actual[target] = hashlib.sha256((root/target/"review.json").read_bytes()).hexdigest()
            out = io.StringIO()
            with redirect_stdout(out), self.assertRaisesRegex(ValueError, "independent review differs: amd64, arm64"):
                nas["reviews"](root, pins, pins)
            self.assertEqual(out.getvalue().splitlines(), [
                f"::error::independent review differs: {target}: got {actual[target]}, approved {pins[target]}"
                for target in pins])

    def test_fnos_mismatch_prints_the_reviewed_inputs(self):
        work, output = Path("/private-work"), Path("/public-output")
        cfg = dict(fnos=dict(archive="e"*64, small="d"*64, large="d"*64, allowUnsigned=True))
        with patch.dict(nas["assemble"].__globals__,
                        {"produce": lambda *args: None, "download": lambda *args, **kw: None,
                         "reviews": lambda *args: {},
                         "native": {"archive_names": lambda version: (None, ["native.tar.gz"])},
                         "sha": lambda path: "d"*64}):
            out = io.StringIO()
            with redirect_stdout(out), self.assertRaisesRegex(ValueError, "fnOS reviewed inputs differ"):
                nas["assemble"](tag, work, source, pins, cfg, work/"icons", output, True)
            self.assertIn("::error::fnOS reviewed input differs: archive: got " + "d"*64 + ", approved " + "e"*64, out.getvalue())
            self.assertNotIn("small", out.getvalue())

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
