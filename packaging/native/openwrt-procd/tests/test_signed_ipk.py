import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from test_stage import executable

script = Path(__file__).resolve().parents[1] / "build-signed-ipk-feed.py"
spec = importlib.util.spec_from_file_location("signed_ipk", script)
ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipk)


def members(contents):
    with tarfile.open(fileobj=io.BytesIO(contents), mode="r:gz") as archive:
        return {f.name.removeprefix("./"): (archive.extractfile(f).read(), f) for f in archive if f.isfile()}


class FreshSourceArchive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.binary, self.archive = self.root/"happy", self.root/"fresh.tar.gz"
        # Minimal retained notices; the program and every factory file still
        # pass through the real staging consumer and both package writers.
        notice = b"fixture"
        files = {"notice": hashlib.sha256(notice).hexdigest()}
        notices = {name: notice for name in ipk.APK._NOTICE_FILES}
        notices["docs/reference/licenses/runtime/inventory.json"] = json.dumps(
            {"modules": {"fixture": {"files": files}}}).encode()
        notices["docs/reference/licenses/runtime/notice"] = notice
        token = ipk.APK._NOTICES.set(notices)
        self.addCleanup(ipk.APK._NOTICES.reset, token)

    def stage(self, target, upgrade=False):
        self.binary.write_bytes(executable(ipk.STAGE.MACHINES[target]))
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        ipk.STAGE.build(self.binary, self.digest, target, self.archive,
                        upgrade_from="f"*64 if upgrade else None)
        self.pin = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        return ["--archive", str(self.archive), "--archive-sha256", self.pin]

    def invoke(self, module, target, source, approved=None):
        args = ["build", "--version", "1.0.0-r1", "--target", target, "--sha256", approved or self.digest,
                "--imagebuilder-host", "unused", "--signing-key", "unused", "--public-key", "unused",
                "--output", "unused", *source]
        def unsigned(binary, digest, version, *rest):
            self.assertEqual(rest[-1], target)
            if module is ipk:
                self.result = ipk.make_ipk(binary, digest, version, target)
            else:
                self.result = ipk.APK.stage_payload(binary, digest, self.root/"apk", target)
            return "fixture"
        with patch.object(module.sys, "argv", args), patch.object(module, "build", unsigned), \
                patch("builtins.print"), patch.object(module.sys, "stderr", io.StringIO()):
            module.main()
        return self.result

    def test_fresh_archive_and_binary_produce_same_package_inputs(self):
        for target in ipk.STAGE.MACHINES:
            with self.subTest(target=target):
                src = self.stage(target)
                direct = ["--binary", str(self.binary)]
                expected = self.invoke(ipk, target, direct)
                root = self.root/"apk"
                expected_apk = self.invoke(ipk.APK, target, direct)
                shutil.rmtree(root)
                raw = self.binary.read_bytes()
                self.binary.unlink()
                self.assertEqual(self.invoke(ipk, target, src), expected)
                self.assertEqual(ipk.verify_split_reader_member(*expected, target), self.digest)
                self.assertEqual(self.invoke(ipk.APK, target, src), expected_apk)
                self.assertEqual((root/"usr/sbin/happy").read_bytes(), raw)
                packaged = members(members(expected[0])["data.tar.gz"][0])
                init = (ipk.ROOT/"files/happy.init").read_bytes()
                self.assertEqual(packaged["etc/init.d/happy"][0], init)
                self.assertEqual((root/"etc/init.d/happy").read_bytes(), init)
                self.assertEqual((root/"etc/config/happy").read_bytes(),
                                 (ipk.ROOT/"files/happy.config").read_bytes())
                self.assertEqual(set(self.root.iterdir()), {root, self.archive})
                shutil.rmtree(root)
                self.archive.unlink()

    def test_refuse_ambiguous_input_wrong_pins_and_upgrade(self):
        src = self.stage("linux-amd64")
        for module in (ipk, ipk.APK):
            for opts in (src[:2], src[2:], src+src, src+["--binary", str(self.binary)],
                         ["--binary", str(self.binary), *src[2:]], [*src[:-1], "1"*64],
                         [*src[:-1], self.digest]):
                with self.subTest(opts=opts), self.assertRaises(SystemExit):
                    self.invoke(module, "linux-amd64", opts)
            with self.assertRaises(SystemExit):
                self.invoke(module, "linux-arm64", src)
            with self.assertRaises(SystemExit):
                self.invoke(module, "linux-amd64", src, "2"*64)
        original = self.archive.read_bytes()
        self.archive.write_bytes(original + b"trailing")
        for module in (ipk, ipk.APK):
            with self.assertRaises(SystemExit):
                self.invoke(module, "linux-amd64", [*src[:-1], hashlib.sha256(self.archive.read_bytes()).hexdigest()])
        self.archive.unlink()
        upgrade = self.stage("linux-amd64", upgrade=True)
        for module in (ipk, ipk.APK):
            with self.assertRaises(SystemExit):
                self.invoke(module, "linux-amd64", upgrade)
        self.assertFalse((self.root/"apk").exists())


class SignedIPKFeed(unittest.TestCase):
    def test_ipk_is_deterministic_keeps_config_and_contains_no_keys_or_data(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(62))
            h = hashlib.sha256(b.read_bytes()).hexdigest()
            first, index = ipk.make_ipk(b, h, "1.0.0-r1")
            self.assertEqual(ipk.make_ipk(b, h, "1.0.0-r1"), (first, index))
            self.assertIn(("SHA256sum: " + hashlib.sha256(first).hexdigest()).encode(), index)
            outer = members(first)
            self.assertEqual(set(outer), {"debian-binary", "control.tar.gz", "data.tar.gz"})
            self.assertEqual(outer["debian-binary"][0], b"2.0\n")
            control = members(outer["control.tar.gz"][0])
            self.assertEqual(set(control), {"control", "conffiles"})
            self.assertEqual(control["conffiles"][0], b"/etc/config/happy\n")
            self.assertIn(b"Architecture: x86_64\n", control["control"][0])
            self.assertIn(b"Depends: procd, uci, coreutils-stat, ucode, ucode-mod-uci, coreutils-timeout\n", control["control"][0])
            data = members(outer["data.tar.gz"][0])
            self.assertEqual(data["usr/sbin/happy"][0], b.read_bytes())
            self.assertEqual(data["usr/sbin/happy"][1].mode, 0o755)
            self.assertEqual(data["usr/sbin/happy"][1].uid, 0)
            self.assertIn(b"option enabled '0'", data["etc/config/happy"][0])
            reader, metadata = data[ipk.STAGE.UCI_HELPER]
            self.assertEqual(reader, ipk.STAGE.UCI_HELPER_SOURCE.read_bytes())
            self.assertEqual((metadata.uid, metadata.gid, metadata.mode), (0, 0, 0o644))
            ipk.verify_split_reader_member(first, index)
            for changed in (None, b"changed"):
                rows = [(f.name.removeprefix("./"), f.mode, body) for name, (body, f) in data.items()
                        if name != ipk.STAGE.UCI_HELPER]
                if changed is not None:
                    rows.append((ipk.STAGE.UCI_HELPER, 0o644, changed))
                bad = ipk.tar_bytes([("debian-binary", 0o644, b"2.0\n"),
                                     ("control.tar.gz", 0o644, outer["control.tar.gz"][0]),
                                     ("data.tar.gz", 0o644, ipk.payload_bytes(rows))])
                with self.assertRaisesRegex(ValueError, "package-owned UCI helper"):
                    ipk.verify_split_reader_member(bad, index)

            self.assertFalse(any("/state" in k or k.endswith((".pem", ".key")) for k in data))
            self.assertEqual(json.loads(data["usr/share/doc/happy/manifest.json"][0])["target"], "linux-amd64")

    def test_payload_carries_every_directory_and_readback_requires_exactly_that_layout(self):
        # opkg 24.10 extracts listed entries only: without a "dir/" entry before it, a file
        # below a directory the device does not have yet is lost (wfopen: No such file).
        def parents(path):
            return [path[:cut] for cut in range(1, len(path)) if path[cut] == "/"]

        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "happy"
            binary.write_bytes(executable(62))
            package, index = ipk.make_ipk(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "1.0.0-r1")
            outer = members(package)
            data = members(outer["data.tar.gz"][0])
            with tarfile.open(fileobj=io.BytesIO(outer["data.tar.gz"][0]), mode="r:gz") as archive:
                entries = [(f.name.removeprefix("./"), f) for f in archive]
            rows = [(path + "/" if f.isdir() else path, f.mode, None if f.isdir() else data[path][0])
                    for path, f in entries]
            self.assertEqual(ipk.archive_bytes(rows), outer["data.tar.gz"][0])
            position = {path: i for i, (path, _) in enumerate(entries)}
            directories = {path for path, f in entries if f.isdir()}
            self.assertEqual(directories, {parent for path in data for parent in parents(path)})
            self.assertEqual([path for path, _ in entries], sorted(position))
            self.assertEqual(ipk.payload_layout(data), [path for path, _ in entries])
            for path, f in entries:
                if f.isdir():
                    self.assertEqual((f.mode, f.uid, f.gid, f.size), (0o755, 0, 0, 0))
                else:
                    self.assertTrue(all(position[parent] < position[path] for parent in parents(path)), path)
            ipk.verify_split_reader_member(package, index)

            def repack(changed):
                return ipk.tar_bytes([(name, f.mode, ipk.archive_bytes(changed) if name == "data.tar.gz" else body)
                                      for name, (body, f) in outer.items()])

            def without(name):
                return [row for row in rows if row[0] != name]

            def moved(name, to):
                rest = without(name)
                return rest[:to] + [(name, 0o755, None)] + rest[to:]

            helper = ipk.STAGE.UCI_HELPER
            for fault, changed in (
                    ("files only, the layout of the first 24.10 release",
                     [row for row in rows if not row[0].endswith("/")]),
                    ("one directory missing", without("usr/libexec/happy/")),
                    ("a directory after its file", moved("usr/libexec/happy/", position[helper])),
                    ("a repeated directory", rows + [("etc/config/", 0o755, None)]),
                    ("a directory no file needs", rows + [("usr/share/doc/other/", 0o755, None)]),
                    ("a directory named like a file", rows + [("etc/config/happy/", 0o755, None)]),
                    ("a private directory", [(path, 0o700 if path == "usr/libexec/happy/" else mode, body)
                                             for path, mode, body in rows]),
                    ("a directory with a body", [(path, mode, b"x" if path == "etc/" else body)
                                                 for path, mode, body in rows])):
                with self.subTest(fault=fault), self.assertRaises(ValueError):
                    ipk.verify_split_reader_member(repack(changed), index)

    def test_named_source_root_must_be_a_canonical_absolute_directory(self):
        # The append pipeline points the reviewed IPK packager at the first release's own worktree;
        # without a name the packager builds the checkout it lives in.
        script = runpy.run_path(str(ipk.ROOT/"build-native-ipks.py"))
        for named in ("relative/path", "/definitely/not/here", str(ipk.ROOT/".."/"packaging")):
            with self.subTest(named=named), patch.dict(os.environ, dict(HAPPY_OPENWRT_SOURCE_ROOT=named)), \
                    self.assertRaisesRegex(SystemExit, "named source root is not a canonical absolute directory"):
                script["source_root"]()
        canonical = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        with patch.dict(os.environ, dict(HAPPY_OPENWRT_SOURCE_ROOT=str(canonical))):
            self.assertEqual(script["source_root"](), canonical)
        environment = {k: v for k, v in os.environ.items() if k != "HAPPY_OPENWRT_SOURCE_ROOT"}
        with patch.dict(os.environ, environment, clear=True):
            self.assertEqual(script["source_root"](), script["ROOT"])

    def test_installed_files_and_receipt_match_manual_and_apk_staging(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            binary = root / "happy"
            binary.write_bytes(executable(62))
            approved = hashlib.sha256(binary.read_bytes()).hexdigest()
            package, index = ipk.make_ipk(binary, approved, "1.0.0-r1")
            data = members(members(package)["data.tar.gz"][0])
            manifest = "usr/share/doc/happy/manifest.json"
            ipk.STAGE.build(binary, approved, ipk.TARGET, root / "manual.gz")
            manual = members((root / "manual.gz").read_bytes())
            ipk.APK.stage_payload(binary, approved, root / "apk")
            files = json.loads(manual["manifest.json"][0])["files"]
            self.assertEqual(json.loads(data[manifest][0])["files"], files)
            self.assertEqual(json.loads((root / "apk" / manifest).read_bytes())["files"], files)
            for f in files:
                name = f["path"]
                self.assertEqual(data[name][0], manual[name][0])
                self.assertEqual(data[name][0], (root / "apk" / name).read_bytes())
            self.assertEqual(ipk.verify_split_reader_member(package, index), approved)

    def test_ipk_readback_requires_disabled_factory_config_native_payload_and_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "happy"
            binary.write_bytes(executable(62))
            package, index = ipk.make_ipk(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "1.0.0-r1")
            outer = members(package)
            data = members(outer["data.tar.gz"][0])
            config, program = "etc/config/happy", "usr/sbin/happy"
            manifest = "usr/share/doc/happy/manifest.json"
            for name, replacement in (
                    (config, None), (config, data[config][0].replace(b"enabled '0'", b"enabled '1'")),
                    (program, None), (program, executable(183)), (program, executable(62)[:-1] + b"x"),
                    (manifest, None), (manifest, data[manifest][0].replace(b"amd64", b"arm64")),
                    ("etc/init.d/happy", data["etc/init.d/happy"][0] + b"\n"),
                    ("usr/share/doc/happy/THIRD_PARTY_NOTICES.md", b"missing")):
                with self.subTest(name=name, absent=replacement is None):
                    rows = [(path, f.mode, raw if path != name else replacement)
                            for path, (raw, f) in data.items() if path != name or replacement is not None]
                    changed = ipk.tar_bytes([(path, f.mode, raw if path != "data.tar.gz" else ipk.payload_bytes(rows))
                                             for path, (raw, f) in outer.items()])
                    with self.assertRaises(ValueError):
                        ipk.verify_split_reader_member(changed, index)

    def test_matching_index_and_control_must_report_the_real_installed_size(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "happy"
            binary.write_bytes(executable(62))
            package, index = ipk.make_ipk(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "1.0.0-r1")
            outer = members(package)
            size = next(line for line in index.splitlines() if line.startswith(b"Installed-Size: "))
            changed = index.replace(size, b"Installed-Size: 1")
            control = changed.split(b"\nFilename: ", 1)[0] + b"\n"
            meta = ipk.tar_bytes([("control", 0o644, control), ("conffiles", 0o644, b"/etc/config/happy\n")])
            bad = ipk.tar_bytes([(path, f.mode, raw if path != "control.tar.gz" else meta)
                                 for path, (raw, f) in outer.items()])
            with self.assertRaisesRegex(ValueError, "installed size"):
                ipk.verify_split_reader_member(bad, changed)

    def test_feed_rejects_control_disagreement_and_noncanonical_control_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "happy"
            binary.write_bytes(executable(62))
            original, index = ipk.make_ipk(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "1.0.0-r1")
            outer = members(original)
            control = members(outer["control.tar.gz"][0])["control"][0]
            conf = ("conffiles", 0o644, b"/etc/config/happy\n")
            embedded = lambda body: ipk.tar_bytes([("control", 0o644, body), conf])
            cases = {
                "canonical": outer["control.tar.gz"][0],
                "package": embedded(control.replace(b"Package: happy", b"Package: other")),
                "version": embedded(control.replace(b"Version: 1.0.0-r1", b"Version: 2.0.0-r1")),
                "architecture": embedded(control.replace(b"Architecture: x86_64", b"Architecture: other")),
                "deps": embedded(control.replace(b", ucode-mod-uci", b"")),
                "timeout": embedded(control.replace(b", coreutils-timeout", b"")),
                "duplicate": ipk.tar_bytes([("control", 0o644, control), conf, ("control", 0o644, control)]),
                "alias": ipk.tar_bytes([("path/../control", 0o644, control), conf]),
                "oversize": gzip.compress(b"\0" * (1 << 18)),
            }
            pub = root / "operator.public"
            pub.write_bytes(b"owned test fixture, not a key")
            public_hash = hashlib.sha256(pub.read_bytes()).hexdigest()
            (root/"Packages.sig").write_bytes(b"non-signature; process is mocked")
            filename = ipk.index_selection(index)[0]
            for case, metadata in cases.items():
                with self.subTest(control=case):
                    package = ipk.tar_bytes([("debian-binary", 0o644, b"2.0\n"),
                                             ("control.tar.gz", 0o644, metadata),
                                             ("data.tar.gz", 0o644, outer["data.tar.gz"][0])])
                    # Rebind signed-index fixture to the exact new package bytes, leaving
                    # package/dependency identity fields unchanged.
                    remote_index = index.replace(f"Size: {len(original)}\n".encode(),
                                                 f"Size: {len(package)}\n".encode())
                    remote_index = remote_index.replace(hashlib.sha256(original).hexdigest().encode(),
                                                        hashlib.sha256(package).hexdigest().encode())
                    (root/"Packages.gz").write_bytes(gzip.compress(remote_index))
                    (root/filename).write_bytes(package)
                    with patch.object(ipk, "host_usign", return_value=root/"never-run"), \
                         patch.object(ipk.subprocess, "run") as verified:
                        if case == "canonical":
                            receipt = ipk.verify(root, root, pub, public_hash)
                            self.assertEqual(receipt["package"], filename)
                            self.assertEqual(receipt["binarySha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
                        else:
                            with self.assertRaisesRegex(ValueError, "IPK control archive"):
                                ipk.verify(root, root, pub, public_hash)
                        verified.assert_called_once()

    def test_strict_index_never_selects_external_or_ambiguous_paths(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(62))
            package, index = ipk.make_ipk(b, hashlib.sha256(b.read_bytes()).hexdigest(), "1.0.0-r1")
            self.assertEqual(ipk.index_selection(index), (
                "happy_1.0.0-r1_x86_64.ipk", len(package), hashlib.sha256(package).hexdigest(),
            ))
            for wrong in (
                index + index, index.replace(b"Filename: happy_", b"Filename: ../happy_"),
                index.replace(b"Architecture: x86_64", b"Architecture: aarch64_generic"),
                index.replace(b"Filename:", b"Dup: thing\nFilename:"),
                index.replace(b"Size: " + str(len(package)).encode(), b"Size: 99999999999"),
            ):
                with self.assertRaises(ValueError):
                    ipk.index_selection(wrong)

    def test_ipk_rejects_wrong_digest_arch_version(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(183))
            digest = hashlib.sha256(b.read_bytes()).hexdigest()
            for d2, version in ((digest, "1.0.0-r1"), ("0"*64, "1.0.0-r1"), (digest, "../fake")):
                with self.assertRaises(ValueError):
                    ipk.make_ipk(b, d2, version)

    def test_cross_target_elf_and_manifest_are_not_interchangeable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "happy"
            material = {}
            for target, machine in (("linux-amd64", 62), ("linux-arm64", 183)):
                path.write_bytes(executable(machine))
                raw, index = ipk.make_ipk(path, hashlib.sha256(path.read_bytes()).hexdigest(), "1.2.3-r1", target)
                outer = members(raw)
                payload = members(outer["data.tar.gz"][0])
                manifest = json.loads(payload["usr/share/doc/happy/manifest.json"][0])
                self.assertEqual(manifest["target"], target)
                label = b"x86_64" if machine == 62 else b"aarch64_generic"
                self.assertIn(b"Architecture: " + label + b"\n", members(outer["control.tar.gz"][0])["control"][0])
                material[target] = outer, payload, index
            for target, (outer, payload, index) in material.items():
                other = next(value for key, value in material.items() if key != target)
                for name in ("usr/sbin/happy", "usr/share/doc/happy/manifest.json"):
                    rows = [(item, entry.mode, other[1][item][0] if item == name else data)
                            for item, (data, entry) in payload.items()]
                    bad = ipk.tar_bytes([(item, entry.mode, ipk.payload_bytes(rows) if item == "data.tar.gz" else data)
                                         for item, (data, entry) in outer.items()])
                    with self.subTest(target=target, name=name), self.assertRaises(ValueError):
                        ipk.verified_payload(bad, index, target)
