import hashlib
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_signed_apk import apk
from test_signed_ipk import ipk, members
from test_stage import executable, stage


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class PackagedInitPair(unittest.TestCase):
    def test_fresh_apk_and_ipk_carry_the_exact_current_init_and_reader(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            binary = root / "happy"
            binary.write_bytes(executable(62))
            approved = digest(binary.read_bytes())
            init_path = "etc/init.d/happy"
            init = (stage.ROOT / "files/happy.init").read_bytes()
            reader = stage.UCI_HELPER_SOURCE.read_bytes()

            apk_root = root / "apk-stage"
            sizes, _ = apk.stage_payload(binary, approved, apk_root)
            self.assertEqual(dict(sizes)[init_path], len(init))
            self.assertEqual((apk_root / init_path).read_bytes(), init)
            self.assertEqual((apk_root / stage.UCI_HELPER).read_bytes(), reader)
            self.assertEqual({p.relative_to(apk_root).as_posix() for p in apk_root.rglob("*") if p.is_file()},
                             {name for name, _ in sizes})

            package, index = ipk.make_ipk(binary, approved, "1.0.0-r1")
            ipk.verify_split_reader_member(package, index)
            data = members(members(package)["data.tar.gz"][0])
            self.assertEqual(data[init_path][0], init)
            self.assertEqual(data[init_path][1].mode & 0o777, 0o755)
            self.assertEqual(data[stage.UCI_HELPER][0], reader)
            self.assertEqual(data[stage.UCI_HELPER][1].mode & 0o777, 0o644)
            expected = ipk.APK.approved_rows(binary, approved, "linux-amd64", ipk.PAYLOAD_FORMAT)
            self.assertEqual(set(data), {name for name, _, _ in expected})
            self.assertTrue(all(data[name][0] == payload for name, _, payload in expected))

    def test_builders_check_the_exact_init_snapshot(self):
        for label, mod in (("stage", stage), ("APK", apk.STAGE), ("IPK", ipk.STAGE)):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                src = root / "binary"
                src.write_bytes(executable(62))
                approved = digest(src.read_bytes())
                read_input = mod.read_input
                init_path = mod.ROOT / "files/happy.init"
                reads = 0

                def snapshot(path, limit):
                    nonlocal reads
                    data = read_input(path, limit)
                    if path == init_path:
                        reads += 1
                        if reads == 1:
                            return data.replace(digest(mod.UCI_HELPER_SOURCE.read_bytes()).encode(),
                                                b"0" * 64, 1)
                    return data

                with mock.patch.object(mod, "read_input", side_effect=snapshot):
                    with self.assertRaisesRegex(ValueError, "trusted caller pin"):
                        if label == "stage":
                            mod.build(src, approved, "linux-amd64", root / "offer.tar.gz")
                        elif label == "APK":
                            apk.stage_payload(src, approved, root / "payload")
                        else:
                            ipk.make_ipk(src, approved, "1.0.0-r1")
                self.assertEqual(reads, 1)
                self.assertFalse((root / "offer.tar.gz").exists())
                self.assertFalse((root / "payload").exists())

    def test_all_fresh_builders_bind_config_to_offline_first_install_planner(self):
        config = (stage.ROOT / "files/happy.config").read_bytes()
        reviewed_uuid = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
        files_uuid = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
        plan = [sys.executable, "-IB", str(stage.ROOT / "prepare-split-uci.py"),
                "--approved-app-uuid", reviewed_uuid, "--approved-files-uuid", files_uuid,
                "--approved-port", "17007"]
        good = subprocess.run(plan, input=config, capture_output=True, timeout=5)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue(good.stdout.startswith(b"set happy.main.enabled=0\n"))
        for factory in (config.replace(b"'16666'", b"'17007'"), b"# updated factory comment\n" + config):
            self.assertNotEqual(factory, config)
            bad = subprocess.run(plan, input=factory, capture_output=True, timeout=5)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")
            for label, mod in (("stage", stage), ("APK", apk.STAGE), ("IPK", ipk.STAGE)):
                with self.subTest(label=label, config=digest(factory)), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    binary = root / "binary"
                    binary.write_bytes(executable(62))
                    approved = digest(binary.read_bytes())
                    read_input = mod.read_input

                    def snapshot(path, limit):
                        return factory if path == mod.ROOT / "files/happy.config" else read_input(path, limit)

                    with mock.patch.object(mod, "read_input", side_effect=snapshot):
                        with self.assertRaisesRegex(ValueError, "offline first-install planner"):
                            if label == "stage":
                                mod.build(binary, approved, "linux-amd64", root / "offer.tar.gz")
                            elif label == "APK":
                                apk.stage_payload(binary, approved, root / "payload")
                            else:
                                ipk.make_ipk(binary, approved, "1.0.0-r1")
                    self.assertEqual(list(root.iterdir()), [binary])

    def test_ipk_readback_rejects_mismatching_packaged_init_even_with_correct_helper(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "payload"
            src.write_bytes(executable(62))
            package, index = ipk.make_ipk(src, digest(src.read_bytes()), "1.0.0-r1")
            outer = members(package)
            data = members(outer["data.tar.gz"][0])
            init, mode = data["etc/init.d/happy"]
            pin = digest(data[ipk.STAGE.UCI_HELPER][0]).encode()
            data["etc/init.d/happy"] = init.replace(pin, b"0" * 64, 1), mode
            payload = ipk.payload_bytes([(name, entry.mode, raw) for name, (raw, entry) in data.items()])
            outer["data.tar.gz"] = payload, outer["data.tar.gz"][1]
            mismatch = ipk.tar_bytes([(name, entry.mode, raw) for name, (raw, entry) in outer.items()])
            with self.assertRaisesRegex(ValueError, "trusted caller pin"):
                ipk.verify_split_reader_member(mismatch, index)

    def test_upgrade_refuses_an_incoherent_copied_predecessor_pair(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prior, candidate = root / "old", root / "new"
            init, reader, package = root / "init", root / "reader", root / "update.tar.gz"
            prior.write_bytes(executable(62))
            candidate.write_bytes(executable(62) + b"new")
            reader.write_bytes(stage.UCI_HELPER_SOURCE.read_bytes())
            old_pin = digest(reader.read_bytes()).encode()
            init.write_bytes((stage.ROOT / "files/happy.init").read_bytes().replace(old_pin, b"0" * 64, 1))
            original_kind = stage.upgrade_kind
            def archived(previous, ignored_init, helper):
                return original_kind(previous, digest(init.read_bytes()), helper)
            with mock.patch.object(stage, "upgrade_kind", side_effect=archived):
                stage.build(candidate, digest(candidate.read_bytes()), "linux-amd64",
                            package, upgrade_from=digest(prior.read_bytes()))
            with self.assertRaisesRegex(ValueError, "trusted caller pin"):
                stage.verify_upgrade(package, digest(package.read_bytes()), "linux-amd64", prior, init, reader)
