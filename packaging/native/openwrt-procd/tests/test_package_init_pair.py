import hashlib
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
            payload = ipk.tar_bytes([(name, entry.mode, raw) for name, (raw, entry) in data.items()])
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
