from functools import partial
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

module = Path(__file__).resolve().parents[1] / "stage-openwrt.py"
spec = importlib.util.spec_from_file_location("stage", module)
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


def executable(machine, kind=1):
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    n = stage.ELF.size + stage.PROGRAM.size
    header = stage.ELF.pack(ident, 2, machine, 1, 0x400000 + n, stage.ELF.size, 0, 0,
                           stage.ELF.size, stage.PROGRAM.size, 1, 0, 0, 0)
    program = stage.PROGRAM.pack(kind, 5, 0, 0x400000, 0, n + 1, n + 1, 4096)
    return header + program + b"\x01"


class Artifacts(unittest.TestCase):
    def test_init_limit_keeps_first_install_reader_separate(self):
        self.assertEqual(stage.MAX_INIT, 22528)
        self.assertIn('inspect etc/init.d/happy 755 %d "$2"' % stage.MAX_INIT,
                      (stage.ROOT / "check-installed-ipk.sh").read_text())
        self.assertIn('limit["etc/init.d/happy"] = %d' % stage.MAX_INIT,
                      (stage.ROOT / "check-upgrade-space.sh").read_text())
        self.assertEqual(stage.MAX_FIRST_INSTALL, 18432)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "files").mkdir()
            init = (stage.ROOT / "files/happy.init").read_bytes()
            first = (stage.ROOT / "check-first-install.sh").read_bytes()
            for n, m in ((22528, 18432), (22529, 18432), (22528, 18433)):
                (root / "files/happy.init").write_bytes(init.ljust(n))
                (root / "check-first-install.sh").write_bytes(first.ljust(m))
                with mock.patch.object(stage, "ROOT", root):
                    if n == 22528 and m == 18432:
                        self.assertTrue(stage.split_reader())
                    else:
                        with self.assertRaisesRegex(ValueError, "bounded"):
                            stage.split_reader()

    def test_shared_reader_is_identically_bound_by_both_root_callers(self):
        first = stage.ROOT / "files" / "happy.init"
        second = stage.ROOT / "check-first-install.sh"
        def wrapper(path):
            return path.read_text().split("happy_split_uci() (", 1)[1].split("\n)\n", 1)[0]
        self.assertEqual(wrapper(first), wrapper(second))
        self.assertEqual(stage.split_reader(), stage.UCI_HELPER_SOURCE.read_bytes())
        with tempfile.TemporaryDirectory() as work:
            reader = Path(work) / "changed.uc"
            reader.write_bytes(b"changed")
            with mock.patch.object(stage, "UCI_HELPER_SOURCE", reader):
                with self.assertRaisesRegex(ValueError, "trusted caller pin"):
                    stage.split_reader()

    def test_stages_nondestructive_and_deterministic_payload(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            binary = root / "binary"
            binary.write_bytes(executable(183))
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            one, two = root / "one.tar.gz", root / "two.tar.gz"
            stage.build(binary, digest, "linux-arm64", one)
            stage.build(binary, digest, "linux-arm64", two)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            with self.assertRaises(FileExistsError):
                stage.build(binary, digest, "linux-arm64", one)
            with tarfile.open(one) as bundle:
                self.assertEqual(bundle.getnames(), ["etc/config/happy", "etc/init.d/happy", "usr/sbin/happy", stage.UCI_HELPER, "manifest.json"])
                manifest = json.load(bundle.extractfile("manifest.json"))
                self.assertEqual(manifest["deviceQualification"], "not-run")
                for row in manifest["files"]:
                    member = bundle.getmember(row["path"])
                    self.assertEqual(member.uid, 0)
                    self.assertEqual(format(member.mode, "04o"), row["mode"])
                    self.assertEqual(hashlib.sha256(bundle.extractfile(member).read()).hexdigest(), row["sha256"])

    def test_archive_pins_survive_gzip_default_change(self):
        gzip_file = gzip.GzipFile
        for target, machine in (("linux-amd64", 62), ("linux-arm64", 183)):
            for upgrade in (False, True):
                with self.subTest(target=target, upgrade=upgrade), tempfile.TemporaryDirectory() as work:
                    root = Path(work)
                    binary, installed = root / "candidate", root / "installed"
                    installed.write_bytes(executable(machine))
                    binary.write_bytes(executable(machine) + b"new")
                    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                    old = hashlib.sha256(installed.read_bytes()).hexdigest() if upgrade else None
                    # Python 3.15 changed the gzip default from 9 to 6.
                    def historical_writer(**kwargs):
                        return gzip_file(**{**kwargs, "compresslevel": 9})

                    with mock.patch.object(gzip, "GzipFile", historical_writer):
                        stage.build(binary, digest, target, root / "9", upgrade_from=old)
                    with mock.patch.object(gzip, "GzipFile", partial(gzip_file, compresslevel=6)):
                        stage.build(binary, digest, target, root / "6", upgrade_from=old)
                    approved = hashlib.sha256((root / "9").read_bytes()).hexdigest()
                    rebuilt = root / "6"
                    if upgrade:
                        receipt = stage.verify_upgrade(rebuilt, approved, target, installed,
                                                       stage.ROOT / "files/happy.init", stage.UCI_HELPER_SOURCE)
                        self.assertEqual(receipt["replacementBinarySha256"], digest)
                    self.assertEqual(hashlib.sha256(rebuilt.read_bytes()).hexdigest(), approved)

    def test_upgrade_package_cannot_overwrite_live_router_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            binary, one, two = (root / name for name in ("candidate", "first", "second"))
            binary.write_bytes(executable(183))
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            old = "e" * 64
            stage.build(binary, digest, "linux-arm64", one, upgrade_from=old)
            stage.build(binary, digest, "linux-arm64", two, upgrade_from=old)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            with tarfile.open(one, "r:gz") as bundle:
                self.assertEqual(bundle.getnames(), ["payload/happy", "manifest.json"])
                manifest = json.load(bundle.extractfile("manifest.json"))
                self.assertEqual(manifest["format"], "happy-openwrt-procd-binary-upgrade-v2")
                self.assertEqual(manifest["deviceQualification"], "not-run")
                self.assertEqual(manifest["target"], "linux-arm64")
                self.assertEqual(manifest["expectedInstalledBinarySha256"], old)
                self.assertEqual(manifest["requiredInitSha256"], hashlib.sha256(
                    (stage.ROOT / "files" / "happy.init").read_bytes()).hexdigest())
                self.assertEqual(manifest["requiredSplitReaderSha256"],
                                 hashlib.sha256(stage.UCI_HELPER_SOURCE.read_bytes()).hexdigest())
                self.assertEqual(manifest["files"], [
                    {"path": "payload/happy", "bytes": len(binary.read_bytes()), "mode": "0755", "sha256": digest}])
                self.assertEqual(bundle.extractfile("payload/happy").read(), binary.read_bytes())
                self.assertTrue(all(item.isfile() and item.uid == 0 and item.gid == 0 for item in bundle.getmembers()))
            with self.assertRaises(FileExistsError):
                stage.build(binary, digest, "linux-arm64", one, upgrade_from=old)

    def test_upgrade_requires_distinct_canonical_approved_predecessor(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            binary, output = root / "binary", root / "out"
            binary.write_bytes(executable(62))
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            for prior in (digest, "A" * 64, "0" * 63, "z" * 64, ""):
                with self.subTest(prior=prior):
                    with self.assertRaises(ValueError):
                        stage.build(binary, digest, "linux-amd64", output, upgrade_from=prior)
                    self.assertFalse(output.exists())

    def test_native_staging_refuses_unmappable_load_segments(self):
        for target, machine in (("linux-amd64", 62), ("linux-arm64", 183)):
            for fault in ("page-congruence", "declared-alignment", "invalid-alignment", "memory-overflow"):
                with self.subTest(target=target, fault=fault), tempfile.TemporaryDirectory() as work:
                    root = Path(work)
                    binary, output = root / "binary", root / "out"
                    body = bytearray(executable(machine) + bytes(64))
                    program = list(stage.PROGRAM.unpack_from(body, stage.ELF.size))
                    if fault == "page-congruence":
                        program[2], program[7] = 1, 1
                    elif fault == "declared-alignment":
                        program[7] = 1 << 23
                    elif fault == "invalid-alignment":
                        program[7] = 3
                    else:
                        program[3], program[6] = (1 << 64) - 4096, 8192
                        header = list(stage.ELF.unpack_from(body))
                        header[4] = program[3] + stage.ELF.size + stage.PROGRAM.size
                        stage.ELF.pack_into(body, 0, *header)
                    stage.PROGRAM.pack_into(body, stage.ELF.size, *program)
                    binary.write_bytes(body)
                    with self.assertRaisesRegex(ValueError, "invalid ELF segment"):
                        stage.build(binary, hashlib.sha256(body).hexdigest(), target, output)
                    self.assertFalse(output.exists())

    def test_tampering_wrong_arch_and_dynamic_input_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            binary, output = root / "binary", root / "out"
            for body, target, approved in [
                (executable(183), "linux-amd64", None),
                (executable(183, 3), "linux-arm64", None),
                (executable(183), "linux-arm64", "1" * 64),
                (b"not an ELF", "linux-arm64", None),
            ]:
                binary.write_bytes(body)
                with self.assertRaises(ValueError):
                    stage.build(binary, approved or hashlib.sha256(body).hexdigest(), target, output)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
