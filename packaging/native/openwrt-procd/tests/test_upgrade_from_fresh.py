"""Real workstation CLIs, synthetic static ELF inputs. Nothing installed."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
TOOL = HERE/"prepare-package-input.py"
STAGER = HERE/"stage-openwrt.py"
api = runpy.run_path(str(TOOL))
stage = api["STAGE"]


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def program(target, tag):
    data = bytearray(128)
    stage.ELF.pack_into(data, 0, b"\x7fELF\x02\x01\x01", 2, stage.MACHINES[target], 1,
                        0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    stage.PROGRAM.pack_into(data, 64, 1, 5, 0, 0x400000, 0, 128, 128, 4096)
    data[-1] = tag
    return bytes(data)


class FromFresh(unittest.TestCase):
    def cli(self, script, *args, ok=True):
        result = subprocess.run([sys.executable, "-IBS", str(script), *map(str, args)],
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def fixture(self, target="linux-amd64"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name).resolve()
        self.old, self.new, self.init, self.reader = (d/n for n in ("old", "new", "init", "reader"))
        self.old.write_bytes(program(target, 1))
        self.new.write_bytes(program(target, 2))
        self.init.write_bytes((HERE/"files/happy.init").read_bytes())
        self.reader.write_bytes((HERE/"files/openwrt-split-uci.uc").read_bytes())
        self.fresh, self.output = d/"fresh.tar.gz", d/"upgrade.tar.gz"
        self.cli(STAGER, "--binary", self.new, "--sha256", sha(self.new), "--target", target,
                 "--output", self.fresh)
        self.common = ["--target", target, "--installed-binary", self.old, "--installed-init", self.init,
                       "--installed-split-reader", self.reader]
        self.args = ["--archive", self.fresh, "--archive-sha256", sha(self.fresh), "--sha256", sha(self.new),
                     "--output", self.output, "--upgrade-from", sha(self.old), *self.common]

    def test_round_trip(self):
        for target in stage.MACHINES:
            with self.subTest(target=target):
                self.doCleanups()
                self.fixture(target)
                root = self.output.parent
                originals = {p: p.read_bytes() for p in root.iterdir()}
                self.cli(TOOL, *self.args)
                self.assertEqual(set(root.iterdir()), set(originals) | {self.output})
                self.assertEqual({p: p.read_bytes() for p in originals}, originals)
                with tarfile.open(self.output, "r:gz") as t:
                    self.assertEqual(t.getnames(), ["payload/happy", "manifest.json"])
                direct = root/"direct.tar.gz"
                self.cli(STAGER, "--binary", self.new, "--sha256", sha(self.new), "--target", target,
                         "--output", direct, "--upgrade-from", sha(self.old))
                self.assertEqual(self.output.read_bytes(), direct.read_bytes())
                verify = ["--archive", self.output, "--archive-sha256", sha(direct), *self.common]
                result = json.loads(self.cli(STAGER, "--verify-upgrade", *verify))
                self.assertEqual(result["replacementBinarySha256"], sha(self.new))
                self.assertEqual(result["deviceQualification"], "not-run")
                ready = root/"ready"
                self.cli(STAGER, "--prepare-upgrade", *verify, "--replacement-sha256", sha(self.new),
                         "--retain-previous-sha256", sha(self.old), "--output", ready)
                self.assertEqual((ready/"payload/happy").read_bytes(), self.new.read_bytes())
                self.assertEqual((ready/"previous/happy").read_bytes(), self.old.read_bytes())

    def test_original_elf_mode(self):
        self.fixture()
        self.cli(TOOL, *self.args[:8], *self.common[:2])
        self.assertEqual(self.output.read_bytes(), self.new.read_bytes())

    def test_wrong_pins_target_duplicate_and_missing(self):
        self.fixture()
        for key in ("--archive-sha256", "--sha256", "--upgrade-from", "--target"):
            args = list(self.args)
            args[args.index(key)+1] = "linux-arm64" if key == "--target" else "a"*64
            self.cli(TOOL, *args, ok=False)
        self.cli(TOOL, *self.args[:-2], ok=False)
        self.cli(TOOL, *self.args, *self.args[-2:], ok=False)
        self.assertFalse(self.output.exists())

    def test_copy_drift(self):
        self.fixture()
        for path in (self.old, self.init, self.reader):
            raw = path.read_bytes()
            path.write_bytes(raw+b"\n")
            self.cli(TOOL, *self.args, ok=False)
            self.assertFalse(self.output.exists())
            path.write_bytes(raw)

    def test_no_replace(self):
        self.fixture()
        self.output.write_bytes(b"retain")
        self.cli(TOOL, *self.args, ok=False)
        self.assertEqual(self.output.read_bytes(), b"retain")

    def test_upgrade_archive_is_not_a_fresh_source(self):
        self.fixture()
        other = self.output.with_name("already-upgrade")
        self.cli(STAGER, "--binary", self.new, "--sha256", sha(self.new), "--target", "linux-amd64",
                 "--output", other, "--upgrade-from", sha(self.old))
        self.cli(TOOL, "--archive", other, "--archive-sha256", sha(other), *self.args[4:], ok=False)
        self.assertFalse(self.output.exists())

    def test_linked_parent_or_input(self):
        self.fixture()
        alias = self.output.with_name("alias")
        alias.symlink_to(self.output.parent)
        args = list(self.args)
        args[7] = alias/self.output.name
        self.cli(TOOL, *args, ok=False)
        extra = self.old.with_name("extra")
        os.link(self.old, extra)
        self.cli(TOOL, *self.args, ok=False)
        self.assertFalse(self.output.exists())

    def test_late_same_content_swap(self):
        self.fixture()
        verify = stage.verify_upgrade

        def swap(*args):
            result = verify(*args)
            other = self.old.with_name("late")
            other.write_bytes(self.old.read_bytes())
            other.replace(self.old)
            return result

        with patch.object(stage, "verify_upgrade", side_effect=swap) as checked:
            with patch.object(sys, "argv", [str(TOOL), *map(str, self.args)]):
                with self.assertRaises(SystemExit) as error:
                    api["main"]()
            self.assertEqual(error.exception.code, 1)
            checked.assert_called_once()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
