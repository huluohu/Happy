"""Exercise real offline staging, retention and interrupted upgrade comparison."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
APP = "11111111-1111-1111-1111-111111111111"
FILES = "22222222-2222-2222-2222-222222222222"
CONFIG = (f"\nconfig happy 'main'\n\toption enabled '1'\n\toption port '16666'\n"
          f"\toption storage 'mounted'\n\toption mount_uuid '{APP}'\n"
          f"\toption user_files_uuid '{FILES}'\n\toption management_transport 'https'\n\n").encode()
APPROVALS = ["--approved-app-uuid", APP, "--approved-files-uuid", FILES, "--approved-port", "16666"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf(tag):
    return (struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 183, 1, 4096,
                        64, 0, 0, 64, 56, 1, 0, 0, 0)
            + struct.pack("<IIQQQQQQ", 1, 5, 0, 4096, 4096, 121, 121, 4096) + tag)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "private Linux user")
class RetainedConfig(unittest.TestCase):
    def cli(self, *args, reject=False):
        result = subprocess.run([sys.executable, "-IBS", ROOT / "stage-openwrt.py", *args],
                                capture_output=True, timeout=10, cwd=self.root)
        if reject:
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout) if result.stdout else None

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "batch"
        self.old, self.new, self.config, archive = (self.root / name for name in ("a", "b", "uci", "upgrade"))
        for path, data in ((self.old, elf(b"a")), (self.new, elf(b"b")), (self.config, CONFIG)):
            path.write_bytes(data)
            path.chmod(0o600)
        old, new = sha(self.old.read_bytes()), sha(self.new.read_bytes())
        self.cli("--binary", self.new, "--sha256", new, "--target", "linux-arm64",
                 "--upgrade-from", old, "--output", archive)
        common = ["--archive", archive, "--archive-sha256", sha(archive.read_bytes()),
                  "--target", "linux-arm64", "--installed-init", ROOT / "files/happy.init",
                  "--installed-split-reader", ROOT / "files/openwrt-split-uci.uc", "--replacement-sha256", new]
        self.prepare = ["--prepare-upgrade", *common, "--installed-binary", self.old, "--output", self.out,
                        "--retain-previous-sha256", old]
        self.retain = ["--retain-uci", self.config, "--previous-uci-sha256", sha(CONFIG), *APPROVALS]
        self.check = ["--check-upgrade-state", *common, "--prepared", self.out, "--previous-sha256", old,
                      "--installed-uci", self.config, "--previous-uci-sha256", sha(CONFIG)]

    def test_interruption(self):
        result = self.cli(*self.prepare, *self.retain)
        disabled = self.out / "disabled/disabled-happy"
        expected = CONFIG.replace(b"enabled '1'", b"enabled '0'")
        self.assertEqual(disabled.read_bytes(), expected)
        self.assertEqual(disabled.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result["disabledUciSha256"], sha(expected))
        self.assertEqual(result["previousUciSha256"], sha(CONFIG))
        self.assertEqual(self.config.read_bytes(), CONFIG)
        self.assertEqual(sorted(str(f.relative_to(self.out)) for f in self.out.rglob("*") if f.is_file()),
                         ["disabled/disabled-happy", "payload/happy", "previous/happy"])
        for observed, generation in ((self.old, "previous"), (self.new, "replacement")):
            current = self.cli(*self.check, "--installed-binary", observed, *APPROVALS)
            self.assertEqual(current["observedProgram"], generation)
            self.assertEqual(current["disabledUciSha256"], sha(expected))
        check = [*self.check, "--installed-binary", self.new]
        self.cli(*check, reject=True)
        self.cli(*check, *APPROVALS[:-1], "16667", reject=True)
        self.config.write_bytes(expected)
        self.cli(*check, *APPROVALS, reject=True)
        self.config.write_bytes(CONFIG)
        disabled.write_bytes(CONFIG)
        self.cli(*check, *APPROVALS, reject=True)
        disabled.unlink()
        disabled.symlink_to(self.config)
        self.cli(*check, *APPROVALS, reject=True)

    def test_requires_all_approvals(self):
        full = self.prepare + self.retain
        for i in range(len(self.prepare) - 2, len(full), 2):
            self.cli(*full[:i], *full[i+2:], reject=True)
        for value in (sha(b"bad"), FILES, APP, "16667"):
            index = {FILES: -5, APP: -3, "16667": -1}.get(value, -7)
            wrong = full.copy()
            wrong[index] = value
            self.cli(*wrong, reject=True)
        self.cli(*full, "--approved-port", "16666", reject=True)
        self.config.chmod(0o644)
        self.cli(*full, reject=True)
        self.config.chmod(0o600)
        os.link(self.config, self.root / "alias")
        self.cli(*full, reject=True)
        self.assertFalse(self.out.exists())

    def test_no_other_layout(self):
        for data in (CONFIG.replace(b"https", b"http"), CONFIG.replace(b"mounted", b"overlay"),
                     CONFIG.replace(b"enabled '1'", b"enabled '2'"), CONFIG + b"#extra\n"):
            self.config.write_bytes(data)
            self.cli(*self.prepare, *self.retain[:3], sha(data), *APPROVALS, reject=True)
        self.assertFalse(self.out.exists())

    def test_input_replaced_during_staging_and_after_publish(self):
        self.check_swap(self.prepare + self.retain, self.config, self.out)

    def test_retained_file_replaced_during_export_and_after_publish(self):
        self.cli(*self.prepare, *self.retain)
        dest = self.root / "review"
        args = [*self.check, "--installed-binary", self.new, *APPROVALS, "--export-previous", dest]
        self.check_swap(args, self.out / "previous/happy", dest)

    def check_swap(self, args, snap, output):
        # Replace only this fixture's snapshot with another inode of identical bytes.
        exercise = """
import os, runpy, sys
from pathlib import Path
snap, output, late = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
sys.argv = sys.argv[4:]
sync = os.fsync
def swap(fd):
    sync(fd)
    if output.exists() == bool(late) and not getattr(swap, 'done', False):
        swap.done = True
        temp = snap.with_suffix('.tmp')
        temp.write_bytes(snap.read_bytes())
        temp.chmod(0o600)
        temp.replace(snap)
os.fsync = swap
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        for late in (0, 1):
            original = snap.stat()
            result = subprocess.run([sys.executable, "-IBS", "-c", exercise, snap, output,
                                     str(late), ROOT / "stage-openwrt.py", *args],
                                    capture_output=True, timeout=10, cwd=self.root)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            self.assertFalse(os.path.samestat(original, snap.stat()))
            self.assertEqual(output.exists(), bool(late))

    def test_publish_copies_does_not_allow_disabling_final_readback(self):
        import runpy
        stage = runpy.run_path(str(ROOT / "stage-openwrt.py"))
        before = set(self.root.iterdir())
        with stage["private_output"](self.out) as destination:
            for invalid in (False, None, 0, 1):
                with self.assertRaisesRegex(ValueError, "must be checked"):
                    stage["publish_copies"](self.out, destination, {"payload": ("happy", b"fixture")},
                                            [], recheck=invalid)
                self.assertEqual(set(self.root.iterdir()), before)
            stage["publish_copies"](self.out, destination, {"payload": ("happy", b"fixture")},
                                    [], recheck=True)
        self.assertEqual((self.out / "payload/happy").read_bytes(), b"fixture")

    def test_no_success_after_final_sync_changes_program_or_private_parent(self):
        exercise = """
import os, runpy, sys
from pathlib import Path
output, fault = Path(sys.argv[1]), sys.argv[2]
sys.argv = sys.argv[3:]
sync = os.fsync
def change(fd):
    sync(fd)
    if not output.exists() or not os.path.samestat(os.fstat(fd), output.parent.stat()):
        return
    if fault == "parent":
        output.parent.chmod(0o750)
    else:
        path = Path(fault)
        copy = path.with_suffix(".new")
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o600)
        copy.replace(path)
    sys.stderr.write("fixture switched")
os.fsync = change
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        self.cli(*self.prepare, *self.retain)
        for mode in ("single", "pair", "uci", "export"):
            for fault in ("input", "output", "parent"):
                with self.subTest(mode=mode, fault=fault):
                    parent = self.root / (mode + "-" + fault)
                    parent.mkdir(mode=0o700)
                    out = parent / "handoff"
                    if mode == "export":
                        args = [*self.check, "--installed-binary", self.new, *APPROVALS, "--export-previous", out]
                        original, target = self.new, out/"previous/happy"
                    else:
                        args = self.prepare[:self.prepare.index("--output")] + ["--output", out]
                        if mode != "single":
                            args.extend(self.prepare[-2:])
                        if mode == "uci":
                            args.extend(self.retain)
                        original = self.old
                        target = out/("payload/happy" if mode == "single" else "previous/happy")
                    change = {"input": original, "output": target, "parent": "parent"}[fault]
                    result = subprocess.run([sys.executable, "-IBS", "-c", exercise, out, change,
                                             ROOT/"stage-openwrt.py", *args],
                                            capture_output=True, timeout=10, cwd=self.root)
                    self.assertIn(b"fixture switched", result.stderr)
                    self.assertTrue(target.is_file())
                    self.assertEqual((result.returncode, result.stdout), (1, b""), result.stderr)
                    self.assertIn(b"OpenWrt upgrade verification rejected", result.stderr)

    def test_export_previous(self):
        self.cli(*self.prepare, *self.retain)
        dest = self.root / "review"
        args = [*self.check, "--installed-binary", self.new, *APPROVALS, "--export-previous", dest]
        receipt = self.cli(*args)
        self.assertEqual(receipt["observedProgram"], "replacement")
        self.assertEqual(receipt["exportedPreviousSha256"], sha(self.old.read_bytes()))
        self.assertEqual({str(f.relative_to(dest)) for f in dest.rglob("*") if f.is_file()},
                         {"previous/happy", "disabled/disabled-happy"})
        for name in ("previous/happy", "disabled/disabled-happy"):
            path = dest / name
            self.assertEqual(path.read_bytes(), (self.out / name).read_bytes())
            self.assertFalse(path.samefile(self.out / name))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.cli(*args, reject=True)
        self.assertEqual(self.config.read_bytes(), CONFIG)

    def test_export_requires_replacement_and_disabled_batch(self):
        self.cli(*self.prepare, *self.retain)
        dest = self.root / "review"
        export = ["--export-previous", dest]
        for binary in (self.old, self.new):
            check = [*self.check, "--installed-binary", binary, *APPROVALS]
            self.cli(*check, "--export-previous", self.out / "other", reject=True)
            self.assertFalse((self.out / "other").exists())
            if binary == self.old:
                self.cli(*check, *export, reject=True)
        self.cli(*check, *export, *export, reject=True)
        (self.out / "disabled/disabled-happy").write_bytes(CONFIG)
        self.cli(*check, *export, reject=True)
        self.assertFalse(dest.exists())

    def test_export_rejects_pair_only(self):
        self.cli(*self.prepare)
        dest = self.root / "review"
        self.cli(*self.check, "--installed-binary", self.new, "--export-previous", dest, reject=True)
        self.assertFalse(dest.exists())

    def test_old_mode(self):
        self.cli(*self.prepare)
        self.assertEqual(set(p.name for p in self.out.iterdir()), {"payload", "previous"})
        self.cli(*self.check, "--installed-binary", self.old)
        self.cli(*self.check, "--installed-binary", self.old, *APPROVALS, reject=True)
        self.cli(*self.prepare, *self.retain, reject=True)


if __name__ == "__main__":
    unittest.main()
