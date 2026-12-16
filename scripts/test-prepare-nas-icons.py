"""Offline Inkscape to real DSM/fnOS stage inputs; synthetic native program only."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ENTRY = Path(__file__).with_name("prepare-nas-icons.py").resolve()
NATIVE = ENTRY.parents[1] / "packaging/native"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PackageIcons(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.icons = self.directory / "icons"

    def test_same_directory_for_both_stages(self):
        receipt = json.loads(subprocess.check_output([sys.executable, "-IB", str(ENTRY), str(self.icons)]))
        pins = receipt["sha256"]
        self.assertEqual(set(pins), {"ICON.PNG", "ICON_256.PNG", "PACKAGE_ICON.PNG", "PACKAGE_ICON_256.PNG"})
        self.assertEqual(pins, {f.name: digest(f) for f in self.icons.iterdir()})
        self.assertEqual(pins["ICON_256.PNG"], pins["PACKAGE_ICON_256.PNG"])
        self.assertEqual(len(set(pins.values())), 3)
        fixture = runpy.run_path(str(NATIVE / "fnos/tests/test_stage_project.py"))["Project"]()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.args[4:7] = [self.icons, pins["ICON.PNG"], pins["ICON_256.PNG"]]
        fixture.stage(*fixture.args)
        elf = self.directory / "happy"
        elf.write_bytes(fixture.elf)
        elf.chmod(0o755)
        dsm = self.directory / "dsm"
        runpy.run_path(str(NATIVE / "synology/prepare-stage.py"))["prepare"](argparse.Namespace(
            binary=elf, binary_sha256=digest(elf), output=dsm, icons=self.icons,
            version="1.2.3-1", minimum_dsm="7.2-72806", dsm_arch="geminilake",
            revision="1"*40, tree="2"*40))
        for name, expected in pins.items():
            stage = dsm / "stage" if name.startswith("PACKAGE") else fixture.out / "Happy"
            self.assertEqual(digest(stage / name), expected)

    def test_renderer_reads_exact_reviewed_svg_from_private_file(self):
        # Inkscape 1.2's UTF-8 stdin path can truncate multibyte SVGs
        # without returning nonzero. Keep the same artwork, avoid --pipe.
        tool = runpy.run_path(str(ENTRY))
        source = tool["LOGO"].read_bytes()
        self.assertGreater(len(source), len(source.decode("utf-8")))
        real = subprocess.run
        dimensions = []

        def read_file(argv, **kwargs):
            self.assertNotIn("--pipe", argv)
            self.assertNotIn("input", kwargs)
            staged = Path(argv[1])
            self.assertEqual(staged.parent, Path(kwargs["cwd"]))
            self.assertTrue(staged.is_file() and not staged.is_symlink())
            self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
            self.assertEqual(staged.read_bytes(), source)
            dimensions.append(next(arg for arg in argv if arg.startswith("--export-width=")))
            return real(argv, **kwargs)

        with patch.object(subprocess, "run", side_effect=read_file):
            tool["prepare"](self.icons)
        self.assertEqual(dimensions, ["--export-width=64", "--export-width=80", "--export-width=256"])

    def test_no_replacement_or_following_links(self):
        prepare = runpy.run_path(str(ENTRY))["prepare"]
        self.icons.mkdir()
        with self.assertRaises(FileExistsError):
            prepare(self.icons)
        self.assertEqual(list(self.icons.iterdir()), [])
        alias = self.directory / "alias"
        alias.symlink_to(self.icons)
        with self.assertRaises(FileExistsError):
            prepare(alias)
        self.assertTrue(alias.is_symlink())

    def test_changed_source_not_rendered(self):
        prepare = runpy.run_path(str(ENTRY))["prepare"]
        changed = self.directory / "other.svg"
        changed.write_bytes(b"<svg/>")
        with patch.dict(prepare.__globals__, LOGO=changed), patch.object(subprocess, "run") as render:
            with self.assertRaises(ValueError):
                prepare(self.icons)
            render.assert_not_called()
        self.assertFalse(self.icons.exists())

    def test_new_directory_created_during_render_wins(self):
        prepare = runpy.run_path(str(ENTRY))["prepare"]
        original = subprocess.run

        def race(*args, **kwargs):
            self.icons.mkdir(exist_ok=True)
            return original(*args, **kwargs)

        with patch.object(subprocess, "run", side_effect=race):
            with self.assertRaises(FileExistsError):
                prepare(self.icons)
        self.assertEqual(list(self.icons.iterdir()), [])

    def test_bad_render_does_not_publish(self):
        prepare = runpy.run_path(str(ENTRY))["prepare"]
        with patch.object(subprocess, "run") as render:
            render.return_value.stdout = b"not a PNG"
            with self.assertRaises((ValueError, OSError)):
                prepare(self.icons)
        self.assertFalse(self.icons.exists())


if __name__ == "__main__":
    unittest.main()
