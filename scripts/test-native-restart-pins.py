"""Exercise both ABI2 CLI parsers without invoking Git, Go, npm or an installer."""
from pathlib import Path
import subprocess
import sys
import unittest


class RestartPins(unittest.TestCase):
    def check(self, operation, args, repeated):
        script = Path(__file__).resolve().with_name(operation+"-native-restart-v2.py")
        # Keep the source check and any toolchain unreachable even on regression.
        proc = subprocess.run([sys.executable, "-IB", str(script), "v1", "amd64", *args],
                              env={"PATH": "/nonexistent"}, capture_output=True, timeout=10)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.returncode, 2 if repeated else 1, proc.stderr)
        if repeated:
            self.assertIn(b"repeated --"+repeated.encode(), proc.stderr)
        else:
            self.assertIn(b"refused:", proc.stderr)

    def test_single_pin_reaches_input_checks(self):
        self.check("prepare", ["--source", "a"*40], None)
        for flags in ([], ["--https"]):
            self.check("verify", [*flags, "--sha256="+"a"*64], None)

    def test_duplicate_source_never_selects_another_revision(self):
        for second in ("a", "b"):
            with self.subTest(second=second):
                self.check("prepare", ["--source", "a"*40, "--source="+second*40], "source")

    def test_duplicate_pin_never_selects_another_archive(self):
        for flags in ([], ["--https"]):
            for second in ("a", "b"):
                with self.subTest(flags=flags, second=second):
                    self.check("verify", ["--sha256="+"a"*64, *flags, "--sha256", second*64], "sha256")


if __name__ == "__main__":
    unittest.main()
