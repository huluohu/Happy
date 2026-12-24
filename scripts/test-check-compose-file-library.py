"""The first-run witness refuses ambiguous invocations before it touches Docker."""
from pathlib import Path
import subprocess
import sys
import unittest

WITNESS = Path(__file__).resolve().with_name("check-compose-file-library.py")


class WitnessCLI(unittest.TestCase):
    def call(self, *arguments, optimize=False):
        return subprocess.run([sys.executable, "-O" if optimize else "-I", "-B", str(WITNESS), *arguments],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=20)

    def test_needs_an_image_and_exactly_one_place_for_the_directory(self):
        for arguments in ([], ["--image", "happy:fixture"],
                         ["--image", "happy:fixture", "--storage-dir", "/srv/files", "--engine-storage"],
                         ["--storage-dir", "/srv/files"], ["--engine-storage"]):
            with self.subTest(arguments=arguments):
                result = self.call(*arguments)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"docker", result.stderr)

    def test_refuses_to_run_without_its_assertions(self):
        result = self.call("--image", "happy:fixture", "--engine-storage", optimize=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"run without -O", result.stderr)


if __name__ == "__main__":
    unittest.main()
