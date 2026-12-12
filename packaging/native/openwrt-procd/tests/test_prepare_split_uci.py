"""Exercise the offline first-install UCI input; never execute it."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "prepare-split-uci.py"
DEFAULT = (ROOT / "files/happy.config").read_bytes()
APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"


def invoke(app=APP, files=FILES, port="17007", original=DEFAULT, extra=()):
    return subprocess.run(
        [sys.executable, "-IB", str(PROGRAM), "--approved-app-uuid", app,
         "--approved-files-uuid", files, "--approved-port", port, *extra],
        input=original, capture_output=True, timeout=5,
    )


class PrepareSplit(unittest.TestCase):
    def reject(self, **kwargs):
        result = invoke(**kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_exact_output_and_reader(self):
        result = invoke(app=APP.upper())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout, (
            "set happy.main.enabled=0\n"
            "set happy.main.management_transport=https\n"
            "set happy.main.port=17007\n"
            f"set happy.main.mount_uuid={APP}\n"
            f"set happy.main.user_files_uuid={FILES}\n"
            "set happy.main.storage=mounted\n"
        ).encode())
        # Exercise the existing UCI reader logic, not a router or stock CLI.
        checked = subprocess.run(
            ["node", str(ROOT / "tests/test_split_reader_mock.cjs"), "--prepared"],
            input=result.stdout, capture_output=True, timeout=10,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn(b"Prepared split plan checked", checked.stdout)

    def test_default_file_only(self):
        for original in (
            b"", DEFAULT[:-1], DEFAULT + b"\n", DEFAULT.replace(b"16666", b"16000"),
            DEFAULT.replace(b"'0'", b"'1'"), DEFAULT.replace(b"overlay", b"mounted"),
            DEFAULT + b"\toption user_files_uuid 'existing'\n", DEFAULT + b"x" * 8192,
        ):
            self.reject(original=original)

    def test_uuid_binding(self):
        for value in ("", "00000000-0000-0000-0000-000000000000",
                      FILES.upper(), APP.replace("-", ""), APP + "\n", APP + ";", "'"+APP+"'"):
            self.reject(app=value)
        self.reject(files=APP.upper())
        self.reject(files=FILES + "\ncommit happy")

    def test_port_contract_and_single_approval(self):
        for port in ("1024", "65535"):
            self.assertEqual(invoke(port=port).returncode, 0)
        for port in ("", "0", "1023", "65536", "016666", "１６６６６", "+17007", "17007\n"):
            self.reject(port=port)
        self.reject(extra=("--approved-app-uuid", FILES))
        self.reject(extra=("--approved-port", "1024"))
        self.reject(extra=("--enable",))


if __name__ == "__main__":
    unittest.main()
