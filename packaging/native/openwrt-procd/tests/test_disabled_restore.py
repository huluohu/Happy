"""Offline copy of committed split settings; no router or UCI writes."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-IB", str(ROOT / "prepare-disabled-restore.py")]
APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"
ORIGINAL = (
    "\nconfig happy 'main'\n"
    "\toption enabled '1'\n"
    "\toption port '17007'\n"
    "\toption storage 'mounted'\n"
    f"\toption mount_uuid '{APP}'\n"
    "\toption management_transport 'https'\n"
    f"\toption user_files_uuid '{FILES}'\n\n"
).encode()


def run(data=ORIGINAL, app=APP, files=FILES, port="17007", digest=None, extra=()):
    return subprocess.run(
        [*CLI, "--backup-sha256", digest if digest is not None else hashlib.sha256(data).hexdigest(),
         "--approved-app-uuid", app, "--approved-files-uuid", files,
         "--approved-port", port, *extra], input=data, capture_output=True, timeout=5,
    )


class DisabledRestore(unittest.TestCase):
    def reject(self, *args, **kwargs):
        result = run(*args, **kwargs)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"error:", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(ORIGINAL, result.stderr)

    def test_exact_copy_and_existing_disabled_guard(self):
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        disabled = ORIGINAL.replace(b"enabled '1'", b"enabled '0'")
        self.assertEqual(result.stdout, disabled)
        self.assertEqual(run(disabled).stdout, disabled)
        self.reject(disabled, digest=hashlib.sha256(ORIGINAL).hexdigest())
        # Translate only the known test data to the existing mock reader's set-lines.
        lines = result.stdout.split(b"\n")[2:-2]
        self.assertEqual(len(lines), 6)
        batch = b"".join(re.sub(rb"^\toption (\w+) '([a-z0-9-]+)'$", rb"set happy.main.\1=\2\n", line)
                         for line in lines)
        guard = subprocess.run(["node", str(ROOT / "tests/test_split_reader_mock.cjs"), "--prepared"],
                               input=batch, capture_output=True, timeout=10)
        self.assertEqual(guard.returncode, 0, guard.stderr)
        self.assertIn(b"Prepared split plan checked", guard.stdout)

    def test_preserve_order_and_uuid_case(self):
        lines = ORIGINAL.replace(APP.encode(), APP.upper().encode()).split(b"\n")
        lines[2], lines[7] = lines[7], lines[2]
        saved = b"\n".join(lines)
        self.assertEqual(run(saved).stdout, saved.replace(b"enabled '1'", b"enabled '0'"))

    def test_external_bindings(self):
        self.reject(digest="0"*64)
        self.reject(digest="")
        self.reject(app=FILES, files=APP)
        self.reject(port="17008")
        self.reject(ORIGINAL.replace(FILES.encode(), APP.encode()), files=APP)
        zero = "00000000-0000-0000-0000-000000000000"
        self.reject(ORIGINAL.replace(APP.encode(), zero.encode()), app=zero)
        for port in ("017007", "1023", "65536", "1\n2"):
            self.reject(ORIGINAL.replace(b"17007", port.encode()), port=port)
        self.reject(extra=("--approved-port", "17007"))
        self.reject(extra=("--enable",))

    def test_refuse_other_layouts_and_unrecognized_text_even_when_hash_matches(self):
        for data in (b"", ORIGINAL[:50], ORIGINAL + ORIGINAL, b"package happy\n"+ORIGINAL,
                     ORIGINAL.replace(b"happy 'main'", b"happy 'other'"),
                     ORIGINAL.replace(b"enabled '1'", b"enabled '2'"),
                     ORIGINAL.replace(b"https", b"http"), ORIGINAL.replace(b"mounted", b"overlay"),
                     ORIGINAL.replace(b"user_files_uuid", b"mount_uuid"),
                     ORIGINAL.replace(b"user_files_uuid", b"other"),
                     ORIGINAL.replace(b"\toption enabled '1'\n", b""),
                     ORIGINAL.replace(b"option port", b"list port"),
                     ORIGINAL.replace(b"17007", b"17007\x00"),
                     ORIGINAL[:-1]+b"\toption other 'unknown'\n\n", ORIGINAL+b"x"*4096):
            self.reject(data)


if __name__ == "__main__":
    unittest.main()
