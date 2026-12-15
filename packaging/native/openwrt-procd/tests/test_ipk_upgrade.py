"""Offline input and transcript checks; no credentials, signer or real opkg installation."""
from pathlib import Path
import runpy
import tempfile
import unittest

m = runpy.run_path(str(Path(__file__).resolve().parents[1]/"check-ipk-upgrade.py"))
OLD = "1.0.0-r0"
NEW = "1.1.0-r0"
URL = "file:///tmp/controlled/happy_1.1.0-r0_x86_64.ipk"


def record(name, arch="x86_64"):
    return (f"Package: {name}\nVersion: {OLD}\nStatus: install user installed\nArchitecture: {arch}\n")


class OfflineIPKPlan(unittest.TestCase):
    def test_accepted_projection_is_closed(self):
        for arch in ("x86_64", "aarch64_generic"):
            status = record("other", arch)+"Description: ignored\n\n"
            status += record("happy", arch)+"Conffiles:\n /etc/config/happy "+"a"*64+"\n\n"
            status += "".join(record(n, "all")+"\n" for n in m["stage"].RUNTIME_DEPENDS)
            parsed = m["projection"](status.encode(), arch, OLD)
            self.assertNotIn(b"ignored", parsed)
            self.assertIn(b" /etc/config/happy ", parsed)
            self.assertIn(f"Architecture: {arch}\n".encode(), parsed)
            for changed in (status+status, status.replace("happy\n", "happy\nVersion: x\n", 1),
                            status.replace("config/happy", "config/other"), status.replace("user installed", "hold installed"),
                            status.replace(OLD, NEW), status.replace(arch, "unrelated"),
                            status.replace("procd\n", "missing\n"), status.replace("Conffiles:", "Missing:"),
                            status.replace("a"*64, "invalid"), status.replace("user installed", "ok unpacked"),
                            status.replace("Conffiles:", "Conffiles:\n /etc/other "+"b"*64)):
                with self.assertRaises(ValueError):
                    m["projection"](changed.encode(), arch, OLD)

    def test_projected_state_changes_withdraw_the_result(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/"happy.list").touch()
            config = root/"happy"
            config.write_bytes(b"old")
            before = m["snapshot"](root)
            self.assertEqual(before, m["snapshot"](root))
            config.write_bytes(b"new")
            self.assertNotEqual(before, m["snapshot"](root))
            config.unlink()
            self.assertNotEqual(before, m["snapshot"](root))

    def test_single_upgrade_only(self):
        lines = f"Upgrading happy on root from {OLD} to {NEW}...\nDownloading {URL}\n".encode()
        for output, errors, code in ((lines,b"",0), (b"",b"missing dependency",0), (lines,b"unexpected",0),
                                     (lines+lines,b"",0), (lines,b"",1), (lines.replace(b"happy",b"other"),b"",0),
                                     (lines.replace(b"file://", b"https://"),b"",0)):
            if (output, errors, code) == (lines,b"",0):
                m["check_plan"](output, errors, code, OLD, NEW, URL)
            else:
                with self.assertRaises(ValueError):
                    m["check_plan"](output, errors, code, OLD, NEW, URL)
