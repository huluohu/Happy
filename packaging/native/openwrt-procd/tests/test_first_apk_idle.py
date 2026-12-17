"""Exercise the emitted OpenWrt APK first-install checker with isolated commands."""
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-first-install.sh"

ENTRY = 'if [ "${1:-}" = --verify-split-recovery ]; then'
STUBS = r"""
timeout() {
    [ "$*" = '-k 1 3 ubus call service list {"name":"happy"}' ] || return 88
    printf '%s\n' "$OBSERVATION"
    return "$QUERY_STATUS"
}
check_restore_apk_merges() { [ "$MERGE" = clear ]; }
"""


class APKFirstInstallIdle(unittest.TestCase):
    def test_only_clear_package_and_empty_procd_registration_pass(self):
        helper = SCRIPT.read_text().split(ENTRY, 1)[0]
        for observation, rc, merge, ok in [
            ("{\n  }", "0", "clear", True),
            ('{"happy":{"instances":{}}}', "0", "clear", False),
            ('{"happy":{"instances":{"instance1":{"running":true}}}}', "0", "clear", False),
            ("{}", "124", "clear", False),
            ("", "0", "clear", False),
            ("null", "0", "clear", False),
            ("{}", "0", "retained", False),
        ]:
            with self.subTest(observation=observation, rc=rc, merge=merge):
                r = subprocess.run(
                    ["/bin/sh"], input=helper + STUBS + "\ncheck_first_apk_idle\n",
                    text=True, capture_output=True, timeout=5,
                    env={"OBSERVATION": observation, "QUERY_STATUS": rc, "MERGE": merge},
                )
                self.assertEqual(r.returncode == 0, ok, r.stderr)
                self.assertEqual(r.stdout, "")

    def test_retained_apk_merge_is_not_removed_from_either_package_path(self):
        helper = SCRIPT.read_text().split(ENTRY, 1)[0].replace("/etc/config", "$FIXTURE/config")
        helper = helper.replace("/etc/init.d", "$FIXTURE/init.d")
        helper = helper.replace("(stock_dir /etc)", '(stock_dir "$FIXTURE")')
        # Root ownership of the target directories is established independently;
        # the fixture uses the real absence and alias checks on a private tree.
        stubs = STUBS.split("check_restore_apk_merges()", 1)[0]
        stubs += '\nstock_dir() { [ -d "$1" ] && [ ! -L "$1" ]; }'
        with tempfile.TemporaryDirectory() as folder:
            for name in ("config", "init.d"):
                (Path(folder) / name).mkdir()
            for name in ("none", "config", "init.d"):
                conflict = Path(folder) / name / "happy.apk-new"
                if name != "none":
                    conflict.symlink_to("missing")
                r = subprocess.run(
                    ["/bin/sh"], input=helper + stubs + "\ncheck_first_apk_idle\n",
                    text=True, capture_output=True, timeout=5,
                    env={"FIXTURE": folder, "OBSERVATION": "{}", "QUERY_STATUS": "0"},
                )
                self.assertEqual(r.returncode == 0, name == "none", r.stderr)
                if name != "none":
                    self.assertTrue(conflict.is_symlink())
                    self.assertIn("unresolved Happy APK merge", r.stderr)
                    conflict.unlink()
