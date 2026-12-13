"""Read-only post-removal checks on local package paths with a stand-in procd."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_boot_registration as boot

SCRIPT = boot.SCRIPT
shape = boot.BootRegistration.shape


class RemovedEntries(unittest.TestCase):
    def test_removed_entries_and_registrations(self):
        for case in ("gone", "empty-helper-parent", "init", "binary", "helper", "dangling",
                     "unsafe", "linked-parent", "extra-alias", "renamed", "query-failed", "registered",
                     "reappeared", "relinked", "wrong-arity", "mixed-mode"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                etc, usr = root / "etc", root / "usr"
                init = etc / "init.d/happy"
                binary = usr / "sbin/happy"
                helper = usr / "libexec/happy/openwrt-split-uci.uc"
                aliases = etc / "rc.d"
                for directory in (etc, init.parent, aliases, usr, binary.parent, helper.parent.parent):
                    directory.mkdir(mode=0o755)
                    directory.chmod(0o755)
                if case in ("empty-helper-parent", "helper"):
                    helper.parent.mkdir(mode=0o755)
                    helper.parent.chmod(0o755)
                if case in ("init", "binary", "helper"):
                    {"init": init, "binary": binary, "helper": helper}[case].write_bytes(b"leftover")
                if case == "dangling":
                    binary.symlink_to("gone")
                if case == "unsafe":
                    binary.parent.chmod(0o777)
                if case == "linked-parent":
                    helper.parent.symlink_to("private")
                if case == "extra-alias":
                    (aliases / "S94happy").symlink_to("../init.d/happy")
                if case == "renamed":
                    (aliases / "K100backup").symlink_to("../init.d/happy")
                (aliases / "K10other").symlink_to("../init.d/other")
                retained = [etc / "config/happy", root / "application/data", root / "user-files/file"]
                for path in retained:
                    path.parent.mkdir()
                    path.write_bytes(b"preserved")
                before = shape(retained)
                trace = root / "calls"
                ubus = root / "ubus"
                ubus.write_text("""#!/bin/sh
[ "$#" = 4 ] && [ "$1 $2 $3" = "call service list" ] && [ "$4" = '{"name":"happy"}' ] || exit 88
echo query >> "$TRACE"
case "$TEST:$(wc -l < "$TRACE")" in
    query-failed:*) echo '{}'; exit 1 ;;
    registered:2) echo '{"happy":{}}'; exit 0 ;;
    reappeared:2) echo changed > "$BINARY" ;;
    relinked:2) ln -s ../init.d/happy "$ALIAS" ;;
esac
echo '{}'
""")
                ubus.chmod(0o755)
                # Relocate only standard installation paths and owner checks.
                source = SCRIPT.read_text().replace("=/etc/", "=" + str(etc) + "/").replace(
                    "protected_dir /etc", "protected_dir " + str(etc)).replace(
                    "=/usr\n", "=" + str(usr) + "\n").replace(
                    "0:0:", f"{os.geteuid()}:{os.getegid()}:").replace(
                    "PATH=/usr/sbin", f"PATH={root}:/usr/sbin")
                args = ["--after-removal"] + (["0" * 64] if case == "wrong-arity" else [])
                if case == "mixed-mode":
                    # A removed host is not a successful activation check.
                    args = ["--activated-split", "--after-removal", "a" * 64, "16666",
                            "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956", "31cc1034-7667-4a23-81e6-cd8fbbd36510"]
                result = subprocess.run(["/bin/sh", "-s", "--", *args], input=source, text=True,
                                        timeout=5, capture_output=True,
                                        env={**os.environ, "TEST": case, "TRACE": str(trace),
                                             "BINARY": str(binary), "ALIAS": str(aliases / "K10happy")})
                self.assertEqual(shape(retained), before)
                if case == "mixed-mode":
                    self.assertFalse(trace.exists())
                    self.assertIn("invalid approved init SHA-256", result.stderr)
                if case in ("gone", "empty-helper-parent"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("package database and process exit not verified", result.stdout)
                    self.assertEqual(trace.read_text().splitlines(), ["query", "query"])
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
