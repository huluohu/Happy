"""Read-only post-removal checks on local package paths with a stand-in procd."""
import hashlib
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

    def test_apk_removal_requires_absent_original_pid_and_coherent_local_queries(self):
        self.check_apk(False)

    def test_firmware_reboot_requires_missing_package_and_both_saved_files(self):
        self.check_apk(True)

    def check_apk(self, firmware):
        cases = ("clear", "alias", "disabled", "registered", "empty", "both", "late-both",
                 "late-version", "truncated", "partial", "warning", "list-error", "info-error",
                 "info-present", "info-output", "extra", "late-link", "missing-arg")
        if firmware:
            cases += ("no-fstab", "no-happy", "wrong-happy", "wrong-fstab", "late-happy", "late-fstab",
                      "same-pin", "conflict", "mutable", "init", "binary", "helper", "reused")
        else:
            cases += ("prior", "reused", "hidden", "missing-proc", "wrong-pid", "late-pid")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                etc, usr, proc = root/"etc", root/"usr", root/"proc"
                for folder in (etc, etc/"rc.d", etc/"init.d", usr, usr/"sbin", proc, proc/"self", proc/"1"):
                    folder.mkdir()
                    folder.chmod(0o755)
                retained = [etc/"config/happy", root/"mnt/happy-data/state/state.json",
                            root/"mnt/happy-user-files/private-files-v1/index.json"]
                for path in retained:
                    path.parent.mkdir(parents=True)
                    path.write_bytes(b"untouched")
                if firmware:
                    happy = retained[0]
                    fstab = etc/"config/fstab"
                    happy.parent.chmod(0o755)
                    fstab.write_bytes(b"private fstab copy")
                    happy.chmod(0o600)
                    fstab.chmod(0o644)
                    config_pin = hashlib.sha256(happy.read_bytes()).hexdigest()
                    fstab_pin = hashlib.sha256(fstab.read_bytes()).hexdigest()
                    if case == "no-fstab":
                        fstab.unlink()
                    if case == "no-happy":
                        happy.unlink()
                    if case == "mutable":
                        happy.chmod(0o666)
                    if case == "conflict":
                        (etc/"config/happy.apk-new").touch()
                    if case in ("init", "binary", "helper"):
                        item = {"init": etc/"init.d/happy", "binary": usr/"sbin/happy",
                                "helper": usr/"libexec/happy/openwrt-split-uci.uc"}[case]
                        item.parent.mkdir(parents=True, exist_ok=True)
                        item.touch()
                    retained = retained[1:]
                    if case not in ("no-happy", "late-happy"):
                        retained.append(happy)
                    if case not in ("no-fstab", "late-fstab"):
                        retained.append(fstab)
                before = shape(retained)
                if case in ("prior", "reused"):
                    (proc/"173").mkdir()
                if case == "alias":
                    (etc/"rc.d/S95happy").symlink_to("../init.d/happy")
                (proc/"self/mountinfo").write_text(
                    "25 1 0:11 / /proc rw - proc proc rw" + (",hidepid=2" if case == "hidden" else "") + "\n")
                if case != "missing-proc":
                    (proc/"1/stat").touch()
                trace, queries = root/"trace", root/"queries"
                apk = root/"apk"
                apk.write_text("""#!/bin/sh
[ "$1 $2 $3" = "--no-network --no-cache --no-logfile" ] || exit 99
shift 3
echo "$*" >> "$TRACE"
case "$*" in
  'list --installed --manifest base-files happy procd')
    if [ "$TEST" != empty ]; then echo 'base-files 1718~981c978eff'; fi
    case "$TEST" in
      empty) exit 0 ;;
      both) echo 'happy 0.0.0-r637' ;;
      late-both) [ ! -f "$QUERIES" ] || echo 'happy 0.0.0-r637' ;;
      late-version) if [ -f "$QUERIES" ]; then echo 'procd 2-r1'; exit 0; fi ;;
      truncated) printf 'procd 2026.03.13~58eb263d-r1'; exit 0 ;;
      partial) echo 'procd 1-r'; exit 0 ;;
      warning) echo warning >&2 ;;
      list-error) echo 'procd 1-r1'; exit 1 ;;
      extra) echo 'procd 1-r1' ;;
    esac
    echo 'procd 2026.03.13~58eb263d-r1' ;;
  'info --installed happy')
    case "$TEST" in
      info-error) exit 2 ;;
      info-present) exit 0 ;;
      info-output) echo error >&2 ;;
    esac
    exit 1 ;;
  *) exit 99 ;;
esac
""")
                manager = root/"ubus"
                manager.write_text("""#!/bin/sh
[ "$#" = 4 ] && [ "$1 $2 $3" = "call service list" ] && [ "$4" = '{"name":"happy"}' ] || exit 99
echo query >> "$QUERIES"
if [ "$(wc -l < "$QUERIES")" = 2 ]; then
    case "$TEST" in
        late-happy) echo changed > "$FIXTURE/etc/config/happy" ;;
        late-fstab) echo changed > "$FIXTURE/etc/config/fstab" ;;
        late-pid) mkdir "$FIXTURE/proc/173" ;;
        late-link) ln -s ../init.d/happy "$FIXTURE/etc/rc.d/K10happy" ;;
        registered) echo '{"happy":{}}'; exit 0 ;;
    esac
fi
echo '{}'
""")
                for tool in apk, manager:
                    tool.chmod(0o700)
                source = SCRIPT.read_text().replace("=/etc/", "="+str(etc)+"/").replace(
                    "protected_dir /etc", "protected_dir "+str(etc)).replace("=/usr\n", "="+str(usr)+"\n").replace(
                    "0:0:", f"{os.geteuid()}:{os.getegid()}:").replace("PATH=/usr/sbin", f"PATH={root}:/usr/sbin")
                source = source.replace("proc=/proc\n", "proc="+str(proc)+"\n").replace(
                    '$(stat -f -c %T "$proc")', "proc").replace("$(id -u)", "1" if case == "disabled" else "0")
                source = source.replace("sleep 1", ":")
                args = ["--after-removal-apk"]
                if case != "missing-arg":
                    args.append("0173" if case == "wrong-pid" else "173")
                if firmware:
                    args = ["--after-sysupgrade-apk", "a"*64 if case == "wrong-happy" else config_pin]
                    if case != "missing-arg":
                        args.append({"wrong-fstab": "b"*64, "same-pin": config_pin}.get(case, fstab_pin))
                result = subprocess.run(["/bin/sh", "-s", "--", *args], input=source, text=True, timeout=5,
                    capture_output=True, env={**os.environ, "TRACE": str(trace), "QUERIES": str(queries),
                                              "TEST": case, "FIXTURE": str(root)})
                self.assertEqual(shape(retained), before)
                self.assertNotIn("private fstab copy", result.stdout + result.stderr)
                if case == "clear" or (firmware and case == "reused"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("saved Happy and fstab" if firmware else "prior PID", result.stdout)
                    self.assertIn("not verified", result.stdout)
                    self.assertEqual(trace.read_text().splitlines(),
                        ["list --installed --manifest base-files happy procd", "info --installed happy"]*2)
                    self.assertEqual(queries.read_text().splitlines(), ["query", "query"])
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
