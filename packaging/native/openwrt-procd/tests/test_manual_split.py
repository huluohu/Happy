"""Read-only manual-window reconciliation: real CLI, shell, inodes, synthetic procd."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_boot_registration import SCRIPT
import test_boot_registration as boot
from test_mounted_procd_registration import CLI, ARGS, scope

APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"


def reply(active=True, pid=173):
    obj = scope(command=ARGS + ["--require-enrolled-media-root=/mnt/happy-user-files"])
    if active:
        item = obj["happy"]["instances"]["instance1"]
        del item["exit_code"]
        item.update(running=True, pid=pid)
    return json.dumps(obj, indent=2) + "\n"


def binding(root, a, b, split=True):
    first, second = root/"first", root/"second"
    first.write_text(a)
    second.write_text(b)
    first.chmod(0o600)
    second.chmod(0o600)
    return subprocess.run([sys.executable, "-IB", str(CLI), "--port", "16666", "--manual-binding",
                           *(["--split"] if split else []), str(first), str(second)],
                          text=True, capture_output=True, timeout=5)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ManualWindow(unittest.TestCase):
    def test_binding_needs_two_identical_exact_split_observations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for b in ("{}", reply(False), reply(pid=174), reply()+" ", reply().replace("happy-user-files", "other")):
                bad = binding(root, reply(), b)
                self.assertEqual((bad.returncode, bad.stdout), (1, ""))
            bad = binding(root, reply(), reply(), split=False)
            self.assertEqual((bad.returncode, bad.stdout), (1, ""))

    def test_only_one_explicit_observation_scope_can_issue_a_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(binding(root, reply(), reply()).returncode, 0)
            for flags in (["--port", "17007", "--port=16666", "--split", "--manual-binding"],
                          ["--port", "16666", "--sp", "--manual-binding"],
                          ["--port", "16666", "--split", "--man"],
                          ["--po=16666", "--split", "--manual-binding"],
                          ["--port", "16666", "--split", "--split", "--manual-binding"],
                          ["--port", "16666", "--split", "--manual-binding", "--manual-binding"]):
                with self.subTest(flags=flags):
                    result = subprocess.run([sys.executable, "-IB", CLI, *flags, root/"first", root/"second"],
                                            capture_output=True, timeout=5)
                    self.assertEqual((result.returncode, result.stdout), (2, b""))

    def test_manual_binding_matches_device_pid_range_but_preserves_exit_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for pid in (0, 1, 2, 4194304, 4194305, 2**32 - 1):
                with self.subTest(pid=pid):
                    sample = reply(pid=pid)
                    got = binding(root, sample, sample)
                    if 2 <= pid <= 4194304:
                        self.assertEqual(got.returncode, 0, got.stderr)
                        self.assertEqual(json.loads(got.stdout)["observation"], f"running:{pid}")
                    else:
                        self.assertEqual((got.returncode, got.stdout), (1, ""))
            stopped = reply(False).replace('"exit_code": 0', '"exit_code": 4294967295')
            got = binding(root, stopped, stopped)
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual(json.loads(got.stdout)["observation"], "stopped:4294967295")

    def test_manual_does_not_enable_register_probe_or_retry(self):
        for case in ("running", "pid-min", "pid-max", "pid-low", "pid-high", "stopped", "wrong-init", "wrong-port", "wrong-elf", "swapped",
                     "enabled-alias", "third-link", "pending", "missing", "different-pid", "generation",
                     "wrong-exe", "gone", "switch", "changed-config", "late-link", "stale-binding",
                     "query-error", "late-exit", "stopped-changed", "stopped-as-live"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                number = {"pid-min": 2, "pid-max": 4194304}.get(case, 173)
                pid = root/"proc"/str(number)
                etc, usr = root/"etc", root/"usr"
                for folder in (etc, etc/"init.d", etc/"config", etc/"rc.d", usr, usr/"sbin",
                               usr/"libexec", usr/"libexec/happy", root/"proc", pid):
                    folder.mkdir()
                    folder.chmod(0o755)
                init, elf = etc/"init.d/happy", usr/"sbin/happy"
                guard = root/"executed"
                for path in (init, elf):
                    path.write_text(f"#!/bin/sh\ntouch '{guard}'\nexit 1\n")
                    path.chmod(0o755)
                helper = usr/"libexec/happy/openwrt-split-uci.uc"
                helper.write_bytes((SCRIPT.parent/"files/openwrt-split-uci.uc").read_bytes())
                helper.chmod(0o644)
                config = etc/"config/happy"
                config.write_text("approved")
                config.chmod(0o600)
                links = etc/"rc.d"
                if case in ("enabled-alias", "third-link"):
                    (links/("S95happy" if case == "enabled-alias" else "K100backup")).symlink_to("../init.d/happy")
                stub = root/"reader"
                stub.write_text(f"""#!/bin/sh
set -eu
[ "$HAPPY_OPENWRT_REQUIRE_ENABLED" = 1 ] && [ "$HAPPY_OPENWRT_ENDPOINT" = 16666:https ] || exit 1
cmp - '{helper}' && [ "$(cat <&3)" = approved ] && [ '{case}' != pending ] || exit 1
echo 'split {APP} {FILES}'
""")
                stub.chmod(0o700)
                (pid/"exe").symlink_to(init if case == "wrong-exe" else elf)
                (pid/"stat").write_text(f"{number} (happy) S " + "0 "*18 + "421 0 0\n")
                sample = reply(not case.startswith("stopped"), pid=number)
                check = binding(root, sample, sample)
                self.assertEqual(check.returncode, 0, check.stderr)
                doc = json.loads(check.stdout)
                self.assertEqual(doc["readiness"], "not-verified")
                token = doc["observation"]
                args = ["--manual-split", digest(init), digest(config), "16666", APP.upper(), FILES,
                        digest(elf), token, doc["bindingSHA256"]]
                if case == "wrong-init":
                    args[1] = "0"*64
                elif case == "wrong-port":
                    args[3] = "16667"
                elif case == "wrong-elf":
                    args[6] = "0"*64
                elif case == "swapped":
                    args[4:6] = FILES, APP
                elif case == "stale-binding":
                    args[8] = "0"*64
                elif case == "stopped-as-live":
                    args[7] = "running:173"
                elif case in ("pid-low", "pid-high"):
                    args[7] = "running:1" if case == "pid-low" else "running:4194305"
                elif case == "missing":
                    args.pop()
                trace, manager = root/"trace", root/"query"
                (root/"different").write_text(reply(pid=174))
                manager.write_text(f"""#!/bin/sh
set -eu
[ "$#" = 4 ] && [ "$1 $2 $3" = "call service list" ] && [ "$4" = '{{"name":"happy"}}' ] || exit 1
echo query >> '{trace}'
if [ "$(wc -l < '{trace}')" = 2 ]; then
 case '{case}' in
    generation) sed -i 's/421/422/' '{pid}/stat' ;;
    gone) rm '{pid}/stat' ;;
    switch) ln -sfn '{init}' '{pid}/exe' ;;
    changed-config) cp -p '{config}' '{config}.tmp'; mv '{config}.tmp' '{config}' ;;
    late-link) ln -s ../init.d/happy '{links}/K10happy' ;;
    query-error) cat '{root}/first'; exit 1 ;;
    late-exit) echo '{{}}'; exit 0 ;;
    different-pid|stopped-changed) cat '{root}/different'; exit 0 ;;
 esac
fi
cat '{root}/first'
""")
                manager.chmod(0o700)
                src = SCRIPT.read_text().replace("/usr/bin/ucode", str(stub)).replace("/etc", str(etc))
                src = src.replace("/usr/libexec", str(usr/"libexec")).replace("usr=/usr", "usr="+str(usr))
                src = src.replace("protected_dir /usr ", "protected_dir "+str(usr)+" ")
                src = src.replace("/usr/sbin", str(usr/"sbin")).replace("/proc/$pid", str(root)+"/proc/$pid")
                src = src.replace("0:0:", f"{os.geteuid()}:{os.getegid()}:").replace(
                    "timeout -k 1 3 ubus call", f"timeout -k 1 3 {manager} call").replace("sleep 1", ":")
                self.assertNotIn(" ubus call", src)
                before = boot.BootRegistration.shape(tuple(root.rglob("*")))
                result = subprocess.run(["sh", "-s", "--", *args], input=src, text=True, capture_output=True, timeout=5)
                self.assertFalse(guard.exists())
                self.assertNotIn(sample, result.stdout + result.stderr)
                if case in ("pid-low", "pid-high"):
                    self.assertIn("invalid PID", result.stderr)
                    self.assertFalse(trace.exists())
                if case in ("running", "stopped", "pid-min", "pid-max"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(token, result.stdout)
                    self.assertIn("not verified", result.stdout)
                    self.assertEqual(trace.read_text().splitlines(), ["query", "query"])
                    self.assertEqual(boot.BootRegistration.shape(tuple(before)), before)
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
