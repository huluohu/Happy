import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-first-install.sh"
APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"


class SplitRecoveryChecks(unittest.TestCase):
    def test_restored_pair_checks_both_persisted_and_effective_uci(self):
        source = SCRIPT.read_text().split('if [ "${1:-}" = --verify-split-recovery ]; then', 1)[0]
        self.assertIn("recovery_config() (", source)
        source += r'''
happy_split_uci() {
    [ "$SAVED_FILES" != REFUSE ] || return 1
    [ "$SAVED_FILES" = "$EFFECTIVE_FILES" ] || return 1
    [ -n "$SAVED_FILES" ] || { echo legacy overlay; return; }
    printf 'split %s %s\n' "$APP" "$SAVED_FILES" | tr 'A-F' 'a-f'
}
recovery_config "$APP" "$FILES"
'''
        for saved, effective, expected in (
            (FILES, FILES, 0),
            (FILES.upper(), FILES.upper(), 0),
            ("REFUSE", FILES, 1),
            ("", "", 1),
            ("", FILES, 1),
            (APP, FILES, 1),
            (FILES, APP, 1),
        ):
            with self.subTest(saved=saved, effective=effective):
                result = subprocess.run(
                    ["/bin/sh"], input=source, text=True, capture_output=True,
                    env={**os.environ, "APP": APP, "FILES": FILES,
                         "SAVED_FILES": saved, "EFFECTIVE_FILES": effective},
                )
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_first_install_and_recovery_require_start_compatible_timeout(self):
        source = SCRIPT.read_text()
        prefix = source.split("valid_uuid()", 1)[0]
        checks = source[source.index("for tool in "):source.index("[ -x /sbin/block ]")]
        # The same-named tool may exist but lack the option used by happy.init.
        stubs = r'''
command() {
    [ "$1" = -v ] || return 99
    case "$2" in stat|timeout|uci|start-stop-daemon) return 0;; *) return 99;; esac
}
timeout() {
    [ "$#" = 6 ] && [ "$*" = "-k 1 1 /bin/sh -c :" ] || return 99
    return "$QA_RESULT"
}
check_mode=$QA_MODE
'''
        for mode in ("first-install", "split-recovery"):
            for rc in (0, 1, 124, 127):
                with self.subTest(mode=mode, rc=rc):
                    got = subprocess.run(
                        ["/bin/sh"], input=prefix + stubs + checks,
                        capture_output=True, text=True, timeout=3,
                        env={"QA_MODE": mode, "QA_RESULT": str(rc)})
                    self.assertEqual((got.returncode, got.stdout), (int(rc != 0), ""), got.stderr)
                    if rc:
                        self.assertIn(mode + " check refused:", got.stderr)
                        self.assertIn("coreutils-timeout", got.stderr)

    def test_proven_stock_architecture_gate_in_install_and_recovery_modes(self):
        source = SCRIPT.read_text()
        definitions, entry = source.split('if [ "${1:-}" = --verify-split-recovery ]; then', 1)
        entry = 'if [ "${1:-}" = --verify-split-recovery ]; then' + entry.split("app=/mnt/happy-data", 1)[0]
        definitions = definitions.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH=/usr/bin:/bin")
        definitions = definitions.replace("for dir in / /etc /etc/apk;", "for dir in / /etc \"$QA_ARCH_PARENT\";")
        definitions = definitions.replace("file=/etc/apk/arch", 'file="$QA_ARCH_FILE"')
        stubs = r'''
read_stock_release() { printf '%s\n' "$QA_RELEASE"; }
id() { printf '0\n'; }
uname() { printf '%s\n' "$QA_MACHINE"; }
apk() {
    [ "$*" = "--network=no --print-arch" ] || exit 88
    printf '%s\n' "$QA_COMPILED"
    return "$QA_CLI_RC"
}
stat() {
    case "$2" in
      '%u:%g:%a') printf '0:0:755\n' ;;
      '%F:%u:%g:%a:%h:%d:%i:%Y:%Z:%s') command stat "$1" '%F:0:0:%a:%h:%d:%i:%Y:%Z:%s' "$3" ;;
      *) command stat "$@" ;;
    esac
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "arch"
            other = root / "other"
            other.write_bytes(b"aarch64_generic\n")
            for mode in ((), ("--verify-split-recovery",)):
                for rel, machine, compiled, data, rc, wanted in (
                    ("x86/64:x86_64", "x86_64", "x86_64", b"x86_64\n", 0, 0),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", b"aarch64_generic\n", 0, 0),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64_generic", b"aarch64_generic\n", 0, 1),
                    ("x86/64:x86_64", "x86_64", "x86_64", b"aarch64_generic\n", 0, 1),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", b"aarch64_generic\nnoarch\n", 0, 1),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", b"aarch64_generic", 0, 1),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", "alias", 0, 1),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", None, 0, 1),
                    ("armsr/armv8:aarch64_generic", "aarch64", "aarch64", b"aarch64_generic\n", 1, 1),
                ):
                    with self.subTest(mode=mode, compiled=compiled, data=data):
                        cfg.unlink(missing_ok=True)
                        if isinstance(data, bytes):
                            cfg.write_bytes(data)
                        elif data == "alias":
                            cfg.symlink_to(other)
                        p = subprocess.run(["/bin/sh", "-s", "--", *mode, APP, FILES],
                                           input=definitions + stubs + entry,
                                           capture_output=True, text=True,
                                           env={**os.environ, "QA_RELEASE": "25.12.6:" + rel,
                                                "QA_MACHINE": machine, "QA_COMPILED": compiled,
                                                "QA_ARCH_PARENT": str(root), "QA_ARCH_FILE": str(cfg),
                                                "QA_CLI_RC": str(rc)})
                        self.assertEqual(p.returncode, wanted, p.stderr)
                        self.assertEqual(p.stdout, "")
