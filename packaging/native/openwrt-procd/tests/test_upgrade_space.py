import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "check-upgrade-space.sh"


class UpgradeSpaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "tools"
        self.repo.mkdir()
        self.apk = self.root / "candidate.apk"
        self.apk.write_bytes(b"owned candidate fixture")
        self.digest = hashlib.sha256(self.apk.read_bytes()).hexdigest()
        self.log = self.root / "commands"
        self.config = self.root / "installed-happy"
        self.config.write_text("owned installed UCI fixture")
        self.mountinfo = self.root / "mountinfo"
        self.mountinfo.write_text("15 0 0:1 / / rw,relatime - overlay overlay rw\n")
        self.env = {**os.environ, "QA_LOG": str(self.log), "QA_SPACE": "40000",
                    "QA_ARCH": "x86_64", "QA_PACKAGE": "happy",
                    "QA_NEXT_VERSION": "1.0.1-r0", "QA_INSTALLED_ROW": "happy-1.0.0-r0 x86_64 {happy} (LicenseRef-Happy) [installed]"}
        self.tool("id", 'printf "%s\\n" 0')
        self.tool("readlink", """
if [ "$2" = "${QA_ALIAS_FROM:-}" ] && [ -n "${QA_ALIAS_TO:-}" ]; then
  printf "%s\n" "$QA_ALIAS_TO"
  exit 0
fi
case "$2" in
  /|/usr/sbin|/usr/share/doc/happy|/etc/config|/etc/init.d|/etc/apk|/lib/apk|/lib/apk/db|/lib/apk/packages)
    printf "%s\\n" "$2" ;;
  *) /usr/bin/readlink "$@" ;;
esac
""")
        self.tool("stat", """
case "$1" in
  -c)
    case "$2" in
      '%u:%g:%a') echo "${QA_INSTALLED_CONFIG_STAT:-0:0:644}" ;;
      '%u:%a:%F') if [ "$3" = "${QA_UNSAFE_PARENT:-}" ]; then echo 0:777:directory; else echo 0:755:directory; fi ;;
      *) /usr/bin/stat -c "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -Lc)
    case "$2" in
      '%F:%d') if [ "$3" = '/etc/config' ] && [ "${QA_SPLIT:-}" ]; then echo directory:2; else echo directory:1; fi ;;
      *) /usr/bin/stat -Lc "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -fLc) echo capacity >> "$QA_LOG"; echo "$QA_SPACE 1024" ;;
  *) exit 88 ;;
esac
""")
        self.tool("apk", """
while [ "${1#--}" != "$1" ]; do
  if [ "$1" = --print-arch ]; then echo x86_64; exit; fi
  shift
done
echo "$1" >> "$QA_LOG"
case "$1" in
  verify) test -z "${QA_UNTRUSTED:-}" ;;
  adbdump)
    cat <<EOF
#%SCHEMA: 676B6370
info:
  name: $QA_PACKAGE
  version: $QA_NEXT_VERSION
  arch: $QA_ARCH
  installed-size: 41171334
  ${QA_DUPLICATE:-}
paths: # 1 items
EOF
    test -z "${QA_TRUNCATED:-}" ;;
  info) test -z "${QA_MISSING:-}" ;;
  list)
    test "$2:$3" = "--installed:happy" || exit 92
    printf '%s\\n' "$QA_INSTALLED_ROW"; test -z "${QA_LIST_ERROR:-}" ;;
  version)
    test "$2" = --test || exit 93
    printf '%s\\n' "${QA_COMPARE:-<}"; test -z "${QA_COMPARE_ERROR:-}" ;;
  *) exit 89 ;;
esac
""")

    def tool(self, name, content):
        p = self.repo / name
        p.write_text("#!/bin/sh\n" + content + "\n")
        p.chmod(0o755)

    def invoke(self, **env):
        script = self.root / "script.sh"
        # Redirect only the fixed stock executable search path for unit fixtures.
        source = SCRIPT.read_text()
        source = source.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                                f"PATH={self.repo}:/usr/sbin:/usr/bin:/sbin:/bin")
        # Feed kernel-shaped mount data without requiring a mount or root.
        source = source.replace("/proc/self/mountinfo", str(self.mountinfo))
        source = source.replace("safe_installed_happy_config /etc/config/happy ||",
                                f"safe_installed_happy_config '{self.config}' ||")
        script.write_text(source)
        return subprocess.run(["/bin/sh", str(script), str(env.pop("candidate", self.apk)), env.pop("digest", self.digest)],
                              env={**self.env, **env}, capture_output=True, text=True)

    def test_unsafe_installed_uci_refused_before_capacity(self):
        for shape in ("0:0:666", "42:0:644", "0:42:600"):
            with self.subTest(shape=shape):
                self.log.write_text("")
                result = self.invoke(QA_INSTALLED_CONFIG_STAT=shape, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertIn("installed Happy UCI", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())
        self.config.unlink()
        self.config.symlink_to(self.apk)
        result = self.invoke(QA_SPACE="100000")
        self.assertEqual(result.returncode, 1)
        self.assertIn("installed Happy UCI", result.stderr)

    def test_enough_space_and_low_space_require_different_results(self):
        enough = self.invoke(QA_SPACE="100000")
        self.assertEqual(enough.returncode, 0, enough.stderr)
        self.assertIn("space-only", enough.stdout)
        low = self.invoke(QA_SPACE="34656")
        self.assertNotEqual(low.returncode, 0)
        self.assertIn("insufficient", low.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())

    def test_newer_version_is_required_before_applying_capacity_checks(self):
        for version, order in (("1.0.0-r0", "="), ("0.9.9-r9", ">")):
            with self.subTest(version=version):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_NEXT_VERSION=version, QA_COMPARE=order, QA_SPACE="100000")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("strictly newer", r.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_unusable_installed_version_fails_closed(self):
        good = self.env["QA_INSTALLED_ROW"]
        for row in ("", good + "\n" + good, good.replace("x86_64", "aarch64_generic"),
                    good.replace("happy-1.0.0-r0", "unrelated-1.0.0-r0"),
                    good.replace("[installed]", "[upgradable]")):
            with self.subTest(row=row):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_INSTALLED_ROW=row, QA_SPACE="100000")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("installed Happy APK version", r.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_version_compare_error_or_unexpected_result_is_not_a_pass(self):
        for env in (dict(QA_COMPARE_ERROR="1"), dict(QA_COMPARE="unrecognized")):
            with self.subTest(env=env):
                self.log.unlink(missing_ok=True)
                r = self.invoke(QA_SPACE="100000", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_same_filesystem_destination_alias_is_refused_before_capacity(self):
        for destination, redirected in (("/etc/config", "/etc/config-restore"),
                                        ("/lib/apk/db", "/lib/apk/db-restore"),
                                        ("/usr/sbin", "/usr/sbin-restore")):
            with self.subTest(destination=destination):
                self.log.write_text("")
                result = self.invoke(QA_ALIAS_FROM=destination, QA_ALIAS_TO=redirected, QA_SPACE="100000")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("unsupported symlink alias", result.stderr)
                self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_same_device_read_only_bind_is_refused_before_capacity(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 /etc/config /etc/config ro,relatime - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("read-only", result.stderr)
        self.assertEqual(result.stdout, "")
        for forbidden in ("capacity", "add", "stop"):
            self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_same_device_read_only_package_database_is_refused(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 /lib/apk/db /lib/apk/db ro - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("read-only", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_read_only_superblock_is_refused(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc rw - overlay overlay ro\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-only", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_stacked_relevant_mounts_are_refused_without_guessing(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc rw - overlay overlay rw\n"
                                  "17 16 0:1 / /etc rw - overlay overlay rw\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot determine", result.stderr)
        self.assertNotIn("capacity", self.log.read_text().splitlines())

    def test_unrelated_read_only_prefix_does_not_block_writable_upgrade(self):
        self.mountinfo.write_text(self.mountinfo.read_text() +
                                  "16 15 0:1 / /etc/conf ro - overlay overlay ro\n")
        result = self.invoke(QA_SPACE="100000")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_payload_paths_cannot_hide_secondary_mounts(self):
        base = self.mountinfo.read_text()
        destinations = [
            ("/usr/share/doc/happy/licenses/runtime", "ro"),
            ("/usr/share/doc/happy/licenses/runtime", "rw"),
            ("/usr/sbin/happy", "rw"),
            ("/etc/init.d/happy", "ro"),
            ("/etc/config/happy", "ro"),
            ("/lib/apk/packages/happy.list", "ro"),
            ("/lib/apk/packages/happy.conffiles", "ro"),
            ("/lib/apk/packages/happy.conffiles_static", "ro"),
            ("/lib/apk/db/installed", "ro"),
        ]
        for destination, mode in destinations:
            with self.subTest(destination=destination, mode=mode):
                self.log.unlink(missing_ok=True)
                self.mountinfo.write_text(
                    base + f"16 15 0:1 {destination} {destination} {mode} - overlay overlay rw\n"
                )
                result = self.invoke(QA_SPACE="100000")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                for forbidden in ("capacity", "add", "stop"):
                    self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_mount_outside_package_payload_paths_does_not_block_upgrade(self):
        base = self.mountinfo.read_text()
        for destination in (
            None, "/usr/share/doc/happy-extra/licenses/runtime", "/etc/config/happy_backup",
            "/usr/sbin/happy-old", "/lib/apk/packages/unrelated.list",
        ):
            with self.subTest(destination=destination):
                added = (
                    f"16 15 0:1 {destination} {destination} ro - overlay overlay rw\n"
                    if destination else ""
                )
                self.mountinfo.write_text(base + added)
                result = self.invoke(QA_SPACE="100000")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("space-only", result.stdout)

    def test_apk_world_database_has_no_secondary_or_read_only_mount(self):
        base = self.mountinfo.read_text()
        for destination, mode in (("/etc/apk", "ro"), ("/etc/apk/world", "ro"), ("/etc/apk/world", "rw")):
            with self.subTest(destination=destination, mode=mode):
                self.log.unlink(missing_ok=True)
                self.mountinfo.write_text(
                    base + f"16 15 0:1 {destination} {destination} {mode} - overlay overlay rw\n"
                )
                result = self.invoke(QA_SPACE="100000")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                for forbidden in ("capacity", "add", "stop"):
                    self.assertNotIn(forbidden, self.log.read_text().splitlines())

    def test_apk_world_guard_does_not_reject_unrelated_apk_paths(self):
        base = self.mountinfo.read_text()
        for destination in (None, "/etc/apk/world.backup", "/etc/apk/keys"):
            with self.subTest(destination=destination):
                extra = (f"16 15 0:1 {destination} {destination} ro - overlay overlay rw\n" if destination else "")
                self.mountinfo.write_text(base + extra)
                result = self.invoke(QA_SPACE="100000")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("space-only", result.stdout)

    def test_apk_trust_has_to_pass_before_metadata_is_read(self):
        result = self.invoke(QA_UNTRUSTED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ["verify"])

    def test_writable_ancestry_is_refused_before_apk(self):
        writable = self.root / "not-admin-controlled"
        writable.mkdir()
        writable.chmod(0o777)
        unsafe = writable / "candidate.apk"
        unsafe.write_bytes(self.apk.read_bytes())
        result = self.invoke(candidate=unsafe, QA_UNSAFE_PARENT=str(writable), QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trusted directory ancestry", result.stderr)
        self.assertFalse(self.log.exists())

    def test_symlinked_parent_is_refused_before_apk(self):
        real = self.root / "real"
        real.mkdir()
        candidate = real / "candidate.apk"
        candidate.write_bytes(self.apk.read_bytes())
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        result = self.invoke(candidate=alias / candidate.name, QA_SPACE="100000")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("canonical APK path", result.stderr)
        self.assertFalse(self.log.exists())

    def test_changed_digest_never_reaches_apk(self):
        result = self.invoke(digest="a" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())

    def test_ambiguous_metadata_different_arch_or_split_destination_fails(self):
        for extra in ({"QA_DUPLICATE": "installed-size: 1"}, {"QA_ARCH": "aarch64_generic"},
                      {"QA_PACKAGE": "not-happy"}, {"QA_SPLIT": "1"},
                      {"QA_TRUNCATED": "1"}, {"QA_MISSING": "1"}):
            with self.subTest(extra=extra):
                self.assertNotEqual(self.invoke(QA_SPACE="100000", **extra).returncode, 0)
