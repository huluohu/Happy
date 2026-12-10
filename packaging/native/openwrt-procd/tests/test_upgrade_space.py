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
        self.env = {**os.environ, "QA_LOG": str(self.log), "QA_SPACE": "40000",
                    "QA_ARCH": "x86_64", "QA_PACKAGE": "happy"}
        self.tool("id", 'printf "%s\\n" 0')
        self.tool("stat", """
case "$1" in
  -c)
    case "$2" in
      '%u:%a:%F') if [ "$3" = "${QA_UNSAFE_PARENT:-}" ]; then echo 0:777:directory; else echo 0:755:directory; fi ;;
      *) /usr/bin/stat -c "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -Lc)
    case "$2" in
      '%F:%d') if [ "$3" = '/etc/config' ] && [ "${QA_SPLIT:-}" ]; then echo directory:2; else echo directory:1; fi ;;
      *) /usr/bin/stat -Lc "%F:0:%a:%h:%s:%d:%i" "$3" ;;
    esac ;;
  -fLc) echo "$QA_SPACE 1024" ;;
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
  version: 1.0.1-r0
  arch: $QA_ARCH
  installed-size: 41171334
  ${QA_DUPLICATE:-}
paths: # 1 items
EOF
    test -z "${QA_TRUNCATED:-}" ;;
  info) test -z "${QA_MISSING:-}" ;;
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
        script.write_text(source)
        return subprocess.run(["/bin/sh", str(script), str(env.pop("candidate", self.apk)), env.pop("digest", self.digest)],
                              env={**self.env, **env}, capture_output=True, text=True)

    def test_enough_space_and_low_space_require_different_results(self):
        enough = self.invoke(QA_SPACE="100000")
        self.assertEqual(enough.returncode, 0, enough.stderr)
        self.assertIn("space-only", enough.stdout)
        low = self.invoke(QA_SPACE="34656")
        self.assertNotEqual(low.returncode, 0)
        self.assertIn("insufficient", low.stderr)
        self.assertNotIn("add", self.log.read_text().splitlines())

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
