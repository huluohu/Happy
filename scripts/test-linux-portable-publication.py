#!/usr/bin/env python3
"""Linux portable publication through package.sh. Stub only unrelated build steps."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

PACKAGE = Path(__file__).resolve().with_name("package.sh")


@unittest.skipUnless(sys.platform == "linux", "Linux portable publication")
class Publication(unittest.TestCase):
    def run_package(self, event, *, arch="amd64", mask=0o022):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        output = root/"bin/packages"/f"happy-tiny-linux-{arch}.tar.gz"

        def put(path, contents=""):
            f = root/path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(contents)
            return f

        for name in ("README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md",
                     "docs/password-policy.md", "web/public/brand/licenses/notice", "web/node_modules/vue/LICENSE",
                     "web/public/licenses/ip2region-MIT.md", "docs/reference/licenses/go-x-example-LICENSE.md",
                     "scripts/web_build_sbom.py", "scripts/go.sh"):
            put(name)
        put("scripts/native-packages.py", """import sys
from pathlib import Path
if sys.argv[1] == 'product':
    Path(sys.argv[3]).write_bytes(b'owned fixture')
elif sys.argv[1] in ('native', 'checksums'):
    Path(sys.argv[1]).touch()
""")
        put("prior", "keep")
        # Interpose only at tar invocation, AFTER all shell collision checks.
        put("tools/tar", """#!/bin/sh
set -eu
case "$EVENT" in
  swapped)
    for item in bin/packages/.portable-*; do
      [ -f "$item" ] || exit 19
      mv "$item" "$PWD/detached"
      printf preserve > "$item"
    done ;;
  file) printf preserve > "$OUTPUT" ;;
  symlink) ln -s "$PWD/prior" "$OUTPUT" ;;
  dangling) ln -s "$PWD/missing" "$OUTPUT" ;;
  failure)
    if [ "$3" = - ]; then printf incomplete; else printf incomplete > "$3"; fi
    exit 17 ;;
esac
exec "$REAL_TAR" "$@"
""").chmod(0o755)
        if event in ("fallback", "late-sync", "swapped"):
            # Inject one kernel result into the actual Python publisher only.
            # The shell, tar invocation, filesystem and link remain unchanged.
            put("tools/python3", "#!"+sys.executable+" -I\n"+"""import errno, os, sys
if sys.argv[1:3] != ['-IBS', '-'] or len(sys.argv) != 4:
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
sys.argv = sys.argv[2:]
real_open, real_sync = os.open, os.fsync
def limited(path, flags, *args, **kwargs):
    if flags & os.O_TMPFILE == os.O_TMPFILE:
        raise OSError(errno.EOPNOTSUPP, 'no unnamed temporary files')
    return real_open(path, flags, *args, **kwargs)
def late(fd):
    if os.path.exists(os.environ['OUTPUT']):
        raise OSError(errno.EIO, 'controlled sync failure')
    return real_sync(fd)
if os.environ['EVENT'] in ('fallback', 'swapped'):
    os.open = limited
else:
    os.fsync = late
exec(compile(sys.stdin.read(), 'publisher', 'exec'))
""").chmod(0o755)
        env = dict(PATH=str(root/"tools")+":"+os.environ["PATH"], HOME=str(root), TMPDIR=str(root),
                   REAL_TAR=shutil.which("tar"), EVENT=event, OUTPUT=str(output))
        run = subprocess.run(["sh", str(PACKAGE), "--linux-"+arch, "tiny"], env=env, cwd=root,
                             capture_output=True, umask=mask, timeout=15)
        ok = event in ("none", "fallback")
        self.assertEqual(run.returncode == 0, ok, run.stderr)
        self.assertEqual((root/"native").exists(), ok)
        self.assertEqual((root/"checksums").exists(), ok)
        leftovers = list(output.parent.glob(".portable-*"))
        if event == "swapped":
            self.assertEqual([f.read_bytes() for f in leftovers], [b"preserve"])
        else:
            self.assertFalse(leftovers)
        self.assertEqual((root/"prior").read_text(), "keep")
        self.assertFalse((root/"missing").exists())
        return output

    def test_both_archives(self):
        for arch, mask in (("amd64", 0o022), ("arm64", 0o077)):
            with self.subTest(arch=arch):
                path = self.run_package("none", arch=arch, mask=mask)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644 & ~mask)
                self.assertEqual(path.stat().st_nlink, 1)
                with tarfile.open(path, "r:gz") as tar:
                    self.assertEqual(tar.extractfile("happy-tiny-linux-"+arch+"/happy").read(), b"owned fixture")
            self.doCleanups()

    def test_named_fallback(self):
        archive = self.run_package("fallback")
        self.assertEqual(archive.stat().st_nlink, 1)
        self.assertTrue(tarfile.is_tarfile(archive))

    def test_named_fallback_swap(self):
        self.assertFalse(os.path.lexists(self.run_package("swapped")))

    def test_late_sync_preserves_unconfirmed_archive(self):
        archive = self.run_package("late-sync")
        self.assertTrue(tarfile.is_tarfile(archive))

    def test_failed_tar_never_publishes(self):
        self.assertFalse(os.path.lexists(self.run_package("failure")))

    def test_concurrent_winner_untouched(self):
        self.assertEqual(self.run_package("file").read_bytes(), b"preserve")

    def test_concurrent_symlinks(self):
        for kind in ("symlink", "dangling"):
            with self.subTest(kind=kind):
                self.assertTrue(self.run_package(kind).is_symlink())
            self.doCleanups()


if __name__ == "__main__":
    unittest.main()
