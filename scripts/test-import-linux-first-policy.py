#!/usr/bin/env python3
"""Linux non-root CLI integration. A small ELF enforces invocation and byte identity, not Go parsing."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PROGRAM = Path(__file__).resolve().with_name("import-linux-first-policy.py")
NAME = "password-policy.json"
POLICY = b'{"version":1,"source":"synthetic","license":"test","entries":["fixture"]}'
CHECKER = r"""
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct stat meta;
    if(argc != 4 || strncmp(argv[0], "/proc/self/fd/", 14) ||
       strcmp(argv[1],"password-policy-check") || strcmp(argv[2],"--file") ||
       argv[3][0] != '/' || stat(argv[3], &meta) || meta.st_uid != getuid() ||
       (meta.st_mode & 07777) != 0600 || meta.st_nlink != 1) return 3;
    const char *expected = @EXPECTED@;
    char data[256] = {0};
    FILE *in = fopen(argv[3],"rb");
    if(!in || fread(data,1,sizeof(data),in) != strlen(expected) || strcmp(data,expected)) return 4;
    if(strstr(argv[3],"/changed/")) chmod(argv[3],0644);
    if(strstr(argv[3],"/noise/")) fprintf(stderr, "do-not-disclose");
    if(strstr(argv[3],"/high/")) puts("{\"status\":\"valid\",\"entryCount\":50001}");
    else puts("{\"status\":\"valid\",\"entryCount\":1}");
    return 0;
}
"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Policy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.root.cleanup)
        cls.happy = Path(cls.root.name).resolve()/"happy"
        subprocess.run(["cc", "-pipe", "-x", "c", "-s", "-", "-o", str(cls.happy)], check=True,
                       input=CHECKER.replace("@EXPECTED@", json.dumps(POLICY.decode())).encode(),
                       env=dict(os.environ, TMPDIR=cls.root.name))
        cls.happy.chmod(0o755)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.root.name)
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.source, self.dest = root/"approved"/NAME, root/"data"
        self.source.parent.mkdir(mode=0o700)
        self.source.write_bytes(POLICY)
        self.source.chmod(0o600)
        self.dest.mkdir(mode=0o700)
        fd = os.open(self.dest, os.O_RDONLY | os.O_DIRECTORY)
        try:
            mid = runpy.run_path(str(PROGRAM))["mount"](fd)
        finally:
            os.close(fd)
        st = self.dest.stat()
        self.pin = f"{st.st_dev}:{st.st_ino}:{mid}"
        self.target = self.dest/NAME

    def args(self):
        return ["--happy", str(self.happy), "--binary-sha256", sha(self.happy),
                "--policy", str(self.source), "--policy-sha256", sha(self.source),
                "--data", str(self.dest), "--data-id", self.pin, "--confirm", "import-first-policy-only"]

    def invoke(self, ok=False, args=None):
        result = subprocess.run([sys.executable, "-IBS", str(PROGRAM), *(args or self.args())],
                                capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertNotIn(b"do-not-disclose", result.stderr)
        self.assertNotIn(b"fixture", result.stdout+result.stderr)
        self.assertEqual(result.stdout, b"first-policy-imported "+sha(self.source).encode()+b"\n" if ok else b"")

    def test_success_and_replay(self):
        self.invoke(True)
        self.assertEqual(list(self.dest.iterdir()), [self.target])
        self.assertEqual(self.target.read_bytes(), POLICY)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(self.target.stat().st_nlink, 1)
        self.assertNotEqual(self.target.stat().st_ino, self.source.stat().st_ino)
        original = self.target.stat()
        self.invoke()
        self.assertEqual(self.target.stat(), original)

    def test_pins_and_confirmation(self):
        for key in ("--binary-sha256", "--policy-sha256", "--data-id", "--confirm"):
            args = self.args()
            i = args.index(key)+1
            args[i] = ("0"*64 if "sha256" in key else args[i]+"1")
            self.invoke(args=args)
        self.invoke(args=self.args()+["--policy", str(self.source)])
        self.assertFalse(list(self.dest.iterdir()))

    def test_checker_refusal(self):
        self.source.write_bytes(b'{}')
        self.invoke()
        self.assertFalse(list(self.dest.iterdir()))

    def test_changed_or_bad_receipt(self):
        for case in ("noise", "high", "changed"):
            moved = self.source.parent.with_name(case)
            self.source.parent.rename(moved)
            self.source = moved/NAME
            self.invoke()
            self.assertFalse(list(self.dest.iterdir()))

    def test_unsafe(self):
        self.source.chmod(0o640)
        self.invoke()
        self.source.chmod(0o600)
        old = self.source.with_name("old")
        self.source.rename(old)
        self.source.symlink_to(old)
        self.invoke()
        self.source.unlink()
        old.rename(self.source)
        alias = self.dest.with_name("alias")
        alias.symlink_to(self.dest)
        args = self.args()
        args[args.index("--data")+1] = str(alias)
        self.invoke(args=args)
        binary = self.dest.with_name("alias-program")
        binary.mkdir()
        (binary/"happy").symlink_to(self.happy)
        args = self.args()
        args[args.index("--happy")+1] = str(binary/"happy")
        self.invoke(args=args)
        self.dest.chmod(0o750)
        self.invoke()
        self.assertFalse(list(self.dest.iterdir()))

    def test_target_replaced_during_check(self):
        import contextlib
        import io
        original = self.dest.with_name("detached")
        real = subprocess.run

        def replace(*a, **kw):
            result = real(*a, **kw)
            self.dest.rename(original)
            self.dest.mkdir(mode=0o700)
            return result

        with patch.object(subprocess, "run", replace), patch.object(sys, "argv", [str(PROGRAM), *self.args()]), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refusal:
            runpy.run_path(str(PROGRAM), run_name="__main__")
        self.assertEqual(refusal.exception.code, 1)
        self.assertFalse(list(self.dest.iterdir()))
        self.assertFalse(list(original.iterdir()))

    def test_competitor_and_late_drift(self):
        import contextlib
        import io
        real = os.link

        def run(action):
            with patch.object(os, "link", action), patch.object(sys, "argv", [str(PROGRAM), *self.args()]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refusal:
                runpy.run_path(str(PROGRAM), run_name="__main__")
            self.assertEqual(refusal.exception.code, 1)

        def compete(*a, **kw):
            self.target.write_bytes(b"prior")
            real(*a, **kw)

        def change(*a, **kw):
            real(*a, **kw)
            self.target.chmod(0o644)

        run(compete)
        self.assertEqual(self.target.read_bytes(), b"prior")
        self.target.unlink()
        run(change)
        self.assertEqual(self.target.read_bytes(), POLICY)


if __name__ == "__main__":
    unittest.main()
