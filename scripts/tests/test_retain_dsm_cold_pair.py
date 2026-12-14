"""Set DSM_TEST_VAULT_PARENT to a private test area on a second filesystem."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT/"scripts/retain-dsm-cold-pair.py"
READER = ROOT/"packaging/native/synology/backup-pair.py"


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()+b"\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    info = path.stat()
    return f"{info.st_dev}:{info.st_ino}"


def vault_id(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        mount, = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                  if line.startswith("mnt_id:")]
        return identity(path)+":"+mount
    finally:
        os.close(fd)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() and os.getenv("DSM_TEST_VAULT_PARENT"),
                     "non-root Linux, independent owned test volume required")
class Handoff(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        backup = Path(temp.name).resolve()
        target = tempfile.TemporaryDirectory(dir=os.environ["DSM_TEST_VAULT_PARENT"])
        self.addCleanup(target.cleanup)
        self.dest = Path(target.name).resolve()
        self.assertNotEqual(backup.stat().st_dev, self.dest.stat().st_dev)
        self.binary = "b"*64
        pair = backup/"pair"
        pair.mkdir(mode=0o700)
        reg = encoded(dict(mediaRoot="/volume3/HappyFiles"))
        registration = sha(reg)
        record = dict(format="happy-dsm-stopped-pair-v2", binary=self.binary, registration=registration,
                      observation="c"*64, archives={}, members={})
        app = ["state.json", "state.json.identity-required", "file-folders-enrolled-v1.json",
               "password-policy.json", "management-tls.json", "management-ca.pem"]
        for role, prefix, names in (("app", "happy/", app), ("media", "private-files-v1/", ["index.json"])):
            raw = bytearray()
            entries = record["members"][role] = {}
            for name in sorted(names):
                data = b"happy-identity-required-v1\n" if name == "state.json.identity-required" else b"test"
                if name == "file-folders-enrolled-v1.json":
                    data = reg
                entries[name] = dict(mode=0o600, size=len(data), sha256=sha(data))
                item = tarfile.TarInfo(prefix+name)
                item.size, item.mode = len(data), 0o600
                raw.extend(item.tobuf(format=tarfile.USTAR_FORMAT)+data+bytes(-len(data) % 512))
            raw.extend(bytes(1024))
            (pair/(role+".tar")).write_bytes(raw)
            record["archives"][role] = sha(raw)
        (pair/"receipt.json").write_bytes(encoded(record))
        for path in pair.iterdir():
            path.chmod(0o600)
        self.pair = pair
        self.pins = ["--tool-sha256", sha(READER.read_bytes()), "--binary-sha256", self.binary,
                     "--registration-sha256", registration, "--receipt-sha256", sha(encoded(record))]
        self.args = [*self.pins, "--pair", str(pair), "--parent-id", identity(backup),
                     "--vault", str(self.dest), "--vault-id", vault_id(self.dest),
                     "--confirm", "owner-approved-encrypted-vault-v2"]

    def invoke(self, args=None, *, reader=False, reject=False):
        out = io.StringIO()
        tool = READER if reader else ENTRY
        code = 0
        with patch.object(pwd, "getpwnam", return_value=pwd.getpwuid(os.getuid())), \
                patch.object(sys, "argv", [str(tool), *(args or self.args)]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                runpy.run_path(str(tool), run_name="__main__")
            except SystemExit as error:
                code = error.code
        self.assertEqual(code == 0, not reject, out.getvalue())
        return out.getvalue()

    def test_handoff_and_original_reader(self):
        original = {p.name: p.read_bytes() for p in self.pair.iterdir()}
        self.assertIn("retained-cold-v2", self.invoke())
        final = self.dest/"cold-v2"
        self.assertEqual(list(self.dest.iterdir()), [final])
        self.assertEqual(final.stat().st_mode & 0o777, 0o700)
        self.assertEqual(original, {p.name: p.read_bytes() for p in final.iterdir()})
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in final.iterdir()))
        self.assertEqual(self.invoke(["verify-cold-v2", *self.pins, "--parent-id", identity(self.dest),
                                      "--output", str(final)], reader=True), "cold-verified-v2 "+self.pins[-1]+"\n")
        self.invoke(reject=True)
        self.assertEqual(original, {p.name: p.read_bytes() for p in self.pair.iterdir()})

    def test_short_writes_finish_the_same_copy(self):
        write = os.write
        partial = []

        def short(fd, block):
            if len(block) > 511:
                partial.append(fd)
            return write(fd, block[:511])

        with patch.object(os, "write", short):
            self.assertIn("retained-cold-v2", self.invoke())
        self.assertGreater(len(partial), 1)
        final = self.dest/"cold-v2"
        self.assertEqual(list(self.dest.iterdir()), [final])
        self.assertEqual({p.name: p.read_bytes() for p in self.pair.iterdir()},
                         {p.name: p.read_bytes() for p in final.iterdir()})
        self.assertEqual(self.invoke(["verify-cold-v2", *self.pins, "--parent-id", identity(self.dest),
                                      "--output", str(final)], reader=True), "cold-verified-v2 "+self.pins[-1]+"\n")

    def test_zero_progress_after_short_write_never_publishes(self):
        write = os.write
        calls = []

        def stop(fd, block):
            calls.append(fd)
            if len(calls) > 2:
                self.fail("zero progress must stop the copy")
            return write(fd, block[:17]) if len(calls) == 1 else 0

        with patch.object(os, "write", stop):
            self.assertEqual(self.invoke(reject=True), "")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])
        pending = self.dest/".cold-v2.incomplete"
        self.assertEqual(list(self.dest.iterdir()), [pending])
        self.assertEqual((pending/"receipt.json").read_bytes(), (self.pair/"receipt.json").read_bytes()[:17])
        self.invoke(reject=True)

    def test_approval_and_custody(self):
        for i in (1, 3, 5, 7, 11, 15, 17):
            args = self.args.copy()
            args[i] = "0"*64
            self.invoke(args, reject=True)
        self.invoke(self.args[:-2], reject=True)
        self.invoke(self.args + self.args[-2:], reject=True)
        (self.pair/"media.tar").write_bytes(b"changed")
        self.invoke(reject=True)
        self.assertFalse(list(self.dest.iterdir()))

    def test_exclusions(self):
        same = self.pair.parent/"empty"
        same.mkdir()
        self.invoke([*self.args[:12], "--vault", str(same), "--vault-id", vault_id(same), *self.args[-2:]], reject=True)
        self.assertFalse(list(same.iterdir()))
        self.dest.chmod(0o755)
        self.invoke(reject=True)
        self.dest.chmod(0o700)
        (self.dest/"old").symlink_to(self.pair)
        self.invoke(reject=True)
        self.assertEqual(os.listdir(self.dest), ["old"])

    def test_late_sync_failure_never_reports_completion(self):
        sync = os.fsync
        def fail(fd):
            if (self.dest/"cold-v2").exists():
                raise OSError("late failure")
            sync(fd)
        with patch.object(os, "fsync", fail):
            self.assertEqual(self.invoke(reject=True), "")
        self.assertEqual(set(os.listdir(self.dest/"cold-v2")), {"receipt.json", "app.tar", "media.tar"})
        self.invoke(reject=True)

    def test_replacement_before_publication(self):
        sync = os.fsync
        def replace(fd):
            sync(fd)
            if not getattr(replace, "done", False):
                replace.done = True
                original = self.pair/"receipt.json"
                copy = self.pair/"swap"
                copy.write_bytes(original.read_bytes())
                copy.replace(original)
        with patch.object(os, "fsync", replace):
            self.invoke(reject=True)
        self.assertTrue(replace.done)
        self.assertFalse((self.dest/"cold-v2").exists())


if __name__ == "__main__":
    unittest.main()
