"""Controlled generated SPK and private V2 fixture; no vendor or device."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
ENTRY = HERE/"build-spk.py"
spk = runpy.run_path(str(ENTRY))


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()+b"\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ColdTool(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.archive = self.root/"Happy.spk"
        self.review = self.root/"review.json"
        self.output = self.root/"offline"
        self.tool = (HERE/"backup-pair.py").read_bytes()
        self.lifecycle = b"raise SystemExit(77)\n"
        self.make_pair()

    def make_pair(self, sibling=None):
        elf = bytearray(128)
        struct.pack_into("<16sHHIQQQIHHHHHH", elf, 0, b"\x7fELF\x02\x01\x01", 2, 62, 1,
                         0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        struct.pack_into("<IIQQQQQQ", elf, 64, 1, 5, 0, 0x400000, 0, 128, 128, 4096)
        self.binary = sha(elf)
        source = dict(revision="a"*40, tree="b"*40)
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in (("bin/happy", elf), ("share/source.json", encoded(dict(source, sha256=self.binary))),
                               ("share/happy/maintenance/lifecycle.py", sibling or self.lifecycle),
                               ("share/happy/maintenance/backup-pair.py", self.tool)):
                item = tarfile.TarInfo(name)
                item.size, item.mode = len(data), 0o755 if name == "bin/happy" else 0o644
                tar.addfile(item, io.BytesIO(data))
        info = b'package="Happy"\nversion="1.0-1"\narch="x86_64"\nos_min_ver="7.0-40314"\nmaintainer="Test"\ndescription="Test"\n'
        content = {"INFO": (0o644, info), "conf/privilege": (0o644, b'{"defaults":{"run-as":"package"}}\n'),
                   "package.tgz": (0o644, payload.getvalue())}
        for name, n in spk["ICONS"].items():
            content[name] = (0o644, b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"+struct.pack(">II", n, n)+bytes(9))
        for hook in spk["HOOKS"]:
            prefix = ('#!/bin/sh\n[ -x /usr/bin/python3 ] || exit 4\n'
                      f'exec /usr/bin/python3 -IBS - {hook} {self.binary} 1.0-1 "$@" <<\'HAPPY_PY\'\n')
            content["scripts/"+hook] = (0o755, prefix.encode()+self.lifecycle+b"HAPPY_PY\n")
        review = dict(source, format=spk["FORMAT"], package="Happy", version="1.0-1", minimumDSM="7.0-40314",
                      dsmArch="x86_64", elfArch="amd64", binarySHA256=self.binary,
                      files={name: sha(data) for name, (_, data) in content.items()})
        self.review.write_bytes(encoded(review))
        with self.archive.open("wb") as dest:
            spk["write_envelope"](dest, content)
        self.archive.chmod(0o600)
        self.args = ["--export-cold-tool", "--retained-spk", str(self.archive),
                     "--retained-sha256", sha(self.archive.read_bytes()), "--retained-dsm-arch", "x86_64",
                     "--review", str(self.review), "--review-sha256", sha(self.review.read_bytes()),
                     "--tool-sha256", sha(self.tool), "--output", str(self.output)]

    def call(self, args=None):
        return subprocess.run([sys.executable, "-IBS", str(ENTRY), *(args or self.args)],
                              capture_output=True, timeout=10)

    def test_export_into_cold_verification(self):
        originals = {p: p.read_bytes() for p in self.root.iterdir()}
        result = self.call()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(os.listdir(self.output)), {"backup-pair.py"})
        reader = self.output/"backup-pair.py"
        self.assertEqual(reader.read_bytes(), self.tool)
        self.assertEqual(reader.stat().st_mode & 0o777, 0o644)
        self.assertEqual(reader.stat().st_nlink, 1)
        self.assertEqual(originals, {p: p.read_bytes() for p in originals})
        self.assertNotEqual(self.call().returncode, 0)
        # Only the test runs the known fixture reader, after exact comparison.
        backup = self.root/"vault"
        backup.mkdir(mode=0o700)
        pair = backup/"pair"
        pair.mkdir(mode=0o700)
        registration = sha(b"test")
        record = dict(format="happy-dsm-stopped-pair-v2", binary=self.binary, registration=registration,
                      observation="c"*64, archives={}, members={})
        app = ["state.json", "state.json.identity-required", "file-folders-enrolled-v1.json",
               "password-policy.json", "management-tls.json", "management-ca.pem"]
        for role, prefix, names in (("app", "happy/", app), ("media", "private-files-v1/", ["index.json"])):
            raw = bytearray()
            entries = record["members"][role] = {}
            for name in sorted(names):
                data = b"happy-identity-required-v1\n" if name == "state.json.identity-required" else b"test"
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
        st = backup.stat()
        args = [str(reader), "verify-cold-v2", "--binary-sha256", self.binary,
                "--tool-sha256", sha(self.tool), "--registration-sha256", registration, "--output", str(pair),
                "--parent-id", f"{st.st_dev}:{st.st_ino}", "--receipt-sha256", sha(encoded(record))]
        saved = os.umask(0o077)
        try:
            log = io.StringIO()
            with patch.object(pwd, "getpwnam", return_value=pwd.getpwuid(os.getuid())), \
                    patch.object(sys, "argv", args), contextlib.redirect_stdout(log):
                runpy.run_path(str(reader), run_name="__main__")
            self.assertEqual(log.getvalue(), "cold-verified-v2 "+sha(encoded(record))+"\n")
        finally:
            os.umask(saved)

    def test_required_pins(self):
        for key in ("--retained-sha256", "--review-sha256", "--tool-sha256", "--retained-dsm-arch"):
            args = list(self.args)
            args[args.index(key)+1] = "armv8" if key.endswith("arch") else "f"*64
            self.assertNotEqual(self.call(args).returncode, 0)
            self.assertFalse(self.output.exists())

    def test_other_lifecycle(self):
        self.make_pair(b"raise SystemExit(8)\n")
        self.assertNotEqual(self.call().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_repacked_other_tool_still_needs_independent_reader_pin(self):
        original = sha(self.tool)
        self.tool = b"raise SystemExit(79)\n"
        self.make_pair()
        self.args[self.args.index("--tool-sha256")+1] = original
        self.assertNotEqual(self.call().returncode, 0)
        self.assertFalse(self.output.exists())

    def test_replacement_after_validating_package(self):
        main = spk["main"]
        scope = main.__globals__
        verify = scope.get("validate_payload")

        def changed(*args, **kwargs):
            data = verify(*args, **kwargs)
            other = self.root/"swap"
            other.write_bytes(self.archive.read_bytes())
            other.chmod(0o600)
            other.replace(self.archive)
            return data

        with patch.dict(scope, validate_payload=changed), patch.object(sys, "argv", [str(ENTRY), *self.args]), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as failure:
                main()
            self.assertEqual(failure.exception.code, 1)
        self.assertFalse(self.output.exists())

    def test_duplicate_approval_and_dangling_link(self):
        self.assertNotEqual(self.call(self.args+self.args[-4:-2]).returncode, 0)
        self.assertFalse(self.output.exists())
        self.output.symlink_to(self.root/"absent")
        self.assertNotEqual(self.call().returncode, 0)
        self.assertTrue(self.output.is_symlink())


if __name__ == "__main__":
    unittest.main()
