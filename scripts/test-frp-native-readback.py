#!/usr/bin/env python3
"""Readback CLI contract with small synthetic inputs, never upstream qualification."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Output:
    def __init__(self):
        self.buffer = io.BytesIO()

    def isatty(self):
        return False


class Readback(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).with_name("frp-native-supplement.py")
        spec = importlib.util.spec_from_file_location("native_supplement", script)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.payload = self.root / "pair.tar"
        self.archive = self.root / "input.tar.gz"
        self.notice = b"local fixture"
        self.tool.LICENSE_SHA256 = sha(self.notice)

    def make(self, arch):
        machine = self.tool.PINS[arch][1]
        elf = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", machine) + bytes(44)
        data = {"frpc": elf + b"C", "frps": elf + b"S", "LICENSE": self.notice}
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, raw in data.items():
                entry = tarfile.TarInfo(f"frp_0.72.0_linux_{arch}/{name}")
                entry.size = len(raw)
                tar.addfile(entry, io.BytesIO(raw))
        self.args = ["--arch", arch, "--archive", str(self.archive)]
        self.pins = (sha(self.archive.read_bytes()), machine, sha(data["frpc"]), sha(data["frps"]))
        self.tool.PINS[arch] = self.pins
        self.original = self.invoke()
        self.payload.write_bytes(self.original)
        self.payload.chmod(0o600)

    def invoke(self, *extra, ok=True):
        out, err = Output(), io.StringIO()
        with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
            rc = self.tool.main(self.args + list(extra))
        self.assertEqual(rc, 0 if ok else 1, err.getvalue())
        if not ok:
            self.assertEqual(out.buffer.getvalue(), b"")
            self.assertTrue(err.getvalue())
        return out.buffer.getvalue()

    def check(self, *flags, ok=True):
        return self.invoke("--check-payload", str(self.payload), *flags, ok=ok)

    def test_exact_pair_and_client_modes(self):
        for arch in ("amd64", "arm64"):
            self.make(arch)
            for flags in [(), ("--client-only",)]:
                payload = self.invoke(*flags)
                self.payload.write_bytes(payload)
                before = self.payload.stat()
                record = json.loads(self.check(*flags))
                self.assertEqual(record, dict(arch=arch, version="0.72.0",
                    archiveSHA256=self.pins[0], payloadSHA256=sha(payload),
                    frpcSHA256=self.pins[2], frpsSHA256=None if flags else self.pins[3],
                    licenseSHA256=sha(self.notice)))
                self.assertEqual(self.payload.stat().st_ctime_ns, before.st_ctime_ns)
                self.assertEqual(self.payload.read_bytes(), payload)
                self.check(*(() if flags else ("--client-only",)), ok=False)
            self.args[1] = "arm64" if arch == "amd64" else "amd64"
            self.check(ok=False)

    def test_modified_header_files_sidecars_notice_padding_or_length(self):
        self.make("amd64")
        with tarfile.open(self.payload) as tar:
            offsets = [x.offset_data for x in tar if x.isfile()]
        for offset in [100, *offsets, -1]:
            raw = bytearray(self.original)
            raw[offset] ^= 1
            self.payload.write_bytes(raw)
            self.check(ok=False)
        for raw in (self.original[:-1], self.original + bytes(512), b""):
            self.payload.write_bytes(raw)
            self.check(ok=False)

    def test_missing_linked_or_replaced_path(self):
        self.make("amd64")
        source = self.payload.rename(self.root / "source")
        self.check(ok=False)
        self.payload.symlink_to(source)
        self.check(ok=False)
        self.payload.unlink()
        os.link(source, self.payload)
        self.check(ok=False)
        source.unlink()
        emit = self.tool.emit_payload

        def replace(*a, **kw):
            emit(*a, **kw)
            source.write_bytes(self.original)
            source.chmod(0o600)
            source.replace(self.payload)

        with patch.object(self.tool, "emit_payload", replace):
            self.check(ok=False)

    def test_private_staging_only(self):
        self.make("amd64")
        self.payload.chmod(0o644)
        self.check(ok=False)
        self.payload.chmod(0o600)
        self.root.chmod(0o755)
        self.check(ok=False)
        self.root.chmod(0o700)
        self.invoke("--check-payload", str(self.root) + "/./pair.tar", ok=False)
        self.invoke("--check-payload", "", ok=False)

    def test_rechecks_archive_and_both_pins(self):
        self.make("amd64")
        self.tool.PINS["amd64"] = (*self.pins[:3], "0" * 64)
        self.check(ok=False)
        self.tool.PINS["amd64"] = self.pins
        self.archive.write_bytes(b"invalid")
        self.check(ok=False)


if __name__ == "__main__":
    unittest.main()
