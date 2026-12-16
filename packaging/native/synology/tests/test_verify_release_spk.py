"""Check offline first-install receipts against synthetic SPKs. Never run a hook."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
STAGE = runpy.run_path(str(HERE/"prepare-stage.py"))
SPK = STAGE["SPK"]
VERSION = "1.2.3-7"
TARGETS = {"amd64": "x86_64", "arm64": "armv8"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def elf(machine):
    entry = 0x400078
    raw = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 2, machine, 1) + bytes(40))
    struct.pack_into("<QQ", raw, 24, entry, 64)
    struct.pack_into("<HHH", raw, 52, 64, 56, 1)
    return raw + struct.pack("<IIQQQQQQ", 1, 5, 120, entry, 0, 1, 1, 4096) + b"\0"


class VerifyReleaseSPK(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pair = dict(source="a"*40, tree="b"*40, binaries={}, artifacts=[])
        self.files = {}
        for name, pixels in SPK.ICONS.items():
            (self.root/name).write_bytes(
                b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"+struct.pack(">II", pixels, pixels)+bytes(9))
        for arch, target in TARGETS.items():
            bin = elf(SPK.MACHINES[arch])
            row = dict(version=VERSION, minimumDSM="7.0-40314", dsmArch=target,
                       revision=self.pair["source"], tree=self.pair["tree"], binarySHA256=digest(bin))
            content = STAGE["generated_content"](bin, row, self.root)
            archive = io.BytesIO()
            SPK.write_envelope(archive, content)
            path = self.root/f"Happy-{VERSION}-{target}.spk"
            path.write_bytes(archive.getvalue())
            self.files[target] = path
            self.pair["binaries"][arch] = digest(bin)
            self.pair["artifacts"].append(dict(platform="dsm", architecture=arch,
                path="/original/runner/path-not-mounted/"+path.name, sha256=digest(archive.getvalue())))

    def run_check(self, target, **kwargs):
        path = kwargs.get("path", self.files[target])
        pair = self.root/"dsm-pair.json"
        pair.write_bytes(json.dumps(self.pair).encode())
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        result = subprocess.run([sys.executable, "-IBS", str(HERE/"verify-release-spk.py"),
            "--spk", str(path), "--spk-sha256", kwargs.get("spk_pin", digest(path.read_bytes())),
            "--pair", str(pair), "--pair-sha256", kwargs.get("pair_pin", digest(pair.read_bytes())),
            "--dsm-arch", target, "--version", kwargs.get("version", VERSION)],
            capture_output=True, text=True, timeout=8)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
        return result

    def test_selected_spk_supplies_the_elf_pin_without_peer_or_producer_paths(self):
        for arch, target in TARGETS.items():
            with self.subTest(target=target):
                peer = next(p for k, p in self.files.items() if k != target)
                hidden = peer.with_suffix(".absent")
                peer.rename(hidden)
                try:
                    result = self.run_check(target)
                finally:
                    hidden.rename(peer)
                self.assertEqual(result.returncode, 0, result.stderr)
                out = json.loads(result.stdout)
                self.assertEqual(out["binarySHA256"], self.pair["binaries"][arch])
                self.assertEqual((out["version"], out["dsmArch"], out["elfArch"]), (VERSION, target, arch))
                self.assertEqual(out["scope"], "offline_release_spk_readback")
                self.assertFalse(out["installationVerified"])
                self.assertNotIn("path", out)

    def test_refuses_wrong_inputs_without_returning_an_elf_pin(self):
        for fault in (
                {"spk_pin": "f"*64}, {"pair_pin": "f"*64}, {"version": "1.2.3-8"},
                {"path": self.files["armv8"]}):
            with self.subTest(fault=fault):
                result = self.run_check("x86_64", **fault)
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
        self.pair["binaries"]["amd64"] = "e"*64
        result = self.run_check("x86_64")
        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
        self.assertIn("refused", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
