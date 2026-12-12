#!/usr/bin/env python3
"""Small offline tests. No Happy process, FRP process or socket."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().with_name("frp-native-local-profile.py")
PINS = {
    "amd64": ("522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
              "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89"),
    "arm64": ("b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644",
              "07d0a010dc60ba759d857365307a89dce1df215c5cdddee92ce355140461bf18"),
}


class NativeProfile(unittest.TestCase):
    def invoke(self, *, reject=False, arch="amd64", mode="tcp", target="14452", extra=()):
        args = [sys.executable, "-B", str(CLI), "--arch", arch, "--mode", mode,
                "--management-port", "16666", "--control-port", "14450",
                "--relay-port", "14451", "--approved-target-port", target, *extra]
        r = subprocess.run(args, capture_output=True, timeout=5)
        if reject:
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, b"")
            self.assertNotIn(b"UNRELATED", r.stderr)
        else:
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stderr, b"")
        return r.stdout

    def test_official_pairs_and_supported_modes(self):
        for arch, (client, server) in PINS.items():
            for mode in ("tcp", "stcp", "udp", "sudp"):
                with self.subTest(arch=arch, mode=mode):
                    fast = mode in ("stcp", "sudp")
                    raw = self.invoke(arch=arch, mode=mode, extra=["--fast-link"] if fast else [])
                    self.assertEqual(json.loads(raw), {
                        "version": 1, "serverBinary": "/usr/local/libexec/happy/frps",
                        "serverSHA256": server, "clientBinary": "/usr/local/libexec/happy/frpc",
                        "clientSHA256": client, "mode": mode, "fastLink": fast,
                        "controlPort": 14450, "relayPort": 14451, "targetPort": 14452,
                    })

    def test_scope_and_collisions(self):
        for port in ["14450", "14451", "16666", "1023", "65536", "+14452", "014452"]:
            self.invoke(reject=True, target=port)
        for extra in [["--smb-port", "14452"], ["--smb-port", "14450"],
                      ["--smb-port", "14451"], ["--smb-port", "16666"],
                      ["--arch=arm64"], ["--control-port", "14457"], ["--fast-link", "--fast-link"],
                      ["--server-binary", "/different"], ["--address", "127.0.0.1"]]:
            self.invoke(reject=True, extra=extra)
        self.invoke(reject=True, mode="xtcp")
        self.invoke(reject=True, arch="x86")
        self.invoke(target="65535", extra=["--smb-port", "1024"])

    def test_exact_readback_only(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base).resolve()
            folder = root / "private"
            folder.mkdir(mode=0o700)
            f = folder / "frp.json"
            check = ["--check-dir", str(folder)]
            self.invoke(reject=True, extra=check)
            raw = self.invoke()
            f.write_bytes(raw)
            f.chmod(0o600)
            before = f.stat()
            self.assertEqual(json.loads(self.invoke(extra=check)), {"matchesDraft": True})
            self.assertEqual(f.stat().st_ctime_ns, before.st_ctime_ns)
            self.assertEqual(f.read_bytes(), raw)
            self.invoke(reject=True, arch="arm64", extra=check)
            self.invoke(reject=True, target="14453", extra=check)
            self.invoke(reject=True, extra=[*check, "--fast-link"])
            self.invoke(reject=True, extra=["--check-dir", str(folder) + "/."])
            folder.chmod(0o755)
            self.invoke(reject=True, extra=check)
            folder.chmod(0o700)
            f.chmod(0o644)
            self.invoke(reject=True, extra=check)
            f.chmod(0o600)
            alias = root / "alias"
            alias.symlink_to(folder)
            self.invoke(reject=True, extra=["--check-dir", str(alias)])
            twin = root / "copy"
            twin.hardlink_to(f)
            self.invoke(reject=True, extra=check)
            f.unlink()
            f.symlink_to(twin)
            self.invoke(reject=True, extra=check)
            f.unlink()
            f.write_bytes(raw.replace(b"14452", b"14453"))
            f.chmod(0o600)
            self.invoke(reject=True, extra=check)
            f.write_bytes(b"UNRELATED")
            self.invoke(reject=True, extra=check)


if __name__ == "__main__":
    unittest.main()
