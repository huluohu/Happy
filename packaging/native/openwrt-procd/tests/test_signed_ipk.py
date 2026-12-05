import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from test_stage import executable

script = Path(__file__).resolve().parents[1] / "build-signed-ipk-feed.py"
spec = importlib.util.spec_from_file_location("signed_ipk", script)
ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipk)


def members(contents):
    with tarfile.open(fileobj=io.BytesIO(contents), mode="r:gz") as archive:
        return {f.name.removeprefix("./"): (archive.extractfile(f).read(), f) for f in archive if f.isfile()}


class SignedIPKFeed(unittest.TestCase):
    def test_ipk_is_deterministic_keeps_config_and_contains_no_keys_or_data(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(62))
            h = hashlib.sha256(b.read_bytes()).hexdigest()
            first, index = ipk.make_ipk(b, h, "1.0.0-r1")
            self.assertEqual(ipk.make_ipk(b, h, "1.0.0-r1"), (first, index))
            self.assertIn(("SHA256sum: " + hashlib.sha256(first).hexdigest()).encode(), index)
            outer = members(first)
            self.assertEqual(set(outer), {"debian-binary", "control.tar.gz", "data.tar.gz"})
            self.assertEqual(outer["debian-binary"][0], b"2.0\n")
            control = members(outer["control.tar.gz"][0])
            self.assertEqual(set(control), {"control", "conffiles"})
            self.assertEqual(control["conffiles"][0], b"/etc/config/happy\n")
            self.assertIn(b"Architecture: x86_64\n", control["control"][0])
            self.assertIn(b"Depends: procd, uci, coreutils-stat\n", control["control"][0])
            data = members(outer["data.tar.gz"][0])
            self.assertEqual(data["usr/sbin/happy"][0], b.read_bytes())
            self.assertEqual(data["usr/sbin/happy"][1].mode, 0o755)
            self.assertEqual(data["usr/sbin/happy"][1].uid, 0)
            self.assertIn(b"option enabled '0'", data["etc/config/happy"][0])
            self.assertFalse(any("/state" in k or k.endswith((".pem", ".key")) for k in data))
            self.assertEqual(json.loads(data["usr/share/doc/happy/manifest.json"][0])["target"], "linux-amd64")

    def test_strict_index_never_selects_external_or_ambiguous_paths(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(62))
            package, index = ipk.make_ipk(b, hashlib.sha256(b.read_bytes()).hexdigest(), "1.0.0-r1")
            self.assertEqual(ipk.index_selection(index), (
                "happy_1.0.0-r1_x86_64.ipk", len(package), hashlib.sha256(package).hexdigest(),
            ))
            for wrong in (
                index + index, index.replace(b"Filename: happy_", b"Filename: ../happy_"),
                index.replace(b"Architecture: x86_64", b"Architecture: aarch64_generic"),
                index.replace(b"Filename:", b"Dup: thing\nFilename:"),
                index.replace(b"Size: " + str(len(package)).encode(), b"Size: 99999999999"),
            ):
                with self.assertRaises(ValueError):
                    ipk.index_selection(wrong)

    def test_ipk_rejects_wrong_digest_arch_version(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "happy"
            b.write_bytes(executable(183))
            digest = hashlib.sha256(b.read_bytes()).hexdigest()
            for d2, version in ((digest, "1.0.0-r1"), ("0"*64, "1.0.0-r1"), (digest, "../fake")):
                with self.assertRaises(ValueError):
                    ipk.make_ipk(b, d2, version)
