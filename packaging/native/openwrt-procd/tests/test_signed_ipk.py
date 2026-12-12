import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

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
            self.assertIn(b"Depends: procd, uci, coreutils-stat, ucode, ucode-mod-uci, coreutils-timeout\n", control["control"][0])
            data = members(outer["data.tar.gz"][0])
            self.assertEqual(data["usr/sbin/happy"][0], b.read_bytes())
            self.assertEqual(data["usr/sbin/happy"][1].mode, 0o755)
            self.assertEqual(data["usr/sbin/happy"][1].uid, 0)
            self.assertIn(b"option enabled '0'", data["etc/config/happy"][0])
            reader, metadata = data[ipk.STAGE.UCI_HELPER]
            self.assertEqual(reader, ipk.STAGE.UCI_HELPER_SOURCE.read_bytes())
            self.assertEqual((metadata.uid, metadata.gid, metadata.mode), (0, 0, 0o644))
            ipk.verify_split_reader_member(first, index)
            for changed in (None, b"changed"):
                rows = [(f.name.removeprefix("./"), f.mode, body) for name, (body, f) in data.items()
                        if name != ipk.STAGE.UCI_HELPER]
                if changed is not None:
                    rows.append((ipk.STAGE.UCI_HELPER, 0o644, changed))
                bad = ipk.tar_bytes([("debian-binary", 0o644, b"2.0\n"),
                                     ("control.tar.gz", 0o644, outer["control.tar.gz"][0]),
                                     ("data.tar.gz", 0o644, ipk.tar_bytes(rows))])
                with self.assertRaisesRegex(ValueError, "package-owned UCI helper"):
                    ipk.verify_split_reader_member(bad, index)

            self.assertFalse(any("/state" in k or k.endswith((".pem", ".key")) for k in data))
            self.assertEqual(json.loads(data["usr/share/doc/happy/manifest.json"][0])["target"], "linux-amd64")

    def test_feed_rejects_control_disagreement_and_noncanonical_control_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "happy"
            binary.write_bytes(executable(62))
            original, index = ipk.make_ipk(binary, hashlib.sha256(binary.read_bytes()).hexdigest(), "1.0.0-r1")
            outer = members(original)
            control = members(outer["control.tar.gz"][0])["control"][0]
            conf = ("conffiles", 0o644, b"/etc/config/happy\n")
            embedded = lambda body: ipk.tar_bytes([("control", 0o644, body), conf])
            cases = {
                "canonical": outer["control.tar.gz"][0],
                "package": embedded(control.replace(b"Package: happy", b"Package: other")),
                "version": embedded(control.replace(b"Version: 1.0.0-r1", b"Version: 2.0.0-r1")),
                "architecture": embedded(control.replace(b"Architecture: x86_64", b"Architecture: other")),
                "deps": embedded(control.replace(b", ucode-mod-uci", b"")),
                "timeout": embedded(control.replace(b", coreutils-timeout", b"")),
                "duplicate": ipk.tar_bytes([("control", 0o644, control), conf, ("control", 0o644, control)]),
                "alias": ipk.tar_bytes([("path/../control", 0o644, control), conf]),
                "oversize": gzip.compress(b"\0" * (1 << 18)),
            }
            pub = root / "operator.public"
            pub.write_bytes(b"owned test fixture, not a key")
            public_hash = hashlib.sha256(pub.read_bytes()).hexdigest()
            (root/"Packages.sig").write_bytes(b"non-signature; process is mocked")
            filename = ipk.index_selection(index)[0]
            for case, metadata in cases.items():
                with self.subTest(control=case):
                    package = ipk.tar_bytes([("debian-binary", 0o644, b"2.0\n"),
                                             ("control.tar.gz", 0o644, metadata),
                                             ("data.tar.gz", 0o644, outer["data.tar.gz"][0])])
                    # Rebind signed-index fixture to the exact new package bytes, leaving
                    # package/dependency identity fields unchanged.
                    remote_index = index.replace(f"Size: {len(original)}\n".encode(),
                                                 f"Size: {len(package)}\n".encode())
                    remote_index = remote_index.replace(hashlib.sha256(original).hexdigest().encode(),
                                                        hashlib.sha256(package).hexdigest().encode())
                    (root/"Packages.gz").write_bytes(gzip.compress(remote_index))
                    (root/filename).write_bytes(package)
                    with patch.object(ipk, "host_usign", return_value=root/"never-run"), \
                         patch.object(ipk.subprocess, "run") as verified:
                        if case == "canonical":
                            self.assertEqual(ipk.verify(root, root, pub, public_hash)["package"], filename)
                        else:
                            with self.assertRaisesRegex(ValueError, "IPK control archive"):
                                ipk.verify(root, root, pub, public_hash)
                        verified.assert_called_once()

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
