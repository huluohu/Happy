"""Offline client handoff: no network, installed keys or package manager changes."""
import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1]/"prepare-feed-client.py"
URL = "https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/"


class FeedClient(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root/"client"
        self.ipk = self.key("ipk", b"untrusted comment: fixture\n"+base64.b64encode(b"Ed"+bytes(range(40)))+b"\n")

    def key(self, role, data):
        file = self.root/role
        file.write_bytes(data)
        return ["--"+role, str(file), hashlib.sha256(data).hexdigest()]

    def pem(self, role):
        # Disposable public fixtures only. No private material is stored.
        process = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                                 capture_output=True, check=True)
        return self.key(role, subprocess.check_output(["openssl", "pkey", "-pubout"], input=process.stdout))

    def prepare(self, keys, series="24.10", arch="x86_64", channel="stable", reject=False):
        result = subprocess.run([sys.executable, "-IBS", SCRIPT, "--output", self.out, "--series", series,
                                 "--arch", arch, "--channel", channel, *keys], capture_output=True)
        self.assertEqual(result.returncode == 0, not reject, result.stderr)
        if not reject:
            return {str(p.relative_to(self.out)): p.read_bytes() for p in self.out.rglob("*") if p.is_file()}

    def test_apk_default_list_and_independent_public_keys(self):
        apk, index = self.pem("apk"), self.pem("index")
        bad = self.key("bad", b"private")
        for keys in (apk, index, apk+["--index", *apk[1:]], apk+index+self.ipk, apk+index[:2]+["0"*64],
                     ["--apk", *bad[1:]]+index):
            self.prepare(keys, "25.12", reject=True)
            self.assertFalse(self.out.exists())
        self.assertEqual(self.prepare(apk+index, "25.12", "aarch64_generic", "v1.2.3"), {
            "etc/apk/repositories.d/happy.list": (URL+"v1.2.3/25.12/aarch64_generic/packages.adb\n").encode(),
            "etc/apk/keys/happy-apk.pem": Path(apk[1]).read_bytes(),
            "etc/apk/keys/happy-index.pem": Path(index[1]).read_bytes()})

    def test_opkg_fingerprint_and_no_override(self):
        self.assertEqual(self.prepare(self.ipk), {
            "etc/opkg/happy.conf": ("src/gz happy "+URL+"stable/24.10/x86_64\n").encode(),
            "etc/opkg/keys/0001020304050607": Path(self.ipk[1]).read_bytes()})
        conf = self.out/"etc/opkg/happy.conf"
        conf.write_bytes(b"existing")
        self.prepare(self.ipk, reject=True)
        self.assertEqual(conf.read_bytes(), b"existing")

    def test_reject_cross_series_unknown_paths_and_unapproved_keys(self):
        link = self.root/"link"
        link.symlink_to(self.ipk[1])
        for options in (dict(series="25.12"), dict(arch="amd64"), dict(channel="stable/../v1.2.3"),
                        dict(channel="v1.2.3-rc1"), dict(channel="v1.02.3"), dict(channel="v10000.1.1"),
                        dict(channel="v0.0.0"), dict(series="23.05")):
            self.prepare(self.ipk, reject=True, **options)
        invalid = self.key("malformed", b"untrusted comment: bad\nYWJj\n")
        for keys in ([], ["--ipk", str(link), self.ipk[2]], self.ipk[:2]+["0"*64],
                     self.ipk+["--apk", *self.ipk[1:]], ["--ipk", *invalid[1:]]):
            self.prepare(keys, reject=True)
            self.assertFalse(self.out.exists())

    def test_empty_directory_or_dangling_link_is_not_replaced(self):
        self.out.mkdir()
        self.prepare(self.ipk, reject=True)
        self.assertEqual(list(self.out.iterdir()), [])
        self.out.rmdir()
        self.out.symlink_to(self.root/"unused")
        self.prepare(self.ipk, reject=True)
        self.assertTrue(self.out.is_symlink())
