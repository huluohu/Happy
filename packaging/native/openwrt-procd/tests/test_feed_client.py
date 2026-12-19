"""Offline client handoff: no network, installed keys or package manager changes."""
import base64
import hashlib
import os
import runpy
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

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

    def prepare(self, keys, series="24.10", arch="x86_64", channel="stable", reject=False, feed_commit=()):
        result = subprocess.run([sys.executable, "-IBS", SCRIPT, "--output", self.out, "--series", series,
                                 "--arch", arch, "--channel", channel, *feed_commit, *keys], capture_output=True)
        self.assertEqual(result.returncode == 0, not reject, result.stderr)
        if not reject:
            return {str(p.relative_to(self.out)): p.read_bytes() for p in self.out.rglob("*") if p.is_file()}

    def device_facts(self, series, arch, *, target=None):
        release = self.root/"openwrt_release"
        arch_observation = self.root/"manager-arch"
        if target is None:
            target = {"x86_64": "x86/64", "aarch64_generic": "armsr/armv8"}[arch]
        version = {"25.12": "25.12.6", "24.10": "24.10.8"}[series]
        release.write_text(f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{version}'\n"
                           f"DISTRIB_REVISION='r12345-reference'\nDISTRIB_TARGET='{target}'\n"
                           f"DISTRIB_ARCH='{arch}'\nDISTRIB_DESCRIPTION='OpenWrt {version}'\nDISTRIB_TAINTS=''\n")
        arch_observation.write_text(arch+"\n" if series == "25.12" else
                                    f"arch all 1\narch noarch 1\narch {arch} 10\n")
        return release, arch_observation

    def device_cli(self, series, arch, facts, *extra):
        return subprocess.run([sys.executable, "-IBS", SCRIPT, "--series", series, "--arch", arch,
                               "--channel", "v1.2.3", "--feed-commit", "a"*40,
                               "--device-facts", *facts, *extra], capture_output=True)

    def test_exported_device_facts_check_both_native_series_and_architectures(self):
        for series in ("24.10", "25.12"):
            for arch in ("x86_64", "aarch64_generic"):
                with self.subTest(series=series, arch=arch):
                    facts = self.device_facts(series, arch)
                    self.assertEqual(
                        self.device_cli(series, arch, facts).stdout,
                        b"device-feed-inputs-match no-install-authority\n")
                    files = self.ipk if series == "24.10" else self.pem("apk")+self.pem("index")
                    stage = self.device_cli(series, arch, facts, "--output", self.out, *files)
                    self.assertEqual((stage.returncode, stage.stderr), (0, b""))
                    rel = "etc/opkg/happy.conf" if series == "24.10" else "etc/apk/repositories.d/happy.list"
                    dst = URL.removesuffix("openwrt-feed/")+"a"*40+f"/v1.2.3/{series}/{arch}"
                    expected = f"src/gz happy {dst}\n" if series == "24.10" else dst+"/packages.adb\n"
                    self.assertEqual((self.out/rel).read_text(), expected)
                    shutil.rmtree(self.out)

    def test_mismatched_or_incomplete_export_never_stages_a_feed(self):
        release, observation = self.device_facts("24.10", "x86_64")
        normal = (release.read_text(), observation.read_text())
        conflicting = [
            ("25.12", "x86_64", *normal),
            ("24.10", "aarch64_generic", *normal),
            ("24.10", "x86_64", normal[0].replace("OpenWrt", "Derivative"), normal[1]),
            ("24.10", "x86_64", normal[0].replace("24.10.8", "24.10-SNAPSHOT"), normal[1]),
            ("24.10", "x86_64", normal[0].replace("x86/64", "armsr/armv8"), normal[1]),
            ("24.10", "x86_64", normal[0]+"DISTRIB_ARCH='x86_64'\n", normal[1]),
            ("24.10", "x86_64", normal[0], normal[1]+"arch aarch64_generic 10\n"),
            ("24.10", "x86_64", normal[0], normal[1]+"arch x86_64 10\n"),
            ("24.10", "x86_64", normal[0], "arch all 1\narch noarch 1\n"),
        ]
        apk_release, apk_arch = self.device_facts("25.12", "aarch64_generic")
        conflicting += [("25.12", "aarch64_generic", apk_release.read_text(), wrong)
                        for wrong in ("aarch64\n", "x86_64\n", "aarch64_generic\nx86_64\n")]
        for series, arch, distro, architectures in conflicting:
            release.write_text(distro)
            observation.write_text(architectures)
            result = self.device_cli(series, arch, (release, observation), "--output", self.out,
                                     "--ipk", self.root/"absent-key", "a"*64)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertIn(b"device firmware or package architecture does not match the feed", result.stderr)
            self.assertFalse(self.out.exists())
        facts = self.device_facts("24.10", "x86_64")
        linked = self.root/"link"
        linked.symlink_to(facts[1])
        incomplete = self.device_cli("24.10", "x86_64", (facts[0], linked))
        self.assertEqual((incomplete.returncode, incomplete.stdout), (2, b""))
        self.assertNotIn(str(self.root).encode(), incomplete.stderr)
        repeated = self.device_cli("24.10", "x86_64", facts, "--device-facts", *facts)
        self.assertEqual((repeated.returncode, repeated.stdout), (2, b""))
        with_key = self.device_cli("24.10", "x86_64", facts, *self.ipk)
        self.assertEqual((with_key.returncode, with_key.stdout), (2, b""))
        self.assertFalse(self.out.exists())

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

    def test_signer_and_client_agree_before_material_is_written(self):
        feed = runpy.run_path(str(SCRIPT.with_name("release-feed.py")))

        apk, index = self.pem("apk"), self.pem("index")
        public = Path(apk[1]).read_bytes()
        alias = self.key("index-alias", public.replace(b"\n", b"\r\n"))
        self.assertNotEqual(apk[2], alias[2])
        malformed = self.key("bad-pem", b"not a PEM")
        invalid = self.key("bad-ipk", b"untrusted comment: bad\nYWJj\n")
        # The client accepts arbitrary comments in installed public keys, but
        # publishing must not export the operator's custom comment.
        stock_ipk = self.key("stock-ipk", b"untrusted comment: public key 0001020304050607\n"
                             + Path(self.ipk[1]).read_bytes().splitlines()[1] + b"\n")
        # No signing: inert inputs stand in for the three private files.
        raw = {role: base64.b64encode(("fixture-"+role).encode()).decode() for role in feed["KEYS"]}

        def options(published, a, b, c):
            env = {}
            for role, key in zip(feed["KEYS"], (a, b, c), strict=True):
                env[role+"_PUBLIC"] = base64.b64encode(Path(key[1]).read_bytes()).decode()
                env[role+"_PIN"] = key[2]
            with patch.dict(os.environ, env):
                return feed["signing_options"](published, raw)

        for case, second, third in (("alias", alias, stock_ipk), ("pem", malformed, stock_ipk),
                                    ("usign", index, invalid), ("usign-custom-comment", index, self.ipk),
                                    ("last-pin", index, [*stock_ipk[:2], "0"*64])):
            published = self.root/("material-"+case)
            published.mkdir()
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    options(published, apk, second, third)
                self.assertEqual(list(published.iterdir()), [])
        self.prepare(apk+["--index", *alias[1:]], "25.12", reject=True)
        published = self.root/"valid"
        published.mkdir()
        result = options(published, apk, index, stock_ipk)
        for role, key in zip(feed["KEYS"], (apk, index, stock_ipk), strict=True):
            private, args = result[role]
            self.assertEqual(private.read_bytes(), base64.b64decode(raw[role]))
            self.assertEqual(args[1].read_bytes(), Path(key[1]).read_bytes())
            self.assertEqual(args[3], key[2])

    def test_arguments_are_single_use_before_reading_keys_or_staging(self):
        main = runpy.run_path(str(SCRIPT))["main"]
        base = ["--series", "24.10", "--arch", "x86_64", "--channel", "v1.2.3", "--output", str(self.out)]
        pairs = [(["--series", "25.12"], ["--series", "24.10"]),
                 (["--arch", "x86_64"], ["--arch", "aarch64_generic"]),
                 (["--channel", "v1.2.3"], ["--channel=stable"]),
                 (["--output", str(self.out)], ["--output", str(self.root/"other")])]
        for role in ("--ipk", "--apk", "--index"):
            pairs.append(([role, self.ipk[1], "0"*64], [role, *self.ipk[1:]]))
        for first, replacement in pairs:
            for second in (first, replacement):
                rest = [x for i in range(0, len(base), 2) if base[i] != first[0] for x in base[i:i+2]]
                with self.subTest(option=first[0], same=first == second), \
                        patch.object(sys, "argv", [str(SCRIPT), *rest, *first, *second]), \
                        patch.object(sys, "stderr"), patch.dict(main.__globals__, files=self.fail, stage=self.fail):
                    with self.assertRaises(SystemExit) as error:
                        main()
                    self.assertEqual(error.exception.code, 2)

    def test_commit_urls_match_published_pins_without_changing_key_custody(self):
        commit = "a"*40
        valid = ("--feed-commit", commit)
        for pin in (commit[:39], commit.upper(), "0"*40, commit+"/v1.2.3", ""):
            self.prepare(self.ipk, channel="v1.2.3", feed_commit=("--feed-commit", pin), reject=True)
        self.prepare(self.ipk, feed_commit=valid, reject=True)
        self.prepare(self.ipk, channel="v1.2.3", feed_commit=valid+valid, reject=True)
        self.prepare(self.ipk[:2]+["0"*64], channel="v1.2.3", feed_commit=valid, reject=True)
        self.assertFalse(self.out.exists())
        base = URL.removesuffix("openwrt-feed/")+commit+"/v1.2.3/"
        ipk = self.prepare(self.ipk, channel="v1.2.3", feed_commit=valid)
        self.assertEqual(ipk["etc/opkg/happy.conf"], ("src/gz happy "+base+"24.10/x86_64\n").encode())
        self.assertEqual(ipk["etc/opkg/keys/0001020304050607"], Path(self.ipk[1]).read_bytes())
        self.out = self.root/"apk-client"
        apk, index = self.pem("apk"), self.pem("index")
        cfg = self.prepare(apk+index, "25.12", "aarch64_generic", "v1.2.3", feed_commit=valid)
        self.assertEqual(cfg["etc/apk/repositories.d/happy.list"], (base+"25.12/aarch64_generic/packages.adb\n").encode())
        self.assertEqual(cfg["etc/apk/keys/happy-apk.pem"], Path(apk[1]).read_bytes())
        self.assertEqual(cfg["etc/apk/keys/happy-index.pem"], Path(index[1]).read_bytes())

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
