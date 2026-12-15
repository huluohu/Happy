"""No keys, network, toolchain downloads, pushes or target devices."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1]/"release-feed.py"
spec = importlib.util.spec_from_file_location("openwrt_release", SCRIPT)
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)


class ReleaseFeed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        change = patch.object(feed, "ROOT", self.root)
        change.start()
        self.addCleanup(change.stop)
        self.v = "v1.2.3"
        self.files = self.fixture(self.v)

    def fixture(self, version):
        return {name: (version+":"+name).encode() for name in feed.layout(version)}

    def test_stable_fast_forward_and_frozen_version(self):
        first = feed.commit_feed(None, self.v, self.files)
        second = feed.commit_feed(first, "v1.10.0", self.fixture("v1.10.0"))
        self.assertEqual(feed.git("rev-parse", second+"^"), first)
        old = feed.tree_files(first)
        new = feed.tree_files(second)
        self.assertEqual(len(new), 34)
        for name, original in self.files.items():
            self.assertEqual(new[self.v+"/"+name], old["stable/"+name])
            self.assertEqual(feed.git("show", second+":"+self.v+"/"+name).encode(), original)
        for name in feed.layout("v1.10.0"):
            self.assertEqual(new["stable/"+name], new["v1.10.0/"+name])
        for arch in ("x86_64", "aarch64_generic"):
            self.assertIn(f"stable/25.12/{arch}/happy-1.10.0-r0-{arch}.apk", new)
            self.assertIn(f"stable/24.10/{arch}/happy_1.10.0-r0_{arch}.ipk", new)
            self.assertNotIn(f"stable/24.10/{arch}/happy_1.2.3-r0_{arch}.ipk", new)
        for bad in ("v1.10.0", "v1.9.9", "v1.10.1-rc1", "v02.1.0", "v1000000.0.0"):
            with self.assertRaises(ValueError):
                feed.commit_feed(second, bad, self.fixture(bad))

    def test_unrelated_or_incomplete_ref_rejected(self):
        rows = feed.plan({}, self.v, self.files)
        for changed in ({"README": "a"*40}, dict(rows, extra="a"*40),
                        {**rows, "stable/openwrt.json": "a"*40},
                        {k:v for k,v in rows.items() if "Packages.sig" not in k}):
            with self.assertRaises(ValueError):
                feed.plan(changed, "v2.0.0", self.fixture("v2.0.0"))

    def test_tag_event_policy(self):
        with patch.object(feed, "git", return_value="1"*40), patch.dict(
                os.environ, PROTECTED="true", GITHUB_REF="refs/tags/v1.2.3", GITHUB_EVENT_NAME="push"):
            feed.checked_event(self.v, "1"*40, True)
            for env in (dict(PROTECTED="false"), dict(GITHUB_EVENT_NAME="workflow_dispatch"),
                        dict(GITHUB_REF="refs/tags/v1.2.2")):
                with patch.dict(os.environ, env), self.assertRaises(ValueError):
                    feed.checked_event(self.v, "1"*40, True)
            with self.assertRaises(ValueError):
                feed.checked_event(self.v, "0"*40, True)

    def test_only_exact_feed_copies(self):
        sha = "a"*40
        root = self.root/"openwrt-feed"
        meta = {"sourceTree": "b"*40, "sourceCommit": sha, "version": self.v, "signed": True,
                "products": {"amd64":"1"*64, "arm64":"2"*64},
                "files": {Path(n).name:feed.sha256(b) for n,b in self.files.items()
                          if n.endswith((".apk", ".ipk"))}}
        self.files["openwrt.json"] = json.dumps(meta).encode()
        for name, data in self.files.items():
            feed.write(root/name, data)
        with patch.object(feed, "git", return_value="b"*40):
            pin, files = feed.bundle(root, self.v, sha)
            self.assertEqual(files, self.files)
            with patch.dict(os.environ, FEED_SHA256="0"*64), self.assertRaises(ValueError):
                feed.publish(self.root, self.v, sha)
            with patch.dict(os.environ, FEED_SHA256=pin):
                f = root/"24.10/x86_64/Packages.sig"
                f.write_bytes(b"other signature")
                with self.assertRaises(ValueError):
                    feed.publish(self.root, self.v, sha)
                f.unlink()
                f.symlink_to(root/"24.10/aarch64_generic/Packages.sig")
                with self.assertRaises(ValueError):
                    feed.bundle(root, self.v, sha)
                f.unlink()
                f.write_bytes(self.files["24.10/x86_64/Packages.sig"])
                meta["signed"] = False
                (root/"openwrt.json").write_text(json.dumps(meta))
                with self.assertRaises(ValueError):
                    feed.bundle(root, self.v, sha)

    def test_real_parser_contract_for_all_sign_and_verify_commands(self):
        # Run all five real parsers. Intentionally missing official archives
        # must stop inside their respective preflight, not in option parsing.
        keys = {key:(self.root/"absent", ["--public-key", self.root/"absent.pub",
                                         "--public-key-sha256", "d"*64]) for key in feed.KEYS}
        products = {a:self.root/a for a in feed.ARCH}
        common = ["--revision", "a"*40, "--version", "1.2.3-r0", "--amd64-sha256", "a"*64,
                  "--arm64-sha256", "b"*64]
        build = ["--native-version", self.v, "--relocated-product-pins", "a"*64+","+"b"*64]
        tools = {v:["--imagebuilder-release", v, "--amd64-imagebuilder", self.root/"x",
                    "--arm64-imagebuilder", self.root/"arm"] for v in ("25.12.6", "24.10.8")}
        commands = []
        def parse(script, *args):
            r = subprocess.run(["python3", "-IB", SCRIPT.parent/script, *args], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("usage:", r.stderr)
            commands.append((script, args[0]))
            if args[0] == "--verify":
                return "verified_openwrt_ipk_pair_sha256 " + args[args.index("--receipt-sha256")+1]
            if args[0] in ("--build-apk-indexes", "--verify-apk-indexes"):
                prefix = "openwrt_index_sha256 "
                rows = []
                if args[0].startswith("--verify"):
                    rows.append("verified_openwrt_pair_sha256 " + args[args.index("--receipt-sha256")+1])
                    prefix = "verified_"+prefix
                for label in feed.ARCH.values():
                    target = self.root/"indexes"/label/"packages.adb"
                    if not target.exists():
                        feed.write(target, label.encode())
                    rows.append(prefix + label+" "+feed.sha256(target.read_bytes()))
                return "\n".join(rows)
            apk = script.endswith("apks.py")
            target = self.root/("apks/openwrt-pair.json" if apk else "ipks/openwrt-ipk-pair.json")
            feed.write(target, b"parser fixture")
            return ("openwrt_pair_sha256 " if apk else "openwrt_ipk_pair_sha256 ")+feed.sha256(target.read_bytes())
        with patch.object(feed, "run", side_effect=parse):
            feed.signed_packages(self.root, tools, common, build, "c"*40, products, keys)
        self.assertEqual(len(commands), 5)
