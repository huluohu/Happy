"""Verify the default native Release download table without GitHub or publishing."""
from pathlib import Path
import runpy
import unittest

m = runpy.run_path(str(Path(__file__).with_name("release-downloads.py")))
TAG = "v1.2.3"
TABLE = (
    ("Linux portable", "happy-v1.2.3-linux-amd64.tar.gz", "happy-v1.2.3-linux-arm64.tar.gz"),
    ("Linux systemd", "happy-native-v1.2.3-linux-amd64.tar.gz", "happy-native-v1.2.3-linux-arm64.tar.gz"),
    ("macOS portable", "happy-v1.2.3-darwin-amd64.tar.gz", "happy-v1.2.3-darwin-arm64.tar.gz"),
    ("OpenWrt 25.12 APK", "happy-1.2.3-r0-x86_64.apk", "happy-1.2.3-r0-aarch64_generic.apk"),
    ("OpenWrt 24.10 IPK", "happy_1.2.3-r0_x86_64.ipk", "happy_1.2.3-r0_aarch64_generic.ipk"),
)
ASSETS = {n for _, *pair in TABLE for n in pair} | {"SHA256SUMS.release", "release.json"}


class NativeDownloads(unittest.TestCase):
    def test_direct_links_match_release_roster(self):
        self.assertEqual(ASSETS, m["linux_names"](TAG) | m["router_names"](TAG) |
                         {"SHA256SUMS.release", "release.json"})
        pin = "1"*64
        files = dict.fromkeys(ASSETS | {"other.qpkg", "other.oci.tar", "restart-https-v2.json"}, pin)
        table = m["native_downloads"](TAG, files)

        def link(name):
            return f"[{name}](https://github.com/huluohu/Happy/releases/download/{TAG}/{name})"

        for label, x86, arm in TABLE:
            self.assertIn(f"| {label} | {link(x86)} | {link(arm)} |", table)
        for name in ("SHA256SUMS.release", "release.json"):
            self.assertIn(link(name), table)
        self.assertEqual(table.count("/releases/download/"), len(ASSETS))
        self.assertNotIn("raw.githubusercontent", table)

    def test_missing_sealed_asset_or_bad_tag_refused(self):
        files = dict.fromkeys(ASSETS, "1"*64)
        for missing in ASSETS:
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                m["native_downloads"](TAG, {n:v for n,v in files.items() if n != missing})
        for tag in ("v1.2.4", "other/tag", "v1.2.3\n"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                m["native_downloads"](tag, files)


if __name__ == "__main__":
    unittest.main()
