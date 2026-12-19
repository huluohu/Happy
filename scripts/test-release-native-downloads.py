"""Verify the native Release download table without GitHub or publishing."""
from pathlib import Path
import re
import runpy
import unittest

m = runpy.run_path(str(Path(__file__).with_name("release-downloads.py")))

OPENWRT_KEYS = {
    "happy-openwrt-apk.pem", "happy-openwrt-index.pem", "happy-openwrt-ipk.pub",
}
METADATA = {"SHA256SUMS.release", "release.json"}
EXTRA = {"other.qpkg", "other.oci.tar", "restart-https-v2.json"}


def rows(tag, include_macos):
    version = tag[1:]
    return (
        ("Linux portable", f"happy-{tag}-linux-amd64.tar.gz", f"happy-{tag}-linux-arm64.tar.gz"),
        ("Linux systemd", f"happy-native-{tag}-linux-amd64.tar.gz", f"happy-native-{tag}-linux-arm64.tar.gz"),
    ) + ((
        ("macOS portable", f"happy-{tag}-darwin-amd64.tar.gz", f"happy-{tag}-darwin-arm64.tar.gz"),
    ) if include_macos else ()) + (
        ("OpenWrt 25.12 APK", f"happy-{version}-r0-x86_64.apk", f"happy-{version}-r0-aarch64_generic.apk"),
        ("OpenWrt 24.10 IPK", f"happy_{version}-r0_x86_64.ipk", f"happy_{version}-r0_aarch64_generic.ipk"),
    )


def asset_names(table):
    return {name for _, *pair in table for name in pair} | OPENWRT_KEYS | METADATA


class NativeDownloads(unittest.TestCase):
    def test_direct_links_match_signed_release_roster(self):
        for tag, include_macos in (("v0.1.1", False), ("v0.1.2", False), ("v1.2.3", True)):
            with self.subTest(tag=tag):
                roster = rows(tag, include_macos)
                expected = asset_names(roster)
                self.assertEqual(expected, m["scoped_linux_names"](tag) |
                                 m["router_names"](tag, signed=True) | METADATA)
                files = dict.fromkeys(expected | EXTRA, "1"*64)
                table = m["native_downloads"](tag, files)
                url = f"https://github.com/huluohu/Happy/releases/download/{tag}/"

                def link(name):
                    return f"[{name}]({url}{name})"

                for label, x86, arm in roster:
                    self.assertIn(f"| {label} | {link(x86)} | {link(arm)} |", table)
                for name in OPENWRT_KEYS | METADATA:
                    self.assertIn(link(name), table)
                links = re.findall(re.escape(url) + r"([^()\s]+)\)", table)
                self.assertCountEqual(links, expected)
                self.assertEqual(f"{tag}-darwin-" in table, include_macos)
                self.assertNotIn("raw.githubusercontent", table)

    def test_missing_sealed_asset_or_bad_tag_refused(self):
        for tag, include_macos in (("v0.1.1", False), ("v0.1.2", False), ("v1.2.3", True)):
            files = dict.fromkeys(asset_names(rows(tag, include_macos)), "1"*64)
            for missing in files.keys():
                with self.subTest(tag=tag, missing=missing), self.assertRaisesRegex(ValueError, "Missing sealed native download"):
                    m["native_downloads"](tag, {n: v for n, v in files.items() if n != missing})
        files = dict.fromkeys(asset_names(rows("v1.2.3", True)), "1"*64)
        for tag in ("v1.2.4", "other/tag", "v1.2.3\n"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                m["native_downloads"](tag, files)


if __name__ == "__main__":
    unittest.main()
