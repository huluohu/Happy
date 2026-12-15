"""Read-only source contract for the guide delivered with the native package."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BrowseGuide(unittest.TestCase):
    def test_offline_https_guide_matches_unit(self):
        packager = (ROOT/"scripts/native-packages.py").read_text()
        files = packager.split("NATIVE_OFFLINE_HELP = (", 1)[1].split("\n)", 1)[0]
        guide_path = "docs/native-linux-systemd.md"
        self.assertIn(repr(guide_path), files)
        guide = (ROOT/guide_path).read_text()
        self.assertIn("## 在浏览器登录 Linux HTTPS 候选版", guide)
        section = guide.split("## 在浏览器登录 Linux HTTPS 候选版", 1)[1].split("\n## ", 1)[0]
        unit = (ROOT/"packaging/native/linux-systemd/internal/native/assets/happy-https.service.in").read_text()
        fixed = re.search(r"--management-origin (\S+) ", unit)[1]
        listener = re.search(r"-listen (\S+) ", unit)[1]
        self.assertIn(f"[{fixed}/]({fixed}/)", section)
        self.assertIn(f"-L {listener}:{listener}", section)
        self.assertIn("StrictHostKeyChecking=yes", section)
        self.assertIn("sha256sum", section)
        self.assertIn("curl --disable", section)
        self.assertIn('--cacert "$PUBLIC_CA"', section)
        self.assertNotIn("--insecure", section)
        self.assertIn("不要复制", section)
        self.assertIn("management-tls.json", section)
        self.assertIn("PUBLIC_CA_SHA256", section)
        self.assertIn("owner", section)


if __name__ == "__main__":
    unittest.main()
