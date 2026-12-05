"""Owned Linux fixture only: exact app UI -> Chromium download -> independent ZIP reader."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import sync_playwright


def main():
    origin, ca = sys.argv[1:]
    if not origin.startswith("https://localhost:") or not origin.split(":")[-1].isdecimal():
        raise ValueError("owned localhost fixture required")
    with TemporaryDirectory(prefix="happy-zip-browser-") as temp:
        root = Path(temp)
        db = root / ".pki" / "nssdb"
        db.mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{db}", "--empty-password"], check=True)
        subprocess.run(
            ["certutil", "-A", "-d", f"sql:{db}", "-n", "Owned Happy TLS CA", "-t", "C,,", "-i", ca],
            check=True,
        )
        with sync_playwright() as app:
            browser = app.chromium.launch(
                executable_path=os.environ.get("HAPPY_CHROMIUM_BINARY", "/usr/bin/chromium"),
                env=dict(os.environ, HOME=temp),
                args=["--no-proxy-server", "--disable-background-networking"],
            )
            page = browser.new_page(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page.set_default_timeout(3500)
            page.goto(origin, wait_until="domcontentloaded")
            page.locator("#login-username").fill("dav-owner")
            page.locator("#login-password").fill("owned DAV fixture passphrase")
            page.locator("form").filter(has=page.locator("#login-username")).locator("button.primary").click()
            group = page.locator('[aria-controls="nav-group-storage"]')
            group.wait_for()
            if group.get_attribute("aria-expanded") != "true":
                group.click()
            page.locator("#nav-group-storage button.navigation-destination").filter(
                has=page.locator("span.navigation-module", has_text="M25")
            ).click()
            page.get_by_test_id("dav-files").locator(":scope > summary").click()
            page.get_by_test_id("dav-files-refresh").click()
            page.locator('[data-testid="dav-folder-open"][aria-label$=": 年度"]').click()
            page.locator('[data-testid="dav-folder-open"][aria-label$=": Q4"]').wait_for()
            with page.expect_download(timeout=6000) as event:
                page.get_by_test_id("dav-tree-export").click()
            download = event.value
            assert download.suggested_filename == "happy-webdav-tree.zip"
            local = root / download.suggested_filename
            download.save_as(local)
            with ZipFile(local) as archive:
                assert set(archive.namelist()) == {
                    "files/Q4/", "files/空 目录/", "files/Q4/审计 Q4.txt", "manifest.json"
                }
                assert archive.getinfo("files/空 目录/").is_dir()
                content = archive.read("files/Q4/审计 Q4.txt")
                assert content == b"actual nested bytes\x01\xaa"
                data = json.loads(archive.read("manifest.json"))
                assert data["version"] == 2
                assert data["files"][0]["sha256"] == hashlib.sha256(content).hexdigest()
            browser.close()
    print("CHROMIUM-TRUSTED-WEBDAV-TREE-ZIP-DOWNLOAD-PASS")


if __name__ == "__main__":
    main()
