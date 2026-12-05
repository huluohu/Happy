"""Browser witness of one end-to-end file lifecycle against an isolated origin."""
import io
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright


def main():
    origin, ca, folder = sys.argv[1:]
    if not re.fullmatch(r"https://localhost:[0-9]{1,5}", origin):
        raise ValueError("owned localhost test only")
    if not re.fullmatch(r"浏览器 生命周期 [a-f0-9]{8}", folder):
        raise ValueError("owned folder names only")
    original = "待恢复 文档.bin"
    restored = "恢复 副本.bin"
    payload = bytes((3 * i) % 256 for i in range(8192))
    with TemporaryDirectory(prefix="happy-nextcloud-browser-") as tmp:
        nss = Path(tmp) / ".pki" / "nssdb"
        nss.mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{nss}", "--empty-password"], check=True)
        subprocess.run(["certutil", "-A", "-d", f"sql:{nss}", "-n", "Owned Happy test CA",
                        "-t", "C,,", "-i", ca], check=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("HAPPY_CHROMIUM_BINARY", "/usr/bin/chromium"),
                env=dict(os.environ, HOME=tmp),
                args=["--no-proxy-server", "--disable-background-networking"],
            )
            page = browser.new_page(viewport={"width": 1366, "height": 900})
            page.set_default_timeout(5000)
            page.goto(origin, wait_until="domcontentloaded")
            page.locator("#login-username").fill("dav-owner")
            page.locator("#login-password").fill("owned DAV fixture passphrase")
            page.locator("form").filter(has=page.locator("#login-username")).locator("button.primary").click()
            nav = page.locator('[aria-controls="nav-group-storage"]')
            nav.wait_for()
            if nav.get_attribute("aria-expanded") != "true":
                nav.click()
            page.locator("#nav-group-storage button.navigation-destination").filter(
                has=page.locator("span.navigation-module", has_text="M25")
            ).click()
            pane = page.get_by_test_id("dav-files")
            if pane.get_attribute("open") is None:
                pane.locator(":scope > summary").click()
            pane.get_by_test_id("dav-files-refresh").click()
            pane.get_by_role("button", name=re.compile(r": 已归档$")).click()
            pane.get_by_test_id("dav-mkdir-open").click()
            pane.get_by_test_id("dav-mkdir-name").fill(folder)
            pane.get_by_test_id("dav-mkdir-confirm").click()
            pane.get_by_test_id("dav-mkdir-created").wait_for()
            pane.get_by_role("button", name=re.compile(": " + re.escape(folder) + "$")).click()
            pane.get_by_test_id("dav-upload-open").click()
            pane.get_by_test_id("dav-upload-file").set_input_files(dict(
                name=original, mimeType="application/octet-stream", buffer=payload))
            pane.get_by_test_id("dav-upload-confirm").click()
            pane.get_by_test_id("dav-upload-created").wait_for()
            pane.get_by_test_id("dav-delete-open").and_(
                pane.get_by_role("button", name=re.compile(": " + re.escape(original) + "$"))
            ).click()
            pane.get_by_test_id("dav-delete-ack").check()
            pane.get_by_test_id("dav-delete-confirm").click()
            receipt = pane.get_by_test_id("dav-delete-receipt")
            receipt.wait_for()
            token = receipt.locator("code").inner_text()
            assert re.fullmatch(r"[0-9a-f]{64}", token)
            rows = pane.locator("ul > li")
            expect(rows.get_by_text(original, exact=True)).to_have_count(0)
            recovery = pane.get_by_test_id("dav-recovery")
            if recovery.get_attribute("open") is None:
                recovery.locator(":scope > summary").click()
            recovery.get_by_test_id("dav-recovery-id").fill(token)
            recovery.get_by_test_id("dav-recovery-preview").click()
            recovery.get_by_test_id("dav-recovery-reviewed").wait_for()
            recovery.get_by_test_id("dav-restore-copy-name").fill(restored)
            recovery.get_by_test_id("dav-restore-ack").check()
            recovery.get_by_test_id("dav-restore-confirm").click()
            recovery.get_by_test_id("dav-restore-done").wait_for()
            pane.get_by_test_id("dav-files-refresh").click()
            expect(rows.get_by_text(restored, exact=True)).to_be_visible()
            expect(rows.get_by_text(original, exact=True)).to_have_count(0)
            with page.expect_download() as event:
                pane.get_by_test_id("dav-tree-export").click()
            archive = event.value
            if archive.failure():
                raise AssertionError("Browser archive failed")
            with ZipFile(io.BytesIO(archive.path().read_bytes())) as z:
                assert z.read("files/" + restored) == payload
                assert "files/" + original not in z.namelist()
            if screenshot := os.environ.get("HAPPY_NEXTCLOUD_LIFECYCLE_SCREENSHOT"):
                pane.screenshot(path=screenshot, animations="disabled")
            browser.close()
    print("STOCK-NEXTCLOUD-BROWSER-FILE-LIFECYCLE-PASS")


if __name__ == "__main__":
    main()
