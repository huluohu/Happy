"""Independent Chromium witness on a throwaway, locally trusted Happy fixture."""
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def main():
    origin, ca, receipt, new_name = sys.argv[1:]
    if not re.fullmatch(r"https://localhost:[0-9]{1,5}", origin) or not re.fullmatch(r"[a-f0-9]{64}", receipt):
        raise ValueError("owned localhost test only")
    with TemporaryDirectory(prefix="happy-dav-copy-browser-") as tmp:
        root = Path(tmp)
        sql = root / ".pki" / "nssdb"
        sql.mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{sql}", "--empty-password"], check=True)
        subprocess.run(["certutil", "-A", "-d", f"sql:{sql}", "-n", "Owned Happy test CA",
                        "-t", "C,,", "-i", ca], check=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("HAPPY_CHROMIUM_BINARY", "/usr/bin/chromium"),
                env=dict(os.environ, HOME=tmp),
                args=["--no-proxy-server", "--disable-background-networking"],
            )
            page = browser.new_page(viewport={"width": 1366, "height": 900})
            page.set_default_timeout(3500)
            print("Chromium", browser.version)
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
            recovery = page.get_by_test_id("dav-recovery")
            if recovery.get_attribute("open") is None:
                recovery.locator(":scope > summary").click()
            page.get_by_test_id("dav-recovery-id").fill(receipt)
            page.get_by_test_id("dav-recovery-preview").click()
            page.get_by_test_id("dav-recovery-reviewed").wait_for()
            confirm = page.get_by_test_id("dav-restore-confirm")
            ack = page.get_by_test_id("dav-restore-ack")
            ack.check()
            expect(confirm).to_be_enabled()
            page.get_by_test_id("dav-restore-copy-name").fill(new_name)
            expect(confirm).to_be_disabled()
            ack.check()
            with page.expect_response(lambda response: response.url == origin + "/api/files/dav-source/write/recovery/restore") as captured:
                confirm.click()
            reply = captured.value
            assert reply.status == 201 and reply.json()["copyName"] == new_name
            page.get_by_test_id("dav-restore-done").wait_for()
            if screenshot := os.environ.get("HAPPY_DAV_COPY_SCREENSHOT"):
                recovery.screenshot(path=screenshot, animations="disabled")
            browser.close()
    print("CHROMIUM-TRUSTED-WEBDAV-RESTORE-AS-COPY-PASS")


if __name__ == "__main__":
    main()
