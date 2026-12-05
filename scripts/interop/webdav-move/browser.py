"""Independent Chromium witness on a throwaway, locally trusted Happy fixture."""
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def main():
    origin, ca, name, *folders = sys.argv[1:]
    old, new = folders or ["/验证/待归档", "/验证/历史 文件"]
    assert old.startswith("/") and new.startswith("/") and old != new
    old_parts = old[1:].split("/")
    if not re.fullmatch(r"https://localhost:[0-9]{1,5}", origin):
        raise ValueError("owned localhost test only")
    with TemporaryDirectory(prefix="happy-dav-move-browser-") as tmp:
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
            page.get_by_test_id("dav-files-refresh").click()
            for segment in old_parts:
                pane.get_by_role("button", name=re.compile(": " + re.escape(segment) + "$")).click()
            action = pane.get_by_test_id("dav-rename-open").and_(
                pane.get_by_role("button", name=re.compile(": " + re.escape(name) + "$"))
            )
            action.click()
            expect(pane.get_by_test_id("dav-rename-name")).to_have_value(name)
            confirm = pane.get_by_test_id("dav-rename-confirm")
            expect(confirm).to_be_disabled()
            destination = pane.get_by_test_id("dav-rename-destination")
            destination.fill(old + "/../" + new.rsplit("/", 1)[-1])
            expect(confirm).to_be_disabled()
            destination.fill(new)
            expect(pane.get_by_test_id("dav-rename-preview")).to_have_text(new + "/" + name)
            expect(confirm).to_be_enabled()
            with page.expect_response(lambda response: response.url == origin + "/api/files/dav-source/write/rename"
                                      and response.request.method == "POST") as captured:
                confirm.click()
            assert captured.value.status == 200, captured.value.status
            expect(pane.get_by_test_id("dav-rename-done")).to_contain_text(new + "/" + name)
            if screenshot := os.environ.get("HAPPY_DAV_MOVE_SCREENSHOT"):
                pane.screenshot(path=screenshot, animations="disabled")
            pane.get_by_test_id("dav-move-open-destination").click()
            expect(pane.get_by_text(name, exact=True)).to_be_visible()
            browser.close()
    print("CHROMIUM-TRUSTED-WEBDAV-MOVE-PASS")


if __name__ == "__main__":
    main()
