// Real-browser check of the single-file first run against a running setup-mode instance.
//
// Usage (the driver is playwright-core; the executable is any Chromium browser):
//   HAPPY_BROWSER_DRIVER=/path/to/playwright-core/index.mjs \
//   HAPPY_BROWSER_EXECUTABLE="/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
//   node scripts/verify-first-run-browser.mjs https://localhost:17666 /private/file/with/the/setup/code
//
// The origin must be localhost, the instance must still be in setup mode (the
// code comes from `docker compose logs happy`), and only that origin is
// contacted. The setup code and the password are never printed.
//
// After the sign-in the same phone-sized page opens the assistant from the orb
// and uploads a file through the files form. If HAPPY_BROWSER_REPORT names a
// file, the uploaded file's name, size and digest are written there so that the
// caller can look for its bytes on the host directory.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [origin, codeFile] = process.argv.slice(2);
assert.equal(new URL(origin).hostname, "localhost");
assert.ok(process.env.HAPPY_BROWSER_DRIVER && process.env.HAPPY_BROWSER_EXECUTABLE,
  "set HAPPY_BROWSER_DRIVER (playwright-core module) and HAPPY_BROWSER_EXECUTABLE (a Chromium browser)");
const { chromium } = await import(pathToFileURL(process.env.HAPPY_BROWSER_DRIVER).href);
const code = readFileSync(codeFile, "utf8").trim().replace(/^.*setup code: /, "");
assert.match(code, /^[A-Z2-7]{8}(-[A-Z2-7]{8}){3}$/);
const words = ["amber", "basalt", "cinder", "fjord", "garnet", "harbor", "juniper", "lagoon", "marble", "orchid", "pebble", "saffron", "timber", "velvet", "willow", "zephyr"];
const pick = () => words[randomBytes(1)[0] % words.length];
const username = "browser-owner";
const password = Array.from({ length: 4 }, pick).join("-") + String(randomBytes(1)[0] % 90 + 10);

const browser = await chromium.launch({
  executablePath: process.env.HAPPY_BROWSER_EXECUTABLE,
  headless: true,
  args: ["--disable-background-networking", "--no-proxy-server"],
});
const report = [];
const pageErrors = [];
const step = (name) => { report.push(name); console.log("ok " + name); };
try {
  // 0. A browser that keeps a theme and a language from an earlier installation
  //    at this origin must still get the setup form, in every combination, at
  //    phone width, painted in that theme and written in that language.
  const themes = JSON.parse(readFileSync(new URL("../web/src/themes.json", import.meta.url), "utf8")).themes;
  const { locales } = await import(new URL("../web/src/preferences.ts", import.meta.url).href);
  const leads = new Set();
  for (const [theme, tokens] of Object.entries(themes)) {
    const kept = await browser.newContext({ viewport: { width: 390, height: 844 }, ignoreHTTPSErrors: true });
    await kept.route("**/*", (route) => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    for (const locale of locales) {
      const page = await kept.newPage();
      const label = theme + " " + locale;
      page.on("pageerror", (e) => pageErrors.push(label + ": " + e));
      await page.addInitScript((stored) => localStorage.setItem("happy.preferences", stored), JSON.stringify({ theme, locale }));
      await page.goto(origin);
      await page.locator("#first-run-form").waitFor();
      const seen = await page.evaluate(() => ({
        lang: document.documentElement.lang,
        background: getComputedStyle(document.documentElement).getPropertyValue("--bg").trim().toLowerCase(),
        overflow: document.documentElement.scrollWidth - window.innerWidth,
        lead: document.querySelector(".first-run > p")?.textContent ?? "",
        heights: [...document.querySelectorAll("#first-run-form input, #first-run-form button")].map((e) => e.getBoundingClientRect().height),
        rawCode: /first_run_|invalid_input/.test(document.body.innerText),
      }));
      assert.equal(seen.lang, locale, label + " keeps its language");
      assert.equal(seen.background, tokens.bg.toLowerCase(), label + " paints its theme");
      assert.ok(seen.overflow <= 0, label + " horizontal overflow " + seen.overflow);
      assert.ok(seen.lead.length > 0, label + " lead text");
      assert.ok(seen.heights.length === 6 && seen.heights.every((h) => h >= 44), label + " touch targets " + seen.heights.join(","));
      assert.equal(seen.rawCode, false, label + " shows a raw code");
      leads.add(seen.lead);
      await page.close();
    }
    await kept.close();
  }
  assert.equal(leads.size, locales.length, "every language has its own lead text");
  step(Object.keys(themes).length * locales.length + " stored theme and language combinations render the setup form at phone width");

  // 1. A phone-sized window: the setup form must be usable without horizontal scrolling.
  const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, ignoreHTTPSErrors: true, locale: "zh-CN" });
  await phone.route("**/*", (route) => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = await phone.newPage();
  page.setDefaultTimeout(20000);
  page.on("pageerror", (e) => pageErrors.push(String(e)));
  await page.goto(origin);
  await page.locator("#first-run-form").waitFor();
  assert.equal(await page.locator("#login-username").count(), 0, "sign-in form must not show before setup");
  assert.equal(await page.locator("#first-run-ticket").getAttribute("type"), "password");
  for (const id of ["ticket", "username", "display-name", "password", "confirm"]) {
    const box = await page.locator("#first-run-" + id).boundingBox();
    assert.ok(box && box.height >= 44 && box.width >= 250, id + " touch target " + JSON.stringify(box));
  }
  const submit = page.locator("#first-run-form button.primary");
  assert.ok((await submit.boundingBox()).height >= 44, "submit touch target");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, "horizontal overflow " + overflow);
  assert.ok((await page.locator("#first-run-form").innerText()).includes("docker compose logs happy"), "points at the service log");
  step("phone: setup form renders with 44px targets and no horizontal overflow");

  // 2. A wrong code is refused in the page's own words and nothing is submitted elsewhere.
  await page.locator("#first-run-ticket").fill("AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA");
  await page.locator("#first-run-username").fill(username);
  await page.locator("#first-run-display-name").fill("Browser Owner");
  await page.locator("#first-run-password").fill(password);
  await page.locator("#first-run-confirm").fill(password);
  const refused = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/setup/claim");
  await submit.click();
  assert.equal((await refused).status(), 409);
  await page.locator("#first-run-form [role=alert]").waitFor();
  const alert = await page.locator("#first-run-form [role=alert]").innerText();
  assert.ok(alert.length > 0 && !/first_run_|invalid_input/.test(alert) && !alert.includes(password), "refusal text");
  assert.equal(await page.locator("#first-run-username").inputValue(), username, "account fields survive a refusal");
  step("phone: wrong code refused with readable text, account kept");

  // 3. The real code finishes setup; the page waits by itself for the restarted sign-in page.
  await page.locator("#first-run-ticket").fill(code);
  const claim = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/setup/claim", { timeout: 60000 });
  await submit.click();
  assert.equal((await claim).status(), 200);
  await page.locator("#first-run-form").waitFor({ state: "detached", timeout: 30000 });
  const status = await page.locator(".first-run [role=status]").innerText();
  assert.ok(status.includes("设置完成"), "finished text: " + status);
  assert.equal(await page.locator("#first-run-ticket").count(), 0);
  await page.locator("#login-username").waitFor({ timeout: 90000 });
  assert.equal((await page.content()).includes(password), false, "password cleared");
  step("phone: claim accepted, page shows completion, then the sign-in form returns after the restart");

  // 4. Sign in on the same phone-sized page.
  const login = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/login");
  await page.locator("#login-username").fill(username);
  await page.locator("#login-password").fill(password);
  await page.locator("form:has(#login-username) button.primary").click();
  assert.equal((await login).status(), 200);
  await page.locator(".navigation-mobile-trigger").waitFor();
  assert.equal((await page.content()).includes("first-run-form"), false);
  step("phone: the new administrator signs in and reaches the console");

  // 5. The floating orb opens and closes the assistant inside the phone width.
  const fits = async (what) => {
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, what + " horizontal overflow " + overflow);
  };
  const inside = async (locator, what) => {
    const box = await locator.boundingBox();
    assert.ok(box && box.height >= 44, what + " touch target " + JSON.stringify(box));
    assert.ok(box.x >= 0 && box.x + box.width <= 390, what + " inside the phone width " + JSON.stringify(box));
  };
  const orb = page.locator("button.orb");
  await orb.waitFor({ state: "visible" });
  await inside(orb, "orb");
  await orb.click();
  const panel = page.locator("#assistant-panel");
  await panel.waitFor({ state: "visible" });
  await inside(panel, "assistant panel");
  assert.equal(await orb.getAttribute("aria-expanded"), "true");
  await fits("assistant open");
  await panel.locator("header button").click();
  await panel.waitFor({ state: "hidden" });
  assert.equal(await orb.getAttribute("aria-expanded"), "false");
  step("phone: the orb opens the assistant inside the phone width and closes it again");

  // 6. Upload a file through the files form: choose, send, review, confirm, see
  //    it listed. A library that was never used first goes through its own
  //    initialization review.
  const { messages } = await import(new URL("../web/src/locales.ts", import.meta.url).href);
  const { fileMessages } = await import(new URL("../web/src/file-browser-locales.ts", import.meta.url).href);
  const words = messages["zh-Hans"];
  const refusals = [];
  const fileAnswers = (r) => {
    if (new URL(r.url()).pathname.startsWith("/api/files/") && r.status() >= 400)
      refusals.push(r.status() + " " + new URL(r.url()).pathname);
  };
  await page.locator(".navigation-mobile-trigger").click();
  const navigation = page.locator("#main-navigation");
  await navigation.waitFor({ state: "visible" });
  const storage = navigation.locator("button.navigation-group-toggle[aria-controls='nav-group-storage']");
  if ((await storage.getAttribute("aria-expanded")) !== "true") await storage.click();
  await navigation.locator("button.navigation-destination", { hasText: words.navFiles }).click();
  await navigation.waitFor({ state: "hidden" });
  const picker = page.locator("#file-picker");
  const initialize = page.locator("#file-initialize");
  await Promise.race([initialize.waitFor({ state: "attached", timeout: 30000 }).catch(() => {}),
                      picker.waitFor({ state: "attached", timeout: 30000 }).catch(() => {})]);
  if (await initialize.count()) {
    await inside(initialize, "initialize");
    await initialize.click();
    const initReview = page.locator("#file-init-review");
    await initReview.waitFor({ state: "visible" });
    const start = initReview.locator(".actions button.primary");
    await inside(start, "start initialization");
    await start.click();
    await picker.waitFor({ state: "attached", timeout: 90000 });
    step("phone: the file library is initialized through its own review");
  } else await picker.waitFor({ state: "attached" });
  await fits("files");
  page.on("response", fileAnswers);
  const content = "Happy phone upload " + randomBytes(16).toString("hex") + "\n";
  const uploaded = "phone-upload-" + randomBytes(4).toString("hex") + ".txt";
  await picker.setInputFiles({ name: uploaded, mimeType: "text/plain", buffer: Buffer.from(content) });
  assert.equal(await page.locator("#file-name").inputValue(), uploaded, "the name follows the chosen file");
  for (const selector of ["#file-picker", "#file-name", "#file-upload"]) await inside(page.locator(selector), selector);
  await page.locator("#file-upload").click();
  const publish = page.locator("#file-publish");
  await publish.waitFor({ state: "visible", timeout: 60000 });
  await inside(publish, "publish");
  await publish.click();
  const review = page.locator("#file-review");
  await review.waitFor({ state: "visible" });
  const approve = review.locator(".actions button.primary");
  await inside(approve, "approve");
  assert.ok((await review.innerText()).includes(uploaded), "the review names the file");
  assert.equal((await page.content()).includes(content.trim()), false, "the review shows the file's name, not its bytes");
  await approve.click();
  // Only a listing row carries the per-file action buttons; the history table repeats the name.
  const row = page.locator("tbody tr").filter({ has: page.locator("button[id^='file-action-']"), hasText: uploaded });
  await row.waitFor({ state: "visible", timeout: 60000 });
  const listed = await row.innerText();
  assert.ok(listed.includes(uploaded) && listed.includes(fileMessages["zh-Hans"].active) && listed.includes(String(Buffer.byteLength(content))),
    "the file is listed as active with its size: " + listed);
  assert.equal(await row.locator("button[id^='file-download-']").isEnabled(), true, "the listed file can be downloaded");
  await review.waitFor({ state: "detached" });
  await fits("files after upload");
  assert.deepEqual(refusals, [], "file requests refused");
  step("phone: a file is chosen, sent, reviewed, confirmed and listed through the files form");

  // 7. The listed file downloads again with exactly the bytes that were sent.
  const digest = createHash("sha256").update(content).digest("hex");
  const handing = page.waitForEvent("download", { timeout: 60000 });
  await row.locator("button[id^='file-download-']").click();
  const saved = await handing;
  assert.equal(saved.suggestedFilename(), uploaded, "the download keeps the name");
  assert.equal(createHash("sha256").update(readFileSync(await saved.path())).digest("hex"), digest, "the download carries the uploaded bytes");
  if (process.env.HAPPY_BROWSER_REPORT)
    writeFileSync(process.env.HAPPY_BROWSER_REPORT, JSON.stringify({ name: uploaded, bytes: Buffer.byteLength(content), sha256: digest }));
  step("phone: the listed file downloads with exactly the bytes that were uploaded");
  assert.deepEqual(pageErrors, [], "page errors");
  await phone.close();

  // 8. A desktop-sized window signs in too.
  const desktop = await browser.newContext({ viewport: { width: 1280, height: 800 }, ignoreHTTPSErrors: true, locale: "en-US" });
  await desktop.route("**/*", (route) => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const wide = await desktop.newPage();
  wide.setDefaultTimeout(20000);
  await wide.goto(origin);
  await wide.locator("#login-username").waitFor();
  const second = wide.waitForResponse((r) => new URL(r.url()).pathname === "/api/login");
  await wide.locator("#login-username").fill(username);
  await wide.locator("#login-password").fill(password);
  await wide.locator("form:has(#login-username) button.primary").click();
  assert.equal((await second).status(), 200);
  await wide.locator("body").getByText(/Happy|大喜/).first().waitFor();
  step("desktop: sign-in works after the first run");
  await desktop.close();
  console.log("browser_first_run_verified " + report.length + " steps");
} finally {
  await browser.close();
}
