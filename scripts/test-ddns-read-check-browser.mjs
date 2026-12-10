import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
let raw = "";
for await (const chunk of process.stdin) raw += chunk;
const options = JSON.parse(raw);
assert.equal(new URL(options.origin).hostname, "127.0.0.1");
const { chromium } = await import(pathToFileURL(options.driver).href);
const browser = await chromium.launch({
  executablePath: options.chromium,
  headless: true,
  args: [
    "--disable-background-networking",
    "--no-proxy-server",
    "--ignore-certificate-errors-spki-list=" + options.pin,
  ],
});
try {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
  });
  await context.route("**/*", (route) =>
    new URL(route.request().url()).origin === options.origin
      ? route.continue()
      : route.abort(),
  );
  const page = await context.newPage();
  page.setDefaultTimeout(12000);
  page.on("console", (message) => {
    if (message.type() === "error") console.log("console:", message.text());
  });
  await page.goto(options.origin);
  await page.locator("#login-username").fill("tls-owner");
  await page.locator("#login-password").fill(options.password);
  const login = page.waitForResponse(
    (response) => new URL(response.url()).pathname === "/api/login",
  );
  await page.locator("form:has(#login-username) button.primary").click();
  assert.equal((await login).status(), 200);
  await page.locator(".navigation-mobile-trigger").click();
  const group = page.locator('[aria-controls="nav-group-network"]');
  if ((await group.getAttribute("aria-expanded")) === "false")
    await group.click();
  await page
    .locator(".navigation-destination")
    .filter({ hasText: "M01" })
    .click();
  const row = page.locator(".ddns-read-check");
  const request = (name) =>
    page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === "/api/ddns/read-check/" + name,
    );
  const prepared = request("prepare");
  await row.getByRole("button", { name: "安排一次只读检查" }).click();
  const prepareResponse = await prepared;
  assert.equal(prepareResponse.status(), 200);
  const review = await prepareResponse.json();
  assert.equal(review.recordName, "home.example");
  assert.equal(review.recordType, "A");
  assert.equal(
    await row.locator(".ddns-read-review time").innerText(),
    review.dueUTC,
  );
  const notice = await row.locator(".ddns-read-disclosure").innerText();
  assert.match(notice, /ipify/);
  assert.match(notice, /Cloudflare/);
  assert.match(notice, /各查一次/);
  assert.match(notice, /开始前可以取消/);
  const confirmed = request("enable");
  await row.getByRole("button", { name: "确认只读检查" }).click();
  const confirmResponse = await confirmed;
  assert.equal(confirmResponse.status(), 200);
  assert.equal((await confirmResponse.json()).state, "scheduled_read_only");
  const cancelCheck = request("cancel");
  await row.getByRole("button", { name: "取消待执行检查" }).click();
  const cancelled = await cancelCheck;
  assert.equal(cancelled.status(), 200);
  assert.equal((await cancelled.json()).state, "cancelled_before_read");
  await row.getByText("已取消，未发送查询", { exact: false }).waitFor();
  const statusAfterCancel = request("status");
  await row.getByRole("button", { name: "查看检查状态" }).click();
  assert.equal(
    (await (await statusAfterCancel).json()).state,
    "cancelled_before_read",
  );
  const prepareSecond = request("prepare");
  await row.getByRole("button", { name: "安排一次只读检查" }).click();
  const second = await prepareSecond;
  assert.equal(second.status(), 200);
  assert.notEqual((await second.json()).id, review.id);
  const enableSecond = request("enable");
  await row.getByRole("button", { name: "确认只读检查" }).click();
  assert.equal((await enableSecond).status(), 200);
  let status = "scheduled_read_only";
  for (
    let i = 0;
    i < 10 && ["scheduled_read_only", "reading_read_only"].includes(status);
    ++i
  ) {
    const waited = request("status");
    await row.getByRole("button", { name: "查看检查状态" }).click();
    const response = await waited;
    assert.equal(response.status(), 200);
    status = (await response.json()).state;
    if (["scheduled_read_only", "reading_read_only"].includes(status))
      await new Promise((done) => setTimeout(done, 150));
  }
  assert.equal(status, "manual_review_required");
  await row
    .getByText("发现差异，请另行审阅后手动更新", { exact: false })
    .waitFor();
  assert.equal(
    await row
      .locator("dd code")
      .allTextContents()
      .then((x) => x.join(",")),
    "8.8.8.8,1.1.1.1",
  );
  console.log(
    "Native Chromium DDNS: pending cancellation without query; new reviewed read requires separate manual update review",
  );
} finally {
  await browser.close();
}
