import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

let input = "";
for await (const part of process.stdin) input += part;
const options = JSON.parse(input);
for (const url of [options.origin, options.fixture]) {
  const target = new URL(url);
  assert.equal(target.hostname, "127.0.0.1");
}
const { chromium } = await import(pathToFileURL(options.driver).href);
const browser = await chromium.launch({
  executablePath: options.browser,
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
  page.setDefaultTimeout(7500);
  const mutations = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/frp-peer/") && request.method() === "POST") {
      const { action, confirm } = request.postDataJSON();
      mutations.push({ path, action, confirm });
    }
  });
  await page.goto(options.origin);
  await page.locator("#login-username").fill("frp-ui-owner");
  await page.locator("#login-password").fill(options.password);
  const login = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/login" &&
      response.request().method() === "POST",
  );
  await page.locator("form:has(#login-username) button.primary").click();
  assert.equal((await login).status(), 200);
  await page.locator(".navigation-mobile-trigger").click();
  const network = page.locator('[aria-controls="nav-group-network"]');
  if ((await network.getAttribute("aria-expanded")) === "false")
    await network.click();
  await page
    .locator(".navigation-destination")
    .filter({ hasText: "M23" })
    .click();
  const row = (role) => page.locator(`[data-frp-role="${role}"]`);
  const waitRow = (role, state, readiness) =>
    page.waitForFunction(
      ([role, state, readiness]) => {
        const entry = document.querySelector(`[data-frp-role="${role}"] dd`);
        return (
          entry?.dataset.state === state &&
          (readiness === null || entry?.dataset.readiness === readiness)
        );
      },
      [role, state, readiness],
      { timeout: 12000 },
    );
  for (const [role, state, ready = null] of [
    ["relay", "unconfigured"],
    ["connector", "running"],
    ["visitor", "running", "probe-match"],
    ["relay-secondary", "unconfigured"],
    ["connector-secondary", "running"],
    ["visitor-secondary", "running", "listener-bound"],
  ])
    await waitRow(role, state, ready);
  assert.equal(mutations.length, 0);
  await row("visitor").locator("a").click();
  assert.equal(
    await page.evaluate(() => document.activeElement.id),
    "frp-managed-title",
  );
  assert.equal(
    (await fetch(options.fixture + "/unavailable", { method: "POST" })).status,
    204,
  );
  await waitRow("visitor", "running", "probe-failed");
  await waitRow("visitor-secondary", "running", "listener-bound");
  await page.locator("#frp-managed-stop").click();
  assert.equal(mutations.length, 0);
  await page.locator("#frp-managed-confirm").click();
  await waitRow("visitor", "stopped");
  await waitRow("visitor-secondary", "running", "listener-bound");
  assert.equal(
    await row("visitor").locator("dd").getAttribute("data-readiness"),
    null,
  );
  assert.deepEqual(mutations, [
    { path: "/api/frp-peer/visitor", action: "stop", confirm: true },
  ]);
  // Restoring the target must not implicitly restart a stopped visitor.
  assert.equal(
    (await fetch(options.fixture + "/available", { method: "POST" })).status,
    204,
  );
  const restoredRead = await page.waitForResponse(
    response => new URL(response.url()).pathname === "/api/frp-peer/visitor" &&
      response.request().method() === "GET" && response.ok(),
  );
  assert.equal((await restoredRead.json()).state, "stopped");
  await waitRow("visitor", "stopped");
  await page.locator("#frp-managed-start").click();
  assert.equal(mutations.length, 1);
  await page.locator("#frp-managed-confirm").click();
  try {
    await waitRow("visitor", "running", "probe-match");
  } catch (err) {
    const entries = await page.locator("[data-frp-role] dd").evaluateAll(
      nodes => nodes.map(n => [n.dataset.state, n.dataset.readiness, n.textContent]),
    );
    console.error(JSON.stringify({entries, mutations}));
    throw err;
  }
  await waitRow("visitor-secondary", "running", "listener-bound");
  assert.deepEqual(mutations, [
    { path: "/api/frp-peer/visitor", action: "stop", confirm: true },
    { path: "/api/frp-peer/visitor", action: "start", confirm: true },
  ]);
  console.log(
    "PASS actual owner Chromium: six native role statuses and four managed roles running; isolated probe failure; reviewed visitor A stop and fresh restart preserve passive visitor B",
  );
} finally {
  await browser.close();
}
