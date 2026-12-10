import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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
  async function configurePrimary() {
    for (const role of ["relay", "connector", "visitor"])
      await waitRow(role, "unconfigured");
    await waitRow("visitor-secondary", "running", "listener-bound");
    for (const role of ["relay", "connector", "visitor"]) {
      const prefix = role === "visitor" ? "frp-managed" : "frp-" + role;
      const control = (suffix) => page.locator("#" + prefix + "-" + suffix);
      await row(role).locator("a").click();
      assert.equal(
        await page.evaluate(() => document.activeElement.id),
        prefix + "-title",
      );
      const profile = options.configure[role];
      const fields = {
        relay: profile.relayIP,
        "relay-port": profile.relayPort,
        ca: profile.ca,
        cert: profile.certificate,
        key: profile.privateKey,
        token: profile.token,
        secret: profile.visitorSecret,
      };
      if (role !== "relay")
        fields["local-port"] =
          role === "visitor" ? profile.visitorPort : profile.targetPort;
      if (role === "visitor") fields["probe-sha256"] = profile.probeSHA256;
      const before = mutations.length;
      for (const [name, value] of Object.entries(fields))
        await control(name).fill(String(value));
      assert.equal(await control("save").isDisabled(), true);
      assert.equal(mutations.length, before);
      await control("review").check();
      const invalid = await control("save").evaluate((button) =>
        Array.from(button.form.querySelectorAll(":invalid"), (field) => field.id),
      );
      assert.deepEqual(invalid, [], role + " form invalid");
      const savedResponse = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname === "/api/frp-peer/" + role &&
          response.request().method() === "POST",
      );
      await control("save").click();
      const save = await savedResponse;
      const result = await save.json();
      assert.equal(save.status(), 200, role + " save: " + (result.code ?? "unknown"));
      assert.equal(result.state, "stopped", role + " save state");
      await waitRow(role, "stopped");
      assert.equal(await control("key").count(), 0);
      assert.equal(mutations.length, before + 1);
      await control("start").click();
      assert.equal(mutations.length, before + 1);
      await control("confirm").click();
      await waitRow(role, "running", role === "visitor" ? "probe-match" : null);
      assert.deepEqual(
        mutations.slice(before),
        ["save", "start"].map((action) => ({
          path: "/api/frp-peer/" + role,
          action,
          confirm: true,
        })),
      );
      await waitRow("visitor-secondary", "running", "listener-bound");
    }
    assert.equal(mutations.length, 6);
    const primary = options.configure.visitor;
    const readBodyHash = async (port) => {
      assert(Number.isInteger(port) && port >= 1024 && port <= 65535);
      const target = new URL("/.well-known/happy-frp-readiness", "http://127.0.0.1:" + port);
      const response = await fetch(target, {
        redirect: "error",
        headers: { Connection: "close" },
        signal: AbortSignal.timeout(2500),
      });
      assert.equal(response.status, 200);
      return createHash("sha256").update(Buffer.from(await response.arrayBuffer())).digest("hex");
    };
    assert.equal(await readBodyHash(primary.visitorPort), primary.probeSHA256);
    assert.equal(await readBodyHash(options.passivePort), primary.probeSHA256);
    await row("relay").locator("a").click();
    await page.locator("#frp-relay-revoke").click();
    assert.equal(mutations.length, 6);
    const revokeResponse = page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === "/api/frp-peer/relay" &&
        response.request().method() === "POST",
    );
    await page.locator("#frp-relay-confirm").click();
    assert.equal((await revokeResponse).status(), 200);
    await waitRow("relay", "revoked");
    await assert.rejects(readBodyHash(primary.visitorPort));
    assert.equal(await readBodyHash(options.passivePort), primary.probeSHA256);
    // frpc may retain its local listener while reconnecting or temporarily
    // withdraw it. An old positive result must expire in either case.
    const postRevoke = await page.waitForFunction(() => {
      const entry = document.querySelector('[data-frp-role="visitor"] dd');
      const state = entry?.dataset.state;
      const readiness = entry?.dataset.readiness;
      if (
        (state === "running" &&
          (readiness === "unverified" || readiness === "probe-failed")) ||
        state === "failed" ||
        state === "stopped"
      ) return { state, readiness };
      return false;
    }, undefined, { timeout: 12000 });
    console.log("Primary visitor after revoke:", await postRevoke.jsonValue());
    await waitRow("visitor-secondary", "running", "listener-bound");
    assert.deepEqual(mutations.slice(6), [
      { path: "/api/frp-peer/relay", action: "revoke", confirm: true },
    ]);

    console.log(
      "PASS actual owner Chromium: reviewed exact save/start and scoped relay revoke; primary route loses the owned target while secondary route keeps serving identical bytes",
    );
  }
  if (options.configure) await configurePrimary();
  else await verifyRecoverableTarget(page, row, waitRow, mutations);
} finally {
  await browser.close();
}

async function verifyRecoverableTarget(page, row, waitRow, mutations) {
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

  // Only delay one owned role's native GET. The B visitor must continue
  // receiving its normal native status while A's confirmation expires.
  const pattern = "**/api/frp-peer/visitor";
  const release = Promise.withResolvers();
  const stalled = Promise.withResolvers();
  let intercepted = false;
  const delay = async (route) => {
    if (route.request().method() === "GET" && !intercepted) {
      intercepted = true;
      stalled.resolve();
      await release.promise;
    }
    await route.continue().catch(() => {});
  };
  await page.route(pattern, delay);
  try {
    await page.locator("#frp-managed-stop").click();
    assert.equal(await page.locator("#frp-managed-confirm").count(), 1);
    await Promise.race([
      stalled.promise,
      page.waitForTimeout(3500).then(() => assert.fail("exact visitor poll did not stall")),
    ]);
    // Advance only the synthetic browser wall clock, leaving native timers
    // and monotonic time untouched. The still-rendered old confirm must
    // authorise no request even before the regular timeout callback.
    await page.evaluate(() => {
      const original = Date.now;
      window.happyFixtureRestoreWallClock = () => { Date.now = original; };
      Date.now = () => original() + 4000;
    });
    try {
      await page.locator("#frp-managed-confirm").click();
    } finally {
      await page.evaluate(() => {
        window.happyFixtureRestoreWallClock();
        delete window.happyFixtureRestoreWallClock;
      });
    }
    await waitRow("visitor", "unknown");
    await page.locator("#frp-managed-status-unavailable").waitFor();
    assert.equal(await page.locator("#frp-managed-state").count(), 0);
    assert.equal(await page.locator("#frp-managed-readiness").count(), 0);
    assert.equal(await page.locator("#frp-managed-confirm").count(), 0);
    assert.equal(mutations.length, 0);
    await waitRow("visitor-secondary", "running", "listener-bound");
    await page.locator("#frp-managed-retry-state").click();
    await waitRow("visitor", "running", "probe-match");
    assert.equal(await page.locator("#frp-managed-confirm").count(), 0);
    assert.equal(mutations.length, 0);
  } finally {
    release.resolve();
    await page.unroute(pattern, delay);
  }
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
    "PASS actual owner Chromium: elapsed wall time denies the old visitor A confirm before timer progress, while B remains current; explicit refresh then reviewed stop and restart",
  );
}
