#!/usr/bin/env node
"use strict";
// Actual management HTTP + real Gateway persistence. Synthetic identities and
// test-tag constructor adapter only. No signed-in browser, device, LAN or trust edits.
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path"),
  crypto = require("node:crypto"),
  readline = require("node:readline"),
  net = require("node:net");
const { spawn, spawnSync, execFileSync } = require("node:child_process");
const ROOT = path.resolve(__dirname, "..");
const { fixtureGoEnvironment } = require("./fixture-go-environment.cjs");
const { env: goEnv } = fixtureGoEnvironment(ROOT);
const options = {};
for (let i = 2; i < process.argv.length; i++) {
  assert.ok(["--out", "--case", "--build"].includes(process.argv[i]));
  const key = process.argv[i].slice(2);
  options[key] = key === "build" ? true : process.argv[++i];
}
assert.ok(options.out, "Fresh --out evidence directory required");
const OUT = path.resolve(ROOT, options.out),
  EVIDENCE = path.join(
    ROOT,
    ".superpowers/sdd/2026-11-09-controlled-wake-on-lan/task-5-evidence",
  );
assert.ok(OUT.startsWith(EVIDENCE + path.sep));
assert.ok(!fs.existsSync(OUT), "Never overwrite evidence");
fs.mkdirSync(OUT, { recursive: true });
const hash = (b) => crypto.createHash("sha256").update(b).digest("hex"),
  fileHash = (f) => hash(fs.readFileSync(f));
const git = (args) =>
  execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).trimEnd();
const source = () => {
  const files = git([
    "ls-files",
    "--cached",
    "--others",
    "--exclude-standard",
    "-z",
  ])
    .split("\0")
    .filter(
      (f) =>
        f &&
        (/^(internal|web\/src|web\/tests|scripts|cmd|packaging)\//.test(f) ||
          [
            "go.mod",
            "go.sum",
            "web/package.json",
            "web/package-lock.json",
          ].includes(f)),
    )
    .sort();
  return {
    head: git(["rev-parse", "HEAD"]),
    tree: git(["rev-parse", "HEAD^{tree}"]),
    dirty: git(["status", "--porcelain=v1"]),
    sha256: Object.fromEntries(
      files.map((f) => [f, fileHash(path.join(ROOT, f))]),
    ),
  };
};
const env = {
  ...goEnv,
  PATH:
    "/Volumes/ssd/Workspace/Happy-rebuild-20261107/toolchains/node-v24.22.2-darwin-arm64/bin" +
    path.delimiter +
    goEnv.PATH,
  TMPDIR: "/var/folders/d0/sy5xx9_d1xd17_wr1077jslm0000gn/T/",
};
delete env.GOTMPDIR;
const BIN = path.join(ROOT, ".cache/wol-browser-fixture.test"),
  PLAYWRIGHT =
    "/Users/guxiaolong/Library/Python/3.9/lib/python/site-packages/playwright/driver/package",
  CHROMIUM =
    "/Users/guxiaolong/Library/Caches/ms-playwright/chromium_headless_shell-1208/chrome-headless-shell-mac-arm64/chrome-headless-shell";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = {
  started: new Date().toISOString(),
  command: process.argv,
  sourceBefore: source(),
  class:
    "actual management HTTP browser + actual Gateway + constructor-only synthetic loopback adapter",
  commands: [],
  cases: [],
  limitations: [
    "No production Interfaces invoked or NIC enumeration",
    "Synthetic RFC1918 logical target mapped only to an owned 127.0.0.1 ephemeral receiver; not production NIC confinement or physical broadcast",
    "No LAN/device wake, online/delivery inference or real credentials",
    "No strict business HTTPS browser, AX/screen reader, OS native popup, IME, true zoom or physical touch/device qualification",
    "No final check.sh, standalone native aggregate, whole-clone static audit or final product/package build in phase A",
  ],
};
let browser,
  fixture,
  ready,
  context,
  page,
  sequence = 0,
  item;
const pending = new Map();
function runCommand(name, bin, args) {
  const started = new Date().toISOString();
  const r = spawnSync(bin, args, {
    cwd: ROOT,
    env,
    encoding: "utf8",
    timeout: 1200000,
    maxBuffer: 32 * 1024 * 1024,
  });
  fs.writeFileSync(
    path.join(OUT, name + ".log"),
    (r.stdout || "") + (r.stderr || "") + "\nexit=" + r.status + "\n",
  );
  report.commands.push({
    command: [bin, ...args],
    started,
    finished: new Date().toISOString(),
    exit: r.status,
    signal: r.signal,
    log: name + ".log",
    sha256: fileHash(path.join(OUT, name + ".log")),
  });
  assert.equal(r.status, 0, name + " failed");
}
async function control(action, more = {}) {
  const id = ++sequence;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(Error("private command timeout " + action));
    }, 15000);
    pending.set(id, (v) => {
      clearTimeout(timer);
      resolve(v);
    });
    fixture.stdin.write(JSON.stringify({ id, action, ...more }) + "\n");
  });
}
async function until(fn, label) {
  const end = Date.now() + 12000;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await sleep(50);
  }
  throw Error("Timed out: " + label);
}
const observe = () => control("observe");
const events = (o, p) => o.events.filter((e) => e.path === "/api/" + p);
const jobs = (o) => o.state.jobs.filter((j) => j.operation === "wol.send");
async function start() {
  ready = null;
  let output = "";
  fixture = spawn(
    BIN,
    ["-test.run=^TestWOLBrowserFixture$", "-test.timeout=20m", "-test.v"],
    {
      cwd: ROOT,
      env: {
        ...env,
        HAPPY_WOL_BROWSER_FIXTURE: "1",
        HAPPY_WOL_BROWSER_ASSETS: path.join(ROOT, "web/dist"),
      },
      stdio: ["pipe", "pipe", "pipe", "pipe"],
    },
  );
  fixture.stdout.on("data", (b) => (output += b));
  fixture.stderr.on("data", (b) => (output += b));
  fixture.on("error", (e) => {
    output += e.stack;
  });
  readline.createInterface({ input: fixture.stdio[3] }).on("line", (line) => {
    const v = JSON.parse(line);
    if (v.ready) ready = v;
    else if (pending.has(v.id)) {
      pending.get(v.id)(v);
      pending.delete(v.id);
    }
  });
  await until(() => {
    if (fixture.exitCode !== null) throw Error(output);
    return ready;
  }, "fixture ready");
  item.fixture = {
    origin: ready.origin,
    receiver: ready.receiver,
    mapping: ready.mapping,
    productionInterfacesInvoked: ready.productionInterfacesInvoked,
  };
  item.fixtureOutput = () => output;
}
async function stop() {
  await context?.close();
  context = null;
  page = null;
  if (fixture) {
    if (fixture.exitCode === null && fixture.signalCode === null) {
      await control("release");
      await control("stop");
      await until(
        () => fixture.exitCode !== null || fixture.signalCode !== null,
        "fixture stopped",
      );
    }
    item.fixtureExit = { exit: fixture.exitCode, signal: fixture.signalCode };
    assert.equal(fixture.exitCode, 0);
    assert.equal(fixture.signalCode, null);
    item.fixtureLog = item.name.replaceAll("/", "-") + ".fixture.log";
    fs.writeFileSync(path.join(OUT, item.fixtureLog), item.fixtureOutput());
    delete item.fixtureOutput;
    const server = net.createServer();
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(Number(new URL(ready.origin).port), "127.0.0.1", resolve);
    });
    await new Promise((r) => server.close(r));
    item.portRebound = true;
    fixture = null;
  }
}
async function login(who = "fixture-owner") {
  await page.locator("#login-username").fill(who);
  await page.locator("#login-password").fill(ready.password);
  await page.locator(".login button.primary").click();
  await page.locator("#login-username").waitFor({ state: "hidden" });
  await page.locator("#top-locale").selectOption("en");
}
async function open() {
  context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    reducedMotion: "reduce",
  });
  await context.addInitScript(() =>
    localStorage.setItem(
      "happy.preferences",
      JSON.stringify({ locale: "en", theme: "jize", orb: true }),
    ),
  );
  page = await context.newPage();
  page.setDefaultTimeout(8000);
  item.browserRequests = [];
  item.browserFailures = [];
  item.pageErrors = [];
  page.on("request", (r) => {
    if (new URL(r.url()).pathname.startsWith("/api/"))
      item.browserRequests.push({
        method: r.method(),
        path: new URL(r.url()).pathname,
      });
  });
  page.on("requestfailed", (r) =>
    item.browserFailures.push({
      path: new URL(r.url()).pathname,
      error: r.failure()?.errorText,
    }),
  );
  page.on("pageerror", (e) => item.pageErrors.push(e.message));
  page.on("dialog", () => item.pageErrors.push("Unexpected native dialog"));
  await page.goto(ready.origin);
  await login();
  await navWOL();
}
async function navWOL() {
  if (await page.locator("button[aria-controls=main-navigation]").isVisible())
    await page.locator("button[aria-controls=main-navigation]").click();
  if (
    (await page
      .locator("[aria-controls=nav-group-devices]")
      .getAttribute("aria-expanded")) === "false"
  )
    await page.locator("[aria-controls=nav-group-devices]").click();
  await page
    .locator("#nav-group-devices button")
    .filter({ hasText: "M15" })
    .click();
  await page.locator(".wol-view").waitFor({ state: "visible" });
}
async function navAway() {
  if (await page.locator("button[aria-controls=main-navigation]").isVisible())
    await page.locator("button[aria-controls=main-navigation]").click();
  await page
    .locator("#main-navigation .navigation-destination")
    .first()
    .click();
  await page.locator(".wol-view").waitFor({ state: "hidden" });
}
const NAME = "owned-sleeping-device-abcdefghijklmnopqrstuvwxyz";
assert.equal(NAME.length, 48);
async function fill(name = NAME) {
  await page.locator("#wol-name").fill(name);
  await page.locator("#wol-mac").fill("02:11:22:33:44:55");
  await page.locator("#wol-interfaceName").fill(ready.interfaceName);
  await page.locator("#wol-sourceIPv4").fill("192.168.44.2");
  await page.locator("#wol-subnetCIDR").fill("192.168.44.0/24");
  await page.locator("#wol-destinationIPv4").fill("192.168.44.3");
  await page.locator(".wol-view form input[type=checkbox]").check();
}
async function approve() {
  await page.locator("#wol-review button.primary").click();
  await page.locator("#wol-review").waitFor({ state: "detached" });
}
async function save(name = NAME) {
  await fill(name);
  await page.locator("#wol-preview").click();
  await page.locator("#wol-review").waitFor();
  await approve();
  await page.locator("#wol-send-" + name).waitFor();
  await until(
    () => page.locator("#wol-send-" + name).isEnabled(),
    "saved controls enabled",
  );
}
async function preview(name = NAME) {
  await page.locator("#wol-send-" + name).click();
  await page.locator("#wol-review").waitFor();
  await until(
    () => page.locator("#wol-review button.primary").isEnabled(),
    "approval enabled",
  );
  const p = events(await observe(), "wol/send-preview").at(-1).response;
  assert.equal(p.wol.target.payloadBytes, 102);
  assert.equal(p.wol.target.datagrams, 1);
  assert.equal(p.wol.target.config.destinationIPv4, "192.168.44.3");
  assert.match(await page.locator("#wol-review").innerText(), /102/);
  return p;
}
async function cancel(launcher = "wol-send-" + NAME) {
  await page.locator("#wol-review button:not(.primary)").click();
  await page.locator("#wol-review").waitFor({ state: "detached" });
  await until(
    () => page.evaluate((id) => document.activeElement?.id === id, launcher),
    "focus restored to " + launcher,
  );
}
async function readTerminal() {
  await until(
    async () => jobs(await observe()).every((j) => j.status !== "running"),
    "terminal durable state",
  );
  await page.locator("#wol-check-original").click();
  await until(
    () => page.locator("#wol-check-original").isEnabled(),
    "typed receipt read",
  );
  return observe();
}
async function noExtra(count = 1) {
  const before = await observe();
  await sleep(500);
  const after = await observe();
  assert.equal(after.adapter.writes, count);
  assert.equal(after.adapter.packets.length, count);
  assert.equal(
    events(after, "wol/send-execute").length,
    events(before, "wol/send-execute").length,
  );
  return after;
}
function checkPackets(o, count) {
  assert.equal(o.adapter.writes, count);
  assert.equal(o.adapter.packets.length, count);
  const expected = Buffer.concat([
    Buffer.alloc(6, 255),
    ...Array.from({ length: 16 }, () => Buffer.from([2, 17, 34, 51, 68, 85])),
  ]).toString("hex");
  for (const packet of o.adapter.packets) {
    assert.equal(packet.hex, expected);
    assert.match(packet.source, /^127\.0\.0\.1:/);
    assert.equal(packet.destination, ready.receiver);
  }
  for (const target of o.adapter.targets) {
    assert.equal(target.Config.DestinationIPv4, "192.168.44.3");
    assert.equal(target.PayloadBytes, 102);
    assert.equal(target.Datagrams, 1);
  }
  item.packetAssertion = {
    expectedHex: expected,
    length: 102,
    physicalReceiver: ready.receiver,
    observedCount: count,
    noSecondDatagramObservationMs: 500,
  };
}
async function screenshot(name, fullPage = true) {
  const file = name + ".png";
  await page.screenshot({ path: path.join(OUT, file), fullPage });
  (item.screenshots ??= []).push(file);
}
// A viewport-fixed trigger detached from its scrolling header obscures these
// real review headings/controls when they reach the top edge (M1 regression).
async function exposed(selector, label, align = false) {
  if (align)
    await page
      .locator(selector)
      .evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
  const geometry = await page.locator(selector).evaluate((el) => {
    const rect = el.getBoundingClientRect(),
      trigger = document.querySelector(".navigation-mobile-trigger"),
      header = document.querySelector(".console-topbar"),
      nav = trigger.getBoundingClientRect(),
      bar = header.getBoundingClientRect(),
      overlapWidth = Math.max(
        0,
        Math.min(rect.right, nav.right) - Math.max(rect.left, nav.left),
      ),
      overlapHeight = Math.max(
        0,
        Math.min(rect.bottom, nav.bottom) - Math.max(rect.top, nav.top),
      ),
      x = Math.max(0, rect.left + 2),
      y = Math.max(0, rect.top + Math.min(10, rect.height / 2)),
      hit = document.elementFromPoint(x, y);
    return {
      target: rect.toJSON(),
      trigger: nav.toJSON(),
      header: bar.toJSON(),
      scrollY,
      viewportHeight: innerHeight,
      overlapArea: overlapWidth * overlapHeight,
      leadingPointExposed: hit === el || el.contains(hit),
      triggerWithinHeader:
        nav.left >= bar.left &&
        nav.right <= bar.right &&
        nav.top >= bar.top &&
        nav.bottom <= bar.bottom,
      focused: document.activeElement?.id || document.activeElement?.tagName,
    };
  });
  (item.geometry ??= []).push({ label, ...geometry });
  if (selector !== ".navigation-mobile-trigger")
    assert.equal(geometry.overlapArea, 0, label + ": navigation overlap");
  assert.equal(geometry.leadingPointExposed, true, label + ": leading pixels");
  assert.equal(geometry.triggerWithinHeader, true, label + ": reserved header");
  // Chromium rounds scrollIntoView's document offset to integer CSS pixels.
  // Permit <=1px alignment rounding, but no trigger intersection at all.
  assert.ok(geometry.target.top >= -1, label + ": above viewport");
  assert.ok(
    geometry.target.bottom <= geometry.viewportHeight + 1,
    label + ": below viewport",
  );
  return geometry;
}
async function drawerKeyboard() {
  const trigger = page.locator(".navigation-mobile-trigger");
  await trigger.focus();
  await exposed(".navigation-mobile-trigger", "drawer trigger in header");
  await trigger.press("Enter");
  const drawer = page.locator("#main-navigation");
  assert.equal(await drawer.getAttribute("aria-modal"), "true");
  assert.equal(await page.locator("main").evaluate((el) => el.inert), true);
  assert.equal(
    await page.evaluate(() => document.body.style.overflow),
    "hidden",
  );
  assert.equal(
    await page.locator(":focus").getAttribute("aria-current"),
    "page",
  );
  const buttons = drawer.locator("button:visible, a:visible");
  await buttons.last().focus();
  await page.keyboard.press("Tab");
  assert.equal(
    await buttons.first().evaluate((el) => el === document.activeElement),
    true,
  );
  await page.keyboard.press("Shift+Tab");
  assert.equal(
    await buttons.last().evaluate((el) => el === document.activeElement),
    true,
  );
  await page.keyboard.press("Escape");
  await until(
    () => trigger.evaluate((el) => el === document.activeElement),
    "drawer Escape restores trigger",
  );
  assert.equal(await trigger.getAttribute("aria-expanded"), "false");
  assert.equal(await page.locator("main").evaluate((el) => el.inert), false);
  assert.equal(await page.evaluate(() => document.body.style.overflow), "");
  await trigger.press("Enter");
  await drawer.locator(".navigation-toggle").press("Enter");
  await until(
    () => trigger.evaluate((el) => el === document.activeElement),
    "drawer close restores trigger",
  );
  assert.equal(await trigger.getAttribute("aria-expanded"), "false");
  assert.equal(await page.locator("main").evaluate((el) => el.inert), false);
  assert.equal(await page.evaluate(() => document.body.style.overflow), "");
}
async function caseRun(name, fn) {
  if (
    options.case &&
    name !== options.case &&
    !name.startsWith(options.case + "/")
  )
    return;
  item = { name, started: new Date().toISOString(), assertions: [] };
  report.cases.push(item);
  console.log("CASE " + name);
  try {
    await start();
    await open();
    await fn();
    item.final = await observe();
    assert.deepEqual(item.pageErrors, []);
    item.status = "pass";
  } catch (e) {
    item.status = "fail";
    item.error = e.stack;
    console.error(e.stack);
    if (page)
      await screenshot(name.replaceAll("/", "-") + "-failure").catch(() => {});
    if (fixture && fixture.exitCode === null)
      item.final = await observe().catch(() => null);
  } finally {
    try {
      await stop();
    } catch (e) {
      item.cleanupError = e.stack;
      item.status = "fail";
    }
    item.finished = new Date().toISOString();
    fs.writeFileSync(
      path.join(OUT, "report.json"),
      JSON.stringify(report, null, 2) + "\n",
    );
  }
}
async function flows() {
  await caseRun("config-save-refresh-edit-disable", async () => {
    assert.equal((await observe()).adapter.interfaces, 0);
    await page.locator("#wol-preview").click();
    assert.equal(await page.locator(":focus").getAttribute("id"), "wol-name");
    assert.equal(events(await observe(), "preview").length, 0);
    await save();
    let o = await observe();
    assert.equal(o.adapter.interfaces, 0);
    assert.equal(o.adapter.writes, 0);
    await page.locator("#wol-interface-refresh").click();
    await page.locator("#wol-interface-choice").waitFor();
    assert.equal((await observe()).adapter.interfaces, 1);
    await page.locator("#wol-interface-choice").selectOption("0");
    await page.locator("#wol-edit-" + NAME).click();
    assert.equal(await page.locator("#wol-name").getAttribute("readonly"), "");
    await page.locator("#wol-port").selectOption("7");
    await page.locator("#wol-preview").click();
    await page.locator("#wol-review").waitFor();
    await cancel("wol-preview");
    await page.locator("#wol-preview").press("Enter");
    await approve();
    const row = page
      .locator(".wol-view .service-row")
      .filter({ has: page.locator("#wol-edit-" + NAME) });
    await row
      .getByRole("button", { name: "Disable sending", exact: true })
      .click();
    await approve();
    assert.equal(await page.locator("#wol-send-" + NAME).isDisabled(), true);
    await row
      .getByRole("button", { name: "Enable manual sending", exact: true })
      .click();
    await approve();
    o = await noExtra(0);
    checkPackets(o, 0);
    assert.equal(o.adapter.interfaces, 1);
    await screenshot("configured-desktop");
    item.assertions.push(
      "Actual browser create/edit/disable/enable save is passive, no interface enumeration until explicit refresh, zero writes; config cancel returns keyboard focus; immutable name and port edit preserved",
    );
  });
  await caseRun("approved-one-packet-repeat-click", async () => {
    await save();
    await preview();
    await screenshot("send-review-desktop");
    await cancel();
    assert.equal((await observe()).adapter.writes, 0);
    await preview();
    await page.locator("#wol-review button.primary").evaluate((b) => {
      b.click();
      b.click();
    });
    await page.locator("#wol-check-original").waitFor();
    await readTerminal();
    const o = await noExtra(1);
    checkPackets(o, 1);
    assert.equal(events(o, "wol/send-execute").length, 1);
    assert.equal(jobs(o)[0].code, "wol_socket_accepted");
    assert.match(
      await page.locator(".wol-view").innerText(),
      /Local socket accepted 102 bytes/,
    );
    await screenshot("socket-accepted-desktop");
    item.assertions.push(
      "One explicit approved browser action, synchronous repeated click suppressed, exact bytes independently compared, typed socket-accepted result device-unverified, no retry during 500 ms",
    );
  });
  await caseRun("lost-response-explicit-discovery", async () => {
    await save();
    await preview();
    await control("fault", { mode: "lose-execute" });
    await approve();
    await until(
      () => page.locator("#wol-check-original").isEnabled(),
      "lost response settled",
    );
    const before = await noExtra(1);
    assert.equal(events(before, "wol/send-result").length, 0);
    assert.equal(events(before, "wol/send-execute").length, 1);
    assert.equal(await page.locator("#wol-send-" + NAME).isDisabled(), true);
    await readTerminal();
    const after = await noExtra(1);
    checkPackets(after, 1);
    assert.equal(events(after, "wol/send-result").length, 1);
    assert.equal(events(after, "wol/send-execute").length, 1);
    assert.ok(
      item.browserFailures.some((f) => f.path === "/api/wol/send-execute"),
    );
    item.assertions.push(
      "Real server executes then response body is truncated; no automatic typed read/resend; explicit original PlanID discovery and typed read resolve accepted receipt",
    );
  });
  await caseRun("unadmitted-cancel-complete-state", async () => {
    await save();
    await preview();
    await control("fault", { mode: "reject-execute" });
    await approve();
    await page.locator("#wol-cancel-check").waitFor();
    await until(
      () => page.locator("#wol-cancel-check").isEnabled(),
      "live original cancellation action",
    );
    const b = await observe();
    assert.equal(jobs(b).length, 0);
    await page.locator("#wol-cancel-check").click();
    await until(
      () => page.locator("#wol-send-" + NAME).isEnabled(),
      "non-admission released",
    );
    const a = await noExtra(0);
    checkPackets(a, 0);
    const tail = a.events.slice(b.events.length);
    assert.deepEqual(
      tail
        .filter((e) => ["/api/cancel", "/api/state"].includes(e.path))
        .map((e) => e.path),
      ["/api/cancel", "/api/state"],
    );
    assert.match(await page.locator(".wol-view").innerText(), /not admitted/i);
    assert.equal(await page.locator("#wol-name").inputValue(), NAME);
    assert.equal(events(a, "wol/send-preview").length, 1);
    assert.equal(events(a, "wol/send-execute").length, 1);
    assert.equal(
      a.state.services.find((s) => s.name === "legacy-disabled").kind,
      undefined,
    );
    item.assertions.push(
      "Synthetic pre-admission fault is not treated as proof; explicit successful original cancel then complete actual mixed legacy/WoL state releases only pending context, preserves draft, creates no receipt/preview/send",
    );
  });
  await caseRun("unknown-read-ack-new-preview", async () => {
    await save();
    await preview();
    await control("transport", { mode: "unknown" });
    await approve();
    await readTerminal();
    let o = await noExtra(1);
    checkPackets(o, 1);
    const unknown = jobs(o)[0];
    assert.equal(unknown.status, "unknown");
    await page.locator("#wol-acknowledge").click();
    await until(
      () => page.locator("#wol-send-" + NAME).isEnabled(),
      "ack permits preview",
    );
    const p = await preview();
    assert.equal(p.wol.frontier.unknownCount, 1);
    assert.equal(p.wol.unknownAcknowledged, true);
    await screenshot("unknown-new-preview");
    await cancel();
    o = await noExtra(1);
    assert.equal(jobs(o)[0].status, "unknown");
    assert.equal(events(o, "wol/send-execute").length, 1);
    assert.equal(events(o, "wol/unknown-acknowledge").length, 1);
    item.assertions.push(
      "Real adapter invoked one owned loopback write but reports uncertain; actual durable unknown -> explicit typed read -> acknowledgment -> new preview -> cancel; old unknown retained and no second write",
    );
  });
  await caseRun("lost-response-logout-relogin-read-only", async () => {
    await save();
    await preview();
    await control("fault", { mode: "lose-execute" });
    await approve();
    await until(
      () => page.locator("#wol-check-original").isEnabled(),
      "uncertain response settled",
    );
    await page.locator("#account-trigger").click();
    assert.equal(
      await page.locator(".account-signout button").isDisabled(),
      true,
    );
    await page.keyboard.press("Escape");
    const logout = await page.evaluate(async () => {
      const r = await fetch("/api/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      return r.status;
    });
    assert.equal(logout, 200);
    await page
      .locator("header")
      .getByRole("button", { name: "Read current state", exact: true })
      .click();
    await page.locator("#login-username").waitFor();
    await login();
    await navWOL();
    await page.locator("#wol-check-original").waitFor();
    assert.equal(await page.locator("#wol-cancel-check").count(), 0);
    assert.equal(await page.locator("#wol-review").count(), 0);
    const b = await noExtra(1);
    assert.equal(events(b, "wol/send-result").length, 0);
    await readTerminal();
    const a = await noExtra(1);
    checkPackets(a, 1);
    assert.equal(events(a, "wol/send-execute").length, 1);
    assert.equal(events(a, "wol/send-preview").length, 1);
    await page.locator("#account-trigger").click();
    await page.locator(".account-signout button").click();
    await page.locator("#login-username").waitFor();
    item.assertions.push(
      "Unknown mutation correctly disables shell logout. Explicit real browser POST /api/logout followed by UI state read triggers session loss; same-owner UI login restores only read context, no live approval/automatic typed read/new preview/resend. After accepted typed result, normal UI logout works",
    );
  });
  await caseRun("interrupted-late-preview-and-result", async () => {
    await save();
    await control("fault", { mode: "hold-preview" });
    await page.locator("#wol-send-" + NAME).click();
    await until(
      async () => (await observe()).held === 1,
      "held actual preview response",
    );
    await navAway();
    await control("release");
    await navWOL();
    await sleep(150);
    assert.equal(await page.locator("#wol-review").count(), 0);
    assert.equal((await observe()).adapter.writes, 0);
    await preview();
    await control("transport", { mode: "unknown" });
    await approve();
    await until(
      async () => jobs(await observe())[0]?.status === "unknown",
      "unknown durable",
    );
    await control("fault", { mode: "hold-result" });
    await page.locator("#wol-check-original").click();
    await until(async () => (await observe()).held === 1, "held typed result");
    await navAway();
    await control("release");
    await navWOL();
    await sleep(150);
    assert.equal(await page.locator("#wol-acknowledge").count(), 0);
    assert.equal(await page.locator("#wol-review").count(), 0);
    await readTerminal();
    await page.locator("#wol-acknowledge").waitFor();
    checkPackets(await noExtra(1), 1);
    item.assertions.push(
      "Actual delayed preview/result responses arrive after navigation; stale callbacks cannot publish approval or unknown acknowledgment authority; explicit new read still works",
    );
  });
  await caseRun("admitted-cancel-before-payload", async () => {
    await save();
    await preview();
    await control("transport", { mode: "hold" });
    await approve();
    await until(
      async () => (await observe()).adapter.prepares === 1,
      "preparation held",
    );
    await page
      .locator(".wol-view")
      .getByRole("button", { name: "Request send cancellation", exact: true })
      .click();
    await control("release");
    const o = await readTerminal();
    checkPackets(await noExtra(0), 0);
    assert.equal(jobs(o)[0].status, "failed");
    assert.equal(jobs(o)[0].code, "wol_cancelled");
    item.assertions.push(
      "Actual durable admitted job cancellation before payload gives typed failed/wol_cancelled and zero datagrams; no claim to retract an invoked packet",
    );
  });
  await caseRun("old-kind-new-profile-unknown-history", async () => {
    await save("old-profile");
    await preview("old-profile");
    await control("transport", { mode: "unknown" });
    await approve();
    await readTerminal();
    const unknown = jobs(await observe())[0];
    await control("replace-kind", { name: "old-profile" });
    await page.reload();
    await navWOL();
    await save("new-profile");
    await page.locator("#wol-send-new-profile").click();
    await until(
      async () =>
        (await observe()).events.some(
          (e) => e.path === "/api/wol/send-preview" && e.status === 409,
        ),
      "history acknowledgment required",
    );
    await page.locator("#wol-read-" + unknown.id).click();
    await page.locator("#wol-acknowledge").waitFor();
    await page.locator("#wol-acknowledge").click();
    const p = await preview("new-profile");
    assert.equal(p.wol.frontier.latestUnknownJobId, unknown.id);
    await cancel("wol-send-new-profile");
    checkPackets(await noExtra(1), 1);
    const viewer = await browser.newContext();
    try {
      const v = await viewer.newPage();
      await v.goto(ready.origin);
      await v.locator("#login-username").fill("fixture-viewer");
      await v.locator("#login-password").fill(ready.password);
      await v.locator(".login button.primary").click();
      await v.locator("#login-username").waitFor({ state: "hidden" });
      const denied = await viewer.request.post(
        ready.origin + "/api/wol/send-result",
        { data: { jobId: unknown.id }, headers: { Origin: ready.origin } },
      );
      assert.equal(denied.status(), 403);
      item.originalServiceACL = {
        status: denied.status(),
        body: await denied.json(),
      };
    } finally {
      await viewer.close();
    }
    item.assertions.push(
      "Actual old WoL profile replaced by passive TCP, new same-MAC profile created; old receipt read/ack/new preview works without resolving history; new-profile-only scoped viewer gets forbidden for original receipt",
    );
  });
  await caseRun("matrix-24-narrow-keyboard", async () => {
    await save();
    await page.locator("#wol-edit-" + NAME).click();
    await page.setViewportSize({ width: 390, height: 720 });
    item.matrix = [];
    for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"])
      for (const theme of ["molin", "jize", "cangqiu", "yaolu"]) {
        await page.locator("#top-locale").selectOption(locale);
        await page.locator("#top-theme").selectOption(theme);
        assert.equal(await page.locator("#wol-name").inputValue(), NAME);
        await page.locator("#wol-mac").focus();
        await page.keyboard.press("Tab");
        assert.equal(
          await page.locator(":focus").getAttribute("id"),
          "wol-interfaceName",
        );
        await preview();
        const dimensions = await page.evaluate(() => ({
          width: innerWidth,
          height: innerHeight,
          scrollWidth: document.documentElement.scrollWidth,
          lang: document.documentElement.lang,
          review: document
            .querySelector("#wol-review")
            .getBoundingClientRect()
            .toJSON(),
        }));
        assert.ok(
          dimensions.scrollWidth <= dimensions.width,
          "horizontal overflow " + locale + "/" + theme,
        );
        assert.ok(dimensions.review.width <= 390);
        const key = locale + "/" + theme;
        await exposed(
          "#wol-review .diff > div:first-child h3",
          key + ": before",
          true,
        );
        await screenshot("matrix-before-" + locale + "-" + theme, false);
        await exposed("#wol-review h2", key + ": review heading", true);
        await exposed(
          "#wol-review .diff > div:last-child h3",
          key + ": after",
          true,
        );
        await screenshot("matrix-" + locale + "-" + theme);
        const cancelButton = page.locator("#wol-review button:not(.primary)");
        await cancelButton.focus();
        await exposed(
          "#wol-review button:not(.primary)",
          key + ": cancel",
          true,
        );
        await page.keyboard.press("Tab");
        assert.equal(
          await page
            .locator("#wol-review button.primary")
            .evaluate((el) => el === document.activeElement),
          true,
        );
        await exposed("#wol-review button.primary", key + ": Tab approval");
        await page.keyboard.press("Shift+Tab");
        assert.equal(
          await cancelButton.evaluate((el) => el === document.activeElement),
          true,
        );
        await cancelButton.press("Enter");
        await page.locator("#wol-review").waitFor({ state: "detached" });
        await until(
          () =>
            page.evaluate(
              (id) => document.activeElement?.id === id,
              "wol-send-" + NAME,
            ),
          "keyboard cancel restores launcher",
        );
        await exposed("#wol-send-" + NAME, key + ": restored launcher");
        await drawerKeyboard();
        item.matrix.push({
          locale,
          theme,
          dimensions,
          draftPreserved: true,
          keyboardOrder: true,
          previewCancelFocus: true,
          scrolledReviewExposed: true,
          approvalTabExposed: true,
          drawerKeyboardRestoration: true,
        });
      }
    assert.equal(item.matrix.length, 24);
    assert.equal(events(await observe(), "wol/send-execute").length, 0);
    checkPackets(await noExtra(0), 0);
    item.assertions.push(
      "All 6 locales × 4 themes at 390×720 CSS px with actual long 48-byte name/63-byte interface, reviewed target, draft preservation, scrolled review/before/after heading and control geometry, actual Tab/Shift+Tab, keyboard cancel launcher restoration, modal drawer trap/Escape/close restoration; reduced motion; no horizontal page overflow or send",
    );
  });
}
(async () => {
  try {
    if (options.build) {
      runCommand("frontend-fixture-assets", "sh", [
        "-c",
        "cd web && npm run build",
      ]);
      runCommand("fixture-compile", "sh", [
        "scripts/go.sh",
        "test",
        "-c",
        "-tags=wol_browser",
        "-o",
        BIN,
        "./internal/server",
      ]);
    }
    report.binaries = {
      fixtureSHA256: fileHash(BIN),
      browserSHA256: fileHash(CHROMIUM),
      assets: Object.fromEntries(
        fs
          .readdirSync(path.join(ROOT, "web/dist/assets"))
          .map((f) => [f, fileHash(path.join(ROOT, "web/dist/assets", f))]),
      ),
    };
    browser = await require(PLAYWRIGHT).chromium.launch({
      headless: true,
      executablePath: CHROMIUM,
    });
    report.browserVersion = browser.version();
    await flows();
  } catch (e) {
    report.error = e.stack;
    console.error(e.stack);
    process.exitCode = 1;
  } finally {
    await browser?.close();
    report.finished = new Date().toISOString();
    report.sourceAfter = source();
    assert.deepEqual(
      report.sourceBefore.sha256,
      report.sourceAfter.sha256,
      "Source changed during qualification",
    );
    report.summary = {
      passed: report.cases.filter((c) => c.status === "pass").length,
      failed: report.cases.filter((c) => c.status === "fail").length,
    };
    if (report.summary.failed) process.exitCode = 1;
    report.exit = process.exitCode || 0;
    fs.writeFileSync(
      path.join(OUT, "report.json"),
      JSON.stringify(report, null, 2) + "\n",
    );
    console.log(JSON.stringify(report.summary));
  }
})();
