#!/usr/bin/env node
"use strict";
// Actual management Server + Gateway. HTTP management browser evidence and
// trusted Go TLS probes remain separate from strict business-HTTPS browser E2E.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const readline = require("node:readline");
const { spawn, spawnSync, execFileSync } = require("node:child_process");
const ROOT = path.resolve(__dirname, "..");
const { fixtureGoEnvironment } = require("./fixture-go-environment.cjs");
const { go: GO, env: goEnv } = fixtureGoEnvironment(ROOT);
const NODE =
  "/Volumes/ssd/Workspace/Happy-rebuild-20261107/toolchains/node-v24.22.2-darwin-arm64/bin";
const TMP = "/var/folders/d0/sy5xx9_d1xd17_wr1077jslm0000gn/T/";
const PLAYWRIGHT =
  "/Users/guxiaolong/Library/Python/3.9/lib/python/site-packages/playwright/driver/package";
const CHROMIUM =
  "/Users/guxiaolong/Library/Caches/ms-playwright/chromium_headless_shell-1208/chrome-headless-shell-mac-arm64/chrome-headless-shell";
const opts = {};
for (let i = 2; i < process.argv.length; i++) {
  const arg = process.argv[i];
  assert.ok(["--source", "--out", "--case"].includes(arg), "Unknown argument");
  opts[arg.slice(2)] = process.argv[++i];
}
const locales = ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"];
const themes = ["molin", "jize", "cangqiu", "yaolu"];
const availableCases = [
  "create-two-basic",
  "create-eight-session",
  "full-replacement",
  "validation-add-remove-cancel",
  "server-rejection-full-reentry",
  "delay-cancel-newer-preview",
  "delay-navigation-logout",
  "empty-response-native-transport-retry",
  "lost-execute-original-result-only",
  ...locales.flatMap((locale) =>
    themes.map((theme) => "matrix/" + locale + "/" + theme),
  ),
  "non-auth-recovered-receipt-copy",
];
const selectedCases = availableCases.filter(
  (name) =>
    opts.case === undefined ||
    (opts.case.length > 0 &&
      (name === opts.case || name.startsWith(opts.case + "/"))),
);
assert.ok(selectedCases.length > 0, "Unknown --case selector: " + opts.case);
assert.match(opts.source || "", /^[a-f0-9]{40}$/, "Exact --source required");
const OUT = path.resolve(
  ROOT,
  opts.out || "qa-reports/business-auth-users/" + opts.source,
);
const allowed = path.join(ROOT, "qa-reports/business-auth-users", opts.source);
assert.ok(
  OUT === allowed || OUT.startsWith(allowed + path.sep),
  "Use a source-owned evidence path",
);
assert.ok(
  !fs.existsSync(path.join(OUT, "report.json")),
  "Never overwrite previous evidence",
);
const git = (args) =>
  execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).trimEnd();
const hash = (data) => crypto.createHash("sha256").update(data).digest("hex");
const fileHash = (file) => hash(fs.readFileSync(file));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const secrets = new Set();
const safe = (value) => {
  let out = String(value);
  for (const secret of secrets)
    if (secret) out = out.replaceAll(secret, "[synthetic-credential]");
  return out;
};
const report = {
  source: opts.source,
  started: new Date().toISOString(),
  selection: opts.case || "all",
  class: "actual-http-management-server-and-gateway",
  strictBusinessHTTPSBrowser: "NOTRUN",
  strictReason:
    "No already-authorized trusted business origin/profile was supplied. Only the installed isolated headless browser and owned loopback fixture are used. No browser/system trust writes, certificate-ignore flags, signed-in profile, real credentials or external probes.",
  cases: [],
  faults: [],
  cleanup: [],
  notQualified: [
    "native AX/screen reader",
    "native select popup",
    "native IME/password manager",
    "native device/touch",
    "true browser zoom",
    "BFCache eligibility",
    "professional linguistic review",
  ],
};
let fixture,
  browser,
  ready,
  sequence = 0,
  phase = "identity",
  fixtureOutput = "",
  fixtureExit,
  ownerSession;
const pending = new Map();
function identity() {
  assert.equal(
    git(["rev-parse", "HEAD"]),
    opts.source,
    "HEAD differs from frozen source",
  );
  const status = git(["status", "--porcelain=v1", "--untracked-files=all"]);
  for (const row of status.split("\n").filter(Boolean))
    assert.ok(
      row.slice(3).startsWith("qa-reports/business-auth-users/"),
      "Dirty source outside owned evidence: " + row.slice(3),
    );
  const files = git(["ls-files", "-z"]).split("\0").filter(Boolean).sort();
  const inputs = Object.fromEntries(
    files.map((f) => [f, fileHash(path.join(ROOT, f))]),
  );
  return {
    source: opts.source,
    tree: git(["rev-parse", "HEAD^{tree}"]),
    inputsSHA256: hash(JSON.stringify(inputs)),
    inputs,
  };
}
const env = {
  ...goEnv,
  PATH: NODE + path.delimiter + goEnv.PATH,
  TMPDIR: TMP,
};
delete env.GOTMPDIR;
function command(name, bin, args, extra = {}) {
  const start = Date.now();
  const result = spawnSync(bin, args, {
    cwd: ROOT,
    env,
    encoding: "utf8",
    timeout: 240000,
    maxBuffer: 16 * 1024 * 1024,
    ...extra,
  });
  fs.writeFileSync(
    path.join(OUT, name + ".log"),
    safe((result.stdout || "") + (result.stderr || "")) +
      "\nexit=" +
      result.status +
      "\n",
  );
  report.commands ??= [];
  report.commands.push({
    command: [bin, ...args],
    exit: result.status,
    elapsedMs: Date.now() - start,
    log: name + ".log",
  });
  assert.equal(result.status, 0, name + " failed");
}
async function control(action, more = {}) {
  const id = ++sequence;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(Error("Fixture command timed out: " + action));
    }, 30000);
    pending.set(id, {
      resolve: (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      reject: (e) => {
        clearTimeout(timer);
        reject(e);
      },
    });
    fixture.stdin.write(JSON.stringify({ id, action, ...more }) + "\n");
  });
}
async function until(fn, label) {
  let last;
  const end = Date.now() + 15000;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(50);
  }
  throw Error("Timed out: " + label);
}
async function observe() {
  return control("observe");
}
const eventsAt = (o, endpoint) => o.events.filter((e) => e.path === endpoint);
async function openPage(locale = "en", theme = "jize", width = 1280) {
  const context = await browser.newContext({
    viewport: { width, height: 900 },
    reducedMotion: "reduce",
    ...(ownerSession ? { storageState: ownerSession } : {}),
  });
  await context.addInitScript(
    ({ locale, theme }) => {
      localStorage.setItem(
        "happy.preferences",
        JSON.stringify({ locale, theme, orb: true }),
      );
      // Observation-only wrapper: retain no body/header/cookie and never alter,
      // suppress, retry or fulfill a fetch. Wire counts come from the real server.
      window.__ownedFetchCalls = [];
      const original = window.fetch;
      window.fetch = function (input, init) {
        const url = new URL(
          typeof input === "string" ? input : input.url,
          location.href,
        );
        if (url.pathname.startsWith("/api/"))
          window.__ownedFetchCalls.push({
            path: url.pathname,
            method: init?.method || "GET",
          });
        return original.apply(this, arguments);
      };
    },
    { locale, theme },
  );
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  page.on("dialog", () => {
    throw Error("Unexpected native dialog");
  });
  await page.goto(ready.origin);
  if (!ownerSession) {
    await page.locator("#login-username").fill(ready.username);
    await page.locator("#login-password").fill(ready.password);
    await page.locator(".login button.primary").click();
  }
  await page.locator("#root-preview").waitFor();
  ownerSession = await context.storageState();
  return { page, context };
}
async function edit(page, service, mode = "session") {
  const row = page
    .locator(".services > li")
    .filter({ has: page.locator("strong", { hasText: service }) });
  await row.locator("button").first().click();
  if (mode) await page.locator("#business-auth-mode").selectOption(mode);
  await page.locator("#service-enabled").check();
  await page.locator("#business-auth-username").waitFor();
}
function users(count, prefix = "browser-visitor") {
  return Array.from({ length: count }, (_, i) => {
    const user = {
      username: prefix + "-" + i,
      password: "owned independent browser phrase " + i,
    };
    secrets.add(user.username);
    secrets.add(user.password);
    return user;
  });
}
async function fill(page, rows) {
  const names = page.locator('input[id^="business-auth-username"]');
  while ((await names.count()) < rows.length)
    await page.locator("#business-auth-add").click();
  assert.equal(await names.count(), rows.length, "unexpected row count");
  for (let i = 0; i < rows.length; i++) {
    await names.nth(i).fill(rows[i].username);
    await page
      .locator('input[id^="business-auth-password"]')
      .nth(i)
      .fill(rows[i].password);
  }
}
async function preview(page, rows, repeat = false) {
  const before = await observe();
  if (repeat)
    await page.locator("#root-preview").evaluate((button) => {
      button.click();
      button.click();
    });
  else await page.locator("#root-preview").click();
  await page.locator("#business-auth-local-review").waitFor();
  const values = await page
    .locator("#business-auth-review-names li")
    .allTextContents();
  assert.ok(
    JSON.stringify(values) === JSON.stringify(rows.map((r) => r.username)),
    "review list differs from request",
  );
  const after = await observe();
  const previews = eventsAt(after, "/api/http/auth/preview");
  assert.equal(
    previews.length,
    eventsAt(before, "/api/http/auth/preview").length + 1,
  );
  assert.equal(
    eventsAt(after, "/api/http/auth/stage").length,
    eventsAt(before, "/api/http/auth/stage").length + 1,
    "Repeated UI submit staged twice",
  );
  const plan = previews.at(-1);
  assert.equal(plan.count, rows.length);
  assert.equal(plan.status, 200);
  assert.ok(
    (await page.locator("#review-business-auth-count").textContent()).includes(
      String(rows.length),
    ),
    "missing real server count",
  );
  assert.ok(
    await page
      .locator(
        'input[id^="business-auth-username"],input[id^="business-auth-password"]',
      )
      .evaluateAll((nodes) => nodes.every((n) => n.value === "")),
    "dispatch retained input credentials",
  );
  assert.equal(
    await page.evaluate(() => document.activeElement.id),
    "review",
    "preview focus",
  );
  return plan;
}
async function cancelReview(page) {
  await page.locator("#review > .actions button").first().click();
  await page.locator("#review").waitFor({ state: "detached" });
  await until(() => page.locator("#root-preview").isEnabled(), "cancel unlock");
}
async function execute(page, plan, service, count) {
  const before = await observe();
  await page.locator("#review > .actions button.primary").click();
  await page.locator("#review").waitFor({ state: "detached" });
  await until(
    () => page.locator("#root-preview").isEnabled(),
    "execute unlock",
  );
  const after = await observe();
  const jobs = after.state.jobs.filter((j) => j.planId === plan.planId);
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].status, "succeeded");
  assert.equal(jobs[0].service, service);
  assert.equal(
    eventsAt(after, "/api/execute").length,
    eventsAt(before, "/api/execute").length + 1,
    "Execute repeated",
  );
  assert.equal(
    after.state.services.find((s) => s.name === service).enabled,
    true,
  );
  assert.equal(after.state.runtime[service], "listening");
  assert.ok(
    !JSON.stringify(after.state).includes("businessAuthUserCount"),
    "state became credential inventory",
  );
  assert.equal(await page.locator("#business-auth-local-review").count(), 0);
  return {
    jobId: jobs[0].id,
    planId: plan.planId,
    count,
    stateVersion: after.state.version,
  };
}
async function probe(service, rows, want) {
  const result = await control("probe", { service, users: rows });
  for (const r of result.results) {
    assert.equal(r.status, want);
    assert.equal(r.verifiedTLS, true);
    assert.equal(r.targetReached, want === 200);
  }
  return result;
}
async function caseRun(name, run) {
  assert.ok(
    availableCases.includes(name),
    "Unregistered browser case: " + name,
  );
  if (!selectedCases.includes(name)) return;
  phase = name;
  const item = { name, started: new Date().toISOString(), status: "RUNNING" };
  report.cases.push(item);
  const start = Date.now();
  try {
    await run(item);
    item.status = "PASS";
  } catch (e) {
    item.status = "FAIL";
    item.error = safe(e.stack || e);
    throw e;
  } finally {
    item.elapsedMs = Date.now() - start;
    fs.writeFileSync(
      path.join(OUT, "progress.json"),
      JSON.stringify(report, null, 2) + "\n",
    );
  }
}
async function geometry(page) {
  const result = await page.evaluate(() => ({
    width: innerWidth,
    scrollWidth: document.documentElement.scrollWidth,
    focus: document.activeElement.id,
    reduced: matchMedia("(prefers-reduced-motion: reduce)").matches,
    labels: [...document.querySelectorAll('input[id^="business-auth-"]')].map(
      (n) => ({
        id: n.id,
        label: !!n.labels?.length,
        masked: n.id.includes("password") ? n.type === "password" : null,
      }),
    ),
    actions: [
      ...document.querySelectorAll(
        "#business-auth-add,.business-auth-row button,#root-preview,#review > .actions button",
      ),
    ]
      .filter((n) => n.getClientRects().length)
      .map((n) => {
        const r = n.getBoundingClientRect();
        return {
          id: n.id || "review-action",
          left: r.left,
          right: r.right,
          width: r.width,
          height: r.height,
          clientWidth: n.clientWidth,
          scrollWidth: n.scrollWidth,
        };
      }),
  }));
  assert.ok(result.scrollWidth <= result.width + 1, "page-wide overflow");
  assert.ok(result.reduced, "reduced-motion preference missing");
  assert.ok(
    result.labels.every((v) => v.label && v.masked !== false),
    "label/masking absent",
  );
  assert.ok(
    result.actions.every(
      (v) =>
        v.left >= -1 &&
        v.right <= result.width + 1 &&
        v.height >= 43 &&
        v.scrollWidth <= v.clientWidth + 1,
    ),
    "action clipped or undersized",
  );
  return result;
}
async function screenshot(page, name) {
  await page.screenshot({
    path: path.join(OUT, name + ".png"),
    fullPage: true,
    mask: [page.locator("input"), page.locator("#business-auth-review-names")],
  });
}
async function bounded(action, ms, label) {
  let timer;
  try {
    return await Promise.race([
      action(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error(label)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
async function waitForFixtureExit(ms) {
  const deadline = Date.now() + ms;
  while (fixtureExit === undefined && Date.now() < deadline) await sleep(5);
  if (fixtureExit === undefined)
    throw Error("No confirmed owned fixture exit within deadline");
}
async function cleanupFixture({ graceMs = 15000, signalMs = 5000 } = {}) {
  if (!fixture) return;
  let cleanupError;
  try {
    if (fixtureExit === undefined) {
      try {
        await bounded(
          async () => {
            await control("release");
            await control("stop");
            await waitForFixtureExit(graceMs);
          },
          graceMs,
          "Graceful owned fixture cleanup timed out",
        );
      } catch (e) {
        report.cleanup.push({ gracefulError: safe(e.message) });
        if (fixtureExit === undefined) {
          assert.equal(
            fixture.kill("SIGTERM"),
            true,
            "Owned fixture SIGTERM signal was not sent",
          );
          report.cleanup.push(
            "Sent SIGTERM only to owned fixture child; awaiting confirmed exit",
          );
          await waitForFixtureExit(signalMs);
        }
      }
    }
    assert.ok(fixtureExit !== undefined, "No confirmed owned fixture exit");
    assert.ok(
      fixtureExit.code === 0 && fixtureExit.signal === null,
      "Owned fixture did not exit successfully: " + JSON.stringify(fixtureExit),
    );
  } catch (e) {
    cleanupError = safe(e.message);
    throw e;
  } finally {
    report.cleanup.push({
      fixtureExit: fixtureExit ?? null,
      ...(cleanupError ? { error: cleanupError } : {}),
    });
    for (const p of pending.values())
      p.reject(Error("Owned fixture cleanup ended"));
    pending.clear();
    fs.writeFileSync(path.join(OUT, "fixture.log"), safe(fixtureOutput));
  }
}

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  report.identity = identity();
  assert.ok(
    fs.existsSync(CHROMIUM) && fs.existsSync(PLAYWRIGHT),
    "Installed isolated browser missing",
  );
  report.toolchain = {
    node: process.version,
    go: execFileSync(GO, ["version"], {
      env,
      encoding: "utf8",
    }).trim(),
    browserExecutable: CHROMIUM,
    browserSHA256: fileHash(CHROMIUM),
    playwrightVersion: require(path.join(PLAYWRIGHT, "package.json")).version,
    TMPDIR: TMP,
    GOTMPDIR: "unset",
    GOPROXY: "off",
  };
  const stat = fs.statSync(TMP);
  assert.equal(stat.uid, 501);
  assert.equal(stat.mode & 0o777, 0o700);
  const assets = path.join(ROOT, "bin/business-auth-users", opts.source, "web");
  fs.mkdirSync(path.join(ROOT, "bin"), { recursive: true });
  phase = "fixture-build";
  command("fixture-ui-build", path.join(NODE, "node"), [
    "web/node_modules/vite/bin/vite.js",
    "build",
    "web",
    "--outDir",
    assets,
  ]);
  const binary = path.join(
    ROOT,
    "bin/business-auth-users",
    opts.source,
    "browser.test",
  );
  command("fixture-go-build", "sh", [
    "scripts/go.sh",
    "test",
    "-tags=business_auth_users_browser",
    "-c",
    "-o",
    binary,
    "./internal/server",
  ]);
  report.harness = {
    binarySHA256: fileHash(binary),
    fixtureSHA256: fileHash(
      path.join(
        ROOT,
        "internal/server/business_auth_users_browser_fixture_test.go",
      ),
    ),
    driverSHA256: fileHash(__filename),
    assets: Object.fromEntries(
      fs
        .readdirSync(path.join(assets, "assets"))
        .sort()
        .map((f) => [f, fileHash(path.join(assets, "assets", f))]),
    ),
  };
  assert.equal(
    identity().inputsSHA256,
    report.identity.inputsSHA256,
    "Source changed during build",
  );
  fixture = spawn(
    binary,
    ["-test.run=^TestBusinessAuthUsersBrowserFixture$", "-test.timeout=15m"],
    {
      cwd: ROOT,
      env: {
        ...env,
        HAPPY_USERS_BROWSER_FIXTURE: "1",
        HAPPY_USERS_BROWSER_ASSETS: assets,
      },
      stdio: ["pipe", "pipe", "pipe", "pipe"],
    },
  );
  fixture.stdout.on("data", (d) => (fixtureOutput += d));
  fixture.stderr.on("data", (d) => (fixtureOutput += d));
  fixture.on("exit", (code, signal) => {
    fixtureExit = { code, signal };
    for (const p of pending.values()) p.reject(Error("Owned fixture exited"));
    pending.clear();
  });
  const pipe = readline.createInterface({ input: fixture.stdio[3] });
  pipe.on("line", (line) => {
    const data = JSON.parse(line);
    if (data.ready) {
      ready = data;
      secrets.add(data.username);
      secrets.add(data.password);
    } else {
      const p = pending.get(data.id);
      pending.delete(data.id);
      p?.resolve(data);
    }
  });
  await until(() => {
    if (fixtureExit) throw Error("Owned fixture exited before startup");
    return ready;
  }, "fixture startup");
  browser = await require(PLAYWRIGHT).chromium.launch({
    headless: true,
    executablePath: CHROMIUM,
  });
  report.toolchain.browserVersion = browser.version();
  await caseRun("create-two-basic", async (item) => {
    const { page, context } = await openPage();
    const rows = users(2, "create-two");
    await edit(page, "credentials-two", "basic");
    await fill(page, rows);
    const plan = await preview(page, rows, true);
    item.receipt = await execute(page, plan, "credentials-two", 2);
    item.probe = await probe("credentials-two", rows, 200);
    await context.close();
  });
  await caseRun("create-eight-session", async (item) => {
    const { page, context } = await openPage();
    const rows = users(8, "create-eight");
    await edit(page, "credentials-eight", "session");
    await fill(page, rows);
    assert.ok(await page.locator("#business-auth-add").isDisabled());
    const plan = await preview(page, rows);
    item.receipt = await execute(page, plan, "credentials-eight", 8);
    item.probe = await probe("credentials-eight", rows, 200);
    await context.close();
  });
  await caseRun("full-replacement", async (item) => {
    const { page, context } = await openPage();
    const old = users(2, "replace-old"),
      fresh = users(2, "replace-new");
    await edit(page, "credentials-journey");
    await fill(page, old);
    await execute(page, await preview(page, old), "credentials-journey", 2);
    await probe("credentials-journey", old, 200);
    await edit(page, "credentials-journey");
    await fill(page, fresh);
    item.receipt = await execute(
      page,
      await preview(page, fresh),
      "credentials-journey",
      2,
    );
    item.old = await probe("credentials-journey", old, 401);
    item.fresh = await probe("credentials-journey", fresh, 200);
    await context.close();
  });
  await caseRun("validation-add-remove-cancel", async (item) => {
    const { page, context } = await openPage();
    await edit(page, "credentials-journey");
    const before = await observe();
    assert.ok(await page.locator("#business-auth-remove").isDisabled());
    await page.locator("#business-auth-add").focus();
    await page.keyboard.press("Enter");
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "business-auth-username-1",
    );
    const rows = users(2, "validation");
    rows[1].username = rows[0].username;
    await fill(page, rows);
    await page.locator("#root-preview").click();
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "business-auth-username-1",
    );
    assert.equal(
      await page
        .locator("#business-auth-username-1")
        .getAttribute("aria-invalid"),
      "true",
    );
    assert.equal(
      eventsAt(await observe(), "/api/http/auth/stage").length,
      eventsAt(before, "/api/http/auth/stage").length,
      "invalid rows reached server",
    );
    await page.locator("#business-auth-username").fill("");
    await page.locator("#root-preview").click();
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "business-auth-username",
    );
    await page.locator("#business-auth-remove-1").click();
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "business-auth-username",
    );
    const good = users(2, "cancel-review");
    await fill(page, good);
    const plan = await preview(page, good);
    await cancelReview(page);
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "root-preview",
    );
    const after = await observe();
    assert.ok(!after.state.jobs.some((j) => j.planId === plan.planId));
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    item.validationRequests = 0;
    item.cancelledPlan = plan.planId;
    await context.close();
  });
  await caseRun("server-rejection-full-reentry", async (item) => {
    const { page, context } = await openPage();
    await edit(page, "credentials-journey");
    const rows = users(2, "reject");
    rows[1].password = "synthetic known blocked value";
    secrets.add(rows[1].password);
    await fill(page, rows);
    const before = await observe();
    await page.locator("#root-preview").click();
    await until(
      async () => await page.locator("#business-auth-error").textContent(),
      "server rejection text",
    );
    await until(
      () => page.locator("#root-preview").isEnabled(),
      "server rejection unlock",
    );
    const after = await observe();
    const stages = eventsAt(after, "/api/http/auth/stage");
    assert.equal(
      stages.length,
      eventsAt(before, "/api/http/auth/stage").length + 1,
    );
    assert.equal(stages.at(-1).status, 400);
    assert.equal(
      eventsAt(after, "/api/http/auth/preview").length,
      eventsAt(before, "/api/http/auth/preview").length,
    );
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    assert.ok(
      await page
        .locator(
          'input[id^="business-auth-username"],input[id^="business-auth-password"]',
        )
        .evaluateAll((ns) => ns.every((n) => !n.value)),
    );
    item.actualStatus = stages.at(-1).status;
    item.injection =
      "none: actual configured admission blocklist rejects last password";
    await context.close();
  });
  await caseRun("delay-cancel-newer-preview", async (item) => {
    const { page, context } = await openPage();
    await edit(page, "credentials-journey");
    const old = users(2, "delayed-old");
    await fill(page, old);
    const before = await observe();
    await control("fault", { mode: "delay-stage-response" });
    report.faults.push({
      case: phase,
      kind: "hold actual /api/http/auth/stage response after real server work",
    });
    await page.locator("#root-preview").click();
    await until(
      async () =>
        eventsAt(await observe(), "/api/http/auth/stage").length >
        eventsAt(before, "/api/http/auth/stage").length,
      "real stage held",
    );
    await page.locator("#business-auth-cancel-staging").click();
    await until(
      () => page.locator("#root-preview").isEnabled(),
      "cancel staging unlock",
    );
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "root-preview",
    );
    const names = users(2, "delayed-new");
    await fill(page, names);
    const plan = await preview(page, names);
    const installed = await observe();
    assert.equal(
      installed.heldStageResponses,
      1,
      "old response released before newer review",
    );
    const beforeRelease = {
      names: await page
        .locator("#business-auth-review-names li")
        .allTextContents(),
      countText: await page
        .locator("#review-business-auth-count")
        .textContent(),
      focus: await page.evaluate(() => document.activeElement.id),
      planId: eventsAt(installed, "/api/http/auth/preview").at(-1).planId,
      serverCount: eventsAt(installed, "/api/http/auth/preview").at(-1).count,
    };
    assert.equal(beforeRelease.planId, plan.planId);
    assert.equal(beforeRelease.serverCount, names.length);
    assert.equal(beforeRelease.focus, "review");
    await control("release");
    await until(
      async () =>
        (await observe()).releasedStageResponses >
        installed.releasedStageResponses,
      "held old response resumed after newer review",
    );
    await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        ),
    );
    const afterRelease = await observe();
    assert.equal(afterRelease.heldStageResponses, 0);
    assert.equal(
      eventsAt(afterRelease, "/api/http/auth/preview").length,
      eventsAt(installed, "/api/http/auth/preview").length,
    );
    assert.deepEqual(
      await page.locator("#business-auth-review-names li").allTextContents(),
      names.map((row) => row.username),
    );
    assert.equal(
      await page.locator("#review-business-auth-count").textContent(),
      beforeRelease.countText,
    );
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      beforeRelease.focus,
    );
    assert.equal(
      eventsAt(afterRelease, "/api/http/auth/preview").at(-1).planId,
      plan.planId,
    );
    assert.equal(
      eventsAt(afterRelease, "/api/http/auth/preview").at(-1).count,
      names.length,
    );
    item.beforeRelease = {
      planId: beforeRelease.planId,
      serverCount: beforeRelease.serverCount,
      countText: beforeRelease.countText,
      focus: beforeRelease.focus,
      namesSHA256: hash(JSON.stringify(beforeRelease.names)),
      heldStageResponses: installed.heldStageResponses,
    };
    item.afterRelease = {
      planId: eventsAt(afterRelease, "/api/http/auth/preview").at(-1).planId,
      serverCount: eventsAt(afterRelease, "/api/http/auth/preview").at(-1)
        .count,
      countText: await page
        .locator("#review-business-auth-count")
        .textContent(),
      focus: await page.evaluate(() => document.activeElement.id),
      namesSHA256: hash(
        JSON.stringify(
          await page
            .locator("#business-auth-review-names li")
            .allTextContents(),
        ),
      ),
      heldStageResponses: afterRelease.heldStageResponses,
      releasedStageResponses: afterRelease.releasedStageResponses,
    };
    item.responseBoundary =
      "Actual held server response resumed after new review; aborted old browser transport is not claimed delivered. Mounted test separately resolves the late callback.";
    await page.locator("#top-theme").selectOption("yaolu");
    assert.equal(
      (await observe()).state.jobs.filter((j) => j.planId === plan.planId)
        .length,
      0,
    );
    assert.deepEqual(
      await page.locator("#business-auth-review-names li").allTextContents(),
      names.map((row) => row.username),
    );
    item.newPlan = plan.planId;
    await cancelReview(page);
    const cancelled = eventsAt(await observe(), "/api/cancel").at(-1);
    assert.equal(
      cancelled.planId,
      plan.planId,
      "installed review changed exact cancellation target",
    );
    assert.equal(cancelled.status, 200);
    item.cancelledExactPlan = cancelled.planId;
    await context.close();
  });
  await caseRun("delay-navigation-logout", async (item) => {
    const { page, context } = await openPage();
    await edit(page, "credentials-journey");
    await fill(page, users(2, "navigate-old"));
    await control("fault", { mode: "delay-stage-response" });
    const before = await observe();
    await page.locator("#root-preview").click();
    await until(
      async () =>
        eventsAt(await observe(), "/api/http/auth/stage").length >
        eventsAt(before, "/api/http/auth/stage").length,
      "stage response barrier",
    );
    // Navigate the real original tab away while its response is held. This
    // aborts only its staging owner, rather than waiting for the eight-second timeout.
    await page.locator("#account-trigger").click();
    await page
      .getByRole("menuitem", { name: "Appearance preferences", exact: true })
      .click();
    await page.locator("#theme").waitFor();
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    await page
      .locator("#nav-group-general .navigation-destination")
      .first()
      .click();
    await page.locator("#root-preview").waitFor();
    // A genuine second-tab management logout then invalidates that authority.
    const tab = await context.newPage();
    await tab.goto(ready.origin);
    await tab.locator("#account-trigger").click();
    await tab.locator(".account-signout button").click();
    await tab.locator("#login-username").waitFor();
    ownerSession = undefined;
    await control("release");
    await page.locator("#login-username").waitFor();
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    const after = await observe();
    assert.equal(
      eventsAt(after, "/api/http/auth/preview").length,
      eventsAt(before, "/api/http/auth/preview").length,
    );
    item.noLatePreview = true;
    report.faults.push({
      case: phase,
      kind: "hold actual stage response; real same-session second-tab logout and BroadcastChannel invalidation",
    });
    await context.close();
  });
  await caseRun("empty-response-native-transport-retry", async (item) => {
    const { page, context } = await openPage();
    await edit(page, "credentials-journey");
    const rows = users(2, "lost-reply");
    await fill(page, rows);
    const plan = await preview(page, rows);
    const before = await observe();
    await control("fault", { mode: "lose-execute-response" });
    report.faults.push({
      case: phase,
      kind: "real Server Execute commits; wrapper closes only its response connection without sending response",
    });
    // Two synchronous UI clicks test the actual component's admission gate.
    await page
      .locator("#review > .actions button.primary")
      .evaluate((button) => {
        button.click();
        button.click();
      });
    await page.locator("#review").waitFor({ state: "detached" });
    await until(
      () => page.locator("#root-preview").isEnabled(),
      "receipt recovery unlock",
    );
    const after = await observe();
    const jobs = after.state.jobs.filter((j) => j.planId === plan.planId);
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].status, "succeeded");
    const calls = eventsAt(after, "/api/execute").slice(
      eventsAt(before, "/api/execute").length,
    );
    assert.ok(
      calls.length >= 1 && calls.length <= 2,
      "unexpected wire retry count",
    );
    assert.ok(
      calls.every(
        (c) =>
          c.planId === plan.planId &&
          c.jobId === jobs[0].id &&
          c.requestSHA256 === calls[0].requestSHA256 &&
          c.outcome === "succeeded",
      ),
      "native transport retry changed original request/receipt",
    );
    const scriptCalls = await page.evaluate(
      () =>
        window.__ownedFetchCalls.filter((c) => c.path === "/api/execute")
          .length,
    );
    assert.equal(scriptCalls, 1, "application replayed Execute");
    item.scriptExecuteCalls = scriptCalls;
    assert.ok(
      eventsAt(after, "/api/state").length >
        eventsAt(before, "/api/state").length,
      "original receipt not read",
    );
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    assert.equal(await page.locator("#review-business-auth-count").count(), 0);
    item.actualExecuteCalls = calls.length;
    item.jobId = jobs[0].id;
    item.originalPlan = plan.planId;
    item.probe = await probe("credentials-journey", rows, 200);
    await context.close();
  });

  await caseRun("lost-execute-original-result-only", async (item) => {
    const { page, context } = await openPage();
    const tab = await context.newPage();
    await tab.goto(ready.origin);
    await tab.locator("#root-preview").waitFor();
    await edit(page, "credentials-journey");
    const rows = users(2, "truncated-receipt");
    await fill(page, rows);
    const plan = await preview(page, rows);
    const before = await observe();
    await control("fault", { mode: "truncate-execute-hold-state" });
    report.faults.push({
      case: phase,
      kind: "real Execute commits; send incomplete HTTP 200 JSON body, then hold subsequent state reads before actual Server authentication until explicit release",
    });
    await page
      .locator("#review > .actions button.primary")
      .evaluate((button) => {
        button.click();
        button.click();
      });
    await until(
      async () =>
        (await observe()).heldStateRequests > before.heldStateRequests,
      "actual recovery state read held",
    );
    assert.ok(
      (
        await page.locator("#review-business-auth-count").textContent()
      ).includes("2"),
      "original count unavailable while original Plan exists",
    );
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    await tab.locator("#account-trigger").click();
    await tab.locator(".account-signout button").click();
    await tab.locator("#login-username").waitFor();
    ownerSession = undefined;
    await control("release");
    await page.locator("#login-username").waitFor();
    await page.locator("#login-username").fill(ready.username);
    await page.locator("#login-password").fill(ready.password);
    await page.locator(".login button.primary").click();
    await page.locator("#root-preview").waitFor();
    ownerSession = await context.storageState();
    await until(
      () => page.locator("#root-preview").isEnabled(),
      "reauthenticated original receipt recovery",
    );
    const after = await observe();
    const calls = eventsAt(after, "/api/execute").slice(
      eventsAt(before, "/api/execute").length,
    );
    const jobs = after.state.jobs.filter((j) => j.planId === plan.planId);
    assert.equal(calls.length, 1);
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].status, "succeeded");
    assert.equal(after.state.version, before.state.version + 1);
    assert.equal(await page.locator("#review-business-auth-count").count(), 0);
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    assert.equal(await page.locator("#review").count(), 0);
    const scriptCalls = await page.evaluate(
      () =>
        window.__ownedFetchCalls.filter((c) => c.path === "/api/execute")
          .length,
    );
    assert.equal(scriptCalls, 1);
    item.scriptExecuteCalls = scriptCalls;
    item.actualExecuteCalls = calls.length;
    item.jobId = jobs[0].id;
    item.originalPlan = plan.planId;
    item.reauthenticatedReadOnlyRecovery = true;
    item.probe = await probe("credentials-journey", rows, 200);
    await context.close();
  });
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"])
    for (const theme of ["molin", "jize", "cangqiu", "yaolu"])
      await caseRun("matrix/" + locale + "/" + theme, async (item) => {
        const { page, context } = await openPage(locale, theme, 390);
        await edit(page, "credentials-journey");
        const rows = users(
          locale === "fr" && theme === "yaolu" ? 8 : 2,
          "long-visitor-" + "界".repeat(12),
        );
        await fill(page, rows);
        await page.locator("#business-auth-username").focus();
        await page.keyboard.press("Tab");
        assert.ok(
          (await page.evaluate(() => document.activeElement.id)).startsWith(
            "business-auth-password",
          ),
          "keyboard field order",
        );
        item.formGeometry = await geometry(page);
        const plan = await preview(page, rows);
        item.reviewGeometry = await geometry(page);
        item.reviewLabel = await page
          .locator("#review-business-auth-count")
          .textContent();
        item.realPlanCount = plan.count;
        assert.equal(await page.locator("#top-locale").inputValue(), locale);
        assert.equal(await page.locator("#top-theme").inputValue(), theme);
        await page
          .locator("#review > .actions button.primary")
          .scrollIntoViewIfNeeded();
        const rect = await page
          .locator("#review > .actions button.primary")
          .boundingBox();
        assert.ok(
          rect.y >= 0 && rect.y + rect.height <= 900,
          "review action not reachable",
        );
        if (locale === "fr" && theme === "yaolu")
          await screenshot(page, "masked-fr-390-review");
        await cancelReview(page);
        await context.close();
      });
  await caseRun("non-auth-recovered-receipt-copy", async (item) => {
    const { page, context } = await openPage();
    const tab = await context.newPage();
    await tab.goto(ready.origin);
    await tab.locator("#root-preview").waitFor();
    const row = page
      .locator(".services > li")
      .filter({ has: page.locator("strong", { hasText: "receipt-plain" }) });
    await row.locator("button").first().click();
    await page.locator("#root-preview").click();
    await page.locator("#review").waitFor();
    const before = await observe();
    assert.equal(
      before.state.services.find((service) => service.name === "receipt-plain")
        .httpAuth,
      undefined,
    );
    await control("fault", { mode: "delay-execute-request" });
    report.faults.push({
      case: phase,
      kind: "Hold one real non-auth Execute request before Server authentication. Browser timeout leaves an unknown receipt; logout revokes the old session; release later invokes the actual Server, which rejects it.",
    });
    await page.locator("#review > .actions button.primary").click();
    await until(
      async () => (await observe()).heldExecuteRequests === 1,
      "original Execute request held",
    );
    await until(
      () => page.locator("#error").isVisible(),
      "actual eight-second transport timeout",
    );
    await until(
      async () =>
        eventsAt(await observe(), "/api/state").length >
        eventsAt(before, "/api/state").length,
      "unknown original-result read",
    );
    await tab.locator("#account-trigger").click();
    await tab.locator(".account-signout button").click();
    await tab.locator("#login-username").waitFor();
    ownerSession = undefined;
    await page.locator("#login-username").waitFor();
    await page.locator("#login-username").fill(ready.username);
    await page.locator("#login-password").fill(ready.password);
    await page.locator(".login button.primary").click();
    await page.locator("#service-receipt-check").waitFor();
    ownerSession = await context.storageState();
    const { authStaticRows } = await import(
      path.join(ROOT, "web/src/auth-static-locales.ts")
    );
    item.localeCopy = [];
    for (const [index, locale] of locales.entries()) {
      await page.locator("#top-locale").selectOption(locale);
      const text = await page
        .locator("#service-receipt-check")
        .locator("..")
        .textContent();
      assert.ok(
        text.includes(authStaticRows.serviceReceiptAuthUnavailable[index]),
        "conditional recovered copy missing: " + locale,
      );
      assert.ok(
        !text.includes(authStaticRows.businessAuthCountUnavailable[index]),
        "auth-specific guidance leaked into generic receipt",
      );
      item.localeCopy.push({
        locale,
        conditionalText: authStaticRows.serviceReceiptAuthUnavailable[index],
      });
    }
    assert.equal(await page.locator("#review").count(), 0);
    assert.equal(await page.locator("#business-auth-local-review").count(), 0);
    assert.equal(await page.locator("#root-preview").isEnabled(), false);
    assert.equal((await observe()).heldExecuteRequests, 1);
    await control("release");
    const after = await until(async () => {
      const observed = await observe();
      return (
        eventsAt(observed, "/api/execute").some(
          (event) => event.fault === "delay-execute-request",
        ) && observed
      );
    }, "released original request reaches actual Server");
    const calls = eventsAt(after, "/api/execute").slice(
      eventsAt(before, "/api/execute").length,
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0].status, 401);
    assert.equal(
      after.state.jobs.filter((job) => job.planId === calls[0].planId).length,
      0,
    );
    assert.equal(after.state.version, before.state.version);
    assert.equal(
      await page.evaluate(
        () =>
          window.__ownedFetchCalls.filter(
            (call) => call.path === "/api/execute",
          ).length,
      ),
      1,
    );
    item.originalPlan = calls[0].planId;
    item.actualStatusAfterRelease = calls[0].status;
    item.scriptExecuteCalls = 1;
    item.actualExecuteCalls = calls.length;
    item.noJobOrWrite = true;
    await context.close();
  });
  report.finalObservations = await observe();
  for (const secret of secrets)
    assert.ok(
      !JSON.stringify(report).includes(secret),
      "credential entered report",
    );
  assert.equal(
    identity().inputsSHA256,
    report.identity.inputsSHA256,
    "Source changed during browser run",
  );
  assert.deepEqual(
    report.cases.map((item) => item.name),
    selectedCases,
    "Selected cases did not all execute",
  );
  assert.ok(report.cases.length > 0, "No browser cases executed");
  report.status = "PASS";
})()
  .catch(async (e) => {
    report.status = "FAIL";
    report.failure = { phase, error: safe(e.stack || e) };
    if (fixture && fixtureExit === undefined) {
      try {
        report.failureObservations = await observe();
      } catch {}
    }
    process.exitCode = 1;
  })
  .finally(async () => {
    try {
      if (browser) {
        await browser.close();
        report.cleanup.push(
          "Closed only driver-owned isolated browser and contexts",
        );
      }
    } catch (e) {
      report.status = "FAIL";
      report.cleanup.push({ browserError: safe(e.message) });
      report.failure ??= { phase: "cleanup", error: safe(e.message) };
      process.exitCode = 1;
    }
    try {
      await cleanupFixture();
    } catch (e) {
      report.status = "FAIL";
      report.failure ??= { phase: "cleanup", error: safe(e.message) };
      process.exitCode = 1;
    }
    report.finished = new Date().toISOString();
    fs.writeFileSync(
      path.join(OUT, "report.json"),
      JSON.stringify(report, null, 2) + "\n",
    );
    const hashes = Object.fromEntries(
      fs
        .readdirSync(OUT)
        .filter((f) => f !== "SHA256SUMS.json")
        .sort()
        .map((f) => [f, fileHash(path.join(OUT, f))]),
    );
    fs.writeFileSync(
      path.join(OUT, "SHA256SUMS.json"),
      JSON.stringify(hashes, null, 2) + "\n",
    );
    console.log(
      JSON.stringify({
        status: report.status,
        source: opts.source,
        cases: report.cases.length,
        failed: report.failure?.phase,
        report: path.relative(ROOT, path.join(OUT, "report.json")),
        strictBusinessHTTPSBrowser: "NOTRUN",
      }),
    );
  });
