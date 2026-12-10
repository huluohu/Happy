import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

let input = "";
for await (const part of process.stdin) {
  input += part;
  assert.ok(input.length <= 8192);
}
const fixture = JSON.parse(input);
const origin = new URL(fixture.origin);
assert.equal(origin.hostname, "localhost");
assert.equal(origin.protocol, "https:");
assert.equal(origin.origin, fixture.origin);
assert.match(fixture.pin, /^[a-zA-Z0-9+/]{43}=$/);
const { chromium } = await import(pathToFileURL(fixture.driver).href);
const browser = await chromium.launch({
  executablePath: fixture.browser,
  headless: true,
  args: [
    "--disable-background-networking",
    "--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost",
    "--ignore-certificate-errors-spki-list=" + fixture.pin,
  ],
});
try {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
  });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  const calls = [];
  const intakeFailures = [];
  page.on("requestfailed", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/files/folders/media-intake/"))
      intakeFailures.push([
        path.split("/").at(-1),
        request.failure()?.errorText,
      ]);
  });
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/files/folders/media-intake/"))
      calls.push(path.split("/").at(-1));
  });
  await page.goto(fixture.origin);
  await page.locator("#login-username").fill("fixture-owner");
  await page.locator("#login-password").fill(fixture.password);
  const login = page.waitForResponse(
    (r) =>
      new URL(r.url()).pathname === "/api/login" &&
      r.request().method() === "POST",
  );
  await page.locator("form:has(#login-username) button.primary").click();
  assert.equal((await login).status(), 200);
  const browserVersion = browser.version();
  if (fixture.share) {
    await proveExactDLNAMembers(page, fixture.share, origin);
  } else {
    await proveMountedIntake(page, calls, intakeFailures, browserVersion);
  }
} finally {
  await browser.close();
}

async function proveMountedIntake(page, calls, intakeFailures, browserVersion) {
  await page.locator(".navigation-mobile-trigger").click();
  const storage = page.locator('[aria-controls="nav-group-storage"]');
  if ((await storage.getAttribute("aria-expanded")) === "false")
    await storage.click();
  await page
    .locator(".navigation-destination")
    .filter({ hasText: "M25" })
    .click();
  await page.locator("#owned-folders-toggle").click();
  assert.equal(await page.locator("#owned-media-file").count(), 0);
  await page
    .locator("#owned-folders-content")
    .getByRole("button", { name: fixture.folder, exact: true })
    .click();
  await page.locator("#owned-media-file").waitFor({ state: "visible" });
  const view = page
    .locator("#owned-folders-content .owned-folder-list li")
    .filter({ hasText: fixture.name });
  if (fixture.readOnly) {
    await view.waitFor({ state: "visible" });
    assert.match(await view.innerText(), /16777220 B/);
    const received = await page.evaluate(
      async ({ title, name }) => {
        const state = await (
          await fetch("/api/state", { cache: "no-store" })
        ).json();
        const headers = { "X-Happy-Session": state.sessionStamp };
        const list = async (id) =>
          await (
            await fetch("/api/files/folders?parent=" + id, {
              headers,
              cache: "no-store",
            })
          ).json();
        const base = await list("root");
        const parent = base.children.find((folder) => folder.name === title).id;
        const current = await list(parent);
        const item = current.items.find((file) => file.name === name);
        const response = await fetch("/api/files/folders/download", {
          method: "POST",
          cache: "no-store",
          redirect: "error",
          headers: { ...headers, "Content-Type": "application/json" },
          body: JSON.stringify({
            parent,
            fileId: item.id,
            revision: item.revision,
            sha256: item.sha256,
          }),
        });
        if (
          response.status !== 200 ||
          response.headers.get("Content-Length") !== "16777220"
        )
          throw Error("restored native HTTP read failed");
        const raw = await response.arrayBuffer();
        const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
        return Array.from(hash, (value) =>
          value.toString(16).padStart(2, "0"),
        ).join("");
      },
      { title: fixture.folder, name: fixture.name },
    );
    assert.equal(received, fixture.sha256);
    assert.deepEqual(calls, []);
    console.log(JSON.stringify({ retained: true, browser: browserVersion }));
  } else {
    const choose = async () => {
      await page.locator("#owned-media-file").setInputFiles(fixture.source);
      assert.equal(await page.locator("#owned-media-confirm").count(), 0);
      await page.locator("#owned-media-preview").click();
      const review = page.locator("#owned-media-review");
      await review.waitFor({ state: "visible" });
      const text = await review.innerText();
      for (const expected of [
        fixture.folder,
        fixture.name,
        fixture.sha256,
        "16777220 B",
      ])
        assert.ok(text.includes(expected), "incomplete exact browser review");
      assert.equal(await view.count(), 0, "preview exposed uncommitted file");
    };
    await choose();
    assert.deepEqual(calls, ["preview"]);
    await page.locator("#owned-media-cancel").click();
    await page.locator("#owned-media-review").waitFor({ state: "hidden" });
    assert.deepEqual(calls, ["preview", "cancel"]);
    await choose();
    assert.deepEqual(calls, ["preview", "cancel", "preview"]);
    const response = page.waitForResponse(
      (r) =>
        new URL(r.url()).pathname === "/api/files/folders/media-intake/write" &&
        r.request().method() === "POST",
      { timeout: 45_000 },
    );
    await page.locator("#owned-media-confirm").click();
    const committed = await response.catch(async (e) => {
      const status = await page
        .locator(".owned-media-intake [role=status]")
        .textContent();
      throw new Error(
        "intake wait: " + JSON.stringify({ calls, status, intakeFailures }),
        { cause: e },
      );
    });
    assert.equal(committed.status(), 201);
    await view.waitFor({ state: "visible" });
    // Large raw File requests can evict their tiny response from the browser
    // inspector cache. Inspect the independently refreshed signed-in catalog,
    // not the devtools response cache or the optimistic DOM alone.
    const item = await page.evaluate(
      async ({ title, name }) => {
        const { sessionStamp } = await (
          await fetch("/api/state", { cache: "no-store" })
        ).json();
        const list = async (id) =>
          await (
            await fetch("/api/files/folders?parent=" + id, {
              cache: "no-store",
              headers: { "X-Happy-Session": sessionStamp },
            })
          ).json();
        const root = await list("root");
        const scope = root.children.find((x) => x.name === title);
        const current = await list(scope.id);
        const matched = current.items.filter((x) => x.name === name);
        if (matched.length !== 1)
          throw Error("exact reviewed catalog item missing");
        return matched[0];
      },
      { title: fixture.folder, name: fixture.name },
    );
    assert.equal(item.bytes, 16777220);
    assert.equal(item.sha256, fixture.sha256);
    assert.deepEqual(calls, ["preview", "cancel", "preview", "write"]);
    console.log(JSON.stringify({ ...item, browser: browserVersion }));
  }
}

async function proveExactDLNAMembers(page, fixture, origin) {
  const { operation, scope, listen, shareName, item, siblingId } = fixture;
  const start = operation === "dlna.start";
  assert.ok(start || operation === "dlna.stop");
  assert.equal(scope.mode, "exact-members");
  assert.match(scope.folderId, /^d-[a-f0-9]{32}$/);
  assert.match(item.id, /^f-[a-f0-9]{32}$/);
  assert.match(siblingId, /^f-[a-f0-9]{32}$/);
  assert.notEqual(item.id, siblingId);
  assert.match(listen, /^127\.0\.0\.1:\d{4,5}$/);
  const requests = [];
  const route = (r, name) => {
    const url = new URL(r.url());
    return url.origin === origin.origin &&
      url.pathname === "/api/dlna/" + name;
  };
  page.on("request", (r) => {
    if (r.method() === "POST" &&
        ["preview", "stop-preview", "execute"].some((name) => route(r, name))) {
      requests.push(new URL(r.url()).pathname);
    }
  });
  const action = async (selector, name) => {
    const control = page.locator(selector);
    await control.click({trial: true});
    const [response] = await Promise.all([
      page.waitForResponse((r) => route(r, name) && r.request().method() === "POST"),
      control.click(),
    ]);
    assert.equal(response.status(), 200, "owned native " + name);
    return response;
  };

  await page.locator(".navigation-mobile-trigger").click();
  const devices = page.locator('[aria-controls="nav-group-devices"]');
  if ((await devices.getAttribute("aria-expanded")) === "false") await devices.click();
  await page.locator(".navigation-destination").filter({ hasText: "M21" }).click();
  if (start) {
    await page.locator("#dlna-new").click();
    await page.locator("#dlna-name").fill(shareName);
    await page.locator("#dlna-friendlyName").fill("Owned mounted exact browser");
    await page.locator("#dlna-generate-id").click();
    await page.locator("#dlna-listen").fill(listen);
    await page.locator("#dlna-folder-root").click();
    await page.locator("#dlna-folder-open-" + scope.folderId).click();
    const whole = page.locator("#dlna-folder-select");
    await whole.waitFor({state: "visible"});
    assert.equal(await whole.isDisabled(), true, "legacy whole folder remains over limit");
    const selected = page.locator("#dlna-folder-member-" + item.id);
    const unselected = page.locator("#dlna-folder-member-" + siblingId);
    assert.equal(await selected.isChecked(), false);
    assert.equal(await unselected.isChecked(), false);
    await selected.click();
    assert.equal(await selected.isChecked(), true);
    assert.equal(await unselected.isChecked(), false);
  }
  assert.deepEqual(requests, [], "no side effect before the operator reviews");
  const previewRoute = start ? "preview" : "stop-preview";
  const response = await action(start ? "#dlna-prepare" : "#dlna-stop-" + shareName, previewRoute);
  const shown = JSON.parse(await page.locator("#dlna-review pre").innerText());
  assert.equal(shown.operation, operation);
  assert.equal(shown.name, shareName);
  assert.equal(shown.config.HTTPListen, listen);
  assert.deepEqual(shown.folderScope, scope);
  assert.deepEqual(shown.selections.map((s) => [s.folderId, s.fileId, s.revision, s.sha256, s.title]),
    [[scope.folderId, item.id, item.revision, item.sha256, item.name]]);
  if (start) {
    assert.deepEqual(response.request().postDataJSON().folderScope, scope);
    assert.deepEqual(shown.resources.map((r) => [r.ID, r.Size]), [[item.id, item.bytes]]);
  }
  assert.deepEqual(requests, ["/api/dlna/" + previewRoute]);
  const executed = await action("#dlna-review .actions button.primary", "execute");
  const accepted = executed.request().postDataJSON();
  assert.equal(accepted.planId, shown.id);
  assert.equal(accepted.digest, shown.digest);
  assert.equal(accepted.confirm, true);
  assert.deepEqual(requests, ["/api/dlna/" + previewRoute, "/api/dlna/execute"]);
  console.log(JSON.stringify({operation}));
}
