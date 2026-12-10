// Optional native integration test: pass a compiled layout-browser-fixture and
// Chromium executable. The fixture uses only synthetic owner/state on loopback.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [fixture, chromium, mode] = process.argv.slice(2);
const viewerMode = mode === "--viewer-switch";
const competingWriteMode = mode === "--competing-write";
assert.ok(
  mode === undefined || viewerMode || competingWriteMode,
  "unrecognized test mode",
);
assert.ok(
  fixture && chromium,
  "usage: node <script> <layout-browser-fixture> <chromium> [--viewer-switch|--competing-write]",
);
const root = await mkdtemp(
  join(tmpdir(), "happy-m02-acceptance-assistant-idle-"),
);
const profile = join(root, "chrome");
await writeFile(join(root, ".happy-test-only"), "happy-m02-synthetic-v1\n", {
  mode: 0o600,
});
const origin = "http://127.0.0.1:16679";
const name = viewerMode ? "alpha" : "owned-idle",
  other = "beta",
  targetIdle = 123;
const jobId = /^[a-f0-9]{48}$/;
const copy = (v) => JSON.parse(JSON.stringify(v));
async function wait(fn, message, ms = 20_000) {
  let issue;
  for (const end = Date.now() + ms; Date.now() < end; ) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (error) {
      issue = error;
    }
    await delay(80);
  }
  throw Error(message, { cause: issue });
}
let fixtureProcess,
  browser,
  ws,
  debug,
  log = "";
async function openFixture() {
  log = "";
  fixtureProcess = spawn(fixture, [], {
    env: {
      ...process.env,
      HAPPY_FIXTURE_PERSIST_DIR: root,
      HAPPY_FIXTURE_SCOPE: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  for (const pipe of [fixtureProcess.stdout, fixtureProcess.stderr])
    pipe.setEncoding("utf8").on("data", (part) => {
      log += part;
    });
  await wait(async () => {
    const r = await fetch(origin + "/health/ready");
    return (
      r.ok && r.headers.get("X-Happy-Test-Instance") === root.split("/").at(-1)
    );
  }, "native fixture did not become ready");
}
async function stop(process, signal = "SIGTERM") {
  if (!process || process.exitCode !== null || process.signalCode !== null)
    return;
  process.kill(signal);
  try {
    await wait(
      () => process.exitCode !== null || process.signalCode !== null,
      "child did not stop",
      3000,
    );
  } catch {
    process.kill("SIGKILL");
  }
}
scenario: try {
  await openFixture();
  await mkdir(profile, { mode: 0o700 });
  browser = spawn(
    chromium,
    [
      "--headless",
      ...(process.env.HAPPY_TEST_CHROMIUM_NO_SANDBOX === "1"
        ? ["--no-sandbox"]
        : []),
      "--no-first-run",
      "--disable-background-networking",
      "--disable-sync",
      "--no-proxy-server",
      "--window-size=1440,1000",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      "--remote-debugging-address=127.0.0.1",
      "--remote-debugging-port=0",
      "--user-data-dir=" + profile,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  const port = await wait(
    async () =>
      (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split(
        "\n",
      )[0],
    "Chromium unavailable",
  );
  const list = await (
    await fetch("http://127.0.0.1:" + port + "/json/list")
  ).json();
  const tab = list.find((row) => row.type === "page");
  assert.ok(tab, "no Chromium page");
  ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let seq = 0;
  const pending = new Map(),
    calls = [],
    responses = [];
  ws.addEventListener("message", ({ data }) => {
    const m = JSON.parse(data);
    if (m.method === "Network.requestWillBeSent") {
      const req = m.params.request;
      if (req.url.startsWith(origin + "/api/"))
        calls.push({ path: new URL(req.url).pathname, body: req.postData });
    }
    if (m.method === "Network.responseReceived") {
      const r = m.params.response;
      if (r.url.startsWith(origin + "/api/"))
        responses.push({
          path: new URL(r.url).pathname,
          status: r.status,
          id: m.params.requestId,
        });
    }
    const cb = pending.get(m.id);
    if (cb) {
      pending.delete(m.id);
      cb(m);
    }
  });
  const cdp = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(Error("CDP timeout: " + method));
      }, 8000);
      pending.set(id, (message) => {
        clearTimeout(timer);
        if (message.error) reject(Error(message.error.message));
        else resolve(message.result);
      });
      ws.send(JSON.stringify({ id, method, params }));
    });
  const js = async (expression) => {
    const r = await cdp("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails)
      throw Error(
        r.exceptionDetails.exception?.description ?? r.exceptionDetails.text,
      );
    return r.result.value;
  };
  debug = () =>
    js(
      'JSON.stringify({signedIn:!!document.querySelector(".console-connection.connected"),orb:document.querySelector("button.orb")?.getAttribute("aria-expanded"),panel:document.querySelector("#assistant-panel")?.style.display,form:!!document.querySelector("form:has(#query) button.primary"),disabled:document.querySelector("form:has(#query) button.primary")?.disabled})',
    );
  const click = (sel) =>
    wait(
      () =>
        js(
          `(()=>{const e=document.querySelector(${JSON.stringify(sel)});if(!e||e.disabled||!e.getClientRects().length)return false;e.click();return true})()`,
        ),
      "missing control " + sel,
    );
  const fill = (sel, val) =>
    js(
      `(()=>{const e=document.querySelector(${JSON.stringify(sel)});e.value=${JSON.stringify(val)};e.dispatchEvent(new Event("input",{bubbles:true}))})()`,
    );
  const snapshot = () =>
    js(
      `(async()=>{const r=await fetch("/api/state",{cache:"no-store"});return r.ok?await r.json():null})()`,
    );
  const result = async (path, index) => {
    const r = await wait(
      () => responses.filter((v) => v.path === path)[index],
      "missing native " + path,
    );
    assert.equal(r.status, 200, path);
    const data = await cdp("Network.getResponseBody", { requestId: r.id });
    return JSON.parse(
      data.base64Encoded
        ? Buffer.from(data.body, "base64").toString()
        : data.body,
    );
  };
  const signIn = async (role = "owner") => {
    await cdp("Page.navigate", { url: origin + "/" });
    await wait(
      () => js("!!document.querySelector('#login-username')"),
      "fixture login did not appear",
    );
    await fill("#login-username", "fixture-" + role);
    await fill("#login-password", "synthetic browser " + role + " fixture");
    await click("form:has(#login-username) button.primary");
    await wait(
      () => js("!!document.querySelector('.console-connection.connected')"),
      "fixture owner did not sign in",
    );
    return wait(() => snapshot(), "authenticated fixture state unavailable");
  };
  await cdp("Network.enable");
  await cdp("Page.enable");
  // AddScript is before any product JS; all subsequent actions are real DOM interactions.
  await cdp("Page.addScriptToEvaluateOnNewDocument", {
    source:
      'localStorage.setItem("happy.preferences", JSON.stringify({locale:"en",orb:true}));',
  });
  await signIn();
  // Explicitly seed one stopped plain TCP rule. The older layout fixture's
  // built-in alpha intentionally omits kind and is not a RuiShou idle target.
  const seed = {
    kind: "tcp",
    name,
    enabled: false,
    listen: "127.0.0.1:22111",
    target: "127.0.0.1:23111",
    tcpIdleSeconds: 17,
    tcpMaxConnections: 9,
  };
  const seeded = await js(`(async()=>{
    const s=await (await fetch("/api/state")).json();
    const headers={"Content-Type":"application/json","X-Happy-Session":s.sessionStamp,"X-Happy-Owner":s.ownerStamp};
    const post=async(path,body)=>{const r=await fetch(path,{method:"POST",headers,body:JSON.stringify(body)});if(!r.ok)throw Error(path+" "+r.status);return r.json()};
    const p=await post("/api/preview",${JSON.stringify(seed)});
    return await post("/api/execute",{planId:p.id,key:crypto.randomUUID(),confirm:true});
  })()`);
  assert.equal(seeded.status, "succeeded");
  await cdp("Page.reload");
  await wait(
    () => js("!!document.querySelector('.console-connection.connected')"),
    "fixture reload did not restore owner",
  );
  const initial = await wait(
    () => snapshot(),
    "fixture state did not return after seed",
  );
  calls.length = responses.length = 0;
  const baseline = copy(initial.services.find((s) => s.name === name));
  const sibling = copy(initial.services.find((s) => s.name === other));
  assert.equal(initial.runtime[name], "stopped");
  assert.equal(initial.appliedVersion, initial.version);
  assert.equal(baseline.kind, "tcp");
  assert.equal(baseline.enabled, false);
  const originalIdle = baseline.tcpIdleSeconds || 60;
  assert.notEqual(targetIdle, originalIdle);

  const openOrb = () =>
    wait(
      () =>
        js(`(()=>{
      const e=document.querySelector("button.orb");
      if(!e?.getClientRects().length)return false;
      if(e.getAttribute("aria-expanded")==="true")return true;
      e.click();
      return false;
    })()`),
      "operator orb did not open",
    );
  const ask = async (message) => {
    await fill("#query", message);
    await click("form:has(#query) button.primary");
  };
  const noAuthority = () =>
    js(
      `!document.querySelector("#assistant-service-review,#assistant-service-reverse,#assistant-service-audit")`,
    );
  async function signOut() {
    await click("#account-trigger");
    await wait(
      () =>
        js(`(()=>{
        const button=[...document.querySelectorAll("#account-popover button[role=menuitem]")]
          .find((b)=>b.textContent.trim()==="Sign out");
        if(!button||button.disabled)return false;
        button.click();
        return true;
      })()`),
      "account menu did not allow explicit sign out",
    );
    await wait(
      () => js("!!document.querySelector('#login-username')"),
      "account did not sign out",
    );
  }
  async function checkViewerThenReturn(expectedIdle, ownerSession) {
    await signOut();
    const scoped = await signIn("reader");
    assert.notEqual(scoped.sessionStamp, ownerSession);
    assert.equal(scoped.canWrite, false);
    assert.deepEqual(scoped.services.map((s) => s.name).sort(), [
      "alpha",
      "beta",
    ]);
    assert.equal(
      scoped.services.find((s) => s.name === name).tcpIdleSeconds,
      expectedIdle,
    );
    const writes = calls.filter((r) =>
      ["/api/preview", "/api/execute"].includes(r.path),
    ).length;
    await openOrb();
    assert.equal(await noAuthority(), true, "viewer inherited owner authority");
    await ask(`Show service status ${name}`);
    await wait(
      () =>
        js(
          `document.querySelector("#assistant-service-status-result")?.textContent.includes(${JSON.stringify(name)})`,
        ),
      "scoped viewer could not read its allowed service status",
    );
    await ask(`Set TCP idle timeout ${name} 88`);
    await wait(
      () =>
        js(
          `document.querySelector("#assistant-panel")?.innerText.includes("No available service operation in the current authorized context.")`,
        ),
      "scoped viewer's mutation command was not declined",
    );
    assert.equal(
      await noAuthority(),
      true,
      "viewer obtained owner review or inverse",
    );
    assert.equal(
      calls.filter((r) => ["/api/preview", "/api/execute"].includes(r.path))
        .length,
      writes,
    );
    await signOut();
    const next = await signIn();
    assert.notEqual(next.sessionStamp, ownerSession);
    assert.notEqual(next.sessionStamp, scoped.sessionStamp);
    assert.equal(next.canWrite, true);
    assert.equal(
      next.services.find((s) => s.name === name).tcpIdleSeconds,
      expectedIdle,
    );
    await openOrb();
    assert.equal(
      await noAuthority(),
      true,
      "returning owner revived old authority",
    );
    return next;
  }

  await openOrb();
  await ask(`Set TCP idle timeout ${name} ${targetIdle}`);
  const firstReview = await result("/api/preview", 0);
  let ownerSession = initial.sessionStamp;
  if (viewerMode) {
    await wait(
      () => js('!!document.querySelector("#assistant-service-review")'),
      "owner review did not appear before the switch",
    );
    ownerSession = (await checkViewerThenReturn(originalIdle, ownerSession))
      .sessionStamp;
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 0);
    await ask(`Set TCP idle timeout ${name} ${targetIdle}`);
  }
  const forwardReview = viewerMode
    ? await result("/api/preview", 1)
    : firstReview;
  if (viewerMode) assert.notEqual(forwardReview.id, firstReview.id);
  assert.deepEqual(forwardReview.before, baseline);
  assert.deepEqual(forwardReview.after, {
    ...baseline,
    tcpIdleSeconds: targetIdle,
  });
  assert.equal(calls.filter((r) => r.path === "/api/execute").length, 0);
  assert.deepEqual(
    (await snapshot()).services.find((s) => s.name === name),
    baseline,
  );
  const confirm = "#assistant-service-review button.primary";
  if (competingWriteMode) {
    await wait(
      () => js('!!document.querySelector("#assistant-service-review")'),
      "pending RuiShou review did not render",
    );
    // A separate owner operation uses the real preview/confirm endpoints. It
    // does not dispatch through RuiShou or force a product refresh.
    const manualIdle = 42;
    const competingRequestStart = calls.length;
    const manual = await js(`(async()=>{
      const s=await (await fetch("/api/state")).json();
      const headers={"Content-Type":"application/json","X-Happy-Session":s.sessionStamp,"X-Happy-Owner":s.ownerStamp};
      const post=async(path,body)=>{const r=await fetch(path,{method:"POST",headers,body:JSON.stringify(body)});if(!r.ok)throw Error(path+" "+r.status);return r.json()};
      const p=await post("/api/preview",${JSON.stringify({ ...baseline, tcpIdleSeconds: manualIdle })});
      const done=await post("/api/execute",{planId:p.id,key:crypto.randomUUID(),confirm:true});
      const confirm=document.querySelector(${JSON.stringify(confirm)});
      if(confirm&&!confirm.disabled){confirm.click();return {done,clicked:true}}
      return {done,clicked:false};
    })()`);
    assert.equal(manual.done.status, "succeeded");
    assert.notEqual(manual.done.planId, forwardReview.id);
    assert.equal(manual.clicked, true, "stale review must be exercised");
    await wait(
      () => js('!document.querySelector("#assistant-service-review")'),
      "the now-stale visible review did not retire",
    );
    const observed = calls.slice(competingRequestStart);
    const manualDispatch = observed.findIndex((r) => r.path === "/api/execute");
    assert.ok(manualDispatch >= 0);
    assert.ok(
      observed.slice(manualDispatch + 1).some((r) => r.path === "/api/state"),
      "stale confirmation did not re-read current state",
    );
    const afterManual = await snapshot();
    assert.deepEqual(
      afterManual.services.find((s) => s.name === name),
      { ...baseline, tcpIdleSeconds: manualIdle },
    );
    assert.equal(
      calls.filter((r) => r.path === "/api/execute").length,
      1,
      "the stale RuiShou confirmation dispatched a write",
    );
    assert.ok(!afterManual.jobs.some((j) => j.planId === forwardReview.id));
    assert.equal(await noAuthority(), true);
    await ask(`Set TCP idle timeout ${name} ${targetIdle}`);
    const renewed = await result("/api/preview", 2);
    assert.notEqual(renewed.id, forwardReview.id);
    assert.deepEqual(renewed.before, {
      ...baseline,
      tcpIdleSeconds: manualIdle,
    });
    assert.deepEqual(renewed.after, {
      ...baseline,
      tcpIdleSeconds: targetIdle,
    });
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 1);
    await click(confirm);
    const applied = await result("/api/execute", 1);
    assert.equal(applied.status, "succeeded");
    assert.equal(applied.planId, renewed.id);
    assert.equal(applied.digest, renewed.digest);
    const final = await snapshot();
    assert.equal(final.runtime[name], "stopped");
    assert.deepEqual(
      final.services.find((s) => s.name === name),
      renewed.after,
    );
    assert.deepEqual(
      final.services.find((s) => s.name === other),
      sibling,
    );
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 2);
    assert.equal(
      final.jobs.filter(
        (j) =>
          j.id === applied.id &&
          j.planId === renewed.id &&
          j.digest === renewed.digest &&
          j.status === "succeeded",
      ).length,
      1,
    );
    assert.ok(!final.jobs.some((j) => j.planId === forwardReview.id));
    assert.ok(
      !calls.some((r) => r.path.startsWith("/api/assistant/local/execute")),
    );
    console.log(
      "PASS native competing approved write retires stale RuiShou preview with zero dispatch; a fresh review applies only the stopped TCP idle preference",
    );
    break scenario;
  }
  const forwardRequestStart = calls.length;
  await click(confirm);
  const forward = await result("/api/execute", 0);
  assert.equal(
    calls
      .slice(forwardRequestStart)
      .find((c) => ["/api/state", "/api/execute"].includes(c.path))?.path,
    "/api/state",
    "confirmation must refresh runtime before the single write",
  );
  assert.equal(forward.status, "succeeded");
  assert.equal(forward.planId, forwardReview.id);
  assert.equal(forward.digest, forwardReview.digest);
  assert.match(forward.id, jobId);
  await wait(
    () =>
      js(
        `document.querySelector("#assistant-service-audit")?.textContent.includes(${JSON.stringify(forward.id.slice(0, 12))})`,
      ),
    "original durable result did not bind to RuiShou",
  );
  const changed = await snapshot();
  assert.equal(changed.runtime[name], "stopped");
  assert.deepEqual(
    changed.services.find((s) => s.name === name),
    forwardReview.after,
  );
  assert.deepEqual(
    changed.services.find((s) => s.name === other),
    sibling,
  );
  assert.equal(
    changed.jobs.filter(
      (j) =>
        j.id === forward.id &&
        j.digest === forward.digest &&
        j.status === "succeeded",
    ).length,
    1,
  );

  if (viewerMode) {
    await wait(
      () => js('!!document.querySelector("#assistant-service-reverse")'),
      "expected owner-only inverse to exist before switching",
    );
    const current = await checkViewerThenReturn(targetIdle, ownerSession);
    assert.equal(current.runtime[name], "stopped");
    assert.deepEqual(
      current.services.find((s) => s.name === other),
      sibling,
    );
    assert.equal(
      current.jobs.filter(
        (j) =>
          j.id === forward.id &&
          j.digest === forward.digest &&
          j.status === "succeeded",
      ).length,
      1,
    );
    assert.ok(!current.jobs.some((j) => j.planId === firstReview.id));
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 1);
    console.log(
      "PASS native scoped viewer can read the allowed stopped TCP rule but cannot inherit or obtain owner review, receipt shortcut, or inverse; fresh owner must explicitly review again",
    );
  } else {
    await click("#assistant-service-reverse");
    const backwardReview = await result("/api/preview", 1);
    assert.notEqual(backwardReview.id, forwardReview.id);
    assert.deepEqual(backwardReview.before, forwardReview.after);
    assert.equal(backwardReview.after.tcpIdleSeconds || 60, originalIdle);
    assert.deepEqual(
      { ...backwardReview.after, tcpIdleSeconds: originalIdle },
      { ...baseline, tcpIdleSeconds: originalIdle },
    );
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 1);
    assert.equal(
      (await snapshot()).services.find((s) => s.name === name).tcpIdleSeconds,
      targetIdle,
    );
    await click(confirm);
    const backward = await result("/api/execute", 1);
    assert.equal(backward.status, "succeeded");
    assert.equal(backward.planId, backwardReview.id);
    assert.equal(backward.digest, backwardReview.digest);
    assert.match(backward.id, jobId);
    assert.notEqual(backward.id, forward.id);
    await wait(
      () =>
        js(
          `document.querySelector("#assistant-service-audit")?.textContent.includes(${JSON.stringify(backward.id.slice(0, 12))})`,
        ),
      "inverse durable result did not bind to RuiShou",
    );
    assert.equal(calls.filter((r) => r.path === "/api/execute").length, 2);
    assert.ok(
      !calls.some((r) => r.path.startsWith("/api/assistant/local/execute")),
    );
    await stop(fixtureProcess);

    // Assert exact public job IDs and corresponding private audit records are on
    // disk, not merely in the UI or a successful execute response.
    const disk = JSON.parse(await readFile(join(root, "state.json"), "utf8"));
    for (const applied of [forward, backward]) {
      assert.equal(
        disk.jobs.filter(
          (j) =>
            j.id === applied.id &&
            j.planId === applied.planId &&
            j.digest === applied.digest &&
            j.service === name &&
            j.status === "succeeded",
        ).length,
        1,
      );
      assert.equal(
        disk.audit.filter(
          (a) =>
            a.jobId === applied.id &&
            a.digest === applied.digest &&
            a.status === "succeeded" &&
            a.service === name &&
            a.action === "tcp.configure",
        ).length,
        1,
      );
    }
    await openFixture();
    await cdp("Network.clearBrowserCookies");
    const reopened = await signIn();
    assert.equal(reopened.runtime[name], "stopped");
    assert.deepEqual(
      reopened.services.find((s) => s.name === name),
      backwardReview.after,
    );
    assert.deepEqual(
      reopened.services.find((s) => s.name === other),
      sibling,
    );
    for (const applied of [forward, backward])
      assert.equal(
        reopened.jobs.filter(
          (j) =>
            j.id === applied.id &&
            j.digest === applied.digest &&
            j.status === "succeeded",
        ).length,
        1,
      );
    await click("button.orb");
    assert.equal(
      await js("!!document.querySelector('#assistant-service-reverse')"),
      false,
      "a new session inherited inverse authority",
    );
    console.log(
      `PASS native owner-reviewed stopped ${name} ${originalIdle}→${targetIdle}→${originalIdle}: exact durable jobs and audits survive restart; sibling unchanged and no resumed undo authority`,
    );
  }
} catch (error) {
  console.error(log, await debug?.());
  throw error;
} finally {
  ws?.close();
  await stop(browser);
  await stop(fixtureProcess);
  await rm(root, { recursive: true, force: true });
}
