/* eslint-disable @typescript-eslint/no-explicit-any -- Real Vue host and synthetic HTTP boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { themes, locales } from "../src/preferences.ts";
import * as shared from "../src/api.ts";
function setup(
  t: test.TestContext,
  override?: (path: string, body: any, init: RequestInit) => any,
) {
  const current: any = {
    schema: 18,
    version: 37,
    appliedVersion: 37,
    identityVersion: 7,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: true,
    canManageAccounts: true,
    writeBlocked: false,
    snapshots: [],
    services: [
      {
        name: "alpha",
        kind: "tcp",
        listen: "127.0.0.1:8001",
        target: "127.0.0.1:9001",
        enabled: true,
      },
      {
        name: "beta",
        kind: "udp",
        listen: "127.0.0.1:8002",
        target: "127.0.0.1:9002",
        enabled: true,
      },
      {
        name: "stopped",
        kind: "tcp",
        listen: "127.0.0.1:8003",
        target: "127.0.0.1:9003",
        enabled: false,
      },
    ],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: any }[] = [];
  const previous = globalThis.fetch;
  let signed = false;
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url),
      body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ path, body });
    let value = override?.(path, body, init);
    if (value !== undefined) value = await value;
    else if (path === "/api/auth/mode") value = { kind: "local-account" };
    else if (path === "/api/login") {
      signed = true;
      value = {};
    } else if (path === "/api/state")
      value = signed
        ? structuredClone(current)
        : new Response('{"code":"unauthorized"}', {
            status: 401,
            headers: { "Content-Type": "application/json" },
          });
    else value = {};
    return value instanceof Response
      ? value
      : new Response(JSON.stringify(value), {
          headers: { "Content-Type": "application/json" },
        });
  };
  const h = harness(shared.api, undefined, {
    components: ["./ServiceBulkStop.vue"],
    expose: [
      "state",
      "prefs",
      "servicePage",
      "mutations",
      "authMode",
      "assistantOpen",
      "query",
      "ask",
      "tab",
    ],
    api: {
      ...shared,
      authenticationTransaction: (f: any, current?: () => boolean) =>
        !current || current() ? f() : undefined,
    },
  });
  const mounted = h.mount("App.vue");
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = previous;
    shared.setExpectedSession("");
  });
  const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
  return {
    ...h,
    calls,
    current,
    mounted,
    text,
    async login() {
      await flush();
      await set(h.id("login-username"), "owner");
      await set(h.id("login-password"), "synthetic-only");
      const f = h.nodes().find((n) => n.type === "form" && n.props.onSubmit)!;
      await f.props.onSubmit({ preventDefault() {} });
      await flush();
      await click(h.id("nav-forwarding"));
    },
  };
}
test("bulk-stop explicit current-page selection is not execution and excludes stopped services", async (t) => {
  const h = setup(t);
  await h.login();
  assert.ok(h.id("bulk-stop-select-alpha"));
  assert.ok(h.id("bulk-stop-select-beta"));
  assert.equal(h.id("bulk-stop-select-stopped").props.disabled, true);
  assert.equal(h.calls.filter((c) => c.path.includes("/bulk-stop/")).length, 0);
});
function manifest(names = ["alpha", "beta"]) {
  return {
    batchId: "c".repeat(48),
    digest: "d".repeat(64),
    baseVersion: 37,
    expiresAt: new Date(Date.now() + 120000).toISOString(),
    items: names.map((name, i) => ({
      name,
      kind: name === "beta" ? "udp" : "tcp",
      childPlanId: String(i + 1).repeat(48),
      beforeDigest: "e".repeat(64),
      afterDigest: "f".repeat(64),
    })),
    semantics: "sequential-stop-no-rollback",
    restart: "unresolved-no-resume",
    capacityGuarantee: "counts-only-per-item-byte-check",
  };
}
function result(
  review: any,
  state = "running",
  states = ["running", "pending"],
) {
  return {
    batchId: review.batchId,
    digest: review.digest,
    baseVersion: 37,
    expectedVersion: 37 + states.filter((x) => x === "succeeded").length,
    state,
    cancelRequested: false,
    acceptedAt: new Date().toISOString(),
    deadlineAt: new Date(Date.now() + 1800000).toISOString(),
    items: review.items.map((item: any, i: number) => ({
      name: item.name,
      kind: item.kind,
      childPlanId: item.childPlanId,
      state: states[i],
    })),
  };
}
async function select(h: ReturnType<typeof setup>, name = "alpha") {
  await h.id("bulk-stop-select-" + name).props.onChange();
  await flush();
}
async function review(h: ReturnType<typeof setup>) {
  await select(h);
  await select(h, "beta");
  await click(h.id("bulk-stop-preview"));
}
test("RuiShou only hands off an empty individual selection and never submits a batch or prompt", async (t) => {
  const h = setup(t);
  await h.login();
  await select(h, "beta");
  const view = h.mounted.exposed.value.testState;
  view.prefs.orb = true;
  view.assistantOpen.value = true;
  await flush();
  await click(h.id("assistant-command-bulk-stop"));
  assert.equal(view.query.value, "批量停用服务");
  await view.ask();
  await flush();
  assert.equal(view.assistantOpen.value, false);
  assert.equal(h.id("bulk-stop-select-beta").props.checked, false);
  assert.equal(h.id("bulk-stop-preview").props.disabled, true);
  assert.equal(
    h.nodes().some((node) => node.props.id === "bulk-stop-select-page"),
    false,
  );
  assert.match(h.text(h.id("bulk-stop-assistant-scope")), /逐项勾选/);
  assert.equal(
    h.calls.filter(
      ({ path }) =>
        path.includes("/bulk-stop/") || path === "/api/assistant/local/prepare",
    ).length,
    0,
  );
  await click(h.id("nav-overview"));
  await click(h.id("nav-forwarding"));
  assert.ok(h.id("bulk-stop-select-page"));
});

test("RuiShou cannot replace an already active exact-set approval; a later configuration update retires it", async (t) => {
  const m = manifest();
  const h = setup(t, (path) => (path.endsWith("/preview") ? m : undefined));
  await h.login();
  await review(h);
  const view = h.mounted.exposed.value.testState;
  view.prefs.orb = true;
  view.assistantOpen.value = true;
  await flush();
  await click(h.id("assistant-command-bulk-stop"));
  await view.ask();
  await flush();
  assert.equal(view.assistantOpen.value, true);
  assert.ok(h.id("assistant-bulk-stop-unavailable"));
  assert.match(h.text(h.id("bulk-stop-review")), new RegExp(m.batchId));
  h.current.version++;
  await click(
    h.nodes().find((n) => n.type === "button" && h.text(n) === "查询实际状态")!,
  );
  await flush();
  assert.equal(h.id("bulk-stop-approve").props.disabled, true);
  assert.equal(
    h.calls.filter(({ path }) => path.endsWith("/bulk-stop/execute")).length,
    0,
  );
});

function deferred() {
  let resolve!: (value: any) => void;
  const promise = new Promise<any>((r) => (resolve = r));
  return { promise, resolve };
}
test("one explicit exact-set approval preserves its manifest through own version refresh and prevents another mutation", async (t) => {
  const m = manifest();
  let state = result(m);
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.includes("/bulk-stop/")
        ? state
        : undefined,
  );
  await h.login();
  await review(h);
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("/bulk-stop/execute")).length,
    0,
  );
  assert.equal(h.id("service-new").props.disabled, true);
  assert.match(h.text(h.id("bulk-stop-review")), /alpha/);
  await click(h.id("bulk-stop-approve"));
  assert.deepEqual(
    h.calls.find((c) => c.path.endsWith("/bulk-stop/execute"))!.body,
    { batchId: m.batchId, digest: m.digest, confirm: true },
  );
  h.current.version = 38;
  h.current.services[0].enabled = false;
  await click(
    h.nodes().find((n) => n.type === "button" && h.text(n) === "查询实际状态")!,
  );
  await flush();
  assert.equal(h.mounted.exposed.value.testState.state.value.version, 38);
  assert.match(h.text(h.id("bulk-stop-review")), new RegExp(m.batchId));
  state = result(m, "completed", ["succeeded", "succeeded"]);
  await click(h.id("bulk-stop-check"));
  assert.equal(h.id("service-new").props.disabled, false);
  assert.ok(h.id("bulk-stop-close"));
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("/bulk-stop/execute")).length,
    1,
  );
});
test("filter and page change clear selection without issuing a preview", async (t) => {
  const h = setup(t);
  await h.login();
  await select(h);
  await set(h.id("services-query"), "alpha");
  assert.equal(h.id("bulk-stop-preview").props.disabled, true);
  assert.equal(h.calls.filter((c) => c.path.includes("/bulk-stop/")).length, 0);
});
test("partial cancellation preserves successes without rollback or automatic retry", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : path.endsWith("/cancel")
          ? {
              ...result(m, "cancelled", ["succeeded", "not_attempted"]),
              cancelRequested: true,
            }
          : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  await click(h.id("bulk-stop-cancel"));
  assert.match(h.text(h.id("bulk-stop-review")), /已确认成功/);
  assert.match(h.text(h.id("bulk-stop-review")), /未执行/);
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 1);
  assert.equal(h.id("service-new").props.disabled, false);
});
test("unknown transport cannot approve again and missing restart receipts stay unresolved", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? Promise.reject(new Error("timeout"))
        : path.endsWith("/status")
          ? new Response('{"code":"bulk_stop_unavailable"}', {
              status: 404,
              headers: { "Content-Type": "application/json" },
            })
          : path.endsWith("/receipts")
            ? {
                items: m.items.map((i) => ({
                  name: i.name,
                  childPlanId: i.childPlanId,
                  observation: "unresolved",
                })),
              }
            : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-approve"),
    false,
  );
  assert.equal(h.id("service-new").props.disabled, true);
  await click(h.id("bulk-stop-check"));
  await click(h.id("bulk-stop-receipts"));
  assert.match(h.text(h.id("bulk-stop-review")), /未核实/);
  assert.equal(h.id("service-new").props.disabled, true);
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 1);
  assert.equal(
    h.storage.some((s) => s.includes(m.batchId)),
    false,
  );
});
test("identity replacement drops old manifest and late execute cannot publish old outcome", async (t) => {
  const m = manifest(),
    d = deferred();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? d.promise
        : undefined,
  );
  await h.login();
  await review(h);
  const pending = h.id("bulk-stop-approve").props.onClick();
  await flush();
  h.mounted.exposed.value.testState.state.value.identityVersion++;
  await flush();
  d.resolve(result(m, "completed", ["succeeded", "succeeded"]));
  await pending;
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-review"),
    false,
  );
  assert.equal(h.id("service-new").props.disabled, false);
});
test("pending preview invalidated by filter never publishes a hidden old selection", async (t) => {
  const m = manifest(),
    d = deferred();
  const h = setup(t, (path) =>
    path.endsWith("/preview") ? d.promise : undefined,
  );
  await h.login();
  await select(h);
  await select(h, "beta");
  const p = h.id("bulk-stop-preview").props.onClick();
  await flush();
  await set(h.id("services-query"), "alpha");
  d.resolve(m);
  await p;
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-review"),
    false,
  );
});
test("page transition clears selection and bootstrap cannot generate a batch", async (t) => {
  const h = setup(t);
  await h.login();
  await select(h);
  h.mounted.exposed.value.testState.servicePage.value = 2;
  await flush();
  assert.equal(h.id("bulk-stop-preview").props.disabled, true);
  h.mounted.exposed.value.testState.authMode.value = "bootstrap";
  await flush();
  assert.equal(h.id("bulk-stop-select-alpha").props.disabled, true);
  await h.id("bulk-stop-select-alpha").props.onChange();
  await h.id("bulk-stop-preview").props.onClick();
  assert.equal(h.calls.filter((c) => c.path.includes("/bulk-stop/")).length, 0);
});
test("dirty editor and another awaiting approval block bulk handlers", async (t) => {
  const h = setup(t);
  await h.login();
  await click(h.id("service-new"));
  await set(h.id("name"), "unsaved");
  assert.equal(h.id("bulk-stop-select-alpha").props.disabled, true);
  await h.id("bulk-stop-select-alpha").props.onChange();
  await h.id("bulk-stop-preview").props.onClick();
  assert.equal(h.calls.filter((c) => c.path.includes("/bulk-stop/")).length, 0);
});
test("status polling is one inflight, hidden pauses and visibility resumes only original batch", async (t) => {
  const m = manifest(),
    d = deferred();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : path.endsWith("/status")
          ? d.promise
          : undefined,
  );
  await h.login();
  await review(h);
  h.setVisibility("hidden");
  await click(h.id("bulk-stop-approve"));
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(h.calls.filter((c) => c.path.endsWith("/status")).length, 0);
  h.setVisibility("visible");
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(h.calls.filter((c) => c.path.endsWith("/status")).length, 1);
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(h.calls.filter((c) => c.path.endsWith("/status")).length, 1);
  h.setVisibility("hidden");
  d.resolve(result(m, "completed", ["succeeded", "succeeded"]));
  await flush();
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 1);
});
test("six locales and four themes preserve exact review without requests or storage of manifest", async (t) => {
  const m = manifest();
  const h = setup(t, (path) => (path.endsWith("/preview") ? m : undefined));
  await h.login();
  await review(h);
  const count = h.calls.length;
  for (const locale of locales) {
    h.mounted.exposed.value.testState.prefs.locale = locale;
    await flush();
    assert.match(h.text(h.id("bulk-stop-review")), new RegExp(m.digest));
  }
  for (const theme of themes) {
    h.mounted.exposed.value.testState.prefs.theme = theme;
    await flush();
    assert.ok(h.id("bulk-stop-approve"));
  }
  assert.equal(h.calls.length, count);
  assert.equal(
    h.storage.some((s) => s.includes(m.batchId) || s.includes("alpha")),
    false,
  );
});
test("permission loss hides cached item names and holds unknown instead of claiming cancellation", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : path.endsWith("/cancel")
          ? new Response('{"code":"forbidden"}', {
              status: 403,
              headers: { "Content-Type": "application/json" },
            })
          : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  await click(h.id("bulk-stop-cancel"));
  assert.doesNotMatch(h.text(h.id("bulk-stop-review")), /alpha/);
  assert.equal(h.id("service-new").props.disabled, true);
  assert.match(h.text(h.id("bulk-stop-panel")), /未核实/);
});
test("session and owner replacement clear current batch rather than restoring across reauthentication", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  h.current.sessionStamp = "9".repeat(64);
  h.current.ownerStamp = "8".repeat(64);
  await click(
    h.nodes().find((n) => n.type === "button" && h.text(n) === "查询实际状态")!,
  );
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-review"),
    false,
  );
  assert.equal(h.id("service-new").props.disabled, false);
  assert.equal(h.calls.filter((c) => c.path.endsWith("/receipts")).length, 0);
});
test("short cancel acknowledgement is not completion and stays fenced until exact terminal status", async (t) => {
  const m = manifest();
  let after = false;
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : path.endsWith("/cancel")
          ? { cancelRequested: true }
          : path.endsWith("/status")
            ? result(
                m,
                after ? "cancelled" : "running",
                after ? ["succeeded", "not_attempted"] : ["running", "pending"],
              )
            : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  await click(h.id("bulk-stop-cancel"));
  assert.equal(h.id("service-new").props.disabled, true);
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-close"),
    false,
  );
  assert.match(h.text(h.id("bulk-stop-panel")), /不是回滚或完成确认/);
  after = true;
  await click(h.id("bulk-stop-check"));
  assert.equal(h.id("service-new").props.disabled, false);
});
test("another module awaiting prevents a second approval owner without destroying its state", async (t) => {
  const h = setup(t);
  await h.login();
  const registry = h.mounted.exposed.value.testState.mutations;
  registry.state("stun", false, false, true);
  await flush();
  await h.id("bulk-stop-select-alpha").props.onChange();
  await h.id("bulk-stop-preview").props.onClick();
  assert.equal(h.calls.filter((c) => c.path.includes("/bulk-stop/")).length, 0);
  assert.equal(registry.modules.stun.awaiting, true);
});
test("double activation and expired approval never submit a second or stale exact set", async (t) => {
  const m = manifest(),
    d = deferred();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? d.promise
        : undefined,
  );
  await h.login();
  await review(h);
  const handler = h.id("bulk-stop-approve").props.onClick;
  const first = handler();
  await handler();
  await flush();
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("/bulk-stop/execute")).length,
    1,
  );
  d.resolve(result(m, "completed", ["succeeded", "succeeded"]));
  await first;
  await flush();
  await click(h.id("bulk-stop-close"));
  m.expiresAt = new Date(Date.now() - 1000).toISOString();
  await review(h);
  assert.equal(h.id("bulk-stop-approve").props.disabled, true);
  await h.id("bulk-stop-approve").props.onClick();
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("/bulk-stop/execute")).length,
    1,
  );
});
test("unapproved review does not acquire fresh authority after external version change", async (t) => {
  const m = manifest();
  const h = setup(t, (path) => (path.endsWith("/preview") ? m : undefined));
  await h.login();
  await review(h);
  h.current.version++;
  await click(
    h.nodes().find((n) => n.type === "button" && h.text(n) === "查询实际状态")!,
  );
  assert.equal(h.id("bulk-stop-approve").props.disabled, true);
  await h.id("bulk-stop-approve").props.onClick();
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 0);
  assert.match(h.text(h.id("bulk-stop-review")), new RegExp(m.digest));
});
test("absolute observation budget stops new automatic status requests without claiming completion", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : undefined,
  );
  await h.login();
  await review(h);
  h.setVisibility("hidden");
  await click(h.id("bulk-stop-approve"));
  const now = Date.now;
  Date.now = () => now() + 31 * 60 * 1000;
  t.after(() => {
    Date.now = now;
  });
  h.setVisibility("visible");
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(h.calls.filter((c) => c.path.endsWith("/status")).length, 0);
  assert.equal(h.id("service-new").props.disabled, true);
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-close"),
    false,
  );
});
test("review with a mismatched visible protocol never gains approval authority", async (t) => {
  const m = manifest();
  m.items[0]!.kind = "http";
  const h = setup(t, (path) => (path.endsWith("/preview") ? m : undefined));
  await h.login();
  await review(h);
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-approve"),
    false,
  );
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 0);
});
test("partial capacity rejection explains why unattempted items did not run", async (t) => {
  const m = manifest();
  const s = result(m, "halted", ["succeeded", "not_attempted"]);
  Object.assign(s, { code: "capacity" });
  Object.assign(s.items[1], { code: "capacity" });
  const h = setup(t, (path) =>
    path.endsWith("/preview") ? m : path.endsWith("/execute") ? s : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  assert.match(h.text(h.id("bulk-stop-review")), /此项存储容量不足/);
});
test("execute uncertainty followed by still prepared status retains global approval ownership", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? Promise.reject(new Error("offline"))
        : path.endsWith("/status")
          ? result(m, "prepared", ["pending", "pending"])
          : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  await click(h.id("bulk-stop-check"));
  assert.equal(h.id("service-new").props.disabled, true);
  assert.equal(
    h.nodes().some((n) => n.props.id === "bulk-stop-approve"),
    false,
  );
});
for (const mode of ["unavailable", "limited-cancel"])
  test(`real ${mode} response hides prior partial result and service names`, async (t) => {
    const m = manifest();
    const h = setup(t, (path) =>
      path.endsWith("/preview")
        ? m
        : path.endsWith("/execute")
          ? result(m, "running", ["succeeded", "running"])
          : path.endsWith("/cancel")
            ? { cancelRequested: true }
            : path.endsWith("/status")
              ? new Response('{"code":"bulk_stop_unavailable"}', {
                  status: 404,
                  headers: { "Content-Type": "application/json" },
                })
              : undefined,
    );
    await h.login();
    await review(h);
    await click(h.id("bulk-stop-approve"));
    assert.match(h.text(h.id("bulk-stop-review")), /已确认成功/);
    await click(
      h.id(mode === "unavailable" ? "bulk-stop-check" : "bulk-stop-cancel"),
    );
    assert.doesNotMatch(h.text(h.id("bulk-stop-review")), /alpha|已确认成功/);
    assert.equal(h.id("service-new").props.disabled, true);
  });
test("shorter server deadline and backward wall clock cannot schedule another automatic observation", async (t) => {
  const m = manifest(),
    s = result(m);
  s.deadlineAt = new Date(Date.now() + 1000).toISOString();
  const h = setup(t, (path) =>
    path.endsWith("/preview") ? m : path.endsWith("/execute") ? s : undefined,
  );
  await h.login();
  await review(h);
  s.deadlineAt = new Date(Date.now() + 100).toISOString();
  await click(h.id("bulk-stop-approve"));
  const now = Date.now;
  Date.now = () => now() - 60000;
  t.after(() => {
    Date.now = now;
  });
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(h.calls.filter((c) => c.path.endsWith("/status")).length, 0);
});
test("unavailable batch can show newly proven receipt without restoring cached unresolved names", async (t) => {
  const m = manifest();
  const h = setup(t, (path) =>
    path.endsWith("/preview")
      ? m
      : path.endsWith("/execute")
        ? result(m)
        : path.endsWith("/status")
          ? new Response('{"code":"bulk_stop_unavailable"}', {
              status: 404,
              headers: { "Content-Type": "application/json" },
            })
          : path.endsWith("/receipts")
            ? {
                items: [
                  {
                    name: "alpha",
                    childPlanId: m.items[0]!.childPlanId,
                    observation: "receipt",
                    job: {
                      id: "9".repeat(48),
                      status: "succeeded",
                      version: 38,
                      at: new Date().toISOString(),
                    },
                  },
                  {
                    name: "beta",
                    childPlanId: m.items[1]!.childPlanId,
                    observation: "unresolved",
                  },
                ],
              }
            : undefined,
  );
  await h.login();
  await review(h);
  await click(h.id("bulk-stop-approve"));
  await click(h.id("bulk-stop-check"));
  await click(h.id("bulk-stop-receipts"));
  const evidence = h.id("bulk-stop-receipt-results");
  assert.match(h.text(evidence), /alpha.*已确认成功/);
  assert.doesNotMatch(h.text(evidence), /beta/);
  assert.match(h.text(evidence), /未核实/);
  assert.equal(h.id("service-new").props.disabled, true);
  assert.equal(h.calls.filter((c) => c.path.endsWith("/execute")).length, 1);
});
