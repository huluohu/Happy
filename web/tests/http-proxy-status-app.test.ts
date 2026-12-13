import assert from "node:assert/strict";
import test from "node:test";
import type { State } from "../src/api.ts";
import { messages } from "../src/locales.ts";
import { click, flush, harness, set, type N } from "./auth-static-harness.ts";

const text = (node: N): string =>
  (node.text ?? "") + node.children.map(text).join(" ");
const primary = "127.0.0.1:18081";
const backup = "127.0.0.1:18082";
const status = (healthy: boolean): State => ({
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  version: 3,
  appliedVersion: 3,
  identityVersion: 2,
  canWrite: true,
  canManageAccounts: true,
  writeBlocked: false,
  services: [
    {
      name: "owned-proxy",
      kind: "http",
      listen: "127.0.0.1:18080",
      target: primary,
      enabled: true,
      backendPool: {
        mode: "priority",
        healthPath: "/health",
        timeoutMillis: 300,
        intervalSeconds: 2,
        targets: [{ target: backup }],
      },
    },
  ],
  runtime: { "owned-proxy": "listening" },
  snapshots: [],
  audit: [],
  jobs: [],
  httpDiagnostics: {
    "owned-proxy": {
      code: healthy ? "upstream_response" : "backend_pool_unavailable",
      status: healthy ? 200 : 503,
      requests: 1,
      responses: healthy ? 1 : 0,
      failures: healthy ? 0 : 1,
      rejected: 0,
      backendPool: {
        mode: "priority",
        code: healthy ? "available" : "unavailable",
        selected: healthy ? 1 : undefined,
        members: [primary, backup].map((target) => ({
          target,
          code: healthy ? "healthy" : "unhealthy",
          status: healthy ? 200 : 503,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        })),
      },
    },
  },
});

test("an HTTP proxy status read failure hides old pool evidence until a new scoped read", async (t) => {
  const m = messages["zh-Hans"];
  const calls: string[] = [];
  let read = async () => status(true);
  const host = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return read();
      return {};
    },
    undefined,
    { expose: ["refresh"], components: ["./BackendPoolStatus.vue"] },
  );
  const view = host.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  await click(host.id("nav-web"));
  await click(host.id("service-inspect-owned-proxy"));
  const details = () => {
    const panel = host
      .nodes()
      .find(
        (n) =>
          n.type === "details" &&
          n.children.some(
            (c) => c.type === "summary" && text(c) === m.proxyDiagnostics,
          ),
      );
    assert.ok(panel, "real HTTP status panel");
    return text(panel);
  };
  assert.ok(details().includes(backup));
  assert.ok(details().includes(m.poolHealthy));
  let fail!: (error: Error) => void;
  read = () =>
    new Promise<State>((_resolve, reject) => {
      fail = reject;
    });
  calls.length = 0;
  const reading = view.exposed.value.testState.refresh();
  await flush();
  assert.ok(
    !details().includes(backup),
    "poll exposed stale health while reading",
  );
  assert.ok(details().includes(m.proxyStatusReading));
  fail(Error("owned state connection unavailable"));
  await reading;
  await flush();
  assert.ok(
    !details().includes(backup),
    "poll exposed stale health after failure",
  );
  assert.ok(details().includes(m.proxyStatusReadFailed));
  read = async () => status(false);
  await view.exposed.value.testState.refresh();
  await flush();
  assert.ok(details().includes(primary));
  assert.ok(details().includes(m.proxyPoolUnavailable));
  assert.ok(details().includes(m.poolUnavailable));
  assert.ok(details().includes(backup));
  assert.ok(details().includes(m.poolUnhealthy));
  assert.ok(!details().includes(m.proxyStatusReadFailed));
  assert.deepEqual(calls, ["state", "state"]);
});

test("owner can re-read a proxy in place without trusting stale runtime or changing its configuration", async (t) => {
  const m = messages["zh-Hans"];
  const calls: string[] = [];
  let read = async () => status(true);
  const host = harness(async (path) => {
    calls.push(path);
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return read();
    return {};
  });
  const view = host.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  await click(host.id("nav-web"));
  await click(host.id("service-inspect-owned-proxy"));
  const runtime = () => text(host.id("service-runtime-owned-proxy"));
  const toggle = () => host.id("service-toggle-owned-proxy");
  const recheck = () => host.id("proxy-reread-owned-proxy");
  assert.ok(runtime().includes(m.listening));
  calls.length = 0;
  let fail!: (error: Error) => void;
  read = () =>
    new Promise<State>((_, reject) => {
      fail = reject;
    });
  const pending = click(recheck());
  await flush();
  assert.ok(!runtime().includes(m.listening));
  assert.ok(recheck().props.disabled);
  assert.ok(toggle().props.disabled);
  fail(Error("owned fixture unavailable"));
  await pending;
  assert.ok(!runtime().includes(m.listening));
  assert.ok(toggle().props.disabled);
  assert.ok(!recheck().props.disabled);
  const disabled = status(false);
  disabled.services[0]!.enabled = false;
  disabled.version = 4;
  read = async () => disabled;
  await click(recheck());
  assert.ok(runtime().includes(m.listening));
  assert.ok(runtime().includes(m.proxyAppliedMismatch));
  assert.ok(!runtime().includes(m.stopped));
  read = async () => ({
    ...disabled,
    appliedVersion: 4,
    runtime: { "owned-proxy": "stopped" },
    httpDiagnostics: {},
  });
  await click(recheck());
  assert.ok(runtime().includes(m.stopped));
  assert.ok(!runtime().includes(m.proxyAppliedMismatch));
  assert.ok(!toggle().props.disabled);
  assert.deepEqual(calls, ["state", "state", "state"]);
});

function plaintextEditor(rule: State["services"][number]) {
  const current = status(true);
  current.services = [rule];
  current.httpDiagnostics = {};
  const previews: (typeof rule)[] = [];
  const calls: string[] = [];
  const host = harness(
    async (path, body) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      calls.push(path);
      if (path !== "preview") return {};
      const after = JSON.parse(JSON.stringify(body));
      previews.push(after);
      return {
        id: "review-route",
        actor: "owner",
        before: structuredClone(rule),
        after,
        version: current.version,
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
    },
    undefined,
    { expose: ["refresh"] },
  );
  const view = host.mount("App.vue");
  const undo = () =>
    host.nodes().find((n) => n.props.id === "http-plaintext-undo");
  const submit = async () => {
    await host
      .id("service-editor-form")
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  return { host, view, current, previews, calls, undo, submit };
}
const hostless = {
  name: "owned-proxy",
  kind: "http" as const,
  listen: "127.0.0.1:18080",
  target: primary,
  enabled: true,
};
test("stop a hostless proxy after explicitly undoing only its unsaved plaintext choice", async (t) => {
  const x = plaintextEditor(hostless);
  t.after(() => x.view.app.unmount());
  await flush();
  await click(x.host.id("nav-web"));
  await click(x.host.id("service-toggle-owned-proxy"));
  x.calls.length = 0;
  assert.ok(!x.undo());
  await set(x.host.id("http-plaintext-mode"), "deny");
  await set(x.host.id("http-plaintext-mode"), "inherit");
  await set(x.host.id("http-upgrade-query"), "drop");
  const undo = x.undo();
  assert.ok(undo);
  assert.equal(undo.props.type, "button");
  await click(undo);
  assert.ok(!x.undo());
  assert.deepEqual(x.calls, []);
  await x.submit();
  assert.deepEqual(x.calls, ["preview"]);
  assert.equal(x.previews[0]?.enabled, false);
  assert.equal(x.previews[0]?.target, primary);
  assert.ok(!Object.hasOwn(x.previews[0]!, "httpPlaintext"));
  assert.ok(!Object.hasOwn(x.previews[0]!, "frontendProtocol"));
  assert.equal(x.current.services[0]?.enabled, true);
});
test("a saved policy or HTTPS listener is not an undoable local plaintext draft", async () => {
  for (const override of [
    { httpPlaintext: { mode: "deny" as const, query: "" as const } },
    { frontendProtocol: "https" as const },
  ]) {
    const x = plaintextEditor({
      ...hostless,
      httpHost: "app.test:18080",
      ...override,
    });
    await flush();
    await click(x.host.id("nav-web"));
    await click(x.host.id("service-toggle-owned-proxy"));
    await set(x.host.id("http-plaintext-mode"), "inherit");
    assert.ok(!x.undo());
    await x.submit();
    assert.deepEqual(x.previews[0]?.httpPlaintext, {
      mode: "inherit",
      query: "preserve",
    });
    assert.equal(x.previews[0]?.frontendProtocol, override.frontendProtocol);
    x.view.app.unmount();
  }
});
test("late undo after another confirmed HTTPS change cannot clear the local policy", async (t) => {
  const x = plaintextEditor({ ...hostless, httpHost: "app.test:18080" });
  t.after(() => x.view.app.unmount());
  await flush();
  await click(x.host.id("nav-web"));
  await click(x.host.id("service-edit-owned-proxy"));
  await set(x.host.id("http-upgrade-query"), "drop");
  const old = x.undo();
  assert.ok(old);
  x.current.version = x.current.appliedVersion = 4;
  x.current.services[0]!.frontendProtocol = "https";
  await x.view.exposed.value.testState.refresh();
  await flush();
  assert.ok(!x.undo());
  await click(old);
  await x.submit();
  assert.deepEqual(x.previews[0]?.httpPlaintext, {
    mode: "inherit",
    query: "drop",
  });
  assert.ok(!x.calls.includes("execute"));
});

test("a stale undo click cannot invalidate live review or restart a pending stop", async (t) => {
  const x = plaintextEditor({ ...hostless, httpHost: "app.test:18080" });
  t.after(() => x.view.app.unmount());
  await flush();
  await click(x.host.id("nav-web"));
  await click(x.host.id("service-toggle-owned-proxy"));
  await set(x.host.id("http-plaintext-mode"), "deny");
  const undo = x.undo();
  assert.ok(undo);
  x.calls.length = 0;
  await x.submit();
  const approved = () =>
    x.host
      .nodes()
      .some(
        (n) =>
          n.type === "button" && n.text?.trim() === messages["zh-Hans"].execute,
      );
  assert.ok(approved());
  assert.ok(!x.undo());
  await click(undo);
  assert.ok(approved());
  assert.deepEqual(x.previews[0]?.httpPlaintext, { mode: "deny", query: "" });
  assert.deepEqual(x.calls, ["preview"]);
});

for (const [label, version, identityVersion, privateRule, allowed] of [
  ["newer allowlist", 4, 2, true, false],
  ["different owner generation", 3, 3, true, false],
  ["missing owner generation", 3, undefined, true, false],
  ["matching review", 3, 2, true, true],
  ["loopback version moved", 4, 2, false, false],
  ["loopback owner moved", 3, 3, false, false],
  ["loopback legacy review", 3, undefined, false, true],
] as const) {
  test(`manual reverse proxy only reviews the displayed network revision: ${label}`, async (t) => {
    const current = status(true);
    current.canConfigurePrivateNetwork = true;
    current.httpDiagnostics = {};
    const rule = {
      ...hostless,
      listen: "10.77.0.2:18080",
      network: {
        mode: "private-v1" as const,
        sourceCIDRs: ["10.77.0.0/24"],
        targetCIDR: "127.0.0.1/32",
        httpAuthority: "10.77.0.2:18080",
      },
    };
    current.services = [privateRule ? rule : hostless];
    const calls: string[] = [];
    const host = harness(
      async (path, body) => {
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(current);
        calls.push(path);
        if (path !== "preview") return {};
        const before = structuredClone(rule);
        if (version === 4) before.network.sourceCIDRs = ["10.77.0.4/32"];
        return {
          id: "review-route",
          actor: "owner",
          before: privateRule ? before : hostless,
          after: JSON.parse(JSON.stringify(body)),
          version,
          ...(identityVersion === undefined ? {} : { identityVersion }),
          digest: "d".repeat(64),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
        };
      },
      undefined,
      { expose: ["plan", "key", "network", "errorCode"] },
    );
    const view = host.mount("App.vue");
    t.after(() => view.app.unmount());
    await flush();
    await click(host.id("nav-web"));
    await click(host.id("service-toggle-owned-proxy"));
    await host
      .id("service-editor-form")
      .props.onSubmit({ preventDefault() {} });
    await flush();
    const state = view.exposed.value.testState;
    assert.deepEqual(calls, ["preview"]);
    assert.equal(state.network.sources, privateRule ? "10.77.0.0/24" : "");
    assert.equal(
      host
        .nodes()
        .some(
          (n) =>
            n.type === "button" &&
            n.text?.trim() === messages["zh-Hans"].execute,
        ),
      allowed,
    );
    if (allowed) {
      assert.equal(state.plan.value.id, "review-route");
      assert.ok(state.key.value);
    } else {
      assert.equal(state.plan.value, null);
      assert.equal(state.key.value, "");
      assert.equal(state.errorCode.value, "config_conflict");
    }
  });
}
