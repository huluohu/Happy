import assert from "node:assert/strict";
import test from "node:test";
import type { State } from "../src/api.ts";
import { messages } from "../src/locales.ts";
import { click, flush, harness, type N } from "./auth-static-harness.ts";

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
