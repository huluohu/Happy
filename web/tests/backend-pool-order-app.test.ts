import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness } from "./auth-static-harness.ts";
import type { Spec, State } from "../src/api.ts";
import { messages } from "../src/locales.ts";

const m = messages["zh-Hans"];
const original = "127.0.0.1:19090";
const first = "127.0.0.1:19091";
const second = "edge.test:19092";
function editor() {
  const proxy: Spec = {
    kind: "http",
    name: "proxy",
    enabled: false,
    target: original,
    listen: "127.0.0.1:18080",
    upstreamScheme: "https",
    tlsServerName: "origin.test",
    backendPool: {
      mode: "priority",
      healthPath: "/ready",
      timeoutMillis: 300,
      intervalSeconds: 4,
      targets: [
        { target: first, tlsServerName: "first.test" },
        {
          target: second,
          backendDNS: {
            resolver: "127.0.0.1:19053",
            addresses: ["127.0.0.2"],
            family: "dual",
            preferIPv6: true,
          },
        },
      ],
    },
  };
  const current: State = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 3,
    appliedVersion: 3,
    identityVersion: 2,
    canWrite: true,
    canManageAccounts: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [proxy],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: { proxy: "stopped" },
  };
  const calls: { path: string; body: Spec }[] = [];
  const h = harness(async (path, body) => {
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return structuredClone(current);
    const payload = body ? JSON.parse(JSON.stringify(body)) : undefined;
    calls.push({ path, body: payload });
    if (path === "preview")
      return {
        id: "review-" + calls.length,
        actor: "owner",
        version: 3,
        before: structuredClone(proxy),
        after: payload,
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
    return {};
  });
  const v = h.mount("App.vue");
  const button = (label: string) => {
    const node = h
      .nodes()
      .find((n) => n.type === "button" && n.text?.trim() === label);
    assert.ok(node, label);
    return node;
  };
  const submit = async () => {
    await h.id("service-editor-form").props.onSubmit({ preventDefault() {} });
    await flush();
  };
  return { current, calls, h, v, button, submit };
}

test("pool reorder preserves whole identities, resets approval and submits only an explicit new preview", async (t) => {
  const x = editor();
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-proxy"));
  const saved = structuredClone(x.current.services);
  x.calls.length = 0;
  const id = x.h.id;
  assert.ok(id("pool-up-0").props.disabled);
  assert.ok(id("pool-down-1").props.disabled);
  await click(id("pool-down-0"));
  assert.equal(id("pool-target-0").value, second);
  assert.equal(id("pool-target-1").value, first);
  assert.equal(id("pool-tls-1").value, "first.test");
  await click(id("pool-up-1"));
  assert.equal(id("pool-target-1").value, second);
  assert.deepEqual(x.calls, []);
  await x.submit();
  x.button(m.execute);
  await click(id("pool-promote-1"));
  assert.equal(id("target").value, second);
  assert.equal(id("pool-target-1").value, original);
  assert.equal(id("pool-tls-1").value, "origin.test");
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  assert.deepEqual(
    x.calls.map((c) => c.path),
    ["preview"],
  );
  await x.submit();
  x.button(m.execute);
  assert.deepEqual(
    x.calls.map((c) => c.path),
    ["preview", "preview"],
  );
  const payload = x.calls.at(-1)!.body;
  assert.equal(payload.target, second);
  assert.ok(!payload.tlsServerName);
  assert.deepEqual(payload.backendDNS, {
    resolver: "127.0.0.1:19053",
    addresses: [],
    family: "dual",
    preferIPv6: true,
  });
  assert.deepEqual(
    payload.backendPool!.targets.map((v) => [v.target, v.tlsServerName]),
    [
      [first, "first.test"],
      [original, "origin.test"],
    ],
  );
  assert.deepEqual(x.current.services, saved);
  await click(id("pool-promote-1"));
  assert.equal(id("target").value, original);
  assert.equal(id("tls-name").value, "origin.test");
  assert.equal(id("pool-resolver-1").value, "127.0.0.1:19053");
});

test("no pool promotion for an active listener, missing runtime or lost permission", async (t) => {
  const x = editor();
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-proxy"));
  for (const [enabled, runtime, permitted] of [
    [true, "listening", true],
    [false, "listening", true],
    [false, undefined, true],
    [false, "stopped", false],
    [false, "stopped", true],
  ] as const) {
    x.current.services[0].enabled = enabled;
    if (runtime) x.current.runtime.proxy = runtime;
    else delete x.current.runtime.proxy;
    x.current.canConfigureBackendDNS = permitted;
    x.current.appliedVersion = permitted && runtime === "stopped" ? 2 : 3;
    await click(x.button(m.refresh));
    const promote = x.h.id("pool-promote-0");
    assert.ok(promote.props.disabled);
    await click(promote);
    assert.equal(x.h.id("target").value, original);
  }
  assert.ok(!x.calls.some((c) => ["preview", "execute"].includes(c.path)));
});
