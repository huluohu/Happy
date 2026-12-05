/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled actual App, controlled transport boundary; not a live browser/backend claim. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click } from "./auth-static-harness.ts";
import { APIError, setExpectedSession } from "../src/api.ts";
const before = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
const clone = (v: any) => JSON.parse(JSON.stringify(v));
const id = "a".repeat(48),
  grant = "b".repeat(48),
  pid = "f".repeat(48),
  expires = "2099-01-01T00:00:00Z";
const plan = {
  id,
  operation: "mcp.grant.create",
  configVersion: 0,
  names: ["alpha"],
  ttlSeconds: 300,
  audience: "http://127.0.0.1:16666/api/mcp/read",
  expires,
  grantExpires: expires,
};
const receipt = {
  id: "c".repeat(48),
  planId: id,
  grantId: grant,
  operation: "mcp.grant.create",
  status: "succeeded",
  expires,
};
const credential = {
  version: 1,
  endpoint: plan.audience,
  token: "d".repeat(64),
};
function setup(t: test.TestContext, opts: any = {}) {
  const state = {
    ...clone(before),
    schema: 34,
    canManageMCPGrants: !opts.viewer,
    services: [{ name: "alpha", kind: "tcp", enabled: false }],
    jobs: [],
  };
  const calls: any[] = [];
  let release: any;
  const old = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = String(url);
    const action =
      path === "/api/mcp/grants" ? "list" : path.split("/").at(-1)!;
    calls.push({
      action,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    assert.equal((init?.headers as any)["X-Happy-Session"], state.sessionStamp);
    assert.equal((init?.headers as any)["X-Happy-Owner"], state.ownerStamp);
    let value: any;
    if (action === "list")
      value = {
        processId: pid,
        observedAt: "2026-11-18T00:00:00Z",
        available: true,
        configVersion: 0,
        items: [],
      };
    else if (action === "preview") value = plan;
    else if (action === "execute") {
      if (opts.wait) await new Promise((r) => (release = r));
      if (opts.lose) throw Error("network");
      if (opts.unauthorized)
        return new Response(JSON.stringify({ code: "unauthorized" }), {
          status: 401,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        });
      value = { receipt, credential };
    } else if (action === "receipt") value = receipt;
    else throw Error("unexpected MCP action");
    return new Response(JSON.stringify(value), {
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
      },
    });
  };
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return clone(state);
      throw new APIError("not_found");
    },
    opts.transaction,
    {
      components: ["./MCPManagement.vue"],
      routes: ["mcp", "overview"],
      api: { APIError, setExpectedSession },
      expose: [
        "state",
        "prefs",
        "tab",
        "navigate",
        "mutations",
        "mcpRecovery",
        "publishState",
        "mcpTransport",
        "mcpCurrent",
        "authenticated",
      ],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    globalThis.fetch = old;
    setExpectedSession("");
  });
  return {
    h,
    v,
    calls,
    state,
    root: () => v.exposed.value.testState,
    release: () => release?.(),
  };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().navigate("mcp");
  await flush();
  const check = x.h
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox");
  assert.ok(check);
  await check.props.onChange({ target: { checked: true } });
  await flush();
  const form = x.h
    .nodes()
    .find((n) => n.type === "form" && n.contains(x.h.id("mcp-preview")));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
async function execute(x: ReturnType<typeof setup>) {
  const review = x.h.id("mcp-review");
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        n.props.class === "primary",
    );
  assert.ok(button);
  await click(button);
}
test("App genuine MCP transport routes once; owner workspace never contains credential and navigation clears display", async (t) => {
  const x = setup(t);
  await prepare(x);
  await execute(x);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes(credential.token)));
  assert.equal(
    JSON.stringify(x.root().mcpRecovery.value).includes(credential.token),
    false,
  );
  assert.equal(x.root().mutations.unknown, false);
  x.root().navigate("overview");
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
});
test("App MCP lost outcome is local unknown, not permanent unrelated-module freeze; receipt never remints", async (t) => {
  const x = setup(t, { lose: true });
  await prepare(x);
  await execute(x);
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.root().mutations.pending, false);
  await click(x.h.id("mcp-check"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.root().mcpRecovery.value, null);
});
test("App explicit MCP owner capability and root queued context guard reject viewer and stale route", async (t) => {
  const x = setup(t, { viewer: true });
  await flush();
  assert.equal(x.root().navigate("mcp"), false);
  assert.equal(x.calls.length, 0);
});

async function until(predicate: () => boolean) {
  for (let i = 0; i < 80 && !predicate(); i++) await flush();
  assert.ok(predicate());
}
test("App rechecks queued MCP execute against live route before dispatch, no receipt for unsent request", async (t) => {
  let hold = false,
    release: any;
  const transaction = async (fn: any, current: any) => {
    if (hold) await new Promise((r) => (release = r));
    if (current && !current()) throw Error("authentication_superseded");
    return fn();
  };
  const x = setup(t, { transaction });
  await prepare(x);
  hold = true;
  const pending = execute(x);
  await flush();
  x.root().navigate("overview");
  release();
  await pending;
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  assert.equal(x.root().mcpRecovery.value, null);
});
test("App late dispatched success after navigation retains only safe recovery, never reveals token", async (t) => {
  const x = setup(t, { wait: true });
  await prepare(x);
  const pending = execute(x);
  await until(() => x.calls.some((c) => c.action === "execute"));
  x.root().navigate("overview");
  x.release();
  await pending;
  await flush();
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
  assert.equal(x.root().mutations.unknown, false);
});

test("late MCP 401 cannot log out a newer identity context or lose original unknown metadata", async (t) => {
  const x = setup(t, { wait: true, unauthorized: true });
  await prepare(x);
  const pending = execute(x);
  await until(() => x.calls.some((c) => c.action === "execute"));
  x.root().state.value.identityVersion++;
  x.release();
  await pending;
  await flush();
  assert.equal(x.root().authenticated.value, true);
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
});
