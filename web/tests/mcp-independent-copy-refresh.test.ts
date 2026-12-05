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
  let releaseState: any;
  let releaseCopy: any;
  let copyCalls = 0;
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
      if (path === "state") {
        if (opts.holdState) await new Promise((r) => (releaseState = r));
        return clone(state);
      }
      throw new APIError("not_found");
    },
    opts.transaction,
    {
      components: ["./MCPManagement.vue"],
      routes: ["mcp", "overview"],
      api: { APIError, setExpectedSession },
      globals: {
        navigator: {
          clipboard: {
            writeText: async () => {
              copyCalls++;
              await new Promise((r) => (releaseCopy = r));
            },
          },
        },
      },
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
        "refresh",
        "stateReadStatus",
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
    releaseState: () => releaseState?.(),
    releaseCopy: () => releaseCopy?.(),
    copyCalls: () => copyCalls,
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

test("independent successful clipboard copy clears original credential during same-context root refresh", async (t) => {
  const opts: any = { holdState: false };
  const x = setup(t, opts);
  await prepare(x);
  await execute(x);
  assert.ok(x.h.id("mcp-copy"));
  const copying = click(x.h.id("mcp-copy"));
  await flush();
  assert.equal(x.copyCalls(), 1);
  opts.holdState = true;
  const refreshing = x.root().refresh();
  await flush();
  assert.equal(x.root().stateReadStatus.value, "reading");
  x.releaseCopy();
  await copying;
  await flush();
  x.releaseState();
  await refreshing;
  await flush();
  assert.equal(x.root().stateReadStatus.value, "current");
  assert.ok(
    !x.h.nodes().some((n) => n.text?.includes(credential.token)),
    "successful clipboard handoff must erase the original once-only credential even when freshness temporarily changed",
  );
  assert.equal(x.copyCalls(), 1);
});
