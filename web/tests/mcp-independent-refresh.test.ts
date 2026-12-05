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

test("independent same-version root refresh cannot strand dispatched MCP busy state", async (t) => {
  const opts: any = { wait: true, holdState: false };
  const x = setup(t, opts);
  await prepare(x);
  const task = execute(x);
  for (let i = 0; i < 80 && !x.calls.some((c) => c.action === "execute"); i++)
    await flush();
  assert.ok(x.calls.some((c) => c.action === "execute"));
  opts.holdState = true;
  const refresh = x.root().refresh();
  await flush();
  assert.equal(x.root().stateReadStatus.value, "reading");
  x.release();
  await task;
  await flush();
  assert.ok(
    x.root().mcpRecovery.value?.pending,
    "dispatched evidence must survive stale response",
  );
  assert.ok(
    !x.h.nodes().some((n) => n.text?.includes(credential.token)),
    "stale secret cannot publish",
  );
  x.releaseState();
  await refresh;
  await flush();
  assert.equal(x.root().stateReadStatus.value, "current");
  assert.equal(
    x.root().mutations.pending,
    false,
    "completed MCP callback left global pending forever",
  );
  assert.equal(
    x.h.id("mcp-refresh").props.disabled,
    false,
    "same-version restored root left local busy forever",
  );
});
