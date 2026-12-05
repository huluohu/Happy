import test from "node:test";
import assert from "node:assert/strict";
import { setExpectedSession } from "../src/api.ts";
import { mcpRequest } from "../src/mcp-api.ts";
const ctx = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: 1,
  configVersion: 1,
};
function response(v: unknown, status = 200) {
  return new Response(typeof v === "string" ? v : JSON.stringify(v), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}
test("MCP dedicated management transport binds context, fixed route, no-store and closed responses", async (t) => {
  setExpectedSession(ctx.session);
  t.after(() => setExpectedSession(""));
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/mcp/grants");
    assert.equal(init?.method, "GET");
    assert.equal(init?.cache, "no-store");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("X-Happy-Owner"), ctx.owner);
    return response({
      processId: "f".repeat(48),
      observedAt: "2026-11-18T00:00:00Z",
      available: true,
      configVersion: 1,
      items: [],
    });
  });
  assert.deepEqual(await mcpRequest("list", undefined, ctx), {
    processId: "f".repeat(48),
    observedAt: "2026-11-18T00:00:00Z",
    available: true,
    configVersion: 1,
    items: [],
  });
});
test("MCP transport refuses token in list and never reflects response/unknown error secrets", async (t) => {
  setExpectedSession(ctx.session);
  t.after(() => setExpectedSession(""));
  const secret = "SECRET-NOT-IN-ERROR";
  for (const [v, status] of [
    [
      {
        processId: "f".repeat(48),
        observedAt: "2026-11-18T00:00:00Z",
        available: true,
        configVersion: 1,
        items: [],
        token: secret,
      },
      200,
    ],
    [{ code: secret }, 400],
    ['{"available":true,"available":false,"configVersion":1,"items":[]}', 200],
  ] as const) {
    t.mock.method(globalThis, "fetch", async () => response(v, status));
    await assert.rejects(
      mcpRequest("list", undefined, ctx),
      (e) => e instanceof Error && !e.message.includes(secret),
    );
    t.mock.restoreAll();
  }
});
test("MCP writes require actual dispatch hook and closed payload before fetch", async (t) => {
  setExpectedSession(ctx.session);
  t.after(() => setExpectedSession(""));
  let called = 0;
  t.mock.method(globalThis, "fetch", async () => {
    called++;
    return response({});
  });
  await assert.rejects(
    mcpRequest(
      "execute",
      { planId: "a".repeat(48), key: "x".repeat(32), confirm: true },
      ctx,
    ),
  );
  await assert.rejects(
    mcpRequest(
      "preview",
      { version: 1, names: ["alpha"], ttlSeconds: 300, token: "bad" },
      ctx,
    ),
  );
  assert.equal(called, 0);
});

test("bounded MCP list accepts the full 256 retained grants with 32 maximum-length scopes, but no 257th record", async (t) => {
  setExpectedSession(ctx.session);
  t.after(() => setExpectedSession(""));
  const items = Array.from({ length: 256 }, (_, i) => ({
    id: i.toString(16).padStart(48, "0"),
    planId: (i + 256).toString(16).padStart(48, "0"),
    names: Array.from(
      { length: 32 },
      (_, j) => "s" + j.toString().padStart(2, "0") + "a".repeat(45),
    ),
    expires: "2099-01-01T00:00:00Z",
    configVersion: 1,
    status: "expired",
  }));
  const payload = {
    processId: "f".repeat(48),
    observedAt: "2026-11-18T00:00:00Z",
    available: true,
    configVersion: 1,
    items,
  };
  assert.ok(JSON.stringify(payload).length > 65536);
  t.mock.method(globalThis, "fetch", async () => response(payload));
  assert.equal(
    ((await mcpRequest("list", undefined, ctx)) as { items: unknown[] }).items
      .length,
    256,
  );
  items.push({ ...items[0]!, id: "e".repeat(48) });
  await assert.rejects(mcpRequest("list", undefined, ctx));
});
