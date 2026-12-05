import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setExpectedSession, APIError } from "../src/api.ts";
import * as publicAPI from "../src/api.ts";
import { cloudflaredManagementRequest as cloudflaredRequest } from "../src/api.ts";
const golden = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflared-go-wire.json", import.meta.url),
    "utf8",
  ),
);
const context = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: 1,
  configVersion: 1,
};
function response(raw: unknown, status = 200) {
  return new Response(typeof raw === "string" ? raw : JSON.stringify(raw), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
function https(t: test.TestContext) {
  const old = Object.getOwnPropertyDescriptor(globalThis, "location");
  Object.defineProperty(globalThis, "location", {
    configurable: true,
    value: { protocol: "https:", origin: "https://management.test" },
  });
  t.after(() => {
    if (old) Object.defineProperty(globalThis, "location", old);
    else Reflect.deleteProperty(globalThis, "location");
    setExpectedSession("");
  });
  setExpectedSession(context.sessionStamp);
}

test("fixed transport uses genuine Go wire, captured both stamps and no redirects", async (t) => {
  https(t);
  let hook = 0;
  t.mock.method(
    globalThis,
    "fetch",
    async (url: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(url, "/api/cloudflared/prepare/preview");
      assert.equal(init?.method, "POST");
      assert.equal(init?.redirect, "error");
      assert.equal(init?.mode, "same-origin");
      assert.equal(init?.credentials, "same-origin");
      assert.equal(hook, 1);
      assert.equal(
        new Headers(init?.headers).get("X-Happy-Session"),
        context.sessionStamp,
      );
      assert.equal(
        new Headers(init?.headers).get("X-Happy-Owner"),
        context.ownerStamp,
      );
      return response(golden.prepareReview);
    },
  );
  const v = await cloudflaredRequest(
    "prepare/preview",
    {
      name: "owned",
      version: 1,
      sourceService: "live-owned-http",
      tunnelID: golden.startReview.definition.tunnelID,
      hostname: "fixture.example",
    },
    context,
    undefined,
    () => {
      hook++;
      setExpectedSession("c".repeat(64));
    },
  );
  assert.deepEqual(v, golden.prepareReview);
});

test("pre-dispatch stale session/plaintext/abort/body rejection never creates dispatch evidence", async (t) => {
  https(t);
  let sent = 0,
    hook = 0;
  t.mock.method(globalThis, "fetch", async () => {
    sent++;
    return response({});
  });
  const body = {
    planId: "a".repeat(48),
    key: "k-" + "b".repeat(32),
    confirm: true,
  };
  const mark = () => {
    hook++;
  };
  await assert.rejects(cloudflaredRequest("live/execute", body, context));
  setExpectedSession("c".repeat(64));
  await assert.rejects(
    cloudflaredRequest("live/execute", body, context, undefined, mark),
  );
  setExpectedSession(context.sessionStamp);
  Object.defineProperty(globalThis, "location", {
    configurable: true,
    value: { protocol: "http:" },
  });
  await assert.rejects(
    cloudflaredRequest("live/execute", body, context, undefined, mark),
  );
  Object.defineProperty(globalThis, "location", {
    configurable: true,
    value: { protocol: "https:" },
  });
  const c = new AbortController();
  c.abort();
  await assert.rejects(
    cloudflaredRequest("live/execute", body, context, c.signal, mark),
  );
  await assert.rejects(
    cloudflaredRequest(
      "live/execute",
      { ...body, credentials: "forbidden" },
      context,
      undefined,
      mark,
    ),
  );
  await assert.rejects(
    cloudflaredRequest("live/execute", body, context, undefined, () => {
      throw Error("root superseded");
    }),
  );
  assert.equal(sent, 0);
  assert.equal(hook, 0);
});

test("wire body is immutable before dispatch hook and responses reject bounded/duplicate/redirect errors", async (t) => {
  https(t);
  const body = {
    planId: "a".repeat(48),
    key: "k-" + "b".repeat(32),
    confirm: true,
  };
  t.mock.method(
    globalThis,
    "fetch",
    async (_url: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(JSON.parse(init!.body as string).planId, "a".repeat(48));
      return response(golden.startReceipt);
    },
  );
  assert.deepEqual(
    await cloudflaredRequest("live/execute", body, context, undefined, () => {
      body.planId = "c".repeat(48);
    }),
    golden.startReceipt,
  );
  for (const r of [
    response('{"cancelled":true,"cancelled":false}'),
    response('{"x":9007199254740992}'),
    response(" ".repeat(32769)),
    response({ code: "private_unknown_error" }, 503),
    response({ code: "cloudflared_conflict" }, 400),
  ]) {
    t.mock.method(globalThis, "fetch", async () => r);
    await assert.rejects(
      cloudflaredRequest("status", {}, context),
      (e) => e instanceof APIError && e.code === "cloudflared_invalid",
    );
  }
  const redirected = response({ code: "cloudflared_conflict" }, 409);
  Object.defineProperty(redirected, "redirected", { value: true });
  t.mock.method(globalThis, "fetch", async () => redirected);
  await assert.rejects(
    cloudflaredRequest("status", {}, context),
    (e) => e instanceof APIError && e.code === "cloudflared_invalid",
  );
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "cloudflared_storage_uncertain" }, 503),
  );
  await assert.rejects(
    cloudflaredRequest("live/receipt", { planId: body.planId }, context),
    (e) => e instanceof APIError && e.code === "cloudflared_storage_uncertain",
  );
});

test("stalled reader cancels and late fetch body is discarded without timeout replay", async (t) => {
  https(t);
  let cancelled = 0;
  const stream = new ReadableStream<Uint8Array>({
    cancel() {
      cancelled++;
    },
  });
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(stream, { headers: { "Content-Type": "application/json" } }),
  );
  const c = new AbortController(),
    p = cloudflaredRequest("status", {}, context, c.signal);
  await new Promise((r) => setTimeout(r, 0));
  c.abort();
  await assert.rejects(p);
  assert.equal(cancelled, 1);
});

test("public management API exposes the dedicated fixed Cloudflared transport", () => {
  assert.equal(
    typeof Reflect.get(publicAPI, "cloudflaredManagementRequest"),
    "function",
  );
});

test("public adapter rejects foreign namespace and non-closed four-stamp contexts before dispatch", async (t) => {
  https(t);
  let dispatched = 0;
  t.mock.method(globalThis, "fetch", async () => {
    assert.fail("invalid admission must not fetch");
  });
  for (const invalid of [
    { ...context, ownerStamp: "" },
    { ...context, identityVersion: 0 },
    { ...context, configVersion: -1 },
    { ...context, configVersion: null },
    { ...context, extra: true },
    { ...context, sessionStamp: "c".repeat(64) },
  ]) {
    await assert.rejects(
      cloudflaredRequest(
        "status",
        {},
        invalid as typeof context,
        undefined,
        () => {
          dispatched++;
        },
      ),
    );
  }
  for (const invalid of [
    "docker/status",
    "https://foreign.invalid",
    "../live/execute",
    "cloudflared/status",
  ]) {
    await assert.rejects(
      cloudflaredRequest(
        invalid as Parameters<typeof cloudflaredRequest>[0],
        {},
        context,
        undefined,
        () => {
          dispatched++;
        },
      ),
    );
  }
  assert.equal(dispatched, 0);
});

test("independent M22 public raw API snapshots all four context fields before a dispatch hook mutates the caller object", async (t) => {
  https(t);
  const captured = { ...context },
    mutable = { ...context };
  let fetches = 0;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    fetches++;
    assert.equal(url, "/api/cloudflared/live/execute");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      captured.sessionStamp,
    );
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Owner"),
      captured.ownerStamp,
    );
    assert.deepEqual(JSON.parse(String(init?.body)), {
      planId: golden.stopReview.id,
      key: "k-" + "c".repeat(32),
      confirm: true,
    });
    return response(golden.stopReceipt);
  });
  const actual = await publicAPI.cloudflaredManagementRequest(
    "live/execute",
    { planId: golden.stopReview.id, key: "k-" + "c".repeat(32), confirm: true },
    mutable,
    undefined,
    () => {
      mutable.sessionStamp = "e".repeat(64);
      mutable.ownerStamp = "f".repeat(64);
      mutable.identityVersion++;
      mutable.configVersion++;
    },
  );
  assert.deepEqual(actual, golden.stopReceipt);
  assert.equal(fetches, 1);
});
test("independent M22 public raw API rejects invalid UTF8 and over-budget streaming chunks while accepting the exact byte boundary", async (t) => {
  https(t);
  const exact = JSON.stringify({ x: "x".repeat(32760) });
  assert.equal(new TextEncoder().encode(exact).length, 32768);
  t.mock.method(globalThis, "fetch", async () => response(exact));
  const value = await publicAPI.cloudflaredManagementRequest(
    "status",
    {},
    context,
  );
  assert.equal(
    (value as { x: string }).x.length,
    32760,
    "raw byte admission is separate from root closed DTO authority",
  );
  let cancelled = 0;
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new Uint8Array(32769));
    },
    cancel() {
      cancelled++;
    },
  });
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(stream, { headers: { "Content-Type": "application/json" } }),
  );
  await assert.rejects(
    publicAPI.cloudflaredManagementRequest("status", {}, context),
    (e) => e instanceof APIError && e.code === "cloudflared_invalid",
  );
  assert.equal(cancelled, 1);
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(
        new Uint8Array([0x7b, 0x22, 0x78, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]),
        { headers: { "Content-Type": "application/json" } },
      ),
  );
  await assert.rejects(
    publicAPI.cloudflaredManagementRequest("status", {}, context),
    (e) => e instanceof APIError && e.code === "cloudflared_invalid",
  );
});
