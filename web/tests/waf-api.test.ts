import test from "node:test";
import assert from "node:assert/strict";
import {
  wafManagementRequest,
  setExpectedSession,
  APIError,
} from "../src/api.ts";
const owner = "b".repeat(64);
test("WAF canonical transport owns exact namespace, session, method and strict response envelope", async () => {
  const old = globalThis.fetch;
  let called = 0;
  let body = '{"ok":true}';
  let status = 200;
  let headers: Record<string, string> = { "Content-Type": "application/json" };
  setExpectedSession("a".repeat(64));
  globalThis.fetch = async (url, options) => {
    called++;
    assert.equal(url, "/api/http/waf?service=protected-http");
    assert.equal(options?.method, "GET");
    assert.equal(options?.credentials, "same-origin");
    assert.equal(options?.redirect, "error");
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Session"],
      "a".repeat(64),
    );
    return new Response(body, { status, headers });
  };
  try {
    assert.deepEqual(
      await wafManagementRequest(
        "http/waf?service=protected-http",
        undefined,
        owner,
      ),
      { ok: true },
    );
    for (const bad of [
      '{"a":1,"a":2}',
      '{"a":"\\ud800"}',
      '{"a":9007199254740992}',
      "{} {}",
      "\ufeff{}",
    ]) {
      body = bad;
      await assert.rejects(
        wafManagementRequest(
          "http/waf?service=protected-http",
          undefined,
          owner,
        ),
        APIError,
      );
    }
    body = '{"matches":null}';
    assert.deepEqual(
      await wafManagementRequest(
        "http/waf?service=protected-http",
        undefined,
        owner,
      ),
      { matches: null },
    );
    body = "{}";
    for (const bad of [
      { "Content-Type": "text/html" },
      { "Content-Type": "application/json", "Content-Range": "bytes 0-1/5" },
    ]) {
      headers = bad;
      await assert.rejects(
        wafManagementRequest(
          "http/waf?service=protected-http",
          undefined,
          owner,
        ),
        APIError,
      );
    }
    headers = { "Content-Type": "application/json" };
    status = 202;
    await assert.rejects(
      wafManagementRequest("http/waf?service=protected-http", undefined, owner),
    );
    const n = called;
    for (const path of [
      "http/waf?service=x&extra=1",
      "http/waf/execute?x",
      "http/waf/EXECUTE",
      "http/waf/future",
      "http/waf?service=%78",
      "ftp/status",
      "https://other.test/",
    ]) {
      await assert.rejects(wafManagementRequest(path, undefined, owner));
    }
    await assert.rejects(wafManagementRequest("http/waf?service=x", {}, owner));
    await assert.rejects(
      wafManagementRequest("http/waf/execute", undefined, owner),
    );
    assert.equal(called, n);
    setExpectedSession("");
    await assert.rejects(
      wafManagementRequest("http/waf?service=x", undefined, owner),
    );
    assert.equal(called, n);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("WAF strict UTF8 and view/control byte caps are not legacy JSON fallbacks", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  let value: Uint8Array | string = new Uint8Array([0x80]);
  globalThis.fetch = async () =>
    new Response(value, { headers: { "Content-Type": "application/json" } });
  try {
    await assert.rejects(
      wafManagementRequest("http/waf?service=x", undefined, owner),
    );
    value = " ".repeat((4 << 20) + 1);
    await assert.rejects(
      wafManagementRequest("http/waf?service=x", undefined, owner),
    );
    value = " ".repeat((1 << 20) + 1);
    await assert.rejects(wafManagementRequest("http/waf/preview", {}, owner));
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("WAF errors have closed HTTP/code binding and status is trusted transport metadata", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  let status = 400,
    body = '{"code":"storage_limit"}';
  globalThis.fetch = async () =>
    new Response(body, {
      status,
      headers: { "Content-Type": "application/json" },
    });
  try {
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner),
      (e: unknown) =>
        e instanceof APIError &&
        e.code === "storage_limit" &&
        (e as APIError & { status?: number }).status === 400,
    );
    status = 503;
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    status = 400;
    body = '{"code":"storage_limit","status":400}';
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    status = 401;
    body = '{"code":"unauthorized"}';
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner),
      (e: unknown) => e instanceof APIError && e.code === "unauthorized",
    );
    body = '{"code":"unauthorized","secret":"do-not-project"}';
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});

test("WAF dispatch hook follows synchronous request snapshot and can veto without HTTP", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  let calls = 0,
    hooks = 0;
  globalThis.fetch = async (_url, options) => {
    calls++;
    assert.equal(options?.body, '{"confirm":true}');
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const body = { confirm: true };
    const work = wafManagementRequest(
      "http/waf/execute",
      body,
      owner,
      undefined,
      () => {
        hooks++;
        body.confirm = false;
      },
    );
    await work;
    assert.equal(hooks, 1);
    assert.equal(calls, 1);
    await wafManagementRequest("http/waf/execute", {}, owner, undefined, () => {
      hooks++;
      return false;
    });
    assert.equal(calls, 1);
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    await assert.rejects(
      wafManagementRequest("http/waf/execute", cyclic, owner, undefined, () => {
        hooks++;
      }),
    );
    assert.equal(hooks, 2);
    setExpectedSession("");
    await assert.rejects(
      wafManagementRequest("http/waf/execute", {}, owner, undefined, () => {
        hooks++;
      }),
    );
    assert.equal(hooks, 2);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("WAF ownerStamp is a client guard, not a server owner header claim", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  globalThis.fetch = async (_url, options) => {
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Owner"],
      undefined,
    );
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    await wafManagementRequest("http/waf?service=x", undefined, owner);
    await assert.rejects(
      wafManagementRequest("http/waf?service=x", undefined, "invalid"),
    );
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("WAF absolute deadline and cancellation do not await abort-insensitive fetch", async () => {
  const old = globalThis.fetch,
    now = Date.now;
  setExpectedSession("a".repeat(64));
  try {
    let clock = now();
    Date.now = () => clock;
    globalThis.fetch = async () => {
      clock += 8001;
      return new Response("{}", {
        headers: { "Content-Type": "application/json" },
      });
    };
    await assert.rejects(
      wafManagementRequest("http/waf?service=x", undefined, owner),
    );
    Date.now = now;
    const controller = new AbortController();
    globalThis.fetch = () => new Promise(() => {});
    const work = wafManagementRequest(
      "http/waf?service=x",
      undefined,
      owner,
      controller.signal,
    );
    controller.abort();
    await assert.rejects(work);
  } finally {
    Date.now = now;
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
