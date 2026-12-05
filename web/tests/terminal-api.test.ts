import test from "node:test";
import assert from "node:assert/strict";
import {
  terminalManagementRequest,
  setExpectedSession,
  APIError,
} from "../src/api.ts";
const context = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: 1,
  configVersion: 0,
};
const bodies: Record<string, unknown> = {
  status: {},
  preview: {
    operation: "terminal.start",
    profile: "owned-fixed",
    sessionId: "",
    version: 0,
    rows: 24,
    cols: 80,
  },
  execute: {
    planId: "c".repeat(48),
    digest: "d".repeat(64),
    key: "k-" + "e".repeat(32),
    confirm: true,
  },
  cancel: { planId: "c".repeat(48) },
  receipt: { planId: "c".repeat(48), digest: "d".repeat(64) },
  ticket: { sessionId: "f".repeat(48) },
};
test("terminal six exact POST controls carry original session/owner and synchronous immutable payload", async () => {
  const old = globalThis.fetch;
  setExpectedSession(context.sessionStamp);
  let calls = 0;
  globalThis.fetch = async (url, init) => {
    calls++;
    assert.match(
      String(url),
      /^\/api\/terminal\/(?:status|preview|execute|cancel|receipt|ticket)$/,
    );
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.mode, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      context.sessionStamp,
    );
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      context.ownerStamp,
    );
    return new Response('{"ok":true}', {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    for (const [action, body] of Object.entries(bodies))
      assert.deepEqual(
        await terminalManagementRequest("terminal/" + action, body, context),
        { ok: true },
      );
    assert.equal(calls, 6);
    let hooks = 0;
    await terminalManagementRequest(
      "terminal/status",
      {},
      context,
      undefined,
      () => {
        hooks++;
        return false;
      },
    );
    assert.equal(calls, 6);
    assert.equal(hooks, 1);
    for (const path of [
      "terminal/connect",
      "terminal/status?x",
      "terminal/STATUS",
      "terminal/%73tatus",
      "terminal/status/",
      "https://elsewhere/terminal/status",
    ])
      await assert.rejects(terminalManagementRequest(path, {}, context));
    for (const bad of [
      undefined,
      null,
      false,
      [],
      { extra: true },
      { toJSON: () => null },
      { toJSON: () => false },
      { toJSON: () => 0 },
      { toJSON: () => "" },
    ])
      await assert.rejects(
        terminalManagementRequest(
          "terminal/status",
          bad,
          context,
          undefined,
          () => {
            hooks++;
          },
        ),
      );
    await assert.rejects(
      terminalManagementRequest(
        "terminal/preview",
        { ...(bodies.preview as object), profile: "x".repeat(5000) },
        context,
      ),
    );
    assert.equal(calls, 6);
    assert.equal(hooks, 1);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("terminal wire snapshot precedes hook and current stamp changes never switch owned headers", async () => {
  const old = globalThis.fetch;
  setExpectedSession(context.sessionStamp);
  let serialized = 0;
  globalThis.fetch = async (_url, init) => {
    assert.equal(init?.body, "{}");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      context.sessionStamp,
    );
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const body = {
      toJSON: () => {
        serialized++;
        return {};
      },
    };
    await terminalManagementRequest(
      "terminal/status",
      body,
      context,
      undefined,
      () => setExpectedSession("c".repeat(64)),
    );
    assert.equal(serialized, 1);
    await assert.rejects(
      terminalManagementRequest("terminal/status", {}, context),
    );
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("terminal strict response rejects ambiguous JSON, invalid UTF8, envelope and budget failures", async () => {
  const old = globalThis.fetch;
  setExpectedSession(context.sessionStamp);
  let body: string | Uint8Array = "{}",
    status = 200,
    headers: Record<string, string> = { "Content-Type": "application/json" };
  globalThis.fetch = async () => new Response(body, { status, headers });
  try {
    for (const invalid of [
      '{"a":1,"a":2}',
      '{"a":"\\ud800"}',
      '{"a":9007199254740992}',
      "{} {}",
      "\ufeff{}",
      '{"a":1.2}',
      " ".repeat(65537),
      new Uint8Array([0x80]),
    ]) {
      body = invalid;
      await assert.rejects(
        terminalManagementRequest("terminal/status", {}, context),
        APIError,
      );
    }
    body = "{}";
    status = 202;
    await assert.rejects(
      terminalManagementRequest("terminal/status", {}, context),
    );
    status = 200;
    for (const bad of [
      { "Content-Type": "text/html" },
      { "Content-Type": "application/json", "Content-Range": "bytes 0-1/2" },
    ]) {
      headers = bad;
      await assert.rejects(
        terminalManagementRequest("terminal/status", {}, context),
      );
    }
    headers = { "Content-Type": "application/json" };
    status = 409;
    body = '{"code":"approval_binding"}';
    await assert.rejects(
      terminalManagementRequest("terminal/execute", bodies.execute, context),
      (e: unknown) => e instanceof APIError && e.code === "approval_binding",
    );
    status = 403;
    await assert.rejects(
      terminalManagementRequest("terminal/execute", bodies.execute, context),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    status = 401;
    body = '{"code":"unauthorized","secret":"never-project"}';
    await assert.rejects(
      terminalManagementRequest("terminal/status", {}, context),
      (e: unknown) => e instanceof APIError && e.code === "connection_unknown",
    );
    body = " ".repeat(1025);
    await assert.rejects(
      terminalManagementRequest("terminal/status", {}, context),
    );
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("terminal absolute deadline and abort-insensitive fetch are bounded before dispatch evidence", async () => {
  const old = globalThis.fetch,
    now = Date.now;
  setExpectedSession(context.sessionStamp);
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
      terminalManagementRequest("terminal/status", {}, context),
    );
    Date.now = now;
    const abort = new AbortController();
    globalThis.fetch = () => new Promise(() => {});
    const pending = terminalManagementRequest(
      "terminal/status",
      {},
      context,
      abort.signal,
    );
    abort.abort();
    await assert.rejects(pending);
  } finally {
    Date.now = now;
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
