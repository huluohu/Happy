import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { checkGRPCUpstream } from "../src/grpc-health-api.ts";

test("health read binds exact owner, service and version; rejects an unknown status payload", async () => {
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    version: 9,
    identity: 1,
    active: true,
    current: true,
    allowed: true,
    blocked: false,
  };
  const orig = globalThis.fetch;
  const headers = { "Content-Type": "application/json" };
  let calls = 0;
  setExpectedSession(context.session);
  globalThis.fetch = async (url, init) => {
    assert.equal(url, "/api/grpc/upstream-health");
    assert.equal(init?.method, "POST");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Owner"),
      context.owner,
    );
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      context.session,
    );
    assert.deepEqual(JSON.parse(String(init?.body)), {
      name: "approved-only",
      version: 9,
    });
    return new Response(
      calls++ === 0
        ? '{"status":"not_serving"}'
        : '{"status":"unknown","message":"untrusted detail"}',
      { headers },
    );
  };
  try {
    const signal = new AbortController().signal;
    assert.equal(
      await checkGRPCUpstream("approved-only", context, signal),
      "not_serving",
    );
    await assert.rejects(
      checkGRPCUpstream("approved-only", context, signal),
      /unavailable/,
    );
    await assert.rejects(
      checkGRPCUpstream(
        "approved-only",
        { ...context, session: "c".repeat(64) },
        signal,
      ),
      /unavailable/,
    );
    assert.equal(calls, 2);
  } finally {
    setExpectedSession("");
    globalThis.fetch = orig;
  }
});
