import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { setExpectedSession } from "../src/api.ts";
import { cloudflareRequest } from "../src/cloudflare-operation-api.ts";
const captured = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const context = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: 1,
  configVersion: 1,
};
function response(v: unknown, status = 200) {
  return new Response(JSON.stringify(v), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}
test("once PATCH admission uses exact original confirm string, fixed route, and202 wrapper", async (t) => {
  setExpectedSession(context.session);
  t.after(() => setExpectedSession(""));
  let calls = 0,
    dispatch = 0;
  const body = {
    planId: captured.review.id,
    key: "original-key-123456",
    confirm: captured.review.id,
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls++;
    assert.equal(dispatch, 1);
    assert.equal(url, "/api/ddns/cloudflare/execute");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.deepEqual(JSON.parse(String(init?.body)), body);
    return response({ job: captured.receipt }, 202);
  });
  assert.deepEqual(
    await cloudflareRequest(
      "execute",
      body,
      context,
      undefined,
      () => dispatch++,
    ),
    { job: captured.receipt },
  );
  assert.equal(calls, 1);
});
test("boolean confirmation, absent dispatch hook and stale session cannot send", async (t) => {
  setExpectedSession(context.session);
  t.after(() => setExpectedSession(""));
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    return response({ job: captured.receipt }, 202);
  });
  const body = {
    planId: captured.review.id,
    key: "original-key-123456",
    confirm: captured.review.id,
  };
  await assert.rejects(
    cloudflareRequest(
      "execute",
      { ...body, confirm: true },
      context,
      undefined,
      () => {},
    ),
  );
  await assert.rejects(cloudflareRequest("execute", body, context));
  setExpectedSession("c".repeat(64));
  await assert.rejects(
    cloudflareRequest("execute", body, context, undefined, () => {}),
  );
  assert.equal(calls, 0);
});
test("wrong successful HTTP status or response wrapper is rejected without retry", async (t) => {
  setExpectedSession(context.session);
  t.after(() => setExpectedSession(""));
  let calls = 0;
  for (const res of [
    response({ job: captured.receipt }, 200),
    response(captured.receipt, 202),
    response({ job: captured.receipt, token: "private" }, 202),
  ]) {
    t.mock.method(globalThis, "fetch", async () => {
      calls++;
      return res;
    });
    await assert.rejects(
      cloudflareRequest(
        "execute",
        {
          planId: captured.review.id,
          key: "original-key-123456",
          confirm: captured.review.id,
        },
        context,
        undefined,
        () => {},
      ),
    );
  }
  assert.equal(calls, 3);
});
