import test from "node:test";
import assert from "node:assert/strict";
import { passkeyRequest } from "../src/passkey-api.ts";
import { setExpectedSession, APIError } from "../src/api.ts";
function response(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
test("fixed strict transport dispatches only exact local actions with current shared stamp", async (t) => {
  setExpectedSession("a".repeat(64));
  let calls = 0,
    hook = 0;
  t.mock.method(
    globalThis,
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      calls++;
      assert.equal(input, "/api/passkey/execute");
      assert.equal(
        new Headers(init?.headers).get("X-Happy-Session"),
        "a".repeat(64),
      );
      assert.equal(init?.credentials, "same-origin");
      assert.equal(hook, 1);
      return response({ ok: true });
    },
  );
  await passkeyRequest(
    "execute",
    { planId: "b".repeat(48), key: "k-" + "c".repeat(32), confirm: true },
    undefined,
    () => {
      hook++;
    },
  );
  assert.equal(calls, 1);
  for (const body of [
    {
      planId: "b".repeat(48),
      key: "k-" + "c".repeat(32),
      confirm: true,
      origin: "https://evil.test",
    },
    { planId: "b".repeat(48), key: "bad", confirm: true },
  ])
    await assert.rejects(
      passkeyRequest("execute", body, undefined, () => {
        hook++;
      }),
    );
  await assert.rejects(
    passkeyRequest("execute", {
      planId: "b".repeat(48),
      key: "k-" + "c".repeat(32),
      confirm: true,
    }),
  );
  assert.equal(calls, 1);
  assert.equal(hook, 1);
  setExpectedSession("");
});
test("aborted or root-hook rejected requests never reach HTTP", async (t) => {
  let calls = 0,
    hook = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    return response({ available: true });
  });
  const c = new AbortController();
  c.abort();
  await assert.rejects(
    passkeyRequest("mode", undefined, c.signal, () => {
      hook++;
    }),
  );
  await assert.rejects(
    passkeyRequest("mode", undefined, undefined, () => {
      throw Error("old scope");
    }),
  );
  assert.equal(calls, 0);
  assert.equal(hook, 0);
});
test("bounded transport rejects duplicate/truncated/enlarged JSON and unknown errors", async (t) => {
  for (const r of [
    new Response('{"available":true,"available":false}', {
      headers: { "Content-Type": "application/json" },
    }),
    new Response("{", { headers: { "Content-Type": "application/json" } }),
    new Response(" ".repeat(65537), {
      headers: { "Content-Type": "application/json" },
    }),
    response({ code: "foreign_error" }, 401),
    new Response("<html>", { headers: { "Content-Type": "text/html" } }),
  ]) {
    t.mock.method(globalThis, "fetch", async () => r);
    await assert.rejects(
      passkeyRequest("mode"),
      (e) => e instanceof APIError && e.code === "passkey_invalid",
    );
  }
});
test("stalled readers obey cancellation and exact error codes are bounded", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "passkey_transport_denied" }, 403),
  );
  await assert.rejects(
    passkeyRequest("mode"),
    (e) => e instanceof APIError && e.code === "passkey_transport_denied",
  );
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    cancel() {
      cancelled = true;
    },
  });
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(stream, { headers: { "Content-Type": "application/json" } }),
  );
  const c = new AbortController();
  const pending = passkeyRequest("mode", undefined, c.signal);
  await new Promise((resolve) => setTimeout(resolve, 0));
  c.abort();
  await assert.rejects(
    pending,
    (e) => e instanceof APIError && e.code === "connection_unknown",
  );
  assert.equal(cancelled, true);
});

import { readFileSync } from "node:fs";
import { passkeyRecoveryFromPlan } from "../src/passkey-model.ts";
import {
  passkeyNotAcceptedProof,
  verifyPasskeyNotAcceptedProof,
} from "../src/passkey-api.ts";
const goldenProof = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
test("only exact execute refusal responses mint a tuple-bound non-cloneable not-accepted proof", async (t) => {
  const e = passkeyRecoveryFromPlan(goldenProof.plan, "c".repeat(64)),
    key = "k-" + "d".repeat(32),
    body = { planId: e.planId, key, confirm: true };
  for (const [code, status] of [
    ["approval_binding", 403],
    ["approval_expired", 400],
  ] as const) {
    t.mock.method(globalThis, "fetch", async () => response({ code }, status));
    let caught: unknown;
    try {
      await passkeyRequest("execute", body, undefined, () => {});
    } catch (err) {
      caught = err;
    }
    assert.equal(
      passkeyNotAcceptedProof(caught, e, "k-" + "e".repeat(32)),
      null,
    );
    const p = passkeyNotAcceptedProof(caught, e, key);
    assert.ok(p);
    assert.equal(Object.isFrozen(p), true);
    assert.equal(verifyPasskeyNotAcceptedProof(p, e), true);
    for (const patch of [
      { digest: "f".repeat(64) },
      { ownerStamp: "f".repeat(64) },
      { actor: "actor-" + "f".repeat(24) },
      { version: 99 },
      { jobId: "f".repeat(48) },
    ])
      assert.equal(verifyPasskeyNotAcceptedProof(p, { ...e, ...patch }), false);
    assert.equal(verifyPasskeyNotAcceptedProof(structuredClone(p), e), false);
    assert.equal(passkeyNotAcceptedProof(new APIError(code), e, key), null);
    assert.equal(passkeyNotAcceptedProof(caught, e, key), null);
  }
});
test("wrong status, receipt phase, other rejections, malformed body and transport cancellation cannot mint refusal proof", async (t) => {
  const e = passkeyRecoveryFromPlan(goldenProof.plan, "c".repeat(64)),
    key = "k-" + "d".repeat(32);
  for (const [action, code, status] of [
    ["execute", "approval_binding", 400],
    ["execute", "approval_expired", 403],
    ["execute", "approval_consumed", 409],
    ["execute", "idempotency_conflict", 409],
    ["execute", "plan_missing", 400],
    ["execute", "outcome_unknown", 503],
    ["receipt", "approval_binding", 403],
    ["receipt", "approval_expired", 400],
  ] as const) {
    t.mock.method(globalThis, "fetch", async () => response({ code }, status));
    let caught: unknown;
    try {
      await passkeyRequest(
        action,
        action === "receipt"
          ? { jobId: goldenProof.job.id }
          : { planId: e.planId, key, confirm: true },
        undefined,
        () => {},
      );
    } catch (err) {
      caught = err;
    }
    assert.equal(passkeyNotAcceptedProof(caught, e, key), null);
  }
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response('{"code":"approval_binding","code":"approval_binding"}', {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }),
  );
  let malformed: unknown;
  try {
    await passkeyRequest(
      "execute",
      { planId: e.planId, key, confirm: true },
      undefined,
      () => {},
    );
  } catch (err) {
    malformed = err;
  }
  assert.equal(passkeyNotAcceptedProof(malformed, e, key), null);
  const c = new AbortController();
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(new ReadableStream<Uint8Array>(), {
        headers: { "Content-Type": "application/json" },
      }),
  );
  const pending = passkeyRequest(
    "execute",
    { planId: e.planId, key, confirm: true },
    c.signal,
    () => {},
  );
  await new Promise((r) => setTimeout(r, 0));
  c.abort();
  try {
    await pending;
  } catch (err) {
    assert.equal(passkeyNotAcceptedProof(err, e, key), null);
  }
});

test("sensitive fixed-endpoint fetch rejects redirects and snapshots session headers before the dispatch hook", async (t) => {
  setExpectedSession("a".repeat(64));
  t.after(() => setExpectedSession(""));
  let sent = 0,
    inputSeen: RequestInfo | URL | undefined,
    initSeen: RequestInit | undefined;
  t.mock.method(
    globalThis,
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      sent++;
      inputSeen = input;
      initSeen = init;
      return response({ ok: true });
    },
  );
  await passkeyRequest(
    "enroll-begin",
    { currentPassword: "owned synthetic password", label: "Key" },
    undefined,
    () => {
      setExpectedSession("b".repeat(64));
    },
  );
  assert.equal(sent, 1);
  assert.deepEqual(
    {
      input: inputSeen,
      redirect: initSeen?.redirect,
      mode: initSeen?.mode,
      stamp: new Headers(initSeen?.headers).get("X-Happy-Session"),
    },
    {
      input: "/api/passkey/enroll-begin",
      redirect: "error",
      mode: "same-origin",
      stamp: "a".repeat(64),
    },
  );
});
test("a redirected response never mints trusted not-accepted evidence", async (t) => {
  const e = passkeyRecoveryFromPlan(goldenProof.plan, "c".repeat(64)),
    key = "k-" + "d".repeat(32);
  const redirected = response({ code: "approval_binding" }, 403);
  Object.defineProperty(redirected, "redirected", { value: true });
  t.mock.method(globalThis, "fetch", async () => redirected);
  let caught: unknown;
  try {
    await passkeyRequest(
      "execute",
      { planId: e.planId, key, confirm: true },
      undefined,
      () => {},
    );
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof APIError && caught.code === "passkey_invalid");
  assert.equal(passkeyNotAcceptedProof(caught, e, key), null);
});

test("independent review: refusal binding uses dispatched immutable payload not caller mutation", async (t) => {
  const original = passkeyRecoveryFromPlan(goldenProof.plan, "c".repeat(64));
  const mutated = { ...original, planId: "f".repeat(48) };
  const key = "k-" + "d".repeat(32),
    otherKey = "k-" + "e".repeat(32);
  const body = { planId: original.planId, key, confirm: true };
  let wire: { planId: string; key: string } | undefined;
  t.mock.method(
    globalThis,
    "fetch",
    async (_input: RequestInfo | URL, init?: RequestInit) => {
      wire = JSON.parse(String(init?.body));
      return response({ code: "approval_binding" }, 403);
    },
  );
  let caught: unknown;
  try {
    await passkeyRequest("execute", body, undefined, () => {
      body.planId = mutated.planId;
      body.key = otherKey;
    });
  } catch (e) {
    caught = e;
  }
  assert.equal(wire?.planId, original.planId);
  assert.equal(wire?.key, key);
  assert.equal(
    passkeyNotAcceptedProof(caught, mutated, otherKey),
    null,
    "must not mint proof for different unsent capsule",
  );
  assert.ok(passkeyNotAcceptedProof(caught, original, key));
});
