import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { passkeyRequest, passkeyNotAcceptedProof } from "../src/passkey-api.ts";
import {
  passkeyRecoveryFromPlan,
  decodePasskeyRegistration,
} from "../src/passkey-model.ts";
const golden = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
test("independent toJSON valid snapshot proof follows actual wire rather than pre-serialization fields", async (t) => {
  const original = passkeyRecoveryFromPlan(golden.plan, "c".repeat(64)),
    wire = { ...original, planId: "e".repeat(48) };
  const key = "k-" + "d".repeat(32),
    wireKey = "k-" + "f".repeat(32);
  const body = { planId: original.planId, key, confirm: true };
  Object.defineProperty(body, "toJSON", {
    value: () => ({ planId: wire.planId, key: wireKey, confirm: true }),
  });
  t.mock.method(globalThis, "fetch", async (_i, init) => {
    assert.deepEqual(JSON.parse(String(init?.body)), {
      planId: wire.planId,
      key: wireKey,
      confirm: true,
    });
    return new Response('{"code":"approval_binding"}', {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  });
  let caught;
  try {
    await passkeyRequest("execute", body, undefined, () => {
      body.planId = "a".repeat(48);
    });
  } catch (e) {
    caught = e;
  }
  assert.equal(passkeyNotAcceptedProof(caught, original, key), null);
  assert.ok(passkeyNotAcceptedProof(caught, wire, wireKey));
});
test("independent invalid toJSON execute values never dispatch", async (t) => {
  let sent = 0,
    hook = 0;
  t.mock.method(globalThis, "fetch", async () => {
    sent++;
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  });
  for (const value of [
    null,
    false,
    0,
    "",
    [],
    { planId: "e".repeat(48), key: "k-" + "d".repeat(32), confirm: false },
  ]) {
    const body = {
      planId: golden.plan.id,
      key: "k-" + "d".repeat(32),
      confirm: true,
    };
    Object.defineProperty(body, "toJSON", { value: () => value });
    await assert.rejects(
      passkeyRequest("execute", body, undefined, () => {
        hook++;
      }),
    );
  }
  assert.equal(sent, 0);
  assert.equal(hook, 0);
});
test("independent actual Go signed registration crosses strict transport and closed decoder", async (t) => {
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(JSON.stringify(golden.registration), {
        headers: { "Content-Type": "application/json" },
      }),
  );
  const raw = await passkeyRequest("enroll-begin", {
    currentPassword: "owned-fixture-only",
    label: golden.plan.label,
  });
  const r = decodePasskeyRegistration(raw, golden.plan.origin);
  assert.ok(r.options.publicKey.pubKeyCredParams.some((v) => v.alg === -7));
  assert.ok(r.options.publicKey.pubKeyCredParams.some((v) => v.alg === -257));
});
