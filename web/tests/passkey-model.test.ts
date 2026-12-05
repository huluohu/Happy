import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  decodePasskeyRegistration,
  decodePasskeyAssertion,
  decodePasskeyView,
  decodePasskeyPlan,
  decodePasskeyJob,
  decodePasskeyRecovery,
  passkeyRecoveryFromPlan,
  passkeyReceiptDecoder,
  discoverPasskeyJob,
  validatePasskeyRequest,
  type PasskeyPlan,
} from "../src/passkey-model.ts";
const golden = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
const expected = () => ({
  operation: golden.plan.operation,
  label: golden.plan.label,
  origin: golden.plan.origin,
  rpId: golden.plan.rpId,
  version: golden.plan.version,
  identityVersion: golden.plan.identityVersion,
  passkeyVersion: golden.plan.passkeyVersion,
});
const recovery = () =>
  passkeyRecoveryFromPlan(golden.plan as PasskeyPlan, "c".repeat(64));
test("strict model accepts actual Go real-crypto public DTOs and original opaque digest", async (t) => {
  t.mock.method(Date, "now", () => Date.parse(golden.plan.expires) - 60000);
  decodePasskeyRegistration(golden.registration, golden.plan.origin);
  decodePasskeyAssertion(golden.assertion, golden.plan.origin);
  decodePasskeyView(golden.view, {
    origin: golden.plan.origin,
    identityVersion: golden.plan.identityVersion,
  });
  const plan = await decodePasskeyPlan(golden.plan, expected());
  assert.equal(plan.label, "UI &钥");
  assert.equal(plan.digest, golden.plan.digest);
  const e = recovery();
  assert.deepEqual(decodePasskeyRecovery(e), e);
  assert.equal(decodePasskeyJob(golden.job, e).actor, e.actor);
  assert.equal(passkeyReceiptDecoder(e)(golden.job)?.id, golden.job.id);
});
test("public job state only discovers a unique exact ID and rejects duplicates/conflicts", () => {
  const e = recovery();
  assert.deepEqual(discoverPasskeyJob([golden.job], e), {
    jobId: golden.job.id,
    ambiguous: false,
  });
  assert.deepEqual(discoverPasskeyJob([golden.job, golden.job], e), {
    jobId: null,
    ambiguous: true,
  });
  for (const patch of [
    { actor: "actor-" + "f".repeat(24) },
    { operation: "identity.profile" },
    { version: 99 },
    { digest: "e".repeat(64) },
    { status: "running" },
  ])
    assert.deepEqual(discoverPasskeyJob([{ ...golden.job, ...patch }], e), {
      jobId: null,
      ambiguous: true,
    });
});
test("non-executable recovery cannot carry passwords, responses, execution keys or invented history book versions", () => {
  const e = recovery();
  for (const extra of [
    { executionKey: "k-" + "f".repeat(32) },
    { currentPassword: "not retained" },
    { review: golden.plan },
    { response: {} },
    { identityVersion: 0 },
  ])
    assert.throws(() => decodePasskeyRecovery({ ...e, ...extra }));
  for (const extra of [
    { service: "other" },
    { rclone: {} },
    { actor: "actor-" + "f".repeat(24) },
    { planId: "f".repeat(48) },
    { code: "persistence_uncertain" },
  ])
    assert.equal(passkeyReceiptDecoder(e)({ ...golden.job, ...extra }), null);
});
test("closed requests reject arbitrary runtime config and no request mutates recovery evidence", () => {
  validatePasskeyRequest("execute", {
    planId: golden.plan.id,
    key: "k-" + "f".repeat(32),
    confirm: true,
  });
  for (const body of [
    { planId: golden.plan.id, key: "x", confirm: true },
    { planId: golden.plan.id, key: "k-" + "f".repeat(32), confirm: false },
    {
      planId: golden.plan.id,
      key: "k-" + "f".repeat(32),
      confirm: true,
      rpId: "evil.test",
    },
  ])
    assert.throws(() => validatePasskeyRequest("execute", body));
  assert.throws(() =>
    validatePasskeyRequest("enroll-begin", {
      currentPassword: "secret",
      label: "Key",
      origin: "https://evil.test",
    }),
  );
  const e = recovery(),
    job = decodePasskeyJob(golden.job, e);
  job.actor = "changed";
  assert.equal(e.actor, golden.plan.actor);
});

test("recovery identity keys are explicitly framed immutable fields, never delimiter concatenation", async () => {
  const { passkeyRecoveryKey } = await import("../src/passkey-model.ts");
  const e = recovery();
  const fields = JSON.parse(passkeyRecoveryKey(e));
  assert.ok(Array.isArray(fields));
  assert.ok(fields.includes(e.label));
  assert.notEqual(
    passkeyRecoveryKey(e),
    passkeyRecoveryKey({ ...e, label: e.label + ":origin" }),
  );
});

test("independent review: unknown passkey jobs require an explicit known outcome code", () => {
  const unknown = { ...golden.job, status: "unknown" };
  assert.throws(() => decodePasskeyJob(unknown));
  for (const code of ["persistence_uncertain", "interrupted"]) {
    assert.equal(decodePasskeyJob({ ...unknown, code }).status, "unknown");
  }
  assert.throws(() => decodePasskeyJob({ ...unknown, code: "" }));
  assert.throws(() => decodePasskeyJob({ ...golden.job, code: "interrupted" }));
});
