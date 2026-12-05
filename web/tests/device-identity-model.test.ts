import test from "node:test";
import assert from "node:assert/strict";
const h = (v: string, n = 48) => v.repeat(n);
export const context = {
  sessionStamp: h("a", 64),
  ownerStamp: h("b", 64),
  identityVersion: 1,
  configVersion: 0,
};
export const review = {
  id: h("c"),
  operation: "identity.device.approve",
  actor: "actor-" + h("d", 24),
  account: "owner",
  deviceId: "dev-" + h("e", 32),
  requestId: h("f"),
  code: "2345-6789-ABCD",
  label: "new browser",
  keyDigest: h("a", 64),
  role: "owner",
  scoped: false,
  serviceNames: [],
  grantExpires: "2026-11-18T00:00:00Z",
  version: 0,
  identityVersion: 1,
  passkeyVersion: 2,
  deviceVersion: 0,
  expires: "2026-11-17T01:02:00Z",
  digest: h("b", 64),
};
export const job = {
  id: h("1"),
  planId: review.id,
  operation: review.operation,
  actor: review.actor,
  service: review.deviceId,
  digest: review.digest,
  version: review.version,
  status: "succeeded",
  at: "2026-11-17T01:01:00Z",
};
test("device candidate status is a closed non-login state and only ready has a comparison code", async () => {
  const m = await import("../src/device-identity-model.ts");
  const ready = {
    requestId: review.requestId,
    state: "ready",
    code: review.code,
    keyDigest: review.keyDigest,
    expires: review.expires,
  };
  assert.deepEqual(m.decodeDeviceRequestStatus(ready, review.requestId), ready);
  for (const patch of [
    { state: "approved" },
    { token: "secret" },
    { requestId: h("a") },
    { code: "xxxx-xxxx-xxxx" },
    { expires: "2026-02-30T01:00:00Z" },
  ])
    assert.throws(() =>
      m.decodeDeviceRequestStatus({ ...ready, ...patch }, review.requestId),
    );
  assert.equal(
    m.decodeDeviceRequestStatus(
      {
        requestId: review.requestId,
        state: "approved",
        expires: review.expires,
      },
      review.requestId,
    ).state,
    "approved",
  );
});
test("device review and original receipt retain exact owner tuple rather than trusting generic success", async () => {
  const m = await import("../src/device-identity-model.ts");
  assert.deepEqual(m.decodeDeviceReview(review, context), review);
  const e = m.deviceEvidence(review, context);
  assert.equal(Object.hasOwn(e, "key"), false);
  assert.equal(Object.hasOwn(e, "review"), false);
  assert.deepEqual(m.deviceReceiptJob(job, e), job);
  for (const patch of [
    { actor: h("a", 64) },
    { service: "service-name" },
    { status: "failed", code: "future" },
    { operation: "identity.device.future" },
    { cookie: "secret" },
    { version: 1 },
  ])
    assert.throws(() => m.deviceReceiptJob({ ...job, ...patch }, e));
  const pinned = m.pinDeviceEvidence(e, job);
  assert.throws(() => m.deviceReceiptJob({ ...job, id: h("2") }, pinned));
  for (const patch of [
    { identityVersion: 2 },
    { scoped: true },
    { serviceNames: ["other"] },
    { role: "viewer" },
    { requestId: "" },
    { code: "" },
  ])
    assert.throws(() => m.decodeDeviceReview({ ...review, ...patch }, context));
  assert.equal(
    m.decodeDeviceReview(
      {
        ...review,
        operation: "identity.device.revoke",
        requestId: "",
        code: "",
      },
      context,
    ).operation,
    "identity.device.revoke",
  );
});
test("device recovery merges exact original evidence without execution material or implicit deletion", async () => {
  const m = await import("../src/device-identity-model.ts");
  const e = m.deviceEvidence(review, context),
    next = m.pinDeviceEvidence(e, job);
  assert.deepEqual(m.mergeDeviceRecovery([e], []), [e]);
  assert.deepEqual(m.mergeDeviceRecovery([e], [next]), [next]);
  assert.throws(() => m.mergeDeviceRecovery([next], [{ ...e, jobId: h("2") }]));
  assert.throws(() =>
    m.mergeDeviceRecovery([e], [{ ...e, deviceId: "dev-" + h("a", 32) }]),
  );
  assert.throws(() =>
    m.mergeDeviceRecovery([], [{ ...e, key: "k-" + h("a", 32) }]),
  );
  assert.throws(() => m.mergeDeviceRecovery([], null));
});
test("device list is bounded, exact-version paginated and never leaks unrecognized fields", async () => {
  const m = await import("../src/device-identity-model.ts");
  const device = {
    id: review.deviceId,
    label: review.label,
    keyDigest: review.keyDigest,
    role: "owner",
    scoped: false,
    serviceNames: [],
    created: "2026-11-17T01:00:00Z",
    expires: review.grantExpires,
    active: true,
    revoked: false,
    revokedAt: "0001-01-01T00:00:00Z",
  };
  const page = {
    available: true,
    version: 1,
    devices: [device],
    total: 1,
    nextOffset: 0,
  };
  assert.deepEqual(m.decodeDevicePage(page, 0, 0), page);
  for (const v of [
    { ...page, devices: [device, device], total: 2 },
    { ...page, nextOffset: 1 },
    { ...page, secret: "hidden" },
    { ...page, devices: [{ ...device, revoked: true }] },
  ])
    assert.throws(() => m.decodeDevicePage(v, 0, 0));
  assert.throws(() => m.decodeDevicePage(page, 0, 2));
});

test("independent review status union rejects array-valued state rather than coercing it", async () => {
  const m = await import("../src/device-identity-model.ts");
  for (const state of [["approved"], ["pending"], ["cancelled"]])
    assert.throws(
      () =>
        m.decodeDeviceRequestStatus(
          { requestId: review.requestId, state, expires: review.expires },
          review.requestId,
        ),
      "array is not the closed string state union",
    );
});
