import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  decodeCloudflaredStatus,
  decodeCloudflaredReview,
  decodeCloudflaredJob,
  cloudflaredEvidence,
  decodeCloudflaredEvidence,
  mergeCloudflaredRecovery,
  pinCloudflaredEvidence,
  cloudflaredReceiptJob,
  cloudflaredEvidenceKey,
  validateCloudflaredRequest,
} from "../src/cloudflared-model.ts";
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
const expected = (v = golden.prepareReview) => ({
  operation: v.operation,
  name: v.name,
  version: v.version,
  configVersion: v.configVersion,
  identityVersion: v.identityVersion,
  sourceService: v.sourceService,
  definition: structuredClone(v.definition),
  componentSHA256: v.component?.sha256 ?? v.componentSHA256,
});
const decode = (v: typeof golden.prepareReview) =>
  decodeCloudflaredReview(v, expected(v), Date.parse(v.expires) - 60000);

test("closed DTOs accept actual owned Go status/prepare/start/stop wire without provider claims", () => {
  for (const name of ["unconfigured", "configuredEmpty", "ownedActive"])
    assert.deepEqual(
      decodeCloudflaredStatus(
        golden[name],
        context.configVersion === golden[name].version ? context : undefined,
      ),
      golden[name],
    );
  assert.equal(
    decodeCloudflaredStatus(golden.configuredEmpty).liveAvailable,
    true,
  );
  assert.equal(
    decodeCloudflaredStatus(golden.ownedActive).services[0].runtime,
    "not_connected",
  );
  assert.equal(
    decodeCloudflaredStatus(golden.ownedActive).component.liveQualified,
    false,
  );
  for (const phase of ["prepare", "start", "stop"]) {
    const review = decode(golden[phase + "Review"]);
    const job = decodeCloudflaredJob(golden[phase + "Receipt"], review);
    assert.equal(job.operation, review.operation);
    assert.equal(job.digest, review.digest);
    if (phase === "stop") assert.equal(review.runID, golden.startReceipt.id);
  }
});

test("review preserves exact source/namespace/context and original stop RunID", () => {
  const base = golden.startReview,
    want = expected(base),
    now = Date.parse(base.expires) - 60000;
  for (const changed of [
    { ...base, operation: "cloudflared.prepare" },
    { ...base, version: 2 },
    { ...base, configVersion: 0 },
    { ...base, identityVersion: 2 },
    { ...base, name: "other" },
    { ...base, sourceService: "other" },
    {
      ...base,
      definition: { ...base.definition, origin: "http://127.0.0.1:16666" },
    },
    { ...base, componentSHA256: "c".repeat(64) },
    { ...base, trustSHA256: null },
    { ...base, credentials: "forbidden" },
    { ...base, runID: golden.startReceipt.id },
  ])
    assert.throws(() => decodeCloudflaredReview(changed, want, now));
  assert.throws(() =>
    decodeCloudflaredReview(
      { ...golden.stopReview, runID: undefined },
      expected(golden.stopReview),
      now,
    ),
  );
  assert.throws(() =>
    decodeCloudflaredReview(
      { ...golden.stopReview, runID: "" },
      expected(golden.stopReview),
      now,
    ),
  );
  assert.throws(() =>
    decodeCloudflaredReview(base, want, Date.parse(base.expires)),
  );
});

test("status rejects secrets, arbitrary metadata, duplicate rows and connected claims", () => {
  const status = golden.ownedActive;
  for (const changed of [
    { ...status, credentials: "forbidden" },
    { ...status, services: [...status.services, ...status.services] },
    { ...status, services: [{ ...status.services[0], runtime: "connected" }] },
    { ...status, component: { ...status.component, liveQualified: true } },
    { ...status, component: { ...status.component, sha256: "c".repeat(64) } },
    {
      ...status,
      component: { ...status.component, binaryPath: "/host/forbidden" },
    },
    {
      ...status,
      liveAvailable: true,
      blockedReason: "remote_origin_scope_unproven",
    },
    { ...status, version: 1.5 },
    { ...status, configVersion: Number.MAX_SAFE_INTEGER + 1 },
  ])
    assert.throws(() => decodeCloudflaredStatus(changed));
});

test("read-only immutable recovery never retains executable review/key and missing arrays cannot clear", () => {
  const review = decode(golden.startReview),
    e = cloudflaredEvidence(review, context);
  assert.ok(
    !Object.hasOwn(e, "key") &&
      !Object.hasOwn(e, "review") &&
      !Object.hasOwn(e, "expires"),
  );
  assert.throws(() =>
    decodeCloudflaredEvidence({ ...e, key: "k-" + "a".repeat(32) }),
  );
  const other = { ...e, planId: "d".repeat(48), digest: "e".repeat(64) };
  const list = mergeCloudflaredRecovery([e], [other]);
  assert.equal(list.length, 2);
  assert.equal(mergeCloudflaredRecovery(list, []).length, 2);
  assert.throws(() => mergeCloudflaredRecovery(list, null));
  assert.throws(() =>
    mergeCloudflaredRecovery(list, [{ ...e, name: "same-plan-conflict" }]),
  );
  assert.throws(() => mergeCloudflaredRecovery(list, [e, e]));
  const pinned = pinCloudflaredEvidence(
    e,
    decodeCloudflaredJob(golden.startReceipt, review),
  );
  assert.equal(cloudflaredEvidenceKey(pinned), cloudflaredEvidenceKey(e));
  assert.equal(mergeCloudflaredRecovery([pinned], [e])[0].jobId, pinned.jobId);
  for (const changed of [
    { ...golden.startReceipt, id: "f".repeat(48) },
    { ...golden.startReceipt, actor: "actor-" + "f".repeat(24) },
    { ...golden.startReceipt, at: "2026-11-17T14:27:07Z" },
  ])
    assert.throws(() => cloudflaredReceiptJob(changed, pinned));
  assert.throws(() => cloudflaredReceiptJob(golden.prepareReceipt, e));
  assert.throws(() =>
    cloudflaredReceiptJob({ ...golden.startReceipt, status: "unknown" }, e),
  );
  assert.equal(
    cloudflaredReceiptJob(
      { ...golden.startReceipt, status: "unknown", code: "interrupted" },
      e,
    ).status,
    "unknown",
  );
});

test("request DTOs never accept paths/config/credentials or namespace substitution", () => {
  for (const action of ["prepare/execute", "live/execute"] as const)
    validateCloudflaredRequest(action, {
      planId: "a".repeat(48),
      key: "k-" + "b".repeat(32),
      confirm: true,
    });
  for (const changed of [
    { planId: "a".repeat(48), key: "k-" + "b".repeat(32), confirm: false },
    { planId: "a".repeat(48), key: "bad", confirm: true },
    {
      planId: "a".repeat(48),
      key: "k-" + "b".repeat(32),
      confirm: true,
      argv: [],
    },
  ])
    assert.throws(() => validateCloudflaredRequest("live/execute", changed));
  assert.throws(() =>
    validateCloudflaredRequest("status", { binaryPath: "/host/forbidden" }),
  );
  assert.throws(() =>
    validateCloudflaredRequest("live/preview", {
      operation: "cloudflared.prepare",
      name: "owned",
      configVersion: 1,
    }),
  );
  assert.throws(() =>
    validateCloudflaredRequest("prepare/preview", {
      name: "owned",
      version: 1,
      sourceService: "source",
      tunnelID: golden.startReview.definition.tunnelID,
      hostname: "fixture.example",
      origin: "http://127.0.0.1:16666",
    }),
  );
});

test("source options are derived only from exact approved local HTTP State services", async () => {
  const { cloudflaredSourceOptions } = await import(
    "../src/cloudflared-model.ts"
  );
  const d = golden.startReview.definition;
  const spec = {
    name: "owned-http",
    kind: "http",
    listen: d.origin.slice(7),
    httpHost: d.originHost,
    enabled: true,
  };
  const runtime = { "owned-http": "listening" };
  assert.deepEqual(cloudflaredSourceOptions([spec], runtime, 16666), [
    {
      name: spec.name,
      origin: d.origin,
      originHost: d.originHost,
      ready: true,
    },
  ]);
  assert.deepEqual(
    cloudflaredSourceOptions([{ ...spec, enabled: false }], runtime, 16666)[0]
      .ready,
    false,
  );
  for (const patch of [
    { listen: "0.0.0.0:12345" },
    { kind: "tcp" },
    { frontendProtocol: "https" },
    { httpPathPrefix: "/private" },
    { httpStripPrefix: true },
    { httpHost: "127.0.0.1:" + d.origin.split(":").at(-1) },
  ])
    assert.deepEqual(
      cloudflaredSourceOptions([{ ...spec, ...patch }], runtime, 16666),
      [],
    );
  assert.deepEqual(
    cloudflaredSourceOptions(
      [spec],
      runtime,
      Number(d.origin.split(":").at(-1)),
    ),
    [],
  );
  assert.throws(() => cloudflaredSourceOptions([spec, spec], runtime, 16666));
});

test("Go zero instant is rejected exactly without rejecting a nonzero nanosecond", () => {
  const zeroes = ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000000000Z"];
  for (const at of zeroes)
    assert.throws(() => decodeCloudflaredJob({ ...golden.startReceipt, at }));
  assert.equal(
    decodeCloudflaredJob({
      ...golden.startReceipt,
      at: "0001-01-01T00:00:00.000000001Z",
    }).at,
    "0001-01-01T00:00:00.000000001Z",
  );
});
