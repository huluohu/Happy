import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeDockerStatus,
  decodeDockerSnapshot,
  decodeDockerReview,
  decodeDockerReceipt,
  decodeDockerJob,
  dockerEvidence,
  mergeDockerRecovery,
  dockerReceiptMatches,
} from "../src/docker-model.ts";
const hex = (n: number, c = "a") => c.repeat(n);
const snapshot = {
  target: "owned",
  containerId: hex(64),
  imageId: "sha256:" + hex(64, "b"),
  securitySHA256: hex(64, "c"),
  binding: hex(64, "d"),
  stateSHA256: hex(64, "e"),
  running: false,
  status: "exited",
  observedAt: "2026-11-17T00:00:00Z",
};
const review = {
  id: hex(48),
  operation: "docker.start",
  target: "owned",
  version: 0,
  configVersion: 1,
  identityVersion: 2,
  expires: "2026-11-17T01:00:00Z",
  before: snapshot,
  desiredRunning: true,
  stopSeconds: 3,
  digest: hex(64),
};
const job = {
  operation: "docker.start",
  service: "owned",
  planId: review.id,
  id: hex(48, "b"),
  actor: hex(64),
  digest: review.digest,
  status: "succeeded",
  version: 1,
  at: "2026-11-17T00:01:00Z",
};
const receipt = {
  job,
  target: "owned",
  moduleVersion: 1,
  before: snapshot,
  after: { ...snapshot, running: true, status: "running" },
};
test("Docker closed DTO validates actual operation and observed state", () => {
  assert.equal(decodeDockerSnapshot(snapshot).target, "owned");
  assert.equal(decodeDockerReview(review).version, 0);
  assert.equal(decodeDockerReceipt(receipt).job.status, "succeeded");
  for (const bad of [
    { ...snapshot, running: true },
    { ...snapshot, endpoint: "secret" },
    { ...snapshot, observedAt: "2026-02-31T00:00:00Z" },
  ])
    assert.throws(() => decodeDockerSnapshot(bad));
  for (const bad of [
    { ...review, desiredRunning: false },
    { ...review, stopSeconds: 0 },
    { ...review, version: null },
    { ...review, before: { ...snapshot, running: true, status: "running" } },
  ])
    assert.throws(() => decodeDockerReview(bad));
  assert.throws(() => decodeDockerJob({ ...job, status: "unknown" }));
  assert.throws(() => decodeDockerJob({ ...job, code: "" }));
});
test("Docker default-off and locked status cannot imply a configured manager", () => {
  assert.equal(
    decodeDockerStatus({
      available: false,
      version: 0,
      runtime: "restart_locked",
      blocked: false,
      receipts: [],
    }).available,
    false,
  );
  assert.throws(() =>
    decodeDockerStatus({
      available: true,
      version: 0,
      runtime: "restart_locked",
      blocked: false,
      receipts: [],
    }),
  );
  assert.throws(() =>
    decodeDockerStatus({
      available: false,
      version: 0,
      runtime: "restart_locked",
      blocked: false,
      receipts: [],
      descriptor: null,
    }),
  );
});
test("Docker recovery preserves original metadata and settles only original receipt", () => {
  const e = dockerEvidence(decodeDockerReview(review), {
    ownerStamp: hex(64, "f"),
    sessionStamp: hex(64, "1"),
    identityVersion: 2,
    configVersion: 1,
  });
  const merged = mergeDockerRecovery([e], []);
  assert.equal(merged.length, 1);
  assert.equal(JSON.stringify(merged).includes("containerId"), false);
  assert.equal(JSON.stringify(merged).includes("sessionStamp"), false);
  assert.equal(dockerReceiptMatches(e, decodeDockerReceipt(receipt)), true);
  assert.equal(
    dockerReceiptMatches(
      e,
      decodeDockerReceipt({
        ...receipt,
        job: { ...job, digest: hex(64, "3") },
      }),
    ),
    false,
  );
  assert.throws(() =>
    mergeDockerRecovery([e], [{ ...e, key: "never persist" }]),
  );
});

test("actual Go owned mTLS public wire is accepted without weakening closed DTOs", async () => {
  const { readFile } = await import("node:fs/promises");
  const g = JSON.parse(
    await readFile(new URL("./docker-go-golden.json", import.meta.url), "utf8"),
  );
  for (const k of ["defaultOff", "configured", "blocked", "restartLocked"])
    decodeDockerStatus(g[k]);
  for (const k of ["start", "stop", "unknown", "failed"]) {
    decodeDockerReview(g[k + "Review"]);
    decodeDockerReceipt(g[k + "Receipt"]);
  }
  for (const k of ["start", "stop", "unknown"])
    decodeDockerJob(g[k + "Execute"]);
  decodeDockerSnapshot(g.snapshot);
});
test("Docker public actor and endpoint actor namespaces remain distinct", async () => {
  const { decodeDockerPublicJob } = await import("../src/docker-model.ts");
  assert.throws(() => decodeDockerPublicJob(job));
  assert.throws(() =>
    decodeDockerJob({ ...job, actor: "actor-" + "a".repeat(24) }),
  );
  assert.equal(
    decodeDockerPublicJob({ ...job, actor: "actor-" + "a".repeat(24) }).actor
      .length,
    30,
  );
});

test("independent Docker review native Go zero observation is not proof", () => {
  for (const zero of ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000000000Z"])
    assert.throws(
      () => decodeDockerSnapshot({ ...snapshot, observedAt: zero }),
      "Go dockerSnapshotValid rejects ObservedAt.IsZero",
    );
  assert.ok(
    decodeDockerSnapshot({
      ...snapshot,
      observedAt: "0001-01-01T00:00:00.000000001Z",
    }),
  );
});
test("independent Docker review native Go zero job time is not receipt proof", () => {
  for (const zero of ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000000000Z"])
    assert.throws(
      () => decodeDockerJob({ ...job, at: zero }),
      "Go validDockerJob rejects At.IsZero",
    );
  assert.ok(decodeDockerJob({ ...job, at: "0001-01-01T00:00:00.000000001Z" }));
});
