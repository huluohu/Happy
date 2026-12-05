import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { createHash } from "node:crypto";
import {
  decodeCloudflareReview,
  decodeCloudflareCapability,
  decodeCloudflareCurrent,
  decodeCloudflareIntent,
  decodeCloudflareJob,
  decodeCloudflareAuditEntry,
} from "../src/cloudflare-operation-model.ts";
const bytes = readFileSync(
  new URL("./fixtures/cloudflare-public-execution-core.json", import.meta.url),
);
const captured = JSON.parse(bytes.toString());
const job = captured.state.jobs.find(
  (j: { operation?: string }) => j.operation === "ddns.cloudflare_update",
);
test("actual core public projection and separate receipt/audit remain distinct closed contracts", () => {
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "cd6fdfd8eb4e1fdbf63ecb6a0719791c8e12639165d219b008538e794b3b4842",
  );
  assert.deepEqual(decodeCloudflareJob(job, "public"), job);
  assert.deepEqual(
    decodeCloudflareJob(captured.receipt, "receipt"),
    captured.receipt,
  );
  assert.equal(job.version, captured.review.version);
  for (const e of captured.audit.entries)
    assert.deepEqual(decodeCloudflareAuditEntry(e), e);
  assert.throws(() => decodeCloudflareJob(captured.receipt, "public"));
  assert.throws(() =>
    decodeCloudflareAuditEntry({
      ...captured.audit.entries[0],
      cloudflareDNS: job.cloudflareDNS,
    }),
  );
});
test("intent is nine closed strings, allows provider old zero/multicast but not desired config zero", () => {
  const m = job.cloudflareDNS;
  assert.deepEqual(decodeCloudflareIntent(m), m);
  for (const before of ["0.0.0.0", "224.0.0.1"])
    assert.doesNotThrow(() => decodeCloudflareIntent({ ...m, before }));
  for (const patch of [
    { configVersion: 1 },
    { configDigest: null },
    { token: "x" },
    { after: "0.0.0.0" },
    { before: "192.000.2.1" },
  ])
    assert.throws(() => decodeCloudflareIntent({ ...m, ...patch }));
});
test("operation lifecycle and metadata cannot masquerade as ordinary config success", () => {
  for (const patch of [
    { status: "succeeded", code: undefined },
    { status: "failed" },
    { version: 0 },
    { version: Number.MAX_SAFE_INTEGER + 1 },
    { cloudflareDNS: null },
    { operation: "ddns.cloudflare_update_unknown" },
    { restoreVersion: 0 },
  ])
    assert.throws(() => decodeCloudflareJob({ ...job, ...patch }, "public"));
  const { code, ...base } = job;
  assert.equal(typeof code, "string");
  assert.equal(
    decodeCloudflareJob({ ...base, status: "running" }, "public").status,
    "running",
  );
  for (const code of [
    "ddns_provider_unknown",
    "persistence_uncertain",
    "interrupted",
  ])
    assert.equal(
      decodeCloudflareJob({ ...base, status: "unknown", code }, "public")
        .status,
      "unknown",
    );
  assert.throws(() =>
    decodeCloudflareJob({ ...base, status: "running", code: "" }, "public"),
  );
});

test("actual review is closed, nanosecond-exact, and never promises external CAS", () => {
  assert.deepEqual(decodeCloudflareReview(captured.review), captured.review);
  for (const patch of [
    { externalCAS: true },
    { noOp: true },
    { origin: "https://evil.example" },
    { configDigest: "a".repeat(64) },
    { expires: captured.review.observedAt },
    { identityVersion: 0 },
  ])
    assert.throws(() =>
      decodeCloudflareReview({ ...captured.review, ...patch }),
    );
});
test("capability contains references only and unavailable is not an installed provider", () => {
  const capability = {
    available: true,
    provider: "cloudflare-v1",
    credentials: [{ ref: "home", zoneId: "a".repeat(32) }],
    maxConcurrent: 2,
  };
  assert.deepEqual(decodeCloudflareCapability(capability), capability);
  for (const patch of [
    { available: false },
    { credentials: null },
    { maxConcurrent: 0 },
    { token: "secret" },
    { credentials: [...capability.credentials, ...capability.credentials] },
  ])
    assert.throws(() =>
      decodeCloudflareCapability({ ...capability, ...patch }),
    );
  assert.doesNotThrow(() =>
    decodeCloudflareCapability({
      ...capability,
      available: false,
      credentials: [],
    }),
  );
});
test("read-current binds exact unknown job but cannot establish historical success", () => {
  const unknown = decodeCloudflareJob(
    { ...captured.receipt, status: "unknown", code: "ddns_provider_unknown" },
    "receipt",
  );
  const observation = {
    jobId: unknown.id,
    operationStatus: "unknown",
    observedAt: unknown.at,
    content: unknown.cloudflareDNS.after,
    matchesTarget: true,
    historicalOutcome: "unknown",
  };
  assert.deepEqual(decodeCloudflareCurrent(observation, unknown), observation);
  for (const patch of [
    { historicalOutcome: "succeeded" },
    { jobId: "b".repeat(48) },
    { matchesTarget: false },
    { content: "0.0.0.0", matchesTarget: true },
  ])
    assert.throws(() =>
      decodeCloudflareCurrent({ ...observation, ...patch }, unknown),
    );
  assert.throws(() =>
    decodeCloudflareCurrent(
      observation,
      decodeCloudflareJob(captured.receipt, "receipt"),
    ),
  );
});
