import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeWAFJob,
  WAF_OPERATION,
  WAF_SCHEMA,
} from "../src/waf-job-model.ts";
const job = () => ({
  id: "1".repeat(48),
  planId: "2".repeat(48),
  actor: "actor-" + "a".repeat(24),
  digest: "d".repeat(64),
  operation: "http.waf",
  service: "protected-http",
  version: 7,
  at: "2026-11-17T10:20:30.123456789Z",
  status: "succeeded",
});
test("WAF accepts only actual closed public terminal receipt shape", () => {
  assert.equal(WAF_OPERATION, "http.waf");
  assert.equal(WAF_SCHEMA, 25);
  const value = job();
  const decoded = decodeWAFJob(value);
  assert.deepEqual(decoded, value);
  value.service = "changed";
  assert.equal(decoded?.service, "protected-http");
  for (const code of ["interrupted", "persistence_uncertain"]) {
    assert.ok(decodeWAFJob({ ...job(), status: "unknown", code }));
  }
  assert.ok(decodeWAFJob({ ...job(), actor: "a".repeat(64) }, false));
  assert.equal(decodeWAFJob(job(), false), null);
  assert.equal(decodeWAFJob({ ...job(), actor: "a".repeat(64) }), null);
});
test("WAF never opens future namespaces, protocols, job payloads or status codes", () => {
  for (const change of [
    { operation: "waf.configure" },
    { operation: "http.waf.future" },
    { operation: "http.configure" },
    { operation: "waf.configure", schema: 25 },
    { wol: {} },
    { stun: {} },
    { sessionSelection: {} },
    { restoreVersion: 0 },
    { key: "secret" },
    { unknown: {} },
    { Service: "other" },
    { service: "" },
    { id: "short" },
    { planId: "f".repeat(64) },
    { actor: "fixture-owner" },
    { version: 0 },
    { version: Number.MAX_SAFE_INTEGER + 1 },
    { status: "running" },
    { status: "failed", code: "listen_failed" },
    { status: "redacted" },
    { status: "unknown" },
    { status: "unknown", code: "redacted" },
    { status: "unknown", code: "" },
    { code: "" },
    { code: "interrupted" },
    { at: "2026-02-31T10:20:30Z" },
    { at: "2026-11-17T25:20:30Z" },
    { at: "2026-11-17T10:20:30+00:00" },
  ]) {
    assert.equal(
      decodeWAFJob({ ...job(), ...change }),
      null,
      JSON.stringify(change),
    );
  }
  for (const field of Object.keys(job())) {
    const value: Record<string, unknown> = job();
    delete value[field];
    assert.equal(decodeWAFJob(value), null, field);
  }
  assert.equal(decodeWAFJob(null), null);
  assert.equal(decodeWAFJob([]), null);
});
