import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { decodeCloudflareDNSSpec } from "../src/cloudflare-dns-model.ts";
import { assertMCPStateBoundary } from "../src/mcp-model.ts";
const real = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
);
const spec = real.services[0];
test("independent Task1 IDNA known Go vectors and ordinary reserved hyphen positions", () => {
  for (const recordName of [
    "xn--bcher-kva.example",
    "normal.example",
    "numeric.123",
  ])
    assert.doesNotThrow(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, recordName },
      }),
    );
});
for (const recordName of ["xn--0.example", "ab--cd.example"])
  test("independent Go-rejected DNS name " + recordName, () =>
    assert.throws(
      () =>
        decodeCloudflareDNSSpec({
          ...spec,
          cloudflareDNS: { ...spec.cloudflareDNS, recordName },
        }),
      recordName,
    ),
  );
test("independent schema35 audit remains closed and owner-bound; unknown37 never enters", () => {
  const entry = {
    id: "event-" + "a".repeat(24),
    jobId: "job-" + "b".repeat(24),
    actor: "actor-" + "c".repeat(24),
    service: "",
    action: "mcp.grant.create",
    status: "succeeded",
    at: "2026-11-18T10:00:00.123456789Z",
    mcpGrant: {
      grantId: "d".repeat(48),
      names: [spec.name],
      expires: "2026-11-18T10:10:00Z",
      configVersion: real.version,
    },
  };
  const state = { ...real, canManageMCPGrants: true, audit: [entry] };
  assert.doesNotThrow(() => assertMCPStateBoundary(state));
  for (const bad of [
    { ...state, canManageMCPGrants: false },
    { ...state, schema: 37 },
    { ...state, audit: [{ ...entry, token: "synthetic-not-secret" }] },
    { ...state, audit: [{ ...entry, action: "mcp.grant.unknown" }] },
  ])
    assert.throws(() => assertMCPStateBoundary(bad));
  assert.deepEqual(state.audit[0], entry);
});
