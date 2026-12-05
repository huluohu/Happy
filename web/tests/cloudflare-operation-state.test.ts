import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import {
  assertMCPStateBoundary,
  assertMCPAuditEntries,
} from "../src/mcp-model.ts";
import { installedReceiptJob } from "../src/typed-job-boundary.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const j = f.state.jobs.find(
  (x: { operation?: string }) => x.operation === "ddns.cloudflare_update",
);
const state = {
  ...f.state,
  canManageMCPGrants: false,
  services: [],
  snapshots: [],
  jobs: [j],
};
test("schema35 service-authorized nonowner history survives without current typed service", () => {
  assert.doesNotThrow(() => assertMCPStateBoundary(state));
  assert.deepEqual(installedReceiptJob(j), j);
  assert.doesNotThrow(() => assertMCPAuditEntries(f.audit.entries, false));
});
test("typed metadata accepts only schemas 35 and 36 and rejects private, ordinary, future and audit values", () => {
  for (const schema of [35, 36]) {
    const accepted = { ...state, schema };
    assert.doesNotThrow(() => assertMCPStateBoundary(accepted));
    for (const next of [
      {
        ...accepted,
        jobs: [{ ...j, cloudflareDNS: { ...j.cloudflareDNS, token: "x" } }],
      },
      { ...accepted, jobs: [{ ...j, operation: "service.enable" }] },
      { ...accepted, jobs: [{ ...j, version: state.version + 1 }] },
    ])
      assert.throws(() => assertMCPStateBoundary(next));
  }
  for (const schema of [34, 37])
    assert.throws(() => assertMCPStateBoundary({ ...state, schema }));
  assert.throws(() =>
    assertMCPAuditEntries(
      [{ ...f.audit.entries[0], cloudflareDNS: j.cloudflareDNS }],
      false,
    ),
  );
});
