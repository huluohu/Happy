import test from "node:test";
import assert from "node:assert/strict";
import {
  assertMCPStateBoundary,
  assertMCPAuditEntries,
} from "../src/mcp-model.ts";
const meta = {
  grantId: "a".repeat(48),
  names: ["alpha"],
  expires: "2026-11-20T12:00:00Z",
  configVersion: 2,
};
const row = {
  operation: "mcp.grant.create",
  mcpGrant: meta,
  id: "a".repeat(48),
  planId: "b".repeat(48),
  actor: "actor-" + "c".repeat(24),
  digest: "d".repeat(64),
  version: 2,
  at: meta.expires,
  status: "succeeded",
};
test("schema34 owner-only metadata is required and closed; future schema rejected", () => {
  assert.doesNotThrow(() =>
    assertMCPStateBoundary({
      schema: 34,
      canManageMCPGrants: true,
      jobs: [row],
      audit: [],
    }),
  );
  assert.doesNotThrow(() =>
    assertMCPStateBoundary({ schema: 33, jobs: [], audit: [] }),
  );
  for (const value of [
    { schema: 36 },
    { schema: 34 },
    { schema: 34, canManageMCPGrants: null },
    { schema: 34, canManageMCPGrants: false, jobs: [row] },
    { schema: 33, canManageMCPGrants: true, jobs: [row] },
    {
      schema: 34,
      canManageMCPGrants: true,
      jobs: [{ operation: row.operation }],
    },
    {
      schema: 34,
      canManageMCPGrants: true,
      jobs: [{ ...row, operation: "service.start" }],
    },
    {
      schema: 34,
      canManageMCPGrants: true,
      jobs: [{ ...row, mcpGrant: { ...meta, token: "secret" } }],
    },
  ])
    assert.throws(() => assertMCPStateBoundary(value));
  assert.throws(() =>
    assertMCPAuditEntries(
      [
        {
          action: row.operation,
          mcpGrant: meta,
          id: "event-" + "a".repeat(24),
          jobId: "job-" + "b".repeat(24),
          actor: "actor-" + "c".repeat(24),
          service: "",
          status: "succeeded",
          at: meta.expires,
        },
      ],
      false,
    ),
  );
  assert.doesNotThrow(() =>
    assertMCPAuditEntries(
      [
        {
          action: row.operation,
          mcpGrant: meta,
          id: "event-" + "a".repeat(24),
          jobId: "job-" + "b".repeat(24),
          actor: "actor-" + "c".repeat(24),
          service: "",
          status: "succeeded",
          at: meta.expires,
        },
      ],
      true,
    ),
  );
});

test("actual core PublicState/QueryAudit captured synthetic projections satisfy strict UI contract, never extra credential fields", async () => {
  const { readFileSync } = await import("node:fs");
  const { decodeMCPJob, decodeMCPAuditEntry } = await import(
    "../src/mcp-model.ts"
  );
  const job = JSON.parse(
    readFileSync(
      new URL("./fixtures/mcp-public-job.synthetic.json", import.meta.url),
      "utf8",
    ),
  );
  const entry = JSON.parse(
    readFileSync(
      new URL(
        "./fixtures/mcp-public-audit-entry.synthetic.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  assert.deepEqual(decodeMCPJob(job), job);
  assert.deepEqual(decodeMCPAuditEntry(entry), entry);
  for (const key of ["token", "credential", "endpoint"]) {
    assert.throws(() => decodeMCPJob({ ...job, [key]: "secret" }));
    assert.throws(() =>
      assertMCPAuditEntries([{ ...entry, [key]: "secret" }], true),
    );
  }
});

test("MCP validation does not replace unrelated legacy no-schema state owners, while new authority needs a schema", () => {
  assert.doesNotThrow(() =>
    assertMCPStateBoundary({ version: 3, jobs: [], audit: [] }),
  );
  for (const value of [
    { canManageMCPGrants: true },
    { schema: 36 },
    { schema: 34 },
    { schema: null },
  ])
    assert.throws(() =>
      assertMCPStateBoundary({ ...value, version: 3, jobs: [], audit: [] }),
    );
});
