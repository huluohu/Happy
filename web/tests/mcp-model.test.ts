import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeMCPList,
  decodeMCPPlan,
  decodeMCPReceipt,
  decodeMCPOutcome,
  validMCPCredential,
  decodeMCPAudit,
  MCPApproval,
} from "../src/mcp-model.ts";
const id = "a".repeat(48),
  grant = "b".repeat(48),
  time = "2026-11-20T12:00:00Z";
const plan = {
  id,
  operation: "mcp.grant.create",
  configVersion: 4,
  names: ["alpha"],
  ttlSeconds: 300,
  audience: "http://127.0.0.1:16666/api/mcp/read",
  grantExpires: time,
  expires: time,
};
const receipt = {
  id: "c".repeat(48),
  planId: id,
  grantId: grant,
  operation: "mcp.grant.create",
  status: "succeeded",
  expires: time,
};
const credential = {
  version: 1,
  endpoint: plan.audience,
  token: "d".repeat(64),
};
test("closed MCP DTOs accept exact server contracts and do not coerce", () => {
  assert.deepEqual(decodeMCPPlan(plan), plan);
  assert.deepEqual(decodeMCPReceipt(receipt), receipt);
  assert.deepEqual(
    decodeMCPList({
      processId: "f".repeat(48),
      observedAt: time,
      available: true,
      configVersion: 4,
      items: [],
    }),
    {
      processId: "f".repeat(48),
      observedAt: time,
      available: true,
      configVersion: 4,
      items: [],
    },
  );
  assert.deepEqual(decodeMCPOutcome({ receipt, credential }), {
    receipt,
    credential,
  });
  for (const value of [
    { ...plan, configVersion: "4" },
    { ...plan, names: [4] },
    { ...plan, names: ["z", "a"] },
    { ...plan, names: ["a", "a"] },
    { ...plan, ttlSeconds: 601 },
    { ...plan, audience: plan.audience + "?token=x" },
    { ...plan, extra: true },
    { ...plan, expires: null },
  ])
    assert.throws(() => decodeMCPPlan(value));
});
test("credentials only exist in first success outcome, never receipt/list or audit", () => {
  assert.throws(() =>
    decodeMCPReceipt({ ...receipt, token: credential.token }),
  );
  assert.throws(() =>
    decodeMCPList({
      processId: "f".repeat(48),
      observedAt: time,
      available: true,
      configVersion: 4,
      items: [],
      credential,
    }),
  );
  assert.throws(() =>
    decodeMCPOutcome({
      receipt: { ...receipt, status: "unknown" },
      credential,
    }),
  );
  assert.deepEqual(decodeMCPOutcome({ receipt, credential: null }), {
    receipt,
    credential: null,
  });
  for (const endpoint of [
    "https://127.0.0.1:16666/api/mcp/read",
    "http://localhost:16666/api/mcp/read",
    "http://127.0.0.1:80/api/mcp/read",
    "http://127.0.0.1:16666/api/mcp/read#x",
    "http://127.0.0.1:016666/api/mcp/read",
  ])
    assert.equal(validMCPCredential({ ...credential, endpoint }), false);
  assert.equal(
    validMCPCredential({
      ...credential,
      token: credential.token.toUpperCase(),
    }),
    false,
  );
  const metadata = {
    grantId: grant,
    names: ["alpha"],
    expires: time,
    configVersion: 4,
  };
  assert.deepEqual(decodeMCPAudit(metadata), metadata);
  assert.throws(() => decodeMCPAudit({ ...metadata, token: credential.token }));
});
test("MCP detached recovery is secret-free and restore never permits replay", () => {
  const a = new MCPApproval();
  a.preview(plan);
  a.dispatch("k".repeat(32), "f".repeat(48));
  const saved = a.recovery();
  assert.equal(JSON.stringify(saved).includes(credential.token), false);
  const b = new MCPApproval();
  b.restore(saved);
  assert.equal(b.unknown, true);
  assert.equal(b.canExecute, false);
  assert.throws(() => b.preview(plan));
  assert.equal(b.settle({ ...receipt, planId: "e".repeat(48) }), false);
  assert.equal(b.settle(receipt), true);
  assert.equal(b.unknown, false);
});
test("risk acknowledgement requires fresh server proof and exact nanosecond expiry", async () => {
  const { mcpRiskEnded, mcpNanoseconds } = await import("../src/mcp-model.ts");
  const r = {
    operation: "mcp.grant.create" as const,
    plan: { ...plan, grantExpires: "2026-11-20T12:00:00.123456789Z" },
    key: "k".repeat(32),
    processId: "f".repeat(48),
  };
  const l = {
    processId: r.processId,
    available: true,
    configVersion: 4,
    items: [],
    observedAt: "2026-11-20T12:00:00.123456788Z",
  };
  assert.equal(mcpRiskEnded(r, l), false);
  assert.equal(
    mcpRiskEnded(r, { ...l, observedAt: r.plan.grantExpires }),
    true,
  );
  assert.equal(mcpRiskEnded(r, { ...l, processId: "e".repeat(48) }), true);
  assert.throws(() => mcpNanoseconds("2026-11-20T20:00:00.123456789+08:00"));
  assert.throws(() => mcpNanoseconds("2026-02-30T12:00:00Z"));
  assert.equal(
    mcpRiskEnded(r, {
      ...l,
      items: [
        {
          id: grant,
          planId: r.plan.id,
          names: ["alpha"],
          expires: r.plan.grantExpires,
          configVersion: 4,
          status: "revoked",
        },
      ],
    }),
    true,
  );
  assert.equal(
    mcpRiskEnded(r, {
      ...l,
      items: [
        {
          id: grant,
          planId: "e".repeat(48),
          names: ["alpha"],
          expires: r.plan.grantExpires,
          configVersion: 4,
          status: "revoked",
        },
      ],
    }),
    false,
  );
});

test("MCP public job projection is closed, typed and never accepted as a generic family", async () => {
  const { decodeMCPJob } = await import("../src/mcp-model.ts");
  const j = {
    id,
    planId: plan.id,
    operation: "mcp.grant.create",
    actor: "actor-" + "e".repeat(24),
    digest: "d".repeat(64),
    status: "succeeded",
    at: time,
    version: 4,
    mcpGrant: {
      grantId: grant,
      names: ["alpha"],
      expires: time,
      configVersion: 4,
    },
  };
  assert.deepEqual(decodeMCPJob(j), j);
  for (const patch of [
    { operation: "mcp.future" },
    { token: "x" },
    { code: "interrupted" },
    { actor: "raw-owner" },
    { mcpGrant: null },
    { planId: "" },
    { status: "failed" },
  ])
    assert.throws(() => decodeMCPJob({ ...j, ...patch }));
  assert.doesNotThrow(() =>
    decodeMCPJob({
      ...j,
      operation: "mcp.grant.revoke",
      planId: "",
      status: "unknown",
      code: "persistence_uncertain",
    }),
  );
});

test("recovery requires explicit null, never falsy coercion or an unknown reduction shape", async () => {
  const { decodeMCPRecoveryState } = await import("../src/mcp-model.ts");
  for (const pending of [false, 0, "", undefined])
    assert.throws(() =>
      decodeMCPRecoveryState({ pending, reduction: null, history: [] }),
    );
  assert.deepEqual(
    decodeMCPRecoveryState({ pending: null, reduction: null, history: [] }),
    { pending: null, reduction: null, history: [] },
  );
});
