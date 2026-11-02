import test from "node:test";
import assert from "node:assert/strict";
import { AccessApproval, accessQuery } from "../src/access-log-model.ts";
const policy = { enabled: true, retentionHours: 24, maxEntries: 1024 };
const plan = {
  id: "plan",
  version: 1,
  configVersion: 2,
  before: { ...policy, enabled: false },
  after: policy,
  expires: "2026-11-01T01:00:00Z",
};
test("unknown access writes preserve the original key and fence new approval until original receipt succeeds", () => {
  const approval = new AccessApproval();
  approval.review(plan, "key");
  assert.deepEqual(approval.execution(Date.parse("2026-11-01T00:00:00Z")), {
    planId: "plan",
    key: "key",
  });
  approval.unknown = true;
  assert.throws(() => approval.execution(0), /outcome_unknown/);
  assert.throws(() => approval.review(plan, "replacement"), /outcome_unknown/);
  assert.equal(
    approval.resolve({
      id: "receipt",
      planId: "other",
      status: "succeeded",
      version: 2,
    }),
    false,
  );
  assert.equal(
    approval.resolve({
      id: "receipt",
      planId: "plan",
      status: "unknown",
      version: 2,
    }),
    false,
  );
  assert.equal(approval.key, "key");
  assert.equal(
    approval.resolve({
      id: "receipt",
      planId: "plan",
      status: "succeeded",
      version: 2,
    }),
    true,
  );
  assert.equal(approval.plan, null);
});
test("expired review cannot execute and does not silently widen retention values", () => {
  const approval = new AccessApproval();
  approval.review(plan, "key");
  assert.throws(
    () => approval.execution(Date.parse(plan.expires)),
    /plan_expired/,
  );
  assert.throws(
    () =>
      approval.review({ ...plan, after: { ...policy, maxEntries: 0 } }, "key"),
    /access_log_invalid_policy/,
  );
});
test("access query converts local dates to UTC, checks range and omits blank filters", () => {
  assert.deepEqual(
    accessQuery({
      service: "",
      method: "GET",
      statusClass: "2",
      from: "2026-11-01T00:00",
      until: "2026-11-01T01:00",
      limit: 25,
    }),
    {
      method: "GET",
      statusClass: 2,
      from: new Date("2026-11-01T00:00").toISOString(),
      until: new Date("2026-11-01T01:00").toISOString(),
      limit: 25,
    },
  );
  assert.throws(
    () =>
      accessQuery({
        service: "",
        method: "",
        statusClass: "",
        from: "2026-11-02",
        until: "2026-11-01",
        limit: 25,
      }),
    /access_log_invalid_query/,
  );
});
test("review rejects a changed policy or configuration binding before approval", () => {
  const approval = new AccessApproval();
  const expected = {
    version: 1,
    configVersion: 2,
    policy,
    before: plan.before,
  };
  assert.throws(
    () => approval.review({ ...plan, configVersion: 3 }, "key", expected),
    /approval_binding/,
  );
  assert.throws(
    () =>
      approval.review(
        { ...plan, after: { ...policy, enabled: false } },
        "key",
        expected,
      ),
    /approval_binding/,
  );
  assert.equal(approval.plan, null);
});
test("receipt needs a nonempty ID and the exact policy successor version", () => {
  const approval = new AccessApproval();
  approval.review(plan, "key");
  approval.unknown = true;
  for (const receipt of [
    { id: "", planId: plan.id, status: "succeeded" as const, version: 2 },
    {
      id: "receipt",
      planId: plan.id,
      status: "succeeded" as const,
      version: 1,
    },
    {
      id: "receipt",
      planId: plan.id,
      status: "succeeded" as const,
      version: 3,
    },
  ])
    assert.equal(approval.resolve(receipt), false);
  assert.equal(approval.unknown, true);
  assert.equal(
    approval.resolve({
      id: "receipt",
      planId: plan.id,
      status: "succeeded",
      version: 2,
    }),
    true,
  );
});
test("RAM recovery detaches exact evidence and never restores execute authority", () => {
  const original = new AccessApproval();
  original.review(plan, "original-key");
  const evidence = original.recovery();
  assert.ok(evidence);
  const restored = new AccessApproval();
  restored.restore(evidence);
  evidence.plan.after.maxEntries = 16;
  assert.equal(restored.plan?.after.maxEntries, 1024);
  assert.equal(restored.key, "original-key");
  assert.equal(restored.unknown, true);
  assert.throws(
    () => restored.execution(Date.parse("2026-11-01T00:00:00Z")),
    /outcome_unknown/,
  );
  assert.throws(() => restored.review(plan, "new-key"), /outcome_unknown/);
  assert.equal(
    restored.resolve({
      id: "receipt",
      planId: "plan",
      status: "succeeded",
      version: 2,
    }),
    true,
  );
  assert.equal(restored.recovery(), null);
});
test("recovery remains isolated to its owner through capture/reset and late events", async () => {
  const { SessionWorkspace } = await import("../src/login-model.ts");
  let evidence: ReturnType<AccessApproval["recovery"]> = null;
  const workspace = new SessionWorkspace(
    () => ({ evidence }),
    (context) => {
      evidence = context.evidence;
    },
    () => ({ evidence: null }),
  );
  const state = (session: string, owner: string) => ({
    sessionStamp: session.repeat(64),
    ownerStamp: owner.repeat(64),
  });
  workspace.adopt(state("a", "b"));
  const approval = new AccessApproval();
  approval.review(plan, "original-key");
  evidence = approval.recovery();
  const late = workspace.bind(() => {
    evidence = null;
  });
  workspace.clear();
  assert.equal(evidence, null);
  late();
  workspace.adopt(state("c", "d"));
  assert.equal(evidence, null);
  workspace.clear();
  workspace.adopt(state("e", "b"));
  assert.ok(evidence);
  const recovered = new AccessApproval();
  recovered.restore(evidence);
  assert.equal(recovered.unknown, true);
  assert.equal(recovered.key, "original-key");
});
