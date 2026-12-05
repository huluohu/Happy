import test from "node:test";
import assert from "node:assert/strict";
import * as model from "../src/schedule-model.ts";
const now = Date.parse("2026-11-18T00:00:00Z");
const spec = () => ({
  name: "owned",
  type: "service_status" as const,
  service: "gone",
  enabled: false,
  timing: { mode: "interval" as const, zone: "UTC", everySeconds: 60 },
  until: "2026-11-17T00:00:00Z",
});
const plan = () => ({
  id: "remove-p",
  operation: "remove" as const,
  version: 3,
  configVersion: 2,
  before: spec(),
  instanceId: null,
  revision: 2,
  expires: new Date(now + 60000).toISOString(),
});
test("removal binds exact disabled incarnation and never upgrades old save approvals", () => {
  const a = new model.ScheduleRemovalApproval();
  const p = plan();
  a.review(p, "k", {
    version: 3,
    configVersion: 2,
    before: spec(),
    instanceId: null,
    revision: 2,
  });
  const copy = a.recovery()!;
  copy.plan.before.service = "changed";
  assert.equal(a.plan?.before.service, "gone");
  const recovered = new model.ScheduleRemovalApproval();
  recovered.restore(a.recovery()!);
  assert.throws(() => recovered.execution(now), /outcome_unknown/);
  for (const bad of [
    { ...p, instanceId: undefined },
    { ...p, instanceId: "A".repeat(48) },
    { ...p, operation: "save" },
    { ...p, after: spec() },
    { ...p, before: { ...spec(), enabled: true } },
    { ...p, revision: Number.MAX_SAFE_INTEGER + 1 },
  ])
    assert.throws(() => new model.ScheduleRemovalApproval().review(bad, "k"));
  assert.throws(
    () =>
      a.review({ ...p, instanceId: "a".repeat(48) }, "k", {
        version: 3,
        configVersion: 2,
        before: spec(),
        instanceId: null,
        revision: 2,
      }),
    /approval_binding/,
  );
});
test("removal original receipt cannot resolve another name, incarnation or save operation", () => {
  const a = new model.ScheduleRemovalApproval();
  a.review(plan(), "k");
  const receipt = {
    id: "r",
    planId: "remove-p",
    operation: "remove",
    name: "owned",
    instanceId: null,
    revision: 2,
    status: "succeeded",
    version: 4,
  };
  for (const bad of [
    { ...receipt, operation: "save" },
    { ...receipt, name: "replacement" },
    { ...receipt, instanceId: "a".repeat(48) },
    { ...receipt, revision: 3 },
    { ...receipt, version: 5 },
    { ...receipt, status: "unknown" },
    { ...receipt, extra: true },
  ])
    assert.equal(a.resolve(bad), false);
  assert.equal(a.resolve(receipt), true);
  assert.equal(a.plan, null);
});
test("strict list keeps omitted legacy identity distinct from new identity and preserves optional historical data", () => {
  const run = {
    id: "run",
    name: "owned",
    service: "gone",
    dueAt: "2026-11-17T00:00:00Z",
    startedAt: "2026-11-17T00:00:00.001Z",
    finishedAt: "2026-11-17T00:00:00.002Z",
    status: "succeeded",
    result: {
      runtime: "stopped",
      configVersion: 2,
      observedAt: "2026-11-17T00:00:00.001Z",
    },
  };
  const raw = {
    version: 3,
    status: "ready",
    items: [{ spec: spec(), revision: 2, condition: "disabled" }],
    runs: [run],
  };
  const list = model.decodeScheduleList(raw);
  assert.equal(list.items[0]?.instanceId, undefined);
  assert.equal(list.runs[0]?.result?.runtime, "stopped");
  for (const instanceId of [null, "", "A".repeat(48), "a".repeat(47), 4])
    assert.throws(() =>
      model.decodeScheduleList({
        ...raw,
        items: [{ ...raw.items[0], instanceId }],
      }),
    );
  const modern = model.decodeScheduleList({
    ...raw,
    items: [{ ...raw.items[0], instanceId: "a".repeat(48) }],
  });
  assert.equal(
    model.scheduleHistoryIdentity(
      modern.items[0]!.spec.name,
      modern.items[0]!.instanceId,
    ) ===
      model.scheduleHistoryIdentity(
        list.runs[0]!.name,
        list.runs[0]!.instanceId,
      ),
    false,
  );
});

test("result wire is exactly the fb76 lowercase JSON tags, not inferred uppercase aliases", () => {
  const raw = {
    version: 1,
    status: "ready",
    items: [],
    runs: [
      {
        id: "r",
        name: "n",
        service: "s",
        dueAt: "2026-11-17T00:00:00Z",
        status: "succeeded",
        result: {
          Runtime: "stopped",
          ConfigVersion: 2,
          ObservedAt: "2026-11-17T00:00:00Z",
        },
      },
    ],
  };
  assert.throws(() => model.decodeScheduleList(raw));
});
