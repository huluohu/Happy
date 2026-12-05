import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeScheduleList,
  ScheduleRemovalApproval,
  canRemoveSchedule,
} from "../src/schedule-model.ts";
const spec = () => ({
  name: "task",
  type: "service_status" as const,
  service: "svc",
  enabled: false,
  timing: { mode: "interval" as const, zone: "UTC", everySeconds: 60 },
  until: "2026-11-17T00:00:00Z",
});
const plan = () => ({
  id: "p",
  operation: "remove",
  version: 3,
  configVersion: 2,
  before: spec(),
  instanceId: null,
  revision: 2,
  expires: "2026-11-19T00:00:00Z",
});
test("independent strict removal DTO rejects numeric identifier coercion", () => {
  for (const field of ["name", "service"]) {
    const before = { ...spec(), [field]: 123 };
    assert.throws(
      () =>
        decodeScheduleList({
          version: 3,
          status: "ready",
          items: [{ spec: before, revision: 2, condition: "disabled" }],
          runs: [],
        }),
      field,
    );
    assert.throws(
      () => new ScheduleRemovalApproval().review({ ...plan(), before }, "key"),
      field,
    );
  }
});
test("independent modern identity never inherits prior modern unknown history", () => {
  const a = "a".repeat(48),
    b = "b".repeat(48);
  const item = {
    spec: spec(),
    instanceId: b,
    revision: 3,
    condition: "disabled" as const,
  };
  const run = {
    id: "r",
    name: "task",
    service: "svc",
    instanceId: a,
    dueAt: "2026-11-17T00:00:00Z",
    status: "unknown" as const,
  };
  assert.equal(canRemoveSchedule(item, [run]), true);
  assert.equal(canRemoveSchedule(item, [{ ...run, instanceId: b }]), false);
});
test("independent strict result lower-case unknown and null fields remain rejected", () => {
  const raw = {
    version: 3,
    status: "ready",
    items: [],
    runs: [
      {
        id: "r",
        name: "task",
        service: "svc",
        dueAt: "2026-11-17T00:00:00Z",
        status: "succeeded",
        result: {
          runtime: "stopped",
          configVersion: 2,
          observedAt: "2026-11-17T00:00:00Z",
        },
      },
    ],
  };
  assert.equal(decodeScheduleList(raw).runs[0]?.result?.runtime, "stopped");
  for (const result of [
    null,
    { ...raw.runs[0]!.result, Runtime: "stopped" },
    { ...raw.runs[0]!.result, configVersion: "2" },
  ])
    assert.throws(() =>
      decodeScheduleList({ ...raw, runs: [{ ...raw.runs[0], result }] }),
    );
});
