import test from "node:test";
import assert from "node:assert/strict";
import {
  scheduleDraft,
  scheduleSpec,
  scheduleField,
  loadSchedule,
  sameSchedule,
  ScheduleApproval,
  type ScheduleSpec,
} from "../src/schedule-model.ts";
const now = Date.parse("2026-11-18T00:00:00Z");
const draft = () => ({
  ...scheduleDraft(now),
  name: "cron-status",
  service: "web",
  mode: "cron" as const,
  expression: " */5  9-17 * * 1-5 ",
  zone: "Asia/Shanghai",
});
test("cron serializes only canonical expression and explicit zone; edit retains exact timing and expiry", () => {
  const d = draft();
  assert.equal(scheduleField(d, now), null);
  const s = scheduleSpec(d, now);
  assert.deepEqual(s.timing, {
    mode: "cron",
    zone: "Asia/Shanghai",
    expression: "*/5 9-17 * * 1-5",
  });
  assert.ok(sameSchedule(s, scheduleSpec(loadSchedule(s), now)));
  assert.equal(
    sameSchedule(s, {
      ...s,
      timing: { ...s.timing, expression: "*/6 9-17 * * 1-5" },
    }),
    false,
  );
});
test("cron rejects unsupported syntax, bounds, impossible calendar and Local without an API request", () => {
  for (const expression of [
    "@daily",
    "0 0 * * MON",
    "0 0 0 * * *",
    "00 * * * *",
    "*/0 * * * *",
    "1/2 * * * *",
    "60 * * * *",
    "* 24 * * *",
    "* * 0 * *",
    "* * * 13 *",
    "* * * * 8",
    "* * * * 1,*",
    "* * * * *,1",
    "0\t0 * * *",
    "0 0 31 2 *",
    "0 0 * * *\n",
    "0 0 * * *" + " ".repeat(120),
    Array(33).fill("1").join(",") + " * * * *",
  ]) {
    assert.equal(
      scheduleField({ ...draft(), expression }, now),
      "expression",
      expression,
    );
  }
  for (const expression of [
    "0 0 31 2 1",
    "0 0 29 2 *",
    "0-59/2 0,23 */2 1-12 0,7",
  ]) {
    assert.equal(
      scheduleField({ ...draft(), expression }, now),
      null,
      expression,
    );
  }
  assert.equal(scheduleField({ ...draft(), zone: "Local" }, now), "zone");
});
test("cron approval copies expression and binds it, rejects irrelevant or missing fields", () => {
  const s = scheduleSpec(draft(), now);
  const p = {
    id: "p",
    version: 1,
    configVersion: 2,
    before: null,
    after: s,
    expires: new Date(now + 60000).toISOString(),
    nextAt: "2026-11-18T01:00:00Z",
  };
  const a = new ScheduleApproval();
  a.review(p, "k", { version: 1, configVersion: 2, spec: s, before: null });
  p.after.timing.expression = "* * * * *";
  assert.equal(a.plan?.after.timing.expression, "*/5 9-17 * * 1-5");
  for (const timing of [
    { mode: "cron", zone: "UTC" },
    { mode: "cron", zone: "UTC", expression: "* * * * *", at: "" },
    { mode: "cron", zone: "UTC", expression: "* * * * *", everySeconds: 0 },
    { mode: "daily", zone: "UTC", at: "09:00", expression: "* * * * *" },
  ]) {
    assert.throws(
      () =>
        new ScheduleApproval().review(
          { ...p, after: { ...s, timing } as ScheduleSpec },
          "k",
        ),
      /invalid_schedule/,
    );
  }
  assert.throws(
    () =>
      new ScheduleApproval().review(p, "k", {
        version: 1,
        configVersion: 2,
        spec: { ...s, timing: { ...s.timing, expression: "*/5 9-17 * * 1-5" } },
        before: null,
      }),
    /approval_binding/,
  );
});

test("advisory preview accepts only bounded increasing pre-expiry times and is never recovered", () => {
  const after = {
    ...scheduleSpec(draft(), now),
    enabled: true,
    until: "2026-11-18T00:06:00.000000315Z",
  };
  const first = "2026-11-18T00:05:00Z";
  const second = "2026-11-18T00:06:00.000000314Z";
  const plan = {
    id: "review",
    before: null,
    after,
    version: 1,
    configVersion: 1,
    expires: "2026-11-18T00:02:00Z",
    nextAt: first,
  };
  const approval = new ScheduleApproval();
  approval.review({ ...plan, estimatedRuns: [first, second] }, "key");
  assert.deepEqual(approval.estimatedRuns, [first, second]);
  assert.deepEqual(approval.execution(now), { planId: "review", key: "key" });
  assert.deepEqual(approval.recovery(), { plan, key: "key" });
  for (const bad of [
    [],
    [second, first],
    [first, first],
    [first, after.until],
    [first, "not a time"],
    [first, second, second, second],
  ]) {
    assert.throws(
      () => approval.review({ ...plan, estimatedRuns: bad }, "key"),
      /invalid_schedule/,
    );
  }
  assert.throws(
    () =>
      approval.review(
        {
          ...plan,
          after: { ...after, enabled: false },
          estimatedRuns: [first],
        },
        "key",
      ),
    /invalid_schedule/,
  );
  approval.clear();
  assert.deepEqual(approval.estimatedRuns, []);
  approval.restore({ plan, key: "key" });
  assert.deepEqual(approval.estimatedRuns, []);
  assert.throws(() => approval.execution(now), /outcome_unknown/);
});
