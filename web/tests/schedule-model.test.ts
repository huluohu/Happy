import test from "node:test";
import assert from "node:assert/strict";
import {
  ScheduleApproval,
  sameSchedule,
  scheduleDraft,
  scheduleSpec,
  scheduleField,
  expiryLocal,
  loadSchedule,
  editScheduleExpiry,
  type ScheduleDraft,
  type SchedulePlan,
  type ScheduleSpec,
} from "../src/schedule-model.ts";
const now = Date.parse("2026-11-02T00:00:00Z");
const draft = () => ({ ...scheduleDraft(now), name: "status", service: "web" });
const spec = () => scheduleSpec(draft(), now);
const plan = (): SchedulePlan => ({
  id: "p",
  version: 3,
  configVersion: 2,
  before: null,
  after: spec(),
  expires: new Date(now + 120000).toISOString(),
});
test("new schedules default disabled, explicit UTC interval and bounded grant; no irrelevant timing field", () => {
  const d = draft();
  assert.equal(d.enabled, false);
  assert.equal(scheduleField(d, now), null);
  assert.deepEqual(spec().timing, {
    mode: "interval",
    zone: "UTC",
    everySeconds: 60,
  });
  assert.equal(new Date(d.until).toISOString(), spec().until);
  assert.equal(expiryLocal(spec().until), d.until);
});
test("daily IANA validation and enable/disable expiry distinguish stale grants", () => {
  const d = draft();
  d.mode = "daily";
  d.zone = "America/New_York";
  d.at = "02:30";
  assert.deepEqual(scheduleSpec(d, now).timing, {
    mode: "daily",
    zone: "America/New_York",
    at: "02:30",
  });
  d.zone = "Local";
  assert.equal(scheduleField(d, now), "zone");
  d.zone = "UTC";
  d.until = expiryLocal(new Date(now - 1000).toISOString());
  assert.equal(scheduleField(d, now), null);
  d.enabled = true;
  assert.equal(scheduleField(d, now), "until");
  d.until = expiryLocal(new Date(now + 8 * 86400000).toISOString());
  assert.equal(scheduleField(d, now), "until");
});
test("review seals exact spec/config/version and restores detached unknown checking only", () => {
  const a = new ScheduleApproval();
  const p = plan();
  assert.throws(
    () =>
      a.review({ ...p, configVersion: 4 }, "k", {
        version: 3,
        configVersion: 2,
        spec: spec(),
        before: null,
      }),
    /approval_binding/,
  );
  a.review(p, "k");
  const e = a.recovery()!;
  const b = new ScheduleApproval();
  b.restore(e);
  e.plan.after.service = "other";
  assert.equal(b.plan?.after.service, "web");
  assert.throws(() => b.execution(now), /outcome_unknown/);
  assert.throws(() => b.review(p, "new"), /outcome_unknown/);
  for (const r of [
    { id: "", planId: "p", status: "succeeded" as const, version: 4 },
    { id: "r", planId: "other", status: "succeeded" as const, version: 4 },
    { id: "r", planId: "p", status: "unknown" as const, version: 4 },
    { id: "r", planId: "p", status: "succeeded" as const, version: 5 },
  ])
    assert.equal(b.resolve(r), false);
  assert.equal(
    b.resolve({ id: "r", planId: "p", status: "succeeded", version: 4 }),
    true,
  );
  assert.equal(b.recovery(), null);
});
test("expired preview cannot execute and daily payload excludes interval", () => {
  const a = new ScheduleApproval();
  a.review(plan(), "k");
  assert.throws(() => a.execution(now + 120000), /plan_expired/);
  const d = draft();
  d.mode = "daily";
  assert.equal("everySeconds" in scheduleSpec(d, now).timing, false);
});

test("review accepts equivalent RFC3339 precision but rejects malformed or unbounded recovery evidence", () => {
  const a = new ScheduleApproval();
  const p = plan();
  const expected = { version: 3, configVersion: 2, spec: spec(), before: null };
  a.review(
    { ...p, after: { ...p.after, until: p.after.until.replace(".000Z", "Z") } },
    "k",
    expected,
  );
  for (const after of [
    { ...p.after, type: "shell" },
    {
      ...p.after,
      timing: { mode: "daily", zone: "UTC", at: "09:00", everySeconds: 10 },
    },
    {
      ...p.after,
      timing: { mode: "interval", zone: "Local", everySeconds: 60 },
    },
    { ...p.after, service: "x".repeat(49) },
  ])
    assert.throws(
      () => new ScheduleApproval().review({ ...p, after } as SchedulePlan, "k"),
      /invalid_schedule/,
    );
});

test("schedule recovery is isolated per owner and stale child events cannot clear it", async () => {
  const { SessionWorkspace } = await import("../src/login-model.ts");
  let evidence: ReturnType<ScheduleApproval["recovery"]> = null;
  const w = new SessionWorkspace(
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
  w.adopt(state("a", "b"));
  const a = new ScheduleApproval();
  a.review(plan(), "original");
  evidence = a.recovery();
  const late = w.bind(() => {
    evidence = null;
  });
  w.clear();
  w.adopt(state("c", "d"));
  late();
  assert.equal(evidence, null);
  w.clear();
  w.adopt(state("e", "b"));
  assert.ok(evidence);
  const restored = new ScheduleApproval();
  restored.restore(evidence);
  assert.equal(restored.unknown, true);
  assert.equal(restored.key, "original");
  assert.throws(() => restored.execution(now), /outcome_unknown/);
});

test("run reasons and runtime snapshots use allowlisted localized meanings with safe fallbacks", async () => {
  const { scheduleReasonKey, scheduleRuntimeKey } = await import(
    "../src/schedule-model.ts"
  );
  const { messages } = await import("../src/locales.ts");
  const reasons = [
    "missed",
    "overlap",
    "capacity",
    "interrupted",
    "cancelled",
    "timeout",
    "grant_expired",
    "authorization_revoked",
    "service_missing",
    "storage_failed",
    "task_failed",
  ];
  const runtimes = [
    "listening",
    "stopped",
    "ready",
    "failed",
    "ddns_fixture_configured",
    "unavailable",
  ];
  for (const locale of Object.keys(messages) as (keyof typeof messages)[]) {
    for (const code of reasons)
      assert.ok(messages[locale][scheduleReasonKey(code)]);
    for (const runtime of runtimes)
      assert.ok(messages[locale][scheduleRuntimeKey(runtime)]);
  }
  assert.equal(
    scheduleReasonKey("raw untrusted detail"),
    "scheduleReasonUnknown",
  );
  assert.equal(
    scheduleRuntimeKey("raw untrusted detail"),
    "scheduleRuntimeUnavailable",
  );
  assert.equal(
    scheduleRuntimeKey("ddns_fixture_configured"),
    "ddns_fixture_configured",
  );
  assert.match(
    messages.en[scheduleRuntimeKey("ddns_fixture_configured")],
    /Simulated/,
  );
});

test("untouched edits preserve exact expiry seconds and fractions; changing the input converts local time", async () => {
  const { loadSchedule, editScheduleExpiry } = await import(
    "../src/schedule-model.ts"
  );
  const original = { ...spec(), until: "2026-11-03T12:34:56.123456789Z" };
  const d = loadSchedule(original);
  d.everySeconds = 120;
  assert.equal(scheduleSpec(d, now).until, original.until);
  editScheduleExpiry(d, "2026-11-03T13:45");
  assert.equal(
    scheduleSpec(d, now).until,
    new Date("2026-11-03T13:45").toISOString(),
  );
  assert.equal("untilInstant" in scheduleSpec(d, now), false);
});
test("untouched later DST-fold expiry retains its exact instant; an edited input uses native local conversion", async () => {
  const { loadSchedule, editScheduleExpiry } = await import(
    "../src/schedule-model.ts"
  );
  const previous = process.env.TZ;
  process.env.TZ = "America/New_York";
  try {
    const clock = Date.parse("2026-10-31T00:00:00Z");
    const original = {
      ...spec(),
      enabled: true,
      until: "2026-11-01T06:30:56.987654321Z",
    };
    const d = loadSchedule(original);
    assert.equal(d.until, "2026-11-01T01:30");
    d.everySeconds = 120;
    assert.equal(scheduleField(d, clock), null);
    assert.equal(scheduleSpec(d, clock).until, original.until);
    editScheduleExpiry(d, "2026-11-01T01:31");
    assert.equal(scheduleSpec(d, clock).until, "2026-11-01T05:31:00.000Z");
    editScheduleExpiry(d, "2026-11-01T01:30");
    assert.equal(scheduleSpec(d, clock).until, "2026-11-01T05:30:00.000Z");
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test("an edited expiry cannot silently move forward across the device's DST gap", () => {
  const previous = process.env.TZ;
  process.env.TZ = "America/New_York";
  try {
    const clock = Date.parse("2026-03-07T12:00:00Z");
    const d = { ...scheduleDraft(clock), name: "status", service: "web" };
    d.enabled = true;

    editScheduleExpiry(d, "2026-03-08T02:30");
    assert.equal(scheduleField(d, clock), "until");
    assert.throws(() => scheduleSpec(d, clock), /invalid_schedule/);

    editScheduleExpiry(d, "2026-03-08T01:30");
    assert.equal(scheduleSpec(d, clock).until, "2026-03-08T06:30:00.000Z");
    editScheduleExpiry(d, "2026-03-08T03:30");
    assert.equal(scheduleSpec(d, clock).until, "2026-03-08T07:30:00.000Z");
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

const firstRunNow = Date.parse("2026-11-11T00:00:00Z");
const intervalDraft = () => ({
  ...scheduleDraft(firstRunNow),
  name: "status",
  service: "alpha",
  enabled: true,
  everySeconds: 120,
});
for (const [minutes, field] of [
  [1, "until"],
  [2, "until"],
  [3, null],
] as const) {
  test(`enabled 120-second interval with expiry at +${minutes} minutes reports ${field}`, () => {
    const d = intervalDraft();
    d.until = expiryLocal(
      new Date(firstRunNow + minutes * 60000).toISOString(),
    );
    const before = structuredClone(d);
    assert.equal(scheduleField(d, firstRunNow), field);
    if (field) {
      assert.throws(() => scheduleSpec(d, firstRunNow), /invalid_schedule/);
    } else {
      assert.deepEqual(scheduleSpec(d, firstRunNow), {
        name: "status",
        type: "service_status",
        service: "alpha",
        enabled: true,
        timing: { mode: "interval", zone: "UTC", everySeconds: 120 },
        until: "2026-11-11T00:03:00.000Z",
      });
    }
    assert.deepEqual(d, before);
  });
}

test("enabled maximum interval rejects the untouched default expiry without changing defaults", () => {
  for (const clock of [firstRunNow, firstRunNow + 45678]) {
    const d = {
      ...scheduleDraft(clock),
      name: "status",
      service: "alpha",
      enabled: true,
      everySeconds: 86400,
    };
    assert.equal(d.until, expiryLocal("2026-11-12T00:00:00Z"));
    assert.equal(d.untilInstant, null);
    assert.equal(scheduleField(d, clock), "until");
    assert.throws(() => scheduleSpec(d, clock), /invalid_schedule/);
    d.enabled = false;
    assert.equal(scheduleField(d, clock), null);
    assert.equal(scheduleSpec(d, clock).enabled, false);
  }
});

test("disabled intervals retain stale, before-first-run and equal-first-run expiry behavior", () => {
  for (const until of [
    "2026-11-10T23:59:00Z",
    "2026-11-11T00:01:00Z",
    "2026-11-11T00:02:00Z",
  ]) {
    const d = {
      ...intervalDraft(),
      enabled: false,
      until: expiryLocal(until),
    };
    assert.equal(scheduleField(d, firstRunNow), null);
    assert.equal(
      scheduleSpec(d, firstRunNow).until,
      new Date(until).toISOString(),
    );
  }
});

test("daily future expiry is not subjected to an interval or daily next-run calculation", () => {
  const d = {
    ...intervalDraft(),
    mode: "daily" as const,
    at: "09:00",
    everySeconds: 86401,
    until: expiryLocal("2026-11-11T00:01:00Z"),
  };
  assert.equal(scheduleField(d, firstRunNow), null);
  assert.deepEqual(scheduleSpec(d, firstRunNow).timing, {
    mode: "daily",
    zone: "UTC",
    at: "09:00",
  });
  d.until = expiryLocal("2026-11-11T00:00:00Z");
  assert.equal(scheduleField(d, firstRunNow), "until");
});

test("earlier identifier, zone and timing errors retain precedence over first-run expiry", () => {
  const changes: [Partial<ScheduleDraft>, keyof ScheduleDraft][] = [
    [{ name: "", service: "", zone: "Local", everySeconds: 9 }, "name"],
    [{ service: "", zone: "Local", everySeconds: 9 }, "service"],
    [{ zone: "Local", everySeconds: 9 }, "zone"],
    [{ zone: "Invalid/Zone", everySeconds: 9 }, "zone"],
    [{ everySeconds: 9 }, "everySeconds"],
    [{ everySeconds: 86401 }, "everySeconds"],
    [{ everySeconds: 10.5 }, "everySeconds"],
    [{ everySeconds: NaN }, "everySeconds"],
    [{ mode: "daily", at: "24:00" }, "at"],
    [{ mode: "weekly" as "interval" }, "at"],
  ];
  for (const [change, field] of changes) {
    const d = {
      ...intervalDraft(),
      until: expiryLocal("2026-11-11T00:01:00Z"),
      ...change,
    };
    assert.equal(scheduleField(d, firstRunNow), field);
    assert.throws(() => scheduleSpec(d, firstRunNow), /invalid_schedule/);
  }
});

for (const [everySeconds, equal, after] of [
  [10, "2026-11-11T00:00:10.000000000Z", "2026-11-11T00:00:10.000000001Z"],
  [86400, "2026-11-12T00:00:00.000000000Z", "2026-11-12T00:00:00.000000001Z"],
] as const) {
  test(`interval bound ${everySeconds} accepts expiry only strictly after its first run`, () => {
    for (const [until, field] of [
      [equal, "until"],
      [after, null],
    ] as const) {
      const d = loadSchedule({
        ...spec(),
        enabled: true,
        timing: { mode: "interval", zone: "UTC", everySeconds },
        until,
      });
      assert.equal(scheduleField(d, firstRunNow), field, until);
      if (field) {
        assert.throws(() => scheduleSpec(d, firstRunNow), /invalid_schedule/);
      } else {
        assert.equal(scheduleSpec(d, firstRunNow).until, until);
      }
    }
  });
}

for (const [until, field] of [
  ["2026-11-11T00:02:00.123000001Z", null],
  ["2026-11-11T00:02:00.123456789Z", null],
  ["2026-11-11T00:02:00.123000000Z", "until"],
  ["2026-11-11T00:02:00.123Z", "until"],
  ["2026-11-11T00:02:00.122999999Z", "until"],
  ["2026-11-11T05:47:00.123000001+05:45", null],
  ["2026-11-11T05:47:00.123000000+05:45", "until"],
  ["2026-11-10T20:32:00.123000001-03:30", null],
  ["2026-11-10T20:32:00.123000000-03:30", "until"],
] as const) {
  test(`retained RFC3339Nano expiry ${until} reports ${field} at the millisecond boundary`, () => {
    const clock = Date.parse("2026-11-11T00:00:00.123Z");
    const original = {
      ...spec(),
      enabled: true,
      timing: { mode: "interval" as const, zone: "UTC", everySeconds: 120 },
      until,
    };
    const originalBefore = structuredClone(original);
    const d = loadSchedule(original);
    const before = structuredClone(d);
    Object.freeze(d);
    assert.equal(scheduleField(d, clock), field);
    if (field) {
      assert.throws(() => scheduleSpec(d, clock), /invalid_schedule/);
    } else {
      const payload = scheduleSpec(d, clock);
      assert.equal(payload.until, until);
      assert.equal("untilInstant" in payload, false);
      payload.timing.everySeconds = 600;
      payload.until = "changed";
    }
    assert.deepEqual(d, before);
    assert.deepEqual(original, originalBefore);
  });
}

test("editing a retained nanosecond expiry clears its exact value even at the same displayed minute", () => {
  const until = "2026-11-11T00:02:00.000000001Z";
  const d = loadSchedule({
    ...spec(),
    enabled: true,
    timing: { mode: "interval", zone: "UTC", everySeconds: 120 },
    until,
  });
  assert.equal(scheduleSpec(d, firstRunNow).until, until);
  editScheduleExpiry(d, d.until);
  assert.equal(d.untilInstant, null);
  assert.equal(scheduleField(d, firstRunNow), "until");
  assert.throws(() => scheduleSpec(d, firstRunNow), /invalid_schedule/);
  editScheduleExpiry(d, expiryLocal("2026-11-11T00:03:00Z"));
  assert.equal(scheduleSpec(d, firstRunNow).until, "2026-11-11T00:03:00.000Z");
});

test("a changed display ignores a stale exact expiry when validating and building the payload", () => {
  const d = loadSchedule({
    ...spec(),
    enabled: true,
    timing: { mode: "interval", zone: "UTC", everySeconds: 120 },
    until: "2026-11-11T00:01:59.999999999Z",
  });
  d.until = expiryLocal("2026-11-11T00:03:00Z");
  assert.equal(scheduleField(d, firstRunNow), null);
  assert.equal(scheduleSpec(d, firstRunNow).until, "2026-11-11T00:03:00.000Z");
});

test("the existing seven-day ceiling remains shared by enabled, disabled and daily drafts", () => {
  for (const change of [{}, { enabled: false }, { mode: "daily" as const }]) {
    const d = {
      ...intervalDraft(),
      ...change,
      until: expiryLocal("2026-11-18T00:00:00Z"),
    };
    assert.equal(scheduleField(d, firstRunNow), null);
    assert.equal(
      scheduleSpec(d, firstRunNow).until,
      "2026-11-18T00:00:00.000Z",
    );
    d.until = expiryLocal("2026-11-18T00:01:00Z");
    assert.equal(scheduleField(d, firstRunNow), "until");
    assert.throws(() => scheduleSpec(d, firstRunNow), /invalid_schedule/);
  }
});

const precisionSpec = (until: string): ScheduleSpec => ({
  name: "status",
  type: "service_status",
  service: "web",
  enabled: false,
  timing: { mode: "interval", zone: "UTC", everySeconds: 60 },
  until,
});
const exactExpiry = "2026-11-03T12:34:56.123456789Z";
const changedExpiry = "2026-11-03T12:34:56.123456790Z";

for (const [left, right] of [
  [exactExpiry, changedExpiry],
  ["2026-11-03T12:34:56.123456Z", "2026-11-03T12:34:56.123457Z"],
  ["2026-11-03T12:34:56.123999999Z", "2026-11-03T12:34:56.124Z"],
  ["2026-11-03T12:34:56.999999999Z", "2026-11-03T12:34:57Z"],
  ["2026-11-03T12:34:56Z", "2026-11-03T12:34:57Z"],
] as const) {
  test(`schedule equality distinguishes expiry instants ${left} and ${right}`, () => {
    const a = precisionSpec(left);
    const b = precisionSpec(right);
    const before = structuredClone([a, b]);
    assert.equal(sameSchedule(a, b), false);
    assert.equal(sameSchedule(b, a), false);
    assert.deepEqual([a, b], before);
  });
}

for (const [left, right] of [
  ["2026-11-03T12:34:56.123456700Z", "2026-11-03T12:34:56.1234567Z"],
  ["2026-11-03T12:34:56.123Z", "2026-11-03T12:34:56.123000000Z"],
  ["2026-11-03T12:34:56.000Z", "2026-11-03T12:34:56Z"],
  [exactExpiry, "2026-11-03T18:19:56.123456789+05:45"],
  [exactExpiry, "2026-11-03T09:04:56.123456789-03:30"],
  ["2026-11-03T02:34:56.123456789Z", "2026-11-02T23:04:56.123456789-03:30"],
] as const) {
  test(`approval accepts equivalent expiry spellings ${left} and ${right} without rewriting either`, () => {
    const expected = {
      version: 3,
      configVersion: 2,
      spec: precisionSpec(left),
      before: precisionSpec(left),
    };
    const returned = {
      ...plan(),
      before: precisionSpec(right),
      after: precisionSpec(right),
    };
    const before = structuredClone({ expected, returned });
    assert.equal(sameSchedule(expected.spec, returned.after), true);
    assert.equal(sameSchedule(returned.after, expected.spec), true);
    const a = new ScheduleApproval();
    a.review(returned, "normalized", expected);
    assert.deepEqual(a.recovery(), { plan: returned, key: "normalized" });
    assert.deepEqual({ expected, returned }, before);
    assert.notEqual(a.plan, returned);
    assert.notEqual(a.plan!.after, returned.after);
    assert.notEqual(a.plan!.after.timing, returned.after.timing);
    assert.notEqual(a.plan!.before, returned.before);
    assert.notEqual(a.plan!.before!.timing, returned.before.timing);
    returned.after.until = "changed";
    returned.after.timing.everySeconds = 600;
    returned.before.until = "changed";
    returned.before.timing.everySeconds = 600;
    const recovery = a.recovery()!;
    recovery.plan.after.until = "changed";
    recovery.plan.before!.timing.everySeconds = 600;
    assert.deepEqual(a.recovery(), {
      plan: before.returned,
      key: "normalized",
    });
  });
}

for (const side of ["before", "after"] as const) {
  for (const sealed of [false, true]) {
    for (const [expectedUntil, returnedUntil] of [
      [exactExpiry, changedExpiry],
      [changedExpiry, exactExpiry],
    ]) {
      test(`approval rejects a one-nanosecond ${side} change from ${expectedUntil} with ${sealed ? "sealed" : "empty"} prior state`, () => {
        const a = new ScheduleApproval();
        if (sealed) a.review({ ...plan(), id: "prior" }, "prior-key");
        const priorPlan = a.plan;
        const prior = a.recovery();
        const expected = {
          version: 3,
          configVersion: 2,
          spec: precisionSpec(expectedUntil),
          before: precisionSpec(expectedUntil),
        };
        const returned = {
          ...plan(),
          id: "rejected",
          before: precisionSpec(expectedUntil),
          after: precisionSpec(expectedUntil),
        };
        returned[side].until = returnedUntil;
        const before = structuredClone({ expected, returned });
        for (const s of [
          expected.spec,
          expected.before,
          returned.after,
          returned.before,
        ]) {
          Object.freeze(s.timing);
          Object.freeze(s);
        }
        Object.freeze(expected);
        Object.freeze(returned);
        assert.throws(
          () => a.review(returned, "rejected-key", expected),
          /approval_binding/,
        );
        assert.equal(a.plan, priorPlan);
        assert.deepEqual(a.recovery(), prior);
        assert.equal(a.key, sealed ? "prior-key" : "");
        assert.equal(a.unknown, false);
        assert.deepEqual({ expected, returned }, before);
        if (sealed) {
          assert.deepEqual(a.execution(now), {
            planId: "prior",
            key: "prior-key",
          });
        } else {
          assert.throws(() => a.execution(now), /plan_expired/);
        }
      });
    }
  }
}

test("schedule equality retains null and all non-expiry field comparisons", () => {
  const s = precisionSpec(exactExpiry);
  assert.equal(sameSchedule(null, null), true);
  assert.equal(sameSchedule(s, null), false);
  assert.equal(sameSchedule(null, s), false);
  assert.equal(sameSchedule(s, structuredClone(s)), true);
  for (const changed of [
    { ...s, name: "other" },
    { ...s, type: "shell" as "service_status" },
    { ...s, service: "other" },
    { ...s, enabled: true },
    { ...s, timing: { ...s.timing, mode: "daily" as const } },
    { ...s, timing: { ...s.timing, zone: "Asia/Kathmandu" } },
    { ...s, timing: { ...s.timing, at: "09:00" } },
    { ...s, timing: { ...s.timing, everySeconds: 120 } },
  ]) {
    assert.equal(sameSchedule(s, changed), false);
    assert.equal(sameSchedule(changed, s), false);
  }
});

test("unparseable expiry remains unequal and invalid approval input cannot replace sealed state", () => {
  const a = new ScheduleApproval();
  a.review(plan(), "prior-key");
  const priorPlan = a.plan;
  const prior = a.recovery();
  for (const until of ["not-an-instant", "2026-11-03T25:34:56Z", ""]) {
    const invalid = precisionSpec(until);
    assert.equal(sameSchedule(invalid, invalid), false);
    assert.equal(sameSchedule(invalid, precisionSpec(exactExpiry)), false);
    assert.equal(sameSchedule(precisionSpec(exactExpiry), invalid), false);
    assert.throws(
      () => a.review({ ...plan(), after: invalid }, "invalid-key"),
      /invalid_schedule/,
    );
    assert.equal(a.plan, priorPlan);
    assert.deepEqual(a.recovery(), prior);
  }
  const finiteButInvalid = "2026-11-03 12:34:56Z";
  assert.equal(Number.isFinite(Date.parse(finiteButInvalid)), true);
  assert.throws(
    () =>
      a.review(
        { ...plan(), after: precisionSpec(finiteButInvalid) },
        "invalid-key",
      ),
    /invalid_schedule/,
  );
  assert.equal(a.plan, priorPlan);
  assert.deepEqual(a.recovery(), prior);
});

test("approval retains version, configuration and nullable prior-state binding", () => {
  const a = new ScheduleApproval();
  a.review(plan(), "prior-key");
  const priorPlan = a.plan;
  const prior = a.recovery();
  const p = { ...plan(), after: precisionSpec(exactExpiry) };
  const expected = {
    version: 3,
    configVersion: 2,
    spec: precisionSpec(exactExpiry),
    before: null,
  };
  for (const returned of [
    { ...p, version: 4 },
    { ...p, configVersion: 4 },
    { ...p, before: precisionSpec(exactExpiry) },
  ]) {
    assert.throws(
      () => a.review(returned, "rejected-key", expected),
      /approval_binding/,
    );
    assert.equal(a.plan, priorPlan);
    assert.deepEqual(a.recovery(), prior);
  }
  assert.throws(
    () =>
      a.review(p, "rejected-key", {
        ...expected,
        before: precisionSpec(exactExpiry),
      }),
    /approval_binding/,
  );
  assert.equal(a.plan, priorPlan);
  assert.deepEqual(a.recovery(), prior);
});

test("daily approval retains exact expiry binding without interval timing fields", () => {
  const daily: ScheduleSpec = {
    ...precisionSpec(exactExpiry),
    enabled: true,
    timing: { mode: "daily", zone: "UTC", at: "09:00" },
  };
  const expected = { version: 3, configVersion: 2, spec: daily, before: daily };
  const a = new ScheduleApproval();
  a.review({ ...plan(), after: daily, before: daily }, "daily", expected);
  const prior = a.recovery();
  assert.equal("everySeconds" in a.plan!.after.timing, false);
  assert.equal(sameSchedule(daily, { ...daily, until: changedExpiry }), false);
  assert.throws(
    () =>
      a.review(
        { ...plan(), after: { ...daily, until: changedExpiry }, before: daily },
        "rejected-key",
        expected,
      ),
    /approval_binding/,
  );
  assert.deepEqual(a.recovery(), prior);
});
