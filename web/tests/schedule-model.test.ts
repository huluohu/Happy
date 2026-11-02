import test from "node:test";
import assert from "node:assert/strict";
import {
  ScheduleApproval,
  scheduleDraft,
  scheduleSpec,
  scheduleField,
  expiryLocal,
  type SchedulePlan,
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
