// Exact ScheduleView function bodies with modeled refs/computed and dependencies.
// This does not mount Vue or qualify rendering, browser focus or Vue scheduling.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import { APIError } from "../src/api.ts";
import { ReadEpoch } from "../src/request-gate.ts";
import {
  ScheduleApproval,
  ScheduleRemovalApproval,
  loadSchedule,
  scheduleField,
  scheduleSpec,
  type SchedulePlan,
  type ScheduleSpec,
} from "../src/schedule-model.ts";

const view = readFileSync(
  new URL("../src/ScheduleView.vue", import.meta.url),
  "utf8",
);
const scriptOpen = '<script setup lang="ts">';
assert.equal(view.split(scriptOpen).length, 2, "one actual script setup");
const script = view.split(scriptOpen)[1]!.split("</script>")[0]!;
function extract(start: string, next: string) {
  assert.equal(script.split(start).length, 2, `one actual ${start}`);
  const offset = script.indexOf(start);
  const end = script.indexOf(next, offset + start.length);
  assert.ok(offset >= 0 && end > offset, `complete boundary for ${start}`);
  const body = script.slice(offset, end);
  assert.ok(body.endsWith("\n"), `whole declaration before ${next}`);
  return body;
}
const ownerBody = extract("const owner = computed(", "const approval =");
const heldBody = extract("const held = computed(", "const field =");
const fieldBody = extract("const field = computed(", "const runs =");
const previewBody = extract(
  "async function preview() {",
  "async function cancel() {",
);
const reportBody = extract(
  "function report(e: unknown) {",
  "function focused(",
);
for (const body of [previewBody, reportBody]) {
  assert.equal(
    body.match(/^}/gm)?.length,
    1,
    "one complete top-level function",
  );
  assert.ok(
    body.endsWith("}\n"),
    "actual function closes at its next declaration",
  );
}
const actual = stripTypeScriptTypes(
  [ownerBody, heldBody, fieldBody, previewBody, reportBody].join("\n"),
);
const now = Date.parse("2026-11-11T00:00:00.123Z");
const closeExpiries = [
  "2026-11-11T00:02:00.123000001Z",
  "2026-11-11T05:47:00.123000001+05:45",
];
const ref = <T>(value: T) => ({ value });
function spec(until = closeExpiries[0]!): ScheduleSpec {
  return {
    name: "status",
    type: "service_status",
    service: "alpha",
    enabled: true,
    timing: { mode: "interval", zone: "UTC", everySeconds: 120 },
    until,
  };
}
function setup(input = spec()) {
  const draft = loadSchedule(input),
    approval = new ScheduleApproval();
  const props = {
    active: true,
    blocked: false,
    state: { version: 7, canManageSchedules: true, writeBlocked: false },
  };
  const list = ref({ version: 4, status: "ready", items: [], runs: [] });
  const busy = ref(false),
    reading = ref(false),
    tried = ref(false);
  const error = ref(""),
    notice = ref(true),
    validationNow = ref(0);
  const focused: string[] = [];
  const calls: { path: string; body: unknown }[] = [];
  const emitted: string[] = [];
  let respond: () => Promise<SchedulePlan> = () =>
    Promise.resolve({
      id: "preview-plan",
      version: 4,
      configVersion: 7,
      before: null,
      after: structuredClone(input),
      expires: "2026-11-11T00:05:00.123Z",
    });
  const functions = runInNewContext(actual + "\n({ preview, held, field })", {
    Date,
    Error,
    APIError,
    props,
    draft,
    approval,
    removal: new ScheduleRemovalApproval(),
    list,
    busy,
    reading,
    tried,
    error,
    notice,
    validationNow,
    scheduleField,
    scheduleSpec,
    alive: true,
    gate: new ReadEpoch(),
    computed: <T>(read: () => T) => ({
      get value() {
        return read();
      },
    }),
    document: {
      getElementById: (id: string) => ({ focus: () => focused.push(id) }),
    },
    crypto: { randomUUID: () => "preview-key" },
    nextTick: () => Promise.resolve(),
    emit: (name: string) => emitted.push(name),
    request: (path: string, body: unknown) => {
      calls.push({ path, body });
      return respond(); // The controlled transport promise, without an async wrapper.
    },
  }) as {
    preview: () => Promise<void>;
    held: { readonly value: boolean };
    field: { readonly value: string | null };
  };
  return {
    ...functions,
    draft,
    approval,
    props,
    list,
    busy,
    tried,
    error,
    notice,
    validationNow,
    focused,
    calls,
    emitted,
    response: (next: () => Promise<SchedulePlan>) => {
      respond = next;
    },
  };
}
function advancingClock(t: test.TestContext, jump: number) {
  let samples = 0;
  t.mock.method(Date, "now", () => now + (samples++ === 0 ? 0 : jump));
  return () => samples;
}
function assertRequest(h: ReturnType<typeof setup>, expected: ScheduleSpec) {
  // Inspect the VM-created envelope and the actual model-built spec separately.
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0]!.path, "preview");
  const body = h.calls[0]!.body as { version: number; spec: ScheduleSpec };
  assert.equal(body.version, 4);
  assert.deepEqual(body.spec, expected);
}

for (const until of closeExpiries) {
  for (const jump of [1, 60000]) {
    test(`actual preview retains ${until} when the next clock sample advances ${jump}ms`, async (t) => {
      const input = spec(until),
        h = setup(input);
      assert.equal(scheduleField(h.draft, now), null, "initial field is valid");
      advancingClock(t, jump);
      await assert.doesNotReject(
        h.preview(),
        "sampled-valid preview must settle",
      );
      assertRequest(h, input);
      assert.equal(h.validationNow.value, now);
      assert.equal(h.field.value, null);
      assert.equal(h.error.value, "");
      assert.equal(h.busy.value, false);
      assert.equal(h.notice.value, false);
      assert.equal(h.approval.plan?.after.until, until);
      assert.equal(h.approval.key, "preview-key");
      assert.deepEqual(h.focused, ["schedule-review"]);
    });
  }
}
for (const until of [
  "2026-11-11T00:02:00.123000000Z",
  "2026-11-11T00:02:00.122999999Z",
]) {
  test(`actual preview reports and targets expiry ${until} before any request`, async (t) => {
    const h = setup(spec(until));
    advancingClock(t, 1);
    await h.preview();
    assert.equal(h.calls.length, 0);
    assert.equal(h.tried.value, true);
    assert.equal(h.field.value, "until");
    assert.equal(h.error.value, "invalid_schedule");
    assert.deepEqual(h.focused, ["schedule-until"]);
    assert.equal(h.approval.plan, null);
    assert.equal(h.busy.value, false);
  });
}
for (const control of [
  "later expiry",
  "disabled interval",
  "daily future expiry",
] as const) {
  test(`actual preview preserves ${control} behavior`, async (t) => {
    const input = spec("2026-11-11T00:04:00.123Z");
    if (control === "disabled interval") {
      input.enabled = false;
      input.until = "2026-11-11T00:02:00.123Z";
    }
    if (control === "daily future expiry") {
      input.timing = { mode: "daily", zone: "UTC", at: "09:00" };
      input.until = "2026-11-11T00:02:00.123Z";
    }
    const h = setup(input);
    advancingClock(t, 1);
    await h.preview();
    assertRequest(h, input);
    assert.equal(h.error.value, "");
    assert.equal(h.busy.value, false);
    assert.deepEqual(h.approval.plan?.after, input);
    assert.deepEqual(h.focused, ["schedule-review"]);
  });
}
test("actual preview held guard leaves the draft and feedback untouched", async (t) => {
  const h = setup();
  h.props.blocked = true;
  h.error.value = "existing-error";
  const samples = advancingClock(t, 1);
  await h.preview();
  assert.equal(h.held.value, true);
  assert.equal(samples(), 0);
  assert.equal(h.calls.length, 0);
  assert.equal(h.tried.value, false);
  assert.equal(h.error.value, "existing-error");
  assert.equal(h.notice.value, true);
  assert.equal(h.busy.value, false);
  assert.deepEqual(h.focused, []);
});
test("actual preview handles server invalid_schedule and releases busy without duplicate requests", async (t) => {
  const input = spec("2026-11-11T00:04:00.123Z"),
    h = setup(input);
  let reject!: (error: unknown) => void;
  const transport = new Promise<SchedulePlan>((_, fail) => {
    reject = fail;
  });
  h.response(() => transport);
  const samples = advancingClock(t, 1);
  const pending = h.preview();
  const initialSamples = samples();
  assert.equal(h.busy.value, true);
  assert.equal(h.held.value, true);
  await h.preview();
  assertRequest(h, input);
  reject(new APIError("invalid_schedule"));
  await assert.doesNotReject(
    pending,
    "server rejection is handled by actual report",
  );
  assert.equal(samples(), initialSamples, "held repeat does not sample again");
  assert.equal(h.error.value, "invalid_schedule");
  assert.equal(h.busy.value, false);
  assert.equal(h.held.value, false);
  assert.equal(h.approval.plan, null);
  assert.equal(h.notice.value, false);
  assert.deepEqual(h.focused, []);
  assert.deepEqual(h.emitted, []);
});
