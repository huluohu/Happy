// Real model + exact complete DDNSView declarations/functions, not a mounted
// Vue/browser test. Refs/computed/reactive, DOM, nextTick and API are modeled.
// Recorded requests are synthetic, never live provider/backend evidence.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import {
  APIError,
  type Job,
  type Plan,
  type Spec,
  type State,
} from "../src/api.ts";
import {
  fixturePayload,
  fixtureOutcome,
  pendingFixtureJobs,
  type FixtureDraft,
} from "../src/ddns-model.ts";
import { PreviewGate } from "../src/request-gate.ts";

function draft(): FixtureDraft {
  return {
    name: "home",
    endpoint: "127.0.0.1:16674",
    domain: "home.example.test",
    ipv4: "192.0.2.8",
    ipv6: "2001:db8::8",
    ttl: 300,
  };
}
function config(enabled: boolean, name = "home"): Spec {
  return {
    kind: "ddns",
    name,
    enabled,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "home.example.test",
      ipv4: "192.0.2.8",
      ipv6: "2001:db8::8",
      ttl: 300,
    },
  };
}
function frozen<T>(value: T): T {
  if (value && typeof value === "object") {
    Object.values(value).forEach(frozen);
    Object.freeze(value);
  }
  return value;
}
const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));
function expected(enabled: boolean, name = "home"): Spec {
  return {
    kind: "ddns",
    name,
    enabled,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "home.example.test",
      ipv4: "192.0.2.19",
      ipv6: "2001:db8::19",
      ttl: 600,
    },
  };
}

// Catches hardcoded true, truthiness fallbacks for false, and leaking service data.
for (const enabled of [false, true]) {
  test(`real payload preserves existing enabled=${enabled}, edited fields and immutable inputs`, () => {
    const input = frozen({
      ...draft(),
      ttl: 600,
      ipv4: "192.0.2.19",
      ipv6: "2001:db8::19",
    });
    const services: readonly Spec[] = frozen([
      {
        ...config(enabled),
        target: "must-not-copy",
        httpHost: "unrelated.test",
      },
    ]);
    const before = plain({ input, services });
    assert.deepEqual(fixturePayload(input, services), expected(enabled));
    assert.deepEqual({ input, services }, before);
  });
}
for (const sequence of [
  [false, true],
  [true, false],
] as const) {
  test(`same real draft follows newer services ${sequence.join("→")} without stale hidden state`, () => {
    const input = frozen({
      ...draft(),
      ttl: 600,
      ipv4: "192.0.2.19",
      ipv6: "2001:db8::19",
    });
    for (const enabled of sequence) {
      assert.deepEqual(
        fixturePayload(input, frozen([config(enabled)])),
        expected(enabled),
      );
    }
  });
}
test("real payload matches current exact name AND ddns kind, including a non-DDNS collision first", () => {
  const input = {
    ...draft(),
    ttl: 600,
    ipv4: "192.0.2.19",
    ipv6: "2001:db8::19",
  };
  const services: readonly Spec[] = frozen([
    { kind: "tcp", name: "home", enabled: true, listen: "", target: "" },
    config(false),
    config(true, "other"),
    config(false, "Home"),
  ]);
  assert.deepEqual(fixturePayload(input, services), expected(false));
  input.name = "other";
  assert.deepEqual(fixturePayload(input, services), expected(true, "other"));
  input.name = "Home";
  assert.deepEqual(fixturePayload(input, services), expected(false, "Home"));
  input.name = " home";
  assert.deepEqual(fixturePayload(input, services), expected(true, " home"));
});
test("new names, non-DDNS-only collision, empty services and one-argument calls default enabled", () => {
  const input = {
    ...draft(),
    ttl: 600,
    ipv4: "192.0.2.19",
    ipv6: "2001:db8::19",
  };
  const collision: Spec = {
    kind: "tcp",
    name: "home",
    enabled: false,
    listen: "",
    target: "",
  };
  for (const services of [[], [config(false, "old")], [collision]]) {
    assert.deepEqual(fixturePayload(input, frozen(services)), expected(true));
  }
  assert.deepEqual(fixturePayload(input), expected(true));
});

const view = readFileSync(
  new URL("../src/DDNSView.vue", import.meta.url),
  "utf8",
);
const scriptOpen = '<script setup lang="ts">';
assert.equal(view.split(scriptOpen).length, 2, "one actual DDNSView setup");
const script = view.split(scriptOpen)[1]!.split("</script>")[0]!;
function extract(start: string, next: string) {
  assert.equal(script.split(start).length, 2, `one actual ${start}`);
  const offset = script.indexOf(start);
  const end = script.indexOf(next, offset + start.length);
  assert.ok(offset >= 0 && end > offset, `complete boundary for ${start}`);
  const body = script.slice(offset, end);
  assert.ok(
    body.endsWith("\n"),
    "whole declaration ends before next declaration",
  );
  if (start.includes("function ")) {
    assert.equal(
      body.match(/^}/gm)?.length,
      1,
      "one complete top-level function",
    );
    assert.ok(body.endsWith("}\n"), "complete function closing brace");
  }
  return body;
}
const actual = stripTypeScriptTypes(
  [
    extract("const draft = reactive({", "const configs = computed("),
    extract("const pending = computed(", "const busy = ref("),
    extract("const busy = ref(", "const gate = new PreviewGate();"),
    extract("const gate = new PreviewGate();", "const held = computed("),
    extract("const held = computed(", "const errorText = computed("),
    extract("function report(e: unknown) {", "function invalidate() {"),
    extract("function invalidate() {", "watch(draft, invalidate,"),
    extract("function edit(s: Spec) {", "async function prepare("),
    extract("async function prepare(", "async function execute() {"),
    extract("async function execute() {", "async function cancel() {"),
  ].join("\n"),
);

type Ref<T> = { value: T };
type Controller = {
  draft: FixtureDraft;
  held: Ref<boolean>;
  busy: Ref<boolean>;
  plan: Ref<Plan | null>;
  uncertain: Ref<string>;
  error: Ref<string>;
  notice: Ref<string>;
  edit: (spec: Spec) => void;
  prepare: (spec?: Spec, sync?: boolean) => Promise<void>;
  execute: () => Promise<void>;
  invalidate: () => void;
};
function setup(services: Spec[] = [config(false)]) {
  const state: State = {
    version: 7,
    identityVersion: 3,
    schema: 19,
    appliedVersion: 7,
    canWrite: true,
    writeBlocked: false,
    services,
    jobs: [],
    snapshots: [],
    audit: [],
    runtime: {},
  };
  const props = { state, locale: "en", blocked: false };
  const calls: { path: string; body: unknown }[] = [];
  const focused: string[] = [];
  const emitted: { name: string; args: unknown[] }[] = [];
  let respond: (path: string, body: unknown) => Promise<Plan | Job> = (
    _path,
    body,
  ) =>
    Promise.resolve({
      id: "plan-1",
      actor: "synthetic-owner",
      version: props.state.version,
      before: props.state.services[0] ?? null,
      after: body as Spec,
      expires: "2026-11-11T23:59:59Z",
      digest: "synthetic-digest",
      cancelled: false,
    });
  const controller = runInNewContext(
    actual +
      "\n({ draft, held, busy, plan, uncertain, error, notice, edit, prepare, execute, invalidate })",
    {
      props,
      fixturePayload,
      fixtureOutcome,
      pendingFixtureJobs,
      PreviewGate,
      APIError,
      reactive: <T>(value: T) => value,
      ref: <T>(value: T) => ({ value }),
      computed: <T>(read: () => T) => ({
        get value() {
          return read();
        },
      }),
      document: {
        getElementById: (id: string) => ({ focus: () => focused.push(id) }),
      },
      crypto: { randomUUID: () => "synthetic-execution-key" },
      nextTick: () => Promise.resolve(),
      emit: (name: string, ...args: unknown[]) => emitted.push({ name, args }),
      api: (path: string, body: unknown) => {
        calls.push({ path, body });
        return respond(path, body);
      },
    },
  ) as Controller;
  return {
    ...controller,
    props,
    calls,
    focused,
    emitted,
    response: (next: typeof respond) => {
      respond = next;
    },
  };
}
function changeProvider(h: ReturnType<typeof setup>) {
  h.draft.ttl = 600;
  h.draft.ipv4 = "192.0.2.19";
  h.draft.ipv6 = "2001:db8::19";
  h.invalidate(); // Model delivery of the existing deep draft watcher explicitly.
}
function refresh(h: ReturnType<typeof setup>, enabled: boolean) {
  h.props.state = {
    ...h.props.state,
    version: h.props.state.version + 1,
    services: [config(enabled)],
  };
  h.invalidate(); // Model delivery of the existing state-version watcher explicitly.
}

// Catches the real caller omitting latest services even if the pure helper works.
for (const enabled of [false, true]) {
  test(`actual edit→form prepare preserves enabled=${enabled}, editable values and focus targets`, async () => {
    const h = setup([frozen(config(enabled))]);
    h.edit(h.props.state.services[0]!);
    changeProvider(h);
    const before = plain(h.props.state);
    await h.prepare();
    assert.deepEqual(plain(h.calls), [
      { path: "preview", body: expected(enabled) },
    ]);
    assert.deepEqual(plain(h.plan.value?.after), expected(enabled));
    assert.deepEqual(h.focused, ["ddns-name", "ddns-review"]);
    assert.equal(h.busy.value, false);
    assert.deepEqual(h.props.state, before);
  });
}
for (const initial of [false, true]) {
  test(`same actual editor retains unsaved provider edits across explicit ${initial ? "disable" : "enable"} and refresh`, async () => {
    const h = setup([config(initial)]);
    h.edit(h.props.state.services[0]!);
    changeProvider(h);
    const sameDraft = h.draft,
      edited = plain(h.draft);
    const explicit = frozen(config(!initial));
    await h.prepare(explicit);
    assert.equal(h.calls[0]!.path, "preview");
    assert.equal(
      h.calls[0]!.body,
      explicit,
      "explicit action is supplied unchanged, not projected from form",
    );
    assert.equal(h.plan.value?.after, explicit);
    h.response(() =>
      Promise.resolve({
        id: "job-1",
        planId: "plan-1",
        actor: "synthetic-owner",
        digest: "synthetic-digest",
        status: "succeeded",
        version: 8,
        at: "2026-11-11T22:00:00Z",
      }),
    );
    await h.execute();
    assert.deepEqual(plain(h.calls[1]), {
      path: "execute",
      body: { planId: "plan-1", key: "synthetic-execution-key", confirm: true },
    });
    assert.equal(h.plan.value, null);
    assert.deepEqual(
      h.emitted.map((e) => e.name),
      ["receipt", "receipt", "refresh"],
    );
    // Synthetic parent refresh after the real execute function emitted refresh.
    refresh(h, !initial);
    assert.equal(h.draft, sameDraft);
    assert.deepEqual(plain(h.draft), edited);
    h.response((_path, body) =>
      Promise.resolve({
        id: "plan-2",
        actor: "synthetic-owner",
        version: h.props.state.version,
        before: h.props.state.services[0]!,
        after: body as Spec,
        expires: "2026-11-11T23:59:59Z",
        digest: "synthetic-digest-2",
        cancelled: false,
      }),
    );
    await h.prepare();
    assert.deepEqual(plain(h.calls[2]), {
      path: "preview",
      body: expected(!initial),
    });
    assert.equal(
      h.calls.length,
      3,
      "no automatic sync or extra transport calls",
    );
    assert.deepEqual(plain(h.draft), edited);
  });
}
test("actual form prepare follows current edited name after loading another fixture", async () => {
  const h = setup([config(false), config(true, "other")]);
  h.edit(h.props.state.services[0]!);
  changeProvider(h);
  h.draft.name = "other";
  h.invalidate();
  await h.prepare();
  assert.deepEqual(plain(h.calls[0]), {
    path: "preview",
    body: expected(true, "other"),
  });
  h.draft.name = "new";
  h.invalidate();
  await h.prepare();
  assert.deepEqual(plain(h.calls[1]), {
    path: "preview",
    body: expected(true, "new"),
  });
});
test("actual sync preview remains name-only at the distinct endpoint", async () => {
  const h = setup([config(true)]);
  h.edit(h.props.state.services[0]!);
  changeProvider(h);
  const explicit = frozen(config(true));
  await h.prepare(explicit, true);
  assert.deepEqual(plain(h.calls), [
    { path: "ddns/fixture-preview", body: { name: "home" } },
  ]);
});
for (const reason of [
  "blocked",
  "busy",
  "uncertain",
  "writeBlocked",
  "readOnly",
  "pending",
] as const) {
  test(`actual held ${reason} blocks edit/prepare without any calls`, async () => {
    const h = setup();
    if (reason === "blocked") h.props.blocked = true;
    if (reason === "busy") h.busy.value = true;
    if (reason === "uncertain") h.uncertain.value = "original-plan";
    if (reason === "writeBlocked") h.props.state.writeBlocked = true;
    if (reason === "readOnly") h.props.state.canWrite = false;
    if (reason === "pending")
      h.props.state.jobs.push({
        id: "pending",
        planId: "old",
        actor: "synthetic-owner",
        digest: "old-digest",
        status: "unknown",
        version: 7,
        at: "2026-11-11T22:00:00Z",
        operation: "ddns.fixture_sync",
      });
    const before = plain(h.draft);
    assert.equal(h.held.value, true);
    h.edit(config(true));
    await h.prepare();
    await h.prepare(config(true), true);
    assert.equal(h.plan.value, null);
    assert.deepEqual(h.emitted, []);
    assert.deepEqual(plain(h.draft), before);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.focused, []);
  });
}
// Removing only held.value from actual execute must fail each case: a valid
// prepared plan keeps the separate !plan guard from masking execute protection.
for (const reason of [
  "blocked",
  "busy",
  "uncertain",
  "writeBlocked",
  "readOnly",
  "pending",
] as const) {
  test(`actual execute held ${reason} preserves a valid prepared plan without effects`, async () => {
    const h = setup();
    h.edit(h.props.state.services[0]!);
    changeProvider(h);
    assert.equal(h.held.value, false);
    await h.prepare();
    const preparedPlan = h.plan.value;
    assert.ok(preparedPlan, "actual unheld prepare must admit a valid plan");
    assert.equal(preparedPlan.id, "plan-1");
    assert.equal(preparedPlan.version, h.props.state.version);
    assert.deepEqual(plain(preparedPlan.after), expected(false));
    assert.equal(h.held.value, false);
    assert.deepEqual(plain(h.calls), [
      { path: "preview", body: expected(false) },
    ]);
    assert.deepEqual(h.emitted, []);
    assert.deepEqual(h.focused, ["ddns-name", "ddns-review"]);
    const preparation = plain({
      calls: h.calls,
      emitted: h.emitted,
      focused: h.focused,
    });
    const sameDraft = h.draft;
    const draftBefore = plain(h.draft),
      planBefore = plain(preparedPlan);
    if (reason === "blocked") h.props.blocked = true;
    if (reason === "busy") h.busy.value = true;
    if (reason === "uncertain") h.uncertain.value = "original-plan";
    if (reason === "writeBlocked") h.props.state.writeBlocked = true;
    if (reason === "readOnly") h.props.state.canWrite = false;
    if (reason === "pending")
      h.props.state.jobs.push({
        id: "pending",
        planId: "old",
        actor: "synthetic-owner",
        digest: "old-digest",
        status: "unknown",
        version: 7,
        at: "2026-11-11T22:00:00Z",
        operation: "ddns.fixture_sync",
      });
    h.error.value = "existing-error";
    h.notice.value = "existing-notice";
    const heldState = plain({
      props: h.props,
      busy: h.busy.value,
      uncertain: h.uncertain.value,
      error: h.error.value,
      notice: h.notice.value,
    });
    h.response(() =>
      Promise.resolve({
        id: "job-1",
        planId: "plan-1",
        actor: "synthetic-owner",
        digest: "synthetic-digest",
        status: "succeeded",
        version: 8,
        at: "2026-11-11T22:00:00Z",
      }),
    );
    assert.equal(h.held.value, true);
    assert.equal(
      h.plan.value,
      preparedPlan,
      "held condition must not remove the admitted plan",
    );
    await h.execute();
    assert.deepEqual(
      plain(h.calls),
      preparation.calls,
      "held execute adds no API request",
    );
    assert.deepEqual(
      plain(h.emitted),
      preparation.emitted,
      "held execute adds no receipt or refresh emission",
    );
    assert.deepEqual(
      h.focused,
      preparation.focused,
      "held execute adds no focus effect",
    );
    assert.equal(h.plan.value, preparedPlan);
    assert.deepEqual(plain(h.plan.value), planBefore);
    assert.equal(h.draft, sameDraft);
    assert.deepEqual(plain(h.draft), draftBefore);
    assert.deepEqual(
      plain({
        props: h.props,
        busy: h.busy.value,
        uncertain: h.uncertain.value,
        error: h.error.value,
        notice: h.notice.value,
      }),
      heldState,
    );
    assert.equal(h.held.value, true);
  });
}
for (const reason of [
  "state-version",
  "result-version",
  "gate-invalidated",
] as const) {
  test(`actual prepare rejects ${reason} before admitting review`, async () => {
    const h = setup();
    let resolve!: (plan: Plan) => void;
    h.response(
      () =>
        new Promise<Plan>((done) => {
          resolve = done;
        }),
    );
    const pending = h.prepare();
    assert.equal(h.busy.value, true);
    if (reason === "state-version") h.props.state.version++;
    if (reason === "gate-invalidated") h.invalidate();
    resolve({
      id: "stale",
      actor: "synthetic-owner",
      version: reason === "result-version" ? 6 : 7,
      before: null,
      after: config(false),
      expires: "2026-11-11T23:59:59Z",
      digest: "synthetic-stale",
      cancelled: false,
    });
    await pending;
    assert.equal(h.calls.length, 1);
    assert.equal(h.plan.value, null);
    assert.equal(h.busy.value, false);
    assert.deepEqual(h.focused, []);
  });
}
