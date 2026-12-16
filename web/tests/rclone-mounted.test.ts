/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled Vue host renderer with bounded controlled transport fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import { file, fixture, receipt, capability } from "./rclone-fixture.ts";
import { FILE_LIMITS } from "../src/file-browser-model.ts";
import { recoveryFromReview, type RcloneReview } from "../src/rclone-model.ts";
import { rcloneMessages } from "../src/rclone-locales.ts";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";
import { rcloneRequest } from "../src/rclone-api.ts";
import { APIError, setExpectedSession } from "../src/api.ts";
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 60 && !f(); i++) await flush();
  assert.ok(f(), "bounded mounted state reached");
}
function setup(t: test.TestContext, patch: any = {}) {
  const calls: { action: string; body: any; signal?: AbortSignal }[] = [],
    events: any[][] = [],
    settled: { e: any; j: any }[] = [];
  let respond = async (action: string): Promise<unknown> =>
    action === "capability"
      ? structuredClone(capability)
      : action === "review-cancel" || action === "cancel"
        ? { cancelled: true }
        : action === "preview"
          ? fixture()
          : action === "execute"
            ? receipt(await fixture())
            : action === "reconcile"
              ? {
                  jobId: "4".repeat(48),
                  originalStatus: "unknown",
                  matches: true,
                  observationStatus: "matches",
                  exitCode: 0,
                  observationOnly: true,
                }
              : receipt(await fixture(), "unknown");
  const h = harness(async () => ({}), undefined, {
    components: ["./ApprovalReview.vue"],
    api: { APIError },
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
  });
  const v = h.mount("RcloneManagement.vue", {
    active: true,
    canManage: true,
    externallyBlocked: false,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 2,
    identityVersion: 3,
    filesInitialized: true,
    locale: "en",
    jobs: [],
    recoveries: [],
    request: async (
      action: string,
      body: any,
      signal?: AbortSignal,
      onDispatch?: () => void,
    ) => {
      calls.push({
        action,
        body: body ? structuredClone(body) : undefined,
        signal,
      });
      if (action === "execute") onDispatch?.();
      return respond(action);
    },
    loadFiles: async () => ({
      schema: 2,
      storeId: "fs-" + "c".repeat(32),
      version: 1,
      blocked: false,
      observation: "current",
      items: [file],
      stages: [],
      receipts: [],
      limits: FILE_LIMITS,
    }),
    onUnresolved: (rows: any[]) => events.push(structuredClone(rows)),
    onSettled: (e: any, j: any) =>
      settled.push({ e: structuredClone(e), j: structuredClone(j) }),
    ...patch,
  });
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    calls,
    events,
    settled,
    respond: (f: typeof respond) => {
      respond = f;
    },
    has: (id: string) => h.nodes().some((n) => n.props.id === id),
    async prepare() {
      await until(() =>
        h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
      );
      await set(h.id("rclone-source"), file.id);
      h.id("rclone-preview").focus();
      const form = h.nodes().find((n) => n.type === "form")!;
      await form.props.onSubmit({ preventDefault() {} });
      await until(() => h.nodes().some((n) => n.props.id === "rclone-review"));
    },
    reviewButton(key: "execute" | "cancel") {
      const frame = h.id("rclone-review");
      const walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
      const b = walk(frame).find(
        (n) => n.type === "button" && text(n) === messages.en[key],
      );
      assert.ok(b);
      return b;
    },
  };
}
test("actual Rclone Vue uses shared review, explicit single execution, stable focus and six locale drafts", async (t) => {
  const x = setup(t);
  await x.prepare();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  const cancel = x.reviewButton("cancel");
  cancel.focus();
  await click(cancel);
  await until(() => !x.has("rclone-review"));
  assert.equal(x.h.focused, "rclone-preview");
  const approved = await fixture();
  x.respond(async (action) =>
    action === "execute" || action === "receipt"
      ? receipt(approved)
      : action === "capability"
        ? structuredClone(capability)
        : action === "preview"
          ? approved
          : { cancelled: true },
  );
  await x.prepare();
  const plan = x.calls.filter((c) => c.action === "preview");
  assert.equal(plan.length, 2);
  const execute = x.reviewButton("execute");
  execute.focus();
  await click(execute);
  await until(() => x.has("rclone-job-status"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.calls.find((c) => c.action === "execute")!.body.confirm, true);
  assert.match(text(x.h.id("rclone-job-status")), /verified/);
  assert.equal(x.events.at(-1)!.length, 0);
  assert.equal(x.settled.length, 1);
  assert.equal(x.settled[0]!.e.identityVersion, 3);
  assert.equal(x.settled[0]!.j.status, "succeeded");
  for (const locale of locales) {
    x.v.props.locale = locale;
    await flush();
    assert.equal(text(x.h.id("rclone-heading")), rcloneMessages[locale].title);
    assert.equal(x.h.id("rclone-source").value, file.id);
  }
});
test("late cross-session preview is cancelled and cannot install a review or issue execute", async (t) => {
  const x = setup(t);
  let resolve!: (v: RcloneReview) => void;
  const delayed = new Promise<RcloneReview>((yes) => {
    resolve = yes;
  });
  x.respond(async (action) =>
    action === "capability"
      ? structuredClone(capability)
      : action === "preview"
        ? delayed
        : { cancelled: true },
  );
  await until(() =>
    x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
  );
  await set(x.h.id("rclone-source"), file.id);
  const form = x.h.nodes().find((n) => n.type === "form")!;
  const work = form.props.onSubmit({ preventDefault() {} });
  await flush();
  const old = x.calls.find((c) => c.action === "preview")!;
  x.v.props.sessionStamp = "c".repeat(64);
  await flush();
  assert.equal(old.signal?.aborted, true);
  resolve(await fixture());
  await work;
  await flush();
  assert.equal(x.has("rclone-review"), false);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});
test("lost execution reply retains its exact unknown, reads only, and a match never becomes success", async (t) => {
  const x = setup(t);
  const approved = await fixture();
  x.respond(async (action) =>
    action === "capability"
      ? structuredClone(capability)
      : action === "preview"
        ? approved
        : action === "execute"
          ? Promise.reject(new APIError("connection_unknown"))
          : action === "reconcile"
            ? {
                jobId: "4".repeat(48),
                originalStatus: "unknown",
                matches: true,
                observationStatus: "matches",
                exitCode: 0,
                observationOnly: true,
              }
            : receipt(approved, "unknown"),
  );
  await x.prepare();
  await click(x.reviewButton("execute"));
  await flush();
  assert.equal(x.events.at(-1)!.length, 1);
  assert.equal(x.events.at(-1)![0].planId, approved.id);
  assert.equal(x.events.at(-1)![0].identityVersion, 3);
  x.v.props.jobs = [receipt(approved, "unknown")];
  await flush();
  await click(x.h.id("rclone-compare"));
  assert.match(text(x.h.id("rclone-observation")), /not a new success/);
  assert.equal(x.events.at(-1)!.length, 1);
  assert.match(text(x.h.id("rclone-job-status")), /unknown/);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
});
test("complete unresolved arrays preserve another unknown when exactly one running original succeeds", async (t) => {
  const a = await fixture(),
    b = await fixture("b");
  const r1 = {
      ...recoveryFromReview(a, "b".repeat(64)),
      jobId: "4".repeat(48),
    },
    r2 = { ...recoveryFromReview(b, "b".repeat(64)), jobId: "7".repeat(48) };
  const x = setup(t, {
    recoveries: [r1, r2],
    jobs: [receipt(a, "running"), receipt(b, "unknown")],
  });
  x.respond(async (action) =>
    action === "capability"
      ? structuredClone(capability)
      : receipt(a, "succeeded"),
  );
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  await click(x.h.id("rclone-result"));
  await until(() => x.events.at(-1)?.length === 1);
  assert.equal(x.events.at(-1)![0].planId, b.id);
  assert.equal(x.settled.length, 1);
  assert.equal(x.settled[0]!.e.planId, a.id);
  assert.equal(x.settled[0]!.j.digest, a.digest);
  assert.ok(x.events.every((rows) => rows.some((r) => r.planId === b.id)));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});

test("an admitted UI submission cannot display success before a terminal receipt arrives", async (t) => {
  const x = setup(t),
    approved = await fixture();
  let resolve!: (v: unknown) => void;
  const pending = new Promise<unknown>((yes) => {
    resolve = yes;
  });
  x.respond(async (action) => {
    if (action === "execute")
      assert.ok(
        x.events.some((rows) => rows.some((r) => r.planId === approved.id)),
        "root ledger populated before dispatch",
      );
    return action === "capability"
      ? structuredClone(capability)
      : action === "preview"
        ? approved
        : pending;
  });
  await x.prepare();
  const work = click(x.reviewButton("execute"));
  await until(() => x.has("rclone-job-status"));
  try {
    assert.doesNotMatch(text(x.h.id("rclone-job-status")), /verified/);
    assert.match(text(x.h.id("rclone-job-status")), /Submitting/);
    assert.equal(x.settled.length, 0);
  } finally {
    resolve(receipt(approved));
    await work;
  }
});

test("owner change hides stale generic-state private filenames until the new owner catalog proves ownership", async (t) => {
  const approved = await fixture();
  const x = setup(t, { jobs: [receipt(approved)] });
  await until(() =>
    x.h.nodes().some((n) => n.type === "li" && text(n).includes(file.name)),
  );
  x.v.props.loadFiles = async () => ({
    schema: 2,
    storeId: "fs-" + "c".repeat(32),
    version: 1,
    blocked: false,
    observation: "current",
    items: [],
    stages: [],
    receipts: [],
    limits: FILE_LIMITS,
  });
  x.v.props.ownerStamp = "c".repeat(64);
  x.v.props.sessionStamp = "d".repeat(64);
  await flush();
  await flush();
  assert.ok(
    !x.h.nodes().some((n) => n.type === "li" && text(n).includes(file.name)),
  );
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});

test("generic state only discovers one exact job id; success needs fresh owner receipt qualification", async (t) => {
  const approved = await fixture(),
    record = recoveryFromReview(approved, "b".repeat(64));
  const x = setup(t, { recoveries: [record], jobs: [receipt(approved)] });
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : receipt(approved),
  );
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  assert.equal(
    x.settled.length,
    0,
    "generic succeeded cannot settle an actor-unsealed lost reply",
  );
  assert.equal(x.events.at(-1)!.length, 1);
  assert.equal(x.calls.filter((c) => c.action === "receipt").length, 0);
  await click(x.h.id("rclone-result"));
  assert.equal(x.calls.filter((c) => c.action === "receipt").length, 1);
  assert.equal(x.settled.length, 1);
  assert.equal(x.settled[0]!.e.planId, approved.id);
});
test("duplicate or conflicting public plan candidates cannot discover or settle an original", async (t) => {
  const approved = await fixture(),
    record = recoveryFromReview(approved, "b".repeat(64));
  const good = receipt(approved),
    duplicate = { ...receipt(approved), id: "8".repeat(48) };
  const x = setup(t, { recoveries: [record], jobs: [good, duplicate] });
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  assert.equal(x.settled.length, 0);
  assert.equal(x.events.at(-1)!.length, 1);
  assert.equal(x.events.at(-1)![0].jobId, null);
  await click(x.h.id("rclone-result"));
  assert.equal(x.calls.filter((c) => c.action === "receipt").length, 0);
  assert.equal(x.settled.length, 0);
});
test("late previous-session dedicated receipt cannot settle the current unresolved ledger", async (t) => {
  const approved = await fixture(),
    record = {
      ...recoveryFromReview(approved, "b".repeat(64)),
      jobId: "4".repeat(48),
    };
  const x = setup(t, { recoveries: [record] });
  let resolve!: (v: unknown) => void;
  const delayed = new Promise<unknown>((yes) => {
    resolve = yes;
  });
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : delayed,
  );
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  const work = click(x.h.id("rclone-result"));
  await flush();
  x.v.props.sessionStamp = "c".repeat(64);
  await flush();
  resolve(receipt(approved));
  await work;
  await flush();
  assert.equal(x.settled.length, 0);
  assert.equal(x.events.at(-1)!.length, 1);
});

test("queued approval creates evidence only at actual dispatch, never for a cancelled route or session", async (t) => {
  for (const changed of ["route", "session"])
    await t.test(changed, async (t) => {
      const approved = await fixture();
      let release!: () => void;
      const queue = new Promise<void>((yes) => {
        release = yes;
      });
      let sent = 0;
      const x = setup(t, {
        request: async (
          action: string,
          _body: unknown,
          signal?: AbortSignal,
          onDispatch?: () => void,
        ) => {
          if (action === "capability") return structuredClone(capability);
          if (action === "preview") return approved;
          if (action === "execute") {
            await queue;
            if (signal?.aborted) throw new APIError("connection_unknown");
            onDispatch?.();
            sent++;
            return receipt(approved);
          }
          return receipt(approved);
        },
      });
      await x.prepare();
      const work = click(x.reviewButton("execute"));
      await flush();
      assert.equal(
        x.events.at(-1)?.length ?? 0,
        0,
        "waiting for auth queue is not submission",
      );
      if (changed === "route") x.v.props.active = false;
      else x.v.props.sessionStamp = "c".repeat(64);
      await flush();
      release();
      await work;
      await flush();
      assert.equal(sent, 0);
      assert.equal(x.settled.length, 0);
      assert.ok(x.events.every((rows) => rows.length === 0));
    });
});

test("copy review exposes and binds the operator-selected rate without executing", async (t) => {
  const x = setup(t);
  const review = await fixture("a", 32768);
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : review,
  );
  await until(() =>
    x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
  );
  await set(x.h.id("rclone-source"), file.id);
  await set(x.h.id("rclone-bandwidth"), "32768");
  await x.h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await until(() => x.has("rclone-review"));
  assert.equal(
    x.calls.find((c) => c.action === "preview")?.body.bytesPerSecond,
    32768,
  );
  assert.ok(text(x.h.id("rclone-review")).includes("32,768"));
  assert.equal(
    x.calls.some((c) => c.action === "execute"),
    false,
  );
});

for (const rebinding of [undefined, 32769]) {
  test(`a requested copy rate cannot be omitted or changed in a sealed return: ${rebinding}`, async (t) => {
    const x = setup(t);
    const review = await fixture("a", rebinding);
    x.respond(async (action) =>
      action === "capability" ? structuredClone(capability) : review,
    );
    await until(() =>
      x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
    );
    await set(x.h.id("rclone-source"), file.id);
    await set(x.h.id("rclone-bandwidth"), "32768");
    await x.h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await until(
      () => x.h.id("rclone-error").text === rcloneMessages.en.previewFailed,
    );
    assert.equal(x.has("rclone-review"), false);
    assert.equal(
      x.calls.some((c) => c.action === "execute"),
      false,
    );
  });
}

test("invalid rate dispatches no request and valid editing retires the old review", async (t) => {
  const x = setup(t);
  await x.prepare();
  assert.equal(
    Object.hasOwn(
      x.calls.find((c) => c.action === "preview")!.body,
      "bytesPerSecond",
    ),
    false,
  );
  assert.ok(
    text(x.h.id("rclone-review")).includes(rcloneMessages.en.noBandwidth),
  );
  await set(x.h.id("rclone-bandwidth"), "1073741825");
  assert.equal(x.has("rclone-review"), false);
  const count = x.calls.length;
  await x.h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  assert.equal(x.h.id("rclone-error").text, rcloneMessages.en.invalidBandwidth);
  assert.equal(x.h.focused, "rclone-bandwidth");
  assert.equal(x.calls.length, count);
});

test("a current catalog revision change won't silently substitute the selected copy source", async (t) => {
  const x = setup(t);
  await until(() =>
    x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
  );
  await set(x.h.id("rclone-source"), file.id);
  assert.match(
    text(x.h.id("rclone-source-readiness")),
    new RegExp(file.sha256),
  );
  await click(x.h.id("rclone-refresh"));
  assert.equal(x.h.id("rclone-source").value, file.id);
  assert.equal(x.has("rclone-source-reselect"), false);
  const revised = {
    ...file,
    revision: file.revision + 1,
    sha256: "6".repeat(64),
    name: "revised.txt",
    bytes: file.bytes + 1,
  };
  x.v.props.loadFiles = async () => ({
    schema: 2,
    storeId: "fs-" + "c".repeat(32),
    version: 2,
    blocked: false,
    observation: "current",
    items: [revised],
    stages: [],
    receipts: [],
    limits: FILE_LIMITS,
  });
  await click(x.h.id("rclone-refresh"));
  assert.equal(x.h.id("rclone-source").value, "");
  assert.ok(x.has("rclone-source-reselect"));
  assert.equal(x.has("rclone-source-readiness"), false);
  const form = x.h.nodes().find((n) => n.type === "form")!;
  await form.props.onSubmit({ preventDefault() {} });
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 0);
  await set(x.h.id("rclone-source"), revised.id);
  assert.equal(x.has("rclone-source-reselect"), false);
  assert.match(
    text(x.h.id("rclone-source-readiness")),
    new RegExp(revised.sha256),
  );
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});

test("a delayed dedicated receipt does not overwrite a different currently selected original", async (t) => {
  const first = await fixture(),
    second = await fixture("b");
  const owner = "b".repeat(64);
  const a = { ...recoveryFromReview(first, owner), jobId: "4".repeat(48) };
  const b = { ...recoveryFromReview(second, owner), jobId: "7".repeat(48) };
  const response = Promise.withResolvers<unknown>();
  const x = setup(t, { recoveries: [a] });
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : response.promise,
  );
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  const pending = click(x.h.id("rclone-result"));
  await until(() => x.calls.some((call) => call.action === "receipt"));
  x.v.props.recoveries = [b];
  await until(() => x.events.at(-1)?.[0]?.planId === b.planId);
  response.resolve(receipt(first, "running"));
  await pending;
  assert.deepEqual(x.events.at(-1), [b]);
  assert.equal(x.calls.filter((call) => call.action === "progress").length, 0);
  assert.equal(x.calls.filter((call) => call.action === "execute").length, 0);
});

test("an unused expired copy review unlocks a fresh preview without submitting or canceling a copy", async (t) => {
  const approved = await fixture();
  const now = Date.now();
  const clock = t.mock.method(Date, "now", () => now);
  let expire: (() => void) | undefined;
  const setRealTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (callback, delay, ...args) => {
    if (typeof delay === "number" && delay > 30_000) {
      expire = () => callback(...args);
      return setRealTimeout(() => {}, 0);
    }
    return setRealTimeout(callback, delay, ...args);
  });
  const x = setup(t);
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : approved,
  );
  await x.prepare();
  await flush();
  assert.equal(x.h.id("rclone-refresh").props.disabled, true);
  clock.mock.mockImplementation(() => Date.parse(approved.expires));
  expire?.();
  await flush();
  assert.equal(x.has("rclone-review"), false);
  assert.equal(x.h.id("rclone-refresh").props.disabled, false);
  assert.equal(x.h.id("rclone-source").value, file.id);
  assert.equal(x.h.id("rclone-preview").props.disabled, false);
  assert.equal(
    x.calls.filter((call) =>
      ["execute", "cancel", "review-cancel"].includes(call.action),
    ).length,
    0,
  );
});

for (const stop of ["acknowledged", "lost"]) {
  test(`stopping a copy during progress permits an exact later read: ${stop}`, async (t) => {
    const plan = await fixture();
    const jobId = "4".repeat(48);
    const original = { ...recoveryFromReview(plan, "b".repeat(64)), jobId };
    const old = Promise.withResolvers<unknown>();
    const fresh = Promise.withResolvers<unknown>();
    let reads = 0;
    const x = setup(t, { recoveries: [original] });
    x.respond(async (action) => {
      if (action === "capability") return structuredClone(capability);
      if (action === "receipt")
        return ++reads === 1 ? receipt(plan, "running") : fresh.promise;
      if (action === "progress") return old.promise;
      if (action === "cancel" && stop === "acknowledged")
        return { cancelled: true };
      throw Error("reply unavailable");
    });
    const read = () => x.h.id("rclone-result");
    await until(() => x.has("rclone-result") && !read().props.disabled);
    const first = click(read());
    await until(() => x.calls.some((c) => c.action === "progress"));
    const poll = x.calls.find((c) => c.action === "progress")!;
    await click(x.h.id("rclone-cancel-job"));
    assert.equal(read().props.disabled, false);
    assert.equal(poll.signal?.aborted, true);
    if (stop === "lost") {
      assert.equal(x.has("rclone-cancel-job"), false);
      assert.match(text(x.h.id("rclone-job-status")), /unknown/);
    }
    assert.equal(x.settled.length, 0);
    assert.equal(x.events.at(-1)?.[0]?.jobId, jobId);
    const second = click(read());
    await until(() => reads === 2);
    old.reject(Error("late read"));
    await first;
    assert.equal(read().props.disabled, true);
    assert.equal(x.settled.length, 0);
    fresh.resolve(receipt(plan, "unknown"));
    await second;
    await flush();
    assert.equal(read().props.disabled, false);
    assert.match(text(x.h.id("rclone-job-status")), /unknown/);
    assert.equal(x.events.at(-1)?.[0]?.jobId, jobId);
    assert.equal(x.settled.length, 0);
    assert.deepEqual(
      x.calls.filter((c) => c.action === "cancel").map((c) => c.body),
      [{ jobId }],
    );
    assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  });
}

test("a retired receipt cannot settle a copy after its stop", async (t) => {
  const plan = await fixture();
  const jobId = "4".repeat(48);
  const original = { ...recoveryFromReview(plan, "b".repeat(64)), jobId };
  const stale = Promise.withResolvers<unknown>();
  const x = setup(t, { recoveries: [original] });
  let reads = 0;
  x.respond(async (action) => {
    if (action === "capability") return structuredClone(capability);
    if (action === "receipt") {
      reads++;
      if (reads === 2) return stale.promise;
      return receipt(plan, reads === 1 ? "running" : "unknown");
    }
    if (action === "progress")
      return {
        jobId,
        status: "running",
        bytes: 1,
        transfers: 0,
        checks: 0,
        errors: 0,
        events: 0,
      };
    if (action === "cancel") return { cancelled: true };
    throw Error("unexpected request");
  });
  const read = () => x.h.id("rclone-result");
  await until(() => x.has("rclone-result") && !read().props.disabled);
  await click(read());
  const active = click(read());
  await until(() => reads === 2);
  await click(x.h.id("rclone-cancel-job"));
  stale.resolve(receipt(plan, "succeeded"));
  await active;
  assert.equal(x.settled.length, 0);
  assert.equal(read().props.disabled, false);
  await click(read());
  await flush();
  assert.equal(x.settled.length, 0);
  assert.equal(x.events.at(-1)?.[0]?.jobId, jobId);
  assert.equal(x.calls.filter((c) => c.action === "cancel").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});

test("older retained copies page locally and only an exact receipt enables download", async (t) => {
  const plan = await fixture();
  const jobs = Array.from({ length: 41 }, (_, index) => ({
    ...receipt(plan),
    id: (index + 1).toString(16).padStart(48, "0"),
    planId: (index + 100).toString(16).padStart(48, "0"),
  }));
  const other = receipt(plan);
  other.rclone.source.id = "f-" + "9".repeat(32);
  other.rclone.source.name = "outside.txt";
  const x = setup(t, {
    jobs: [null, other, ...jobs],
    download: async () => new Blob(),
  });
  const rows = () => x.h.nodes().filter((node) => node.type === "li");
  const button = () =>
    rows()[0]!.children.find((node) => node.type === "button")!;
  const older = () => x.h.id("rclone-older");
  const newer = () => x.h.id("rclone-newer");
  const range = () => text(x.h.id("rclone-range"));
  await until(() => rows().length === 20);
  const initial = x.calls.length;
  for (const locale of locales) {
    x.v.props.locale = locale;
    await flush();
    assert.ok(text(newer()).trim());
    assert.ok(text(older()).trim());
    assert.notEqual(text(newer()), text(older()));
  }
  x.v.props.locale = "en";
  await flush();
  assert.equal(newer().props.disabled, true);
  await click(newer());
  assert.equal(range(), "1–20 / 41");
  await click(older());
  assert.equal(range(), "21–40 / 41");
  await click(older());
  assert.equal(range(), "41–41 / 41");
  assert.equal(rows().length, 1);
  assert.equal(older().props.disabled, true);
  await click(older());
  assert.equal(range(), "41–41 / 41");
  assert.ok(!text(rows()[0]!).includes("outside.txt"));
  assert.equal(x.has("rclone-download"), false);
  const stale = button();
  await click(newer());
  await click(stale);
  assert.equal(range(), "21–40 / 41");
  await click(older());
  assert.equal(x.calls.length, initial);
  const read = Promise.withResolvers<unknown>();
  x.respond(async () => read.promise);
  await click(button());
  await until(() => x.calls.length > initial);
  assert.equal(x.calls.at(-1)?.action, "receipt");
  assert.equal(x.calls.at(-1)?.body.jobId, jobs[0]!.id);
  assert.equal(x.has("rclone-download"), false);
  read.resolve(jobs[0]!);
  await until(() => x.has("rclone-download"));
  assert.equal(x.calls.length, initial + 1);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  x.v.props.jobs = jobs.slice(0, 22);
  await flush();
  assert.equal(range(), "21–22 / 22");
  assert.equal(rows().length, 2);
  x.v.props.jobs = jobs.slice(0, 20);
  await flush();
  assert.equal(x.has("rclone-older"), false);
  assert.equal(rows().length, 20);
  x.v.props.jobs = jobs;
  await flush();
  assert.equal(range(), "1–20 / 41");
  assert.equal(x.calls.length, initial + 1);
});

test("Rclone read-only comparison replaces its observation and retires it on a failed recheck", async (t) => {
  const owner = "b".repeat(64),
    session = "a".repeat(64);
  const a = {
    ...recoveryFromReview(await fixture(), owner),
    jobId: "4".repeat(48),
  };
  const original = globalThis.fetch;
  setExpectedSession(session);
  t.after(() => {
    globalThis.fetch = original;
    setExpectedSession("");
  });
  const calls: string[] = [];
  let fail = false;
  globalThis.fetch = async (url, init) => {
    calls.push(String(url));
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
    const response = (value: unknown, status = 200) =>
      new Response(JSON.stringify(value), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    if (url === "/api/rclone/capability") return response(capability);
    assert.equal(url, "/api/rclone/reconcile");
    assert.deepEqual(JSON.parse(String(init?.body)), { jobId: a.jobId });
    return fail
      ? response({ code: "rclone_unavailable" }, 503)
      : response({
          jobId: a.jobId,
          originalStatus: "unknown",
          matches: true,
          observationStatus: "matches",
          exitCode: 0,
          observationOnly: true,
        });
  };
  const x = setup(t, { recoveries: [a], request: rcloneRequest });
  const compare = () => click(x.h.id("rclone-compare"));
  await until(
    () => x.has("rclone-compare") && !x.h.id("rclone-compare").props.disabled,
  );
  await compare();
  assert.ok(x.has("rclone-observation"));
  fail = true;
  await compare();
  assert.ok(x.has("rclone-error"));
  assert.ok(!x.has("rclone-observation"));
  fail = false;
  await compare();
  assert.match(text(x.h.id("rclone-observation")), /not a new success/);
  assert.deepEqual(calls, [
    "/api/rclone/capability",
    ...Array(3).fill("/api/rclone/reconcile"),
  ]);
  assert.equal(x.settled.length, 0);
});
test("Rclone a different outstanding copy cannot inherit a displayed or late comparison", async (t) => {
  const owner = "b".repeat(64);
  const a = {
    ...recoveryFromReview(await fixture(), owner),
    jobId: "4".repeat(48),
  };
  const b = {
    ...recoveryFromReview(await fixture("b"), owner),
    jobId: "7".repeat(48),
  };
  const x = setup(t, { recoveries: [a] });
  const compare = () => click(x.h.id("rclone-compare"));
  await until(
    () => x.has("rclone-compare") && !x.h.id("rclone-compare").props.disabled,
  );
  await compare();
  assert.ok(x.has("rclone-observation"));
  x.v.props.recoveries = [b];
  await flush();
  assert.ok(!x.has("rclone-observation"));
  const deferred = Promise.withResolvers<unknown>();
  x.respond(async () => deferred.promise);
  const response = compare();
  await until(() => x.calls.at(-1)?.body?.jobId === b.jobId);
  x.v.props.recoveries = [a];
  await flush();
  assert.equal(x.calls.at(-1)?.signal?.aborted, true);
  const current = Promise.withResolvers<unknown>();
  x.respond(async () => current.promise);
  const later = compare();
  await until(() => x.calls.at(-1)?.body?.jobId === a.jobId);
  deferred.resolve({
    jobId: b.jobId,
    originalStatus: "unknown",
    matches: true,
    observationStatus: "matches",
    exitCode: 0,
    observationOnly: true,
  });
  await response;
  await flush();
  assert.ok(!x.has("rclone-observation"));
  assert.equal(x.h.id("rclone-compare").props.disabled, true);
  current.resolve({
    jobId: a.jobId,
    originalStatus: "unknown",
    matches: false,
    observationStatus: "not_verified",
    exitCode: 1,
    observationOnly: true,
  });
  await later;
  await flush();
  assert.equal(
    text(x.h.id("rclone-observation")),
    rcloneMessages.en.notVerified,
  );
  assert.equal(x.h.id("rclone-compare").props.disabled, false);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["capability", "reconcile", "reconcile", "reconcile"],
  );
  assert.deepEqual(x.events.at(-1), [a]);
  assert.equal(x.settled.length, 0);
  x.v.props.recoveries = [{ ...a, identityVersion: a.identityVersion + 1 }];
  await flush();
  assert.ok(!x.has("rclone-observation"));
  assert.equal(x.h.id("rclone-compare").props.disabled, true);
  x.v.props.recoveries = [a];
  await flush();
  const previous = Promise.withResolvers<unknown>();
  x.respond(async () => previous.promise);
  const old = compare();
  await until(() => x.calls.length === 5);
  x.v.props.canManage = false;
  await flush();
  assert.equal(x.calls.at(-1)?.signal?.aborted, true);
  previous.resolve({
    jobId: a.jobId,
    originalStatus: "unknown",
    matches: true,
    observationStatus: "matches",
    exitCode: 0,
    observationOnly: true,
  });
  await old;
  await flush();
  assert.ok(!x.has("rclone-observation"));
  assert.deepEqual(x.events.at(-1), [a]);
  assert.equal(x.settled.length, 0);
});

test("local source search narrows the owned catalog without selecting or changing the copy filter", async (t) => {
  const other = { ...file, id: "f-" + "1".repeat(32), name: "plan&Résumé.txt" };
  const excluded = { ...file, id: "f-" + "2".repeat(32), name: "-source.txt" };
  let loads = 0;
  const x = setup(t, {
    loadFiles: async () => {
      loads++;
      return {
        schema: 2,
        storeId: "fs-" + "c".repeat(32),
        version: 1,
        blocked: false,
        observation: "current",
        items: [file, other, excluded],
        stages: [],
        receipts: [],
        limits: FILE_LIMITS,
      };
    },
  });
  const choices = () =>
    x.h
      .nodes()
      .filter((n) => n.type === "option" && n.props.value)
      .map((n) => n.props.value);
  await until(() => choices().length === 2);
  const find = (q: string) => set(x.h.id("rclone-find-source"), q);
  const submit = () =>
    x.h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
  assert.ok(x.has("rclone-find-source"));
  await set(x.h.id("rclone-source"), other.id);
  await find("re\u0301SUME\u0301");
  assert.deepEqual(choices(), [other.id]);
  assert.equal(x.h.id("rclone-source").value, other.id);
  await find("*.txt");
  assert.deepEqual(choices(), []);
  assert.equal(x.has("rclone-source-readiness"), false);
  await find("SOURCE&文");
  assert.deepEqual(choices(), [file.id]);
  assert.equal(x.h.id("rclone-source").value, "");
  await submit();
  await flush();
  assert.equal(loads, 1);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["capability"],
  );
  await find("");
  assert.deepEqual(choices(), [file.id, other.id]);
  await find("文件");
  for (const locale of locales) {
    x.v.props.locale = locale;
    await flush();
    assert.ok(
      x.h
        .nodes()
        .some(
          (n) =>
            n.type === "label" &&
            text(n).trim() === rcloneMessages[locale].findSource,
        ),
    );
  }
  x.v.props.locale = "en";
  await flush();
  await x.prepare();
  assert.equal(loads, 1);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["capability", "preview"],
  );
  assert.deepEqual(x.calls[1]!.body, {
    version: 2,
    file: { fileId: file.id, revision: file.revision, sha256: file.sha256 },
    filter: {},
  });
  await click(x.reviewButton("execute"));
  await until(() => x.has("rclone-job-status"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
});
test("source search is forgotten when the exact selection or owner authority changes", async (t) => {
  const x = setup(t);
  await until(() =>
    x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
  );
  const field = () => x.h.id("rclone-find-source");
  assert.ok(x.has("rclone-find-source"));
  await set(field(), "文件");
  await set(x.h.id("rclone-source"), file.id);
  const original = x.v.props.loadFiles;
  x.v.props.loadFiles = async () => ({
    ...(await original()),
    version: 2,
    items: [{ ...file, revision: 2, name: "renamed.txt" }],
  });
  await click(x.h.id("rclone-refresh"));
  await until(() => x.has("rclone-source-reselect"));
  assert.equal(field().value, "");
  assert.equal(x.h.id("rclone-source").value, "");
  await set(field(), "renamed");
  x.v.props.canManage = false;
  await flush();
  x.v.props.canManage = true;
  await until(() =>
    x.h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
  );
  assert.equal(field().value, "");
  assert.ok(x.calls.every((c) => c.action === "capability"));
});

test("a late Rclone receipt cannot qualify a replacement under the same plan key", async (t) => {
  const plan = await fixture();
  const original = {
    ...recoveryFromReview(plan, "b".repeat(64)),
    jobId: "4".repeat(48),
  };
  for (const [kind, replacement] of Object.entries({
    identity: { ...original, identityVersion: 2 },
    job: { ...original, jobId: "8".repeat(48) },
    actor: { ...original, actor: "actor-" + "7".repeat(24) },
  })) {
    await t.test(kind, async (t) => {
      const response = Promise.withResolvers<unknown>();
      const x = setup(t, { recoveries: [original] });
      x.respond(async (action) =>
        action === "capability"
          ? structuredClone(capability)
          : response.promise,
      );
      await until(
        () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
      );
      const request = click(x.h.id("rclone-result"));
      await until(() => x.calls.at(-1)?.action === "receipt");
      x.v.props.recoveries = [replacement];
      await flush();
      response.resolve(receipt(plan));
      await request;
      await flush();
      assert.equal(x.settled.length, 0);
      assert.deepEqual(x.events.at(-1), [replacement]);
      assert.equal(x.h.id("rclone-result").props.disabled, true);
      assert.equal(x.calls.at(-1)?.signal?.aborted, true);
      assert.equal(x.has("rclone-download"), false);
      x.v.props.sessionStamp = "c".repeat(64);
      x.v.props.identityVersion = 4;
      x.v.props.recoveries = [original];
      await until(
        () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
      );
      assert.equal(x.calls.filter((v) => v.action === "receipt").length, 1);
      await click(x.h.id("rclone-result"));
      await until(() => x.settled.length === 1);
      assert.equal(x.settled[0]!.e.identityVersion, original.identityVersion);
      assert.equal(x.calls.filter((v) => v.action === "receipt").length, 2);
      assert.ok(
        x.calls.every(({ action }) =>
          ["receipt", "capability"].includes(action),
        ),
      );
    });
  }
});

test("an Rclone receipt retired by a different source stays retired on return", async (t) => {
  const a = await fixture();
  const b = await fixture("b");
  const owner = "b".repeat(64);
  const first = { ...recoveryFromReview(a, owner), jobId: receipt(a).id };
  const next = { ...recoveryFromReview(b, owner), jobId: receipt(b).id };
  const response = Promise.withResolvers<unknown>();
  const x = setup(t, { recoveries: [first] });
  x.respond(async (action) =>
    action === "capability" ? structuredClone(capability) : response.promise,
  );
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  const request = click(x.h.id("rclone-result"));
  await until(() => x.calls.at(-1)?.action === "receipt");
  x.v.props.recoveries = [next];
  await flush();
  x.v.props.recoveries = [first];
  await flush();
  response.resolve(receipt(a));
  await request;
  await flush();
  assert.equal(x.settled.length, 0);
  assert.deepEqual(x.events.at(-1), [first]);
  assert.equal(x.calls.at(-1)?.signal?.aborted, true);
  assert.equal(x.h.id("rclone-result").props.disabled, false);
  await click(x.h.id("rclone-result"));
  assert.equal(x.settled.length, 1);
  assert.ok(
    x.calls.every(({ action }) => ["receipt", "capability"].includes(action)),
  );
});
for (const mode of [
  "offline",
  "unavailable",
  "missing",
  "store",
  "absent",
  "same",
] as const) {
  test(
    "Rclone owner catalog refresh requalifies copies: " + mode,
    async (t) => {
      const plan = await fixture();
      const result = receipt(plan);
      let downloads = 0;
      const x = setup(t, {
        jobs: [result],
        download: async () => {
          downloads++;
          throw new Error("stop at controlled download boundary");
        },
      });
      const rows = () => x.h.nodes().filter((row) => row.type === "li");
      const history = () =>
        rows()[0]!.children.find((node) => node.type === "button")!;
      await until(() => rows().length === 1);
      x.respond(async (action) => {
        if (action === "capability") {
          if (mode === "offline") throw Error("offline");
          if (mode === "unavailable")
            return {
              ...capability,
              available: false,
              component: {
                ...capability.component,
                version: "",
                sha256: "",
                backends: null,
              },
            };
          return structuredClone(capability);
        }
        if (action === "receipt") return result;
        throw Error("unexpected action");
      });
      await set(x.h.id("rclone-source"), file.id);
      await click(history());
      await until(() => x.has("rclone-download"));
      const staleDownload = x.h.id("rclone-download").props.onClick;
      const staleHistory = history().props.onClick;
      const load = x.v.props.loadFiles;
      x.v.props.loadFiles = async () => {
        if (mode === "missing") throw new Error("catalog unavailable");
        const snapshot = await load();
        return {
          ...snapshot,
          ...(mode === "store" ? { storeId: "fs-" + "d".repeat(32) } : {}),
          ...(mode === "absent" ? { items: [] } : {}),
        };
      };
      await click(x.h.id("rclone-refresh"));
      await flush();
      if (mode === "same") {
        assert.equal(x.h.id("rclone-source").value, file.id);
        assert.equal(rows().length, 1);
        await staleDownload();
        assert.equal(downloads, 0);
        await click(x.h.id("rclone-download"));
        assert.equal(downloads, 1);
        return;
      }
      if (mode === "store" || mode === "unavailable")
        assert.equal(rows().length, 1);
      else assert.equal(rows().length, 0);
      assert.ok(!x.has("rclone-download"));
      assert.ok(!x.has("rclone-source-readiness"));
      await staleDownload();
      await staleHistory();
      await flush();
      assert.equal(downloads, 0);
      assert.equal(x.calls.filter((c) => c.action === "receipt").length, 1);
      x.v.props.loadFiles = load;
      x.respond(async (action) =>
        action === "capability" ? structuredClone(capability) : result,
      );
      await click(x.h.id("rclone-refresh"));
      await until(() => rows().length === 1);
      assert.equal(x.h.id("rclone-source").value, "");
      assert.ok(!x.has("rclone-download"));
      await click(history());
      await until(() => x.has("rclone-download"));
      await staleDownload();
      assert.equal(downloads, 0);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["capability", "receipt", "capability", "capability", "receipt"],
      );
    },
  );
}

test("a failed catalog refresh cannot discard a pending original or reissue it", async (t) => {
  const plan = await fixture(),
    original = {
      ...recoveryFromReview(plan, "b".repeat(64)),
      jobId: receipt(plan).id,
    };
  const x = setup(t, { recoveries: [original] });
  await until(
    () => x.has("rclone-result") && !x.h.id("rclone-result").props.disabled,
  );
  x.v.props.loadFiles = async () => {
    throw Error("unavailable");
  };
  await click(x.h.id("rclone-refresh"));
  await flush();
  assert.deepEqual(x.events.at(-1), [original]);
  assert.ok(x.has("rclone-result"));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["capability", "capability"],
  );
});

test("Rclone stop action belongs only to a currently verified running copy", async (t) => {
  for (const mode of [
    "lost then running",
    "lost then unknown",
    "lost then failed read",
    "other copy",
    "owner",
    "identity",
    "read only",
    "temporary hold",
    "read failure",
    "session",
  ]) {
    await t.test(mode, async (t) => {
      const a = await fixture(),
        b = await fixture("b");
      const owner = "b".repeat(64),
        session = "a".repeat(64);
      const first = receipt(a, "running"),
        second = receipt(b, "running");
      const deferred = Promise.withResolvers<Response>();
      const queue = Promise.withResolvers<void>();
      const mutations: [string, string][] = [];
      const reads: string[] = [];
      const states: boolean[][] = [];
      const lost = mode.startsWith("lost");
      const switched = mode === "other copy";
      const recoveries = switched
        ? [a, b].map((plan) => ({
            ...recoveryFromReview(plan, owner),
            jobId: receipt(plan).id,
          }))
        : [];
      setExpectedSession(session);
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, opts: RequestInit) => {
          const action = url.slice("/api/rclone/".length);
          const body = opts.body && JSON.parse(String(opts.body));
          if (action === "capability") return Response.json(capability);
          assert.equal(
            new Headers(opts.headers).get("X-Happy-Session"),
            session,
          );
          assert.equal(opts.method, "POST");
          if (action === "preview") return Response.json(a);
          if (action === "execute") {
            mutations.push([action, body.reviewId]);
            assert.equal(body.confirm, true);
            return Response.json(first);
          }
          if (action === "cancel") {
            mutations.push([action, body.jobId]);
            if (lost) throw Error("cancel reply lost");
            return Response.json({ cancelled: true });
          }
          if (action === "receipt") {
            reads.push(body.jobId);
            if (mode === "read failure") {
              if (reads.length === 1) throw Error("receipt unavailable");
              return deferred.promise;
            }
            if (lost) return deferred.promise;
            return Response.json(body.jobId === first.id ? first : second);
          }
          assert.equal(action, "progress");
          return Response.json({
            jobId: body.jobId,
            status: "running",
            bytes: 0,
            transfers: 0,
            checks: 0,
            errors: 0,
            events: 0,
          });
        },
      );
      const x = setup(t, {
        recoveries,
        onMutationState: (...state: boolean[]) => states.push(state),
        request: async (...args: Parameters<typeof rcloneRequest>) => {
          if (args[0] === "cancel" && !lost && !switched) await queue.promise;
          return rcloneRequest(...args);
        },
      });
      const open = (plan: RcloneReview) =>
        click(
          x.h.nodes().find((n) => n.props["data-rclone-plan"] === plan.id)!,
        );
      if (switched) {
        await until(() => !x.h.id("rclone-result").props.disabled);
        await open(a);
      } else {
        await x.prepare();
        await click(x.reviewButton("execute"));
        await until(() => x.has("rclone-cancel-job"));
        assert.deepEqual(mutations, [["execute", a.id]]);
      }
      const originalClick = x.h.id("rclone-cancel-job").props.onClick;
      if (switched) {
        await open(b);
        await originalClick();
        assert.deepEqual(mutations, []);
        await click(x.h.id("rclone-cancel-job"));
        assert.deepEqual(mutations, [["cancel", second.id]]);
        return;
      }
      if (mode === "read failure") {
        await click(x.h.id("rclone-result"));
        assert.equal(x.has("rclone-cancel-job"), false);
        await open(a);
        await until(() => reads.length === 2);
        assert.equal(x.has("rclone-cancel-job"), false);
        deferred.resolve(Response.json(receipt(a, "unknown")));
        await until(() => !x.h.id("rclone-result").props.disabled);
        assert.deepEqual(mutations, [["execute", a.id]]);
        assert.equal(x.events.at(-1)?.[0]?.jobId, first.id);
        return;
      }
      const stopping = click(x.h.id("rclone-cancel-job"));
      if (!lost) {
        await flush();
        if (mode === "owner") x.v.props.ownerStamp = "c".repeat(64);
        if (mode === "session") x.v.props.sessionStamp = "c".repeat(64);
        if (mode === "identity") x.v.props.identityVersion++;
        if (mode === "read only" || mode === "temporary hold")
          x.v.props.canManage = false;
        await flush();
        if (mode === "temporary hold") x.v.props.canManage = true;
        await flush();
        queue.resolve();
        await stopping;
        assert.deepEqual(mutations, [["execute", a.id]]);
        assert.equal(x.has("rclone-cancel-job"), false);
        assert.equal(x.settled.length, 0);
        return;
      }
      await stopping;
      assert.deepEqual(mutations, [
        ["execute", a.id],
        ["cancel", first.id],
      ]);
      assert.equal(x.has("rclone-cancel-job"), false);
      const reading = open(a);
      await until(() => reads.length === 1);
      await flush();
      assert.equal(
        x.has("rclone-cancel-job"),
        false,
        "the old running receipt is not fresh",
      );
      assert.match(text(x.h.id("rclone-job-status")), /unknown/);
      assert.deepEqual(states.at(-1), [false, true, false]);
      await originalClick();
      if (mode === "lost then failed read")
        deferred.reject(Error("read failed"));
      else
        deferred.resolve(
          Response.json(
            mode === "lost then running" ? first : receipt(a, "unknown"),
          ),
        );
      await reading;
      await until(() => !x.h.id("rclone-result").props.disabled);
      assert.equal(x.has("rclone-cancel-job"), mode === "lost then running");
      await originalClick();
      assert.deepEqual(mutations, [
        ["execute", a.id],
        ["cancel", first.id],
      ]);
      assert.deepEqual(reads, [first.id]);
      assert.equal(x.events.at(-1)?.[0]?.jobId, first.id);
      assert.equal(x.settled.length, 0);
    });
  }
});

for (const mode of [
  "exact",
  "catalog advanced",
  "catalog rollback",
  "state rollback",
  "other owner",
  "new session",
  "new identity",
  "deactivated",
  "absent",
  "store",
  "source",
  "blocked",
  "offline",
  "duplicate",
  "newer",
  "different actor",
  "different run",
  "different time",
  "unqualified",
  "changed during read",
  "owner during read",
  "newer after",
  "later regression",
]) {
  test(
    "Rclone historical download after configuration refresh: " + mode,
    async (t) => {
      const plan = await fixture();
      const original = receipt(plan);
      const newer = receipt(await fixture("b"));
      const attempts: string[] = [];
      const x = setup(t, {
        jobs: [original],
        download: async (job: typeof original) => {
          attempts.push(job.id);
          throw Error("controlled read boundary");
        },
      });
      const history = () => x.h.nodes().find((n) => n.type === "li");
      await until(() => !!history());
      x.respond(async (action) => {
        if (action === "capability") return structuredClone(capability);
        if (action === "receipt") return original;
        throw Error("unexpected request");
      });
      if (mode !== "unqualified") {
        await click(history()!.children.find((n) => n.type === "button")!);
        await until(() => x.has("rclone-download"));
      }
      const stale = x.has("rclone-download")
        ? x.h.id("rclone-download").props.onClick
        : undefined;
      const props = x.v.props;
      const load = props.loadFiles;
      const next = await load();
      const gate = Promise.withResolvers<unknown>();
      let reads = 0;
      props.loadFiles = async () => {
        reads++;
        return gate.promise;
      };
      if (mode === "absent") props.jobs = [];
      if (mode === "duplicate") props.jobs = [original, original];
      if (mode === "newer") props.jobs = [original, newer];
      if (mode === "different actor")
        props.jobs = [{ ...original, actor: "actor-" + "7".repeat(24) }];
      if (mode === "different time")
        props.jobs = [{ ...original, at: "2025-07-03T12:35:02Z" }];
      if (mode === "different run")
        props.jobs = [
          {
            ...original,
            rclone: { ...original.rclone, componentJobId: "c".repeat(32) },
          },
        ];
      if (mode === "other owner") props.ownerStamp = "d".repeat(64);
      if (mode === "new session") props.sessionStamp = "e".repeat(64);
      if (mode === "new identity") props.identityVersion++;
      if (mode === "deactivated") props.active = false;
      props.version = mode === "state rollback" ? 1 : 3;
      await flush();
      assert.ok(!x.has("rclone-download"));
      await stale?.();
      if (mode !== "deactivated") await until(() => reads === 1);
      if (mode === "changed during read") props.jobs = [original, newer];
      if (mode === "owner during read") props.ownerStamp = "d".repeat(64);
      if (mode === "store") next.storeId = "fs-" + "d".repeat(32);
      if (mode === "source") next.items = [{ ...file, revision: 2 }];
      if (mode === "catalog advanced") next.version++;
      if (mode === "catalog rollback") next.version--;
      if (mode === "blocked") next.blocked = true;
      if (mode === "offline") gate.reject(Error("no catalog"));
      else gate.resolve(next);
      await flush();
      await until(
        () => !x.h.id("rclone-refresh").props.disabled || !props.active,
      );
      const keep = [
        "exact",
        "catalog advanced",
        "newer after",
        "later regression",
      ].includes(mode);
      await stale?.();
      assert.deepEqual(attempts, []);
      assert.equal(x.has("rclone-download"), keep);
      if (mode === "newer after" || mode === "later regression") {
        const earlier = x.h.id("rclone-download").props.onClick;
        if (mode === "newer after") props.jobs = [original, newer];
        else {
          props.loadFiles = async () => ({ ...next, version: 0 });
          await click(x.h.id("rclone-refresh"));
        }
        await flush();
        await earlier();
        assert.deepEqual(attempts, []);
        assert.ok(!x.has("rclone-download"));
      } else if (keep) {
        assert.match(text(x.h.id("rclone-job-status")), /verified/);
        await click(x.h.id("rclone-download"));
        assert.deepEqual(attempts, [original.id]);
      }
      assert.deepEqual(
        x.calls.filter((c) => c.action !== "capability").map((c) => c.action),
        mode === "unqualified" ? [] : ["receipt"],
      );
      assert.equal(x.settled.length, 0);
    },
  );
}

for (const other of [false, true]) {
  test(
    "Rclone failed receipt read retires the current verdict: " +
      (other ? "another copy" : "same copy"),
    async (t) => {
      const a = receipt(await fixture());
      const b = receipt(await fixture("b"));
      const target = other ? b : a;
      const requests: string[] = [];
      let fail = false;
      setExpectedSession("a".repeat(64));
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          const action = url.slice("/api/rclone/".length);
          const body = init.body && JSON.parse(String(init.body));
          requests.push(action + ":" + (body?.jobId ?? ""));
          if (action === "capability") return Response.json(capability);
          assert.equal(
            new Headers(init.headers).get("X-Happy-Session"),
            "a".repeat(64),
          );
          if (action === "reconcile")
            return Response.json({
              jobId: a.id,
              originalStatus: "succeeded",
              matches: true,
              observationStatus: "matches",
              exitCode: 0,
              observationOnly: true,
            });
          assert.equal(action, "receipt");
          if (fail)
            return Response.json(
              { code: "rclone_unavailable" },
              { status: 503 },
            );
          return Response.json(body.jobId === a.id ? a : b);
        },
      );
      const downloads: string[] = [];
      const x = setup(t, {
        jobs: [b, a],
        request: rcloneRequest,
        download: async (j: typeof a) => {
          downloads.push(j.id);
          throw Error("controlled download boundary");
        },
      });
      const rows = () => x.h.nodes().filter((n) => n.type === "li");
      const history = (i: number) =>
        rows()[i]!.children.find((n) => n.type === "button")!;
      const read = () => click(x.h.id("rclone-result"));
      const status = () => text(x.h.id("rclone-job-status"));
      const success = () =>
        x.h
          .nodes()
          .some(
            (n) => n.type === "p" && text(n) === rcloneMessages.en.succeeded,
          );
      await until(() => rows().length === 2);
      await click(history(0));
      await until(() => x.has("rclone-download"));
      assert.equal(status(), rcloneMessages.en.succeeded);
      await click(x.h.id("rclone-compare"));
      assert.ok(x.has("rclone-observation"));
      const stale = x.h.id("rclone-download").props.onClick;
      fail = true;
      if (other) await click(history(1));
      else await read();
      await until(() => x.has("rclone-error"));
      for (let i = 0; i < 2; i++) {
        if (i) await read();
        assert.equal(
          text(x.h.id("rclone-error")),
          rcloneMessages.en.readFailed,
        );
        assert.equal(success(), false);
        assert.notEqual(status(), rcloneMessages.en.succeeded);
        assert.equal(x.has("rclone-observation"), false);
        assert.equal(x.has("rclone-download"), false);
        assert.equal(x.h.id("rclone-result").props.disabled, false);
        assert.equal(rows().length, 2);
        await stale();
      }
      fail = false;
      await read();
      assert.equal(status(), rcloneMessages.en.succeeded);
      assert.equal(x.has("rclone-download"), true);
      await stale();
      assert.deepEqual(downloads, []);
      await click(x.h.id("rclone-download"));
      assert.deepEqual(downloads, [target.id]);
      assert.deepEqual(requests, [
        "capability:",
        "receipt:" + a.id,
        "reconcile:" + a.id,
        ...Array(3).fill("receipt:" + target.id),
      ]);
    },
  );
}

for (const outcome of [
  "succeeded",
  "unknown",
  "running",
  "outage",
  "other run",
  "other actor",
  "other time",
  "other job",
  "session",
]) {
  test(
    "Rclone completion between receipt and progress: " + outcome,
    async (t) => {
      const plan = await fixture(),
        first = receipt(plan, "running");
      const owner = "b".repeat(64),
        session = "a".repeat(64);
      const original = { ...recoveryFromReview(plan, owner), jobId: first.id };
      const progress = Promise.withResolvers<Response>(),
        final = Promise.withResolvers<Response>();
      const reads: string[] = [];
      setExpectedSession(session);
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          const action = url.slice("/api/rclone/".length);
          if (action === "capability") return Response.json(capability);
          const body = JSON.parse(String(init.body));
          reads.push(action);
          assert.deepEqual(body, { jobId: first.id });
          assert.equal(
            new Headers(init.headers).get("X-Happy-Session"),
            session,
          );
          if (action === "progress") return progress.promise;
          assert.equal(action, "receipt");
          if (reads.length === 4 && outcome === "outage")
            return Response.json({ ...receipt(plan), at: first.at });
          return reads.length === 1 ? Response.json(first) : final.promise;
        },
      );
      const x = setup(t, {
        request: rcloneRequest,
        recoveries: [original],
        download: async () => {
          throw Error("no download");
        },
      });
      await until(() => !x.h.id("rclone-result").props.disabled);
      const pending = click(x.h.id("rclone-result"));
      await until(() => reads.length === 2 && x.has("rclone-cancel-job"));
      const stale = x.h.id("rclone-cancel-job").props.onClick;
      progress.resolve(
        Response.json({
          jobId: first.id,
          status: outcome === "succeeded" ? "unknown" : "succeeded",
          bytes: file.bytes,
          transfers: 1,
          checks: 0,
          errors: 0,
          events: 1,
        }),
      );
      await flush();
      assert.equal(x.has("rclone-cancel-job"), false);
      assert.equal(x.has("rclone-download"), false);
      await stale();
      assert.deepEqual(reads, ["receipt", "progress", "receipt"]);
      assert.equal(x.settled.length, 0);
      if (outcome === "session") {
        x.v.props.sessionStamp = "d".repeat(64);
        await flush();
      }
      const terminal = receipt(
        plan,
        outcome === "running" || outcome === "unknown" ? outcome : "succeeded",
      );
      terminal.at = first.at;
      if (outcome === "other run")
        terminal.rclone.componentJobId = "1".repeat(32);
      if (outcome === "other time")
        terminal.at = new Date(Date.parse(first.at) + 5000).toISOString();
      if (outcome === "other actor") terminal.actor = "actor-" + "1".repeat(24);
      if (outcome === "other job") terminal.id = "3".repeat(48);
      final.resolve(
        outcome === "outage"
          ? Response.json({ code: "rclone_unavailable" }, { status: 503 })
          : Response.json(terminal),
      );
      await pending;
      await flush();
      await stale();
      assert.equal(x.has("rclone-cancel-job"), false);
      assert.equal(x.has("rclone-download"), outcome === "succeeded");
      assert.equal(x.settled.length, outcome === "succeeded" ? 1 : 0);
      if (outcome !== "succeeded")
        assert.equal(x.h.id("rclone-result").props.disabled, false);
      assert.deepEqual(reads, ["receipt", "progress", "receipt"]);
      if (outcome === "outage") {
        await click(x.h.id("rclone-result"));
        assert.deepEqual(reads, ["receipt", "progress", "receipt", "receipt"]);
        assert.equal(x.settled.length, 1);
        assert.ok(x.has("rclone-download"));
      }
    },
  );
}
test("actual App releases only an exact Rclone source refusal and requires a new source read", async (t) => {
  for (const mode of [
    "changed",
    "wrong status",
    "wrong code",
    "public job",
    "earlier execute",
    "preview",
    "version",
    "identity",
    "wrong shape",
    "lost",
    "same code message",
  ]) {
    await t.test(mode, async (t) => {
      const state = {
        schema: 25,
        version: 2,
        appliedVersion: 2,
        identityVersion: 3,
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        canManageAccounts: true,
        canWrite: true,
        writeBlocked: false,
        services: [],
        snapshots: [],
        audit: [],
        runtime: {},
        jobs: [] as unknown[],
        fileBrowser: { available: true, initialized: true, blocked: false },
      };
      const calls: string[] = [];
      const plan = await fixture();
      const req = async (path: string) => {
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(state);
        throw Error(path);
      };
      const h = harness(req, undefined, {
        api: { APIError, setExpectedSession },
        routes: ["rclone"],
        components: ["./RcloneManagement.vue"],
        randomUUID: () => "abababab-abab-abab-abab-abababababab",
        expose: ["rcloneRecoveries", "prefs", "mutations", "publishState"],
      });
      let revision = 1;
      let oldError: unknown;
      let prior = false;
      let previews = 0;
      const next = await fixture("b");
      next.file.revision = 2;
      next.digest = await (
        await import("../src/rclone-model.ts")
      ).rcloneReviewDigest(next);

      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, opts: RequestInit) => {
          if (!prior) calls.push(url);
          const reply = (v: unknown, status = 200) => {
            const body = JSON.stringify(v);
            return new Response(body, {
              status,
              headers: {
                "Content-Type": "application/json",
                "Content-Length": String(Buffer.byteLength(body)),
              },
            });
          };
          if (prior) return reply({ code: "rclone_source_changed" }, 409);
          if (url === "/api/rclone/capability") return reply(capability);
          if (url === "/api/files")
            return reply({
              schema: 2,
              storeId: "fs-" + "c".repeat(32),
              version: revision,
              blocked: false,
              observation: "current",
              items: [{ ...file, revision }],
              stages: [],
              receipts: [],
              limits: FILE_LIMITS,
            });
          if (url === "/api/rclone/preview") {
            previews++;
            assert.equal(JSON.parse(String(opts.body)).file.revision, revision);
            return reply(revision === 1 ? plan : next);
          }
          assert.equal(url, "/api/rclone/execute");
          assert.equal(JSON.parse(String(opts.body)).reviewId, plan.id);
          if (mode === "public job") {
            state.jobs = [receipt(plan, "running")];
            root.publishState(structuredClone(state));
            await flush();
          }
          if (mode === "version" || mode === "identity") {
            if (mode === "version") state.version = state.appliedVersion = 3;
            else state.identityVersion++;
            root.publishState(structuredClone(state));
            await flush();
          }
          if (oldError) throw oldError;
          if (mode === "wrong shape")
            return reply({ code: "rclone_source_changed", extra: true }, 409);
          if (mode === "lost") throw Error("offline");
          if (mode === "same code message")
            throw new APIError("rclone_source_changed");
          return reply(
            {
              code:
                mode === "wrong code"
                  ? "approval_consumed"
                  : "rclone_source_changed",
            },
            mode === "wrong status" ? 503 : 409,
          );
        },
      );
      const v = h.mount("App.vue");
      t.after(() => {
        v.app.unmount();
        setExpectedSession("");
      });
      await flush();
      const root = v.exposed.value.testState;
      root.prefs.locale = "en";
      await click(h.id("nav-rclone"));
      await until(() =>
        h.nodes().some((n) => n.type === "option" && n.props.value === file.id),
      );
      await set(h.id("rclone-source"), file.id);
      const walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
      const form = walk(h.id("rclone-management")).find(
        (n) => n.type === "form",
      )!;
      await form.props.onSubmit({ preventDefault() {} });
      await until(() => h.nodes().some((n) => n.props.id === "rclone-review"));
      if (mode === "preview" || mode === "earlier execute") {
        prior = true;
        const signal = new AbortController().signal;
        const request =
          mode === "preview"
            ? rcloneRequest(
                "preview",
                {
                  version: 2,
                  file: { fileId: file.id, revision: 1, sha256: file.sha256 },
                  filter: {},
                },
                signal,
              )
            : rcloneRequest(
                "execute",
                {
                  reviewId: plan.id,
                  key: "k-" + "ab".repeat(16),
                  confirm: true,
                },
                signal,
                () => {},
              );
        oldError = await request.catch((e) => e);
        assert.ok(
          oldError instanceof APIError &&
            oldError.code === "rclone_source_changed",
        );
        prior = false;
      }
      await click(
        walk(h.id("rclone-review")).find(
          (n) => n.type === "button" && text(n) === messages.en.execute,
        )!,
      );
      await flush();
      assert.equal(calls.filter((u) => u === "/api/rclone/execute").length, 1);
      assert.equal(
        root.rcloneRecoveries.value.length,
        mode === "changed" ? 0 : 1,
      );
      if (mode === "public job")
        assert.equal(root.rcloneRecoveries.value[0].jobId, "4".repeat(48));
      if (mode === "changed") {
        assert.equal(root.mutations.unknown, false);
        assert.ok(
          !h
            .nodes()
            .some((n) => n.type === "option" && n.props.value === file.id),
        );
        assert.ok(h.id("rclone-source-reselect"));
        assert.equal(previews, 1);
        assert.equal(calls.filter((u) => u === "/api/files").length, 1);
        revision++;
        await click(h.id("rclone-refresh"));
        await until(() =>
          h
            .nodes()
            .some((n) => n.type === "option" && n.props.value === file.id),
        );
        assert.equal(previews, 1);
        await set(h.id("rclone-source"), file.id);
        await form.props.onSubmit({ preventDefault() {} });
        await until(() =>
          h.nodes().some((n) => n.props.id === "rclone-review"),
        );
        assert.equal(previews, 2);
        assert.equal(
          calls.filter((u) => u === "/api/rclone/execute").length,
          1,
        );
      }
    });
  }
});

for (const mode of ["receipt", "other-owner", "missing-catalog"] as const) {
  test(
    "Rclone reads retained local receipts while the component is unavailable: " +
      mode,
    async (t) => {
      const plan = await fixture();
      const completed = receipt(plan);
      const unresolved = {
        ...recoveryFromReview(plan, "b".repeat(64)),
        planId: "d".repeat(48),
      };
      const unrelated = receipt(plan);
      unrelated.rclone.source.id = "f-" + "9".repeat(32);
      unrelated.rclone.source.name = "other-owner.txt";
      const x = setup(t, {
        active: false,
        jobs: [unrelated, completed],
        recoveries: [unresolved],
        download: async () => assert.fail("offline result may not download"),
      });
      const catalog = x.v.props.loadFiles;
      let catalogReads = 0;
      x.v.props.loadFiles = async () => {
        catalogReads++;
        if (mode === "missing-catalog")
          throw Error("owned file catalog unavailable");
        const snapshot = await catalog();
        return mode === "other-owner" ? { ...snapshot, items: [] } : snapshot;
      };
      x.respond(async (action) => {
        if (action === "capability")
          return {
            ...capability,
            available: false,
            component: {
              ...capability.component,
              version: "",
              sha256: "",
              backends: null,
            },
          };
        if (action === "receipt") return completed;
        return assert.fail("unexpected offline request: " + action);
      });
      x.v.props.active = true;
      const offline = () =>
        x.h
          .nodes()
          .some((n) => n.type === "p" && text(n) === rcloneMessages.en.missing);
      await until(offline);
      const reading = () => x.h.id("rclone-refresh").props.disabled;
      await until(() => !reading());
      assert.equal(catalogReads, 1);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["capability"],
      );
      assert.ok(
        !x.h
          .nodes()
          .some(
            (n) => n.type === "span" && text(n).includes("other-owner.txt"),
          ),
      );
      const history = () =>
        x.h.nodes().find((n) => n.props.class === "rclone-history");
      assert.equal(!!history(), mode === "receipt");
      assert.deepEqual(x.events.at(-1), [unresolved]);
      assert.equal(x.has("rclone-download"), false);
      if (mode !== "receipt") return;
      assert.equal(x.h.id("rclone-preview").props.disabled, true);
      assert.equal(x.h.id("rclone-source").value, "");
      const rows = history()!.children.filter((n) => n.type === "li");
      assert.equal(rows.length, 1);
      const read = rows[0]!.children.find((n) => n.type === "button");
      assert.ok(read);
      await click(read);
      assert.equal(
        text(x.h.id("rclone-job-status")),
        rcloneMessages.en.succeeded,
      );
      assert.deepEqual(
        x.calls.map(({ action, body }) => [action, body]),
        [
          ["capability", undefined],
          ["receipt", { jobId: completed.id }],
        ],
      );
      assert.equal(x.h.id("rclone-compare").props.disabled, true);
      assert.equal(x.has("rclone-download"), false);
      assert.equal(x.has("rclone-cancel-job"), false);
      assert.deepEqual(x.events.at(-1), [unresolved]);
      assert.equal(x.settled.length, 0);
      // The previous detached control may not obtain the old owner’s receipt.
      x.v.props.loadFiles = async () => ({ ...(await catalog()), items: [] });
      x.v.props.ownerStamp = "e".repeat(64);
      await until(() => !reading());
      assert.equal(history(), undefined);
      await click(read);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["capability", "receipt", "capability"],
      );
    },
  );
}
