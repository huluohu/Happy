/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic owned Vue renderer and API fixture, not browser/server qualification. */
import test from "node:test";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { MutationRegistry } from "../src/mutation-registry.ts";
import assert from "node:assert/strict";
import { harness, flush, set } from "./auth-static-harness.ts";
import { messages, localeKeys } from "../src/locales.ts";
class EndpointError extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}
const spec = () => ({
  name: "old-task",
  type: "service_status",
  service: "missing-service",
  enabled: false,
  timing: { mode: "interval", zone: "UTC", everySeconds: 60 },
  until: new Date(Date.now() + 86400000).toISOString(),
});
function setup(options: any = {}) {
  const item = {
    spec: spec(),
    revision: 2,
    condition: "disabled",
    ...(options.instanceId ? { instanceId: options.instanceId } : {}),
  };
  const calls: any[] = [];
  let items: any[] = options.items ?? [item];
  let plan: any;
  let version = options.version ?? 3;
  const pending: any[] = [];
  const recoveries: any[] = [];
  const unauthorized: any[] = [];
  const host = harness(
    async (path, body) => {
      calls.push({ path, body });
      if (path === "schedules")
        return {
          version,
          status: "ready",
          items,
          runs: options.runs ?? [],
        };
      if (path === "schedules/remove-preview") {
        if (options.waitPreview) await new Promise((r) => pending.push(r));
        if (options.previewError) throw Error(options.previewError);
        plan = {
          id: "remove-p",
          operation: "remove",
          version: 3,
          configVersion: 2,
          before: item.spec,
          instanceId: item.instanceId ?? null,
          revision: 2,
          expires: new Date(Date.now() + 60000).toISOString(),
        };
        return plan;
      }
      if (path === "schedules/remove-cancel") {
        if (options.waitCancel) await new Promise((r) => pending.push(r));
        return { ok: true };
      }
      if (path === "schedules/remove-execute") {
        if (options.waitExecute) await new Promise((r) => pending.push(r));
        if (options.lose) throw Error("response_lost");
        if (options.executeError) throw new EndpointError(options.executeError);
        if (options.receiptMissing && path.endsWith("remove-receipt"))
          throw Error("schedule_receipt_missing");
        if (!options.unknown) {
          items = options.replacement ?? [];
          version = Math.max(version, 4);
        }
        return {
          id: "receipt",
          planId: "remove-p",
          operation: "remove",
          name: "old-task",
          instanceId: item.instanceId ?? null,
          revision: 2,
          status: options.unknown ? "unknown" : "succeeded",
          version: 4,
        };
      }
      if (path === "schedules/remove-receipt") {
        if (options.receiptMissing && path.endsWith("remove-receipt"))
          throw Error("schedule_receipt_missing");
        if (!options.unknown) {
          items = options.replacement ?? [];
          version = Math.max(version, 4);
        }
        return {
          id: "receipt",
          planId: "remove-p",
          operation: "remove",
          name: "old-task",
          instanceId: item.instanceId ?? null,
          revision: 2,
          status: options.unknown ? "unknown" : "succeeded",
          version: 4,
        };
      }
      throw Error(path);
    },
    options.transaction,
    { components: ["./ApprovalReview.vue"], api: { APIError: EndpointError } },
  );
  const view = host.mount("ScheduleView.vue", {
    locale: options.locale ?? "en",
    active: true,
    blocked: false,
    recovery: options.recovery ?? null,
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      canManageSchedules: options.owner !== false,
      writeBlocked: false,
      services: [],
    },
    onRecovery: (v: any) => recoveries.push(v),
    onMutationState: options.onMutationState,
    onReceipt: options.onReceipt,
    onUnauthorized: () => unauthorized.push(true),
  });
  return { host, view, calls, pending, recoveries, item, unauthorized };
}
const text = (x: ReturnType<typeof setup>) =>
  x.host
    .nodes()
    .map((n) => n.text ?? "")
    .join(" ");
function button(x: ReturnType<typeof setup>, label: string) {
  return x.host
    .nodes()
    .filter(
      (n) =>
        n.type === "button" &&
        (n.text === label || n.children.some((c) => c.text === label)),
    )
    .at(-1)!;
}
const remove = (x: ReturnType<typeof setup>) =>
  x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        String(n.props.id ?? "").startsWith("schedule-remove-"),
    )!;
test("mounted disabled orphan removal has separate exact review and original cancel focus", async () => {
  const x = setup();
  try {
    await flush();
    const trigger = remove(x);
    assert.ok(trigger);
    trigger.focus();
    await trigger.props.onClick();
    await flush();
    assert.deepEqual(
      JSON.parse(
        JSON.stringify(
          x.calls.find((c) => c.path.endsWith("remove-preview")).body,
        ),
      ),
      { version: 3, name: "old-task", revision: 2, instanceId: null },
    );
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
    assert.ok(text(x).includes("matching release"));
    button(x, messages.en.cancel).focus();
    await button(x, messages.en.cancel).props.onClick();
    await flush();
    assert.equal(x.host.focused, trigger.props.id);
  } finally {
    x.view.app.unmount();
  }
});
test("mounted double removal click sends one key and row disappearance restores heading", async () => {
  const x = setup({ waitExecute: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    const action = button(x, "Remove schedule");
    assert.ok(action);
    action.focus();
    const a = action.props.onClick();
    const b = action.props.onClick();
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
    x.pending.shift()();
    await Promise.all([a, b]);
    await flush();
    assert.equal(remove(x), undefined);
    assert.equal(x.host.focused, "schedule-heading");
  } finally {
    x.view.app.unmount();
  }
});
test("mounted unknown removal keeps original tuple and only queries original removal receipt", async () => {
  const x = setup({ lose: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    await button(x, "Remove schedule").props.onClick();
    await flush();
    const evidence = x.recoveries.find((v) => v?.operation === "remove");
    assert.ok(evidence);
    assert.equal(evidence.plan.instanceId, null);
    assert.ok(x.host.id("schedule-receipt"));
    await x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
    assert.deepEqual(
      JSON.parse(
        JSON.stringify(
          x.calls.find((c) => c.path.endsWith("remove-receipt")).body,
        ),
      ),
      { planId: evidence.plan.id, key: evidence.key },
    );
  } finally {
    x.view.app.unmount();
  }
});
test("shared review keeps default action and supports explicit accessible removal label", async () => {
  const host = harness(async () => ({}));
  const view = host.mount("ApprovalReview.vue", {
    locale: "en",
    busy: false,
    uncertain: false,
    expires: new Date(Date.now() + 60000).toISOString(),
    version: 1,
  });
  try {
    await flush();
    assert.ok(
      host
        .nodes()
        .some((n) => n.type === "button" && n.text === messages.en.execute),
    );
    view.props.executeLabel = "Remove schedule";
    view.props.intent = "danger";
    await flush();
    assert.ok(
      host
        .nodes()
        .some((n) => n.type === "button" && n.text === "Remove schedule"),
    );
  } finally {
    view.app.unmount();
  }
});
test("all six locales provide removal consequences, legacy labels and non-empty action", () => {
  for (const locale of localeKeys)
    for (const key of [
      "scheduleRemove",
      "scheduleRemovalImpact",
      "scheduleRemovalFormat",
      "scheduleLegacy",
      "scheduleInstance",
    ])
      assert.ok((messages[locale] as any)[key]);
});

test("HTTP200 unknown and missing receipt never reopen execution or discard tuple", async () => {
  const x = setup({ unknown: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    await button(x, "Remove schedule").props.onClick();
    await flush();
    const saved = JSON.stringify(x.recoveries.at(-1));
    assert.ok(x.host.id("schedule-receipt"));
    await x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(JSON.stringify(x.recoveries.at(-1)), saved);
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
    assert.equal(x.recoveries.includes(null), false);
  } finally {
    x.view.app.unmount();
  }
  const y = setup({ lose: true, receiptMissing: true });
  try {
    await flush();
    await remove(y).props.onClick();
    await flush();
    await button(y, "Remove schedule").props.onClick();
    await flush();
    await y.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.ok(y.host.id("schedule-receipt"));
    assert.equal(y.recoveries.includes(null), false);
  } finally {
    y.view.app.unmount();
  }
});
test("late preview after leave-return does not publish a review or steal focus", async () => {
  const x = setup({ waitPreview: true });
  try {
    await flush();
    const pending = remove(x).props.onClick();
    await flush();
    x.view.props.active = false;
    await flush();
    x.view.props.active = true;
    await flush();
    x.host.id("schedule-name").focus();
    x.pending.shift()();
    await pending;
    await flush();
    assert.equal(
      x.host.nodes().find((n) => n.props.id === "schedule-review"),
      undefined,
    );
    assert.equal(x.host.focused, "schedule-name");
    assert.equal(remove(x).props.disabled, false);
  } finally {
    x.view.app.unmount();
  }
});
test("queued execute denied on session replacement has zero dispatch and no phantom unknown", async () => {
  let queued = false;
  const queue: any[] = [];
  const x = setup({
    transaction: (action: any, current: any) =>
      queued
        ? new Promise((resolve, reject) =>
            queue.push(() => {
              if (!current()) reject(Error("authentication_superseded"));
              else resolve(action());
            }),
          )
        : action(),
  });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    queued = true;
    const pending = button(x, "Remove schedule").props.onClick();
    await flush();
    x.view.props.state = {
      ...x.view.props.state,
      sessionStamp: "b".repeat(64),
    };
    await flush();
    queued = false;
    for (const q of queue.splice(0)) q();
    await pending;
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
    assert.equal(x.recoveries.length, 0);
    assert.equal(
      x.host.nodes().find((n) => n.props.id === "schedule-review"),
      undefined,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("submitted execution retains original evidence after session change without publishing success", async () => {
  const x = setup({ waitExecute: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    const pending = button(x, "Remove schedule").props.onClick();
    await flush();
    assert.equal(x.recoveries.length, 1);
    x.view.props.state = {
      ...x.view.props.state,
      sessionStamp: "b".repeat(64),
    };
    await flush();
    x.pending.shift()();
    await pending;
    await flush();
    assert.equal(x.recoveries.includes(null), false);
    assert.ok(x.host.id("schedule-receipt"));
  } finally {
    x.view.app.unmount();
  }
});
test("viewer and enabled task cannot remove; same-name legacy history is not modern ownership", async () => {
  const modern = "b".repeat(48),
    due = new Date().toISOString();
  const viewer = setup({ owner: false });
  try {
    await flush();
    assert.equal(remove(viewer), undefined);
  } finally {
    viewer.view.app.unmount();
  }
  const enabled = setup({
    items: [
      {
        spec: { ...spec(), enabled: true },
        revision: 2,
        condition: "scheduled",
        nextAt: due,
      },
    ],
  });
  try {
    await flush();
    assert.equal(remove(enabled), undefined);
  } finally {
    enabled.view.app.unmount();
  }
  const x = setup({
    instanceId: modern,
    runs: [
      {
        id: "r",
        name: "old-task",
        service: "missing-service",
        dueAt: due,
        status: "unknown",
      },
    ],
  });
  try {
    await flush();
    assert.equal(remove(x).props.disabled, false);
    assert.ok(text(x).includes(messages.en.scheduleLegacy));
    assert.ok(text(x).includes(modern));
  } finally {
    x.view.app.unmount();
  }
  const y = setup({
    instanceId: modern,
    runs: [
      {
        id: "r",
        name: "old-task",
        service: "missing-service",
        dueAt: due,
        status: "unknown",
        instanceId: modern,
      },
    ],
  });
  try {
    await flush();
    assert.equal(remove(y).props.disabled, true);
    await remove(y).props.onClick();
    assert.equal(y.calls.length, 1);
  } finally {
    y.view.app.unmount();
  }
});
test("intervening focus survives pending cancel and privilege change releases ordinary review", async () => {
  const x = setup({ waitCancel: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    button(x, messages.en.cancel).focus();
    const pending = button(x, messages.en.cancel).props.onClick();
    await flush();
    x.host.id("schedule-heading").focus();
    x.pending.shift()();
    await pending;
    await flush();
    assert.equal(x.host.focused, "schedule-heading");
    await remove(x).props.onClick();
    await flush();
    x.view.props.state = { ...x.view.props.state, canManageSchedules: false };
    await flush();
    assert.equal(
      x.host.nodes().find((n) => n.props.id === "schedule-review"),
      undefined,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("late unauthorized preview belongs to its old session and cannot log out the replacement", async () => {
  const x = setup({ waitPreview: true, previewError: "unauthorized" });
  try {
    await flush();
    const pending = remove(x).props.onClick();
    await flush();
    x.view.props.state = {
      ...x.view.props.state,
      sessionStamp: "c".repeat(64),
    };
    await flush();
    x.pending.shift()();
    await pending;
    await flush();
    assert.equal(x.unauthorized.length, 0);
    assert.equal(
      x.host.nodes().find((n) => n.props.id === "schedule-review"),
      undefined,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("restored removal is checking-only; historical success never removes same-name replacement", async () => {
  const source = setup({ lose: true });
  let evidence: any;
  try {
    await flush();
    await remove(source).props.onClick();
    await flush();
    await button(source, "Remove schedule").props.onClick();
    await flush();
    evidence = source.recoveries.at(-1);
  } finally {
    source.view.app.unmount();
  }
  const replacement = {
    spec: spec(),
    instanceId: "f".repeat(48),
    revision: 5,
    condition: "disabled",
  };
  const x = setup({
    recovery: evidence,
    version: 5,
    items: [replacement],
    replacement: [replacement],
  });
  try {
    await flush();
    assert.ok(x.host.id("schedule-receipt"));
    assert.equal(
      x.host
        .nodes()
        .filter((n) => n.type === "button" && n.props.class === "danger")
        .length,
      0,
    );
    await x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
    assert.ok(text(x).includes(replacement.instanceId));
    assert.equal(x.recoveries.at(-1), null);
  } finally {
    x.view.app.unmount();
  }
});
test("locale changes retain the exact review and all six consequences without new preview", async () => {
  const x = setup();
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    for (const locale of localeKeys) {
      x.view.props.locale = locale;
      await flush();
      assert.ok(text(x).includes(messages[locale].scheduleRemovalImpact));
      assert.ok(text(x).includes(messages[locale].scheduleRemovalFormat));
      assert.ok(button(x, messages[locale].scheduleRemove));
    }
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-preview")).length,
      1,
    );
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("only typed proven pre-save rejection clears approval; missing/invalid/auth evidence stays unknown", async () => {
  for (const code of [
    "plan_expired",
    "config_conflict",
    "schedule_not_removable",
    "schedule_missing",
    "schedule_capacity",
    "invalid_input",
    "plan_missing",
    "schedule_receipt_missing",
    "invalid_key",
    "unauthorized",
    "schedule_blocked",
  ]) {
    const safe = [
      "plan_expired",
      "config_conflict",
      "schedule_not_removable",
      "schedule_missing",
      "schedule_capacity",
      "invalid_input",
    ].includes(code);
    const x = setup({ executeError: code });
    try {
      await flush();
      await remove(x).props.onClick();
      await flush();
      await button(x, "Remove schedule").props.onClick();
      await flush();
      assert.equal(x.recoveries.includes(null), safe, code);
      assert.equal(
        !!x.host.nodes().find((n) => n.props.id === "schedule-receipt"),
        !safe,
        code,
      );
      assert.equal(
        x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
        1,
      );
    } finally {
      x.view.app.unmount();
    }
  }
});

// Evaluate the actual App binding, not a substitute self-feedback policy.
const appSource = readFileSync(
  new URL("../src/App.vue", import.meta.url),
  "utf8",
);
const scheduleBlocked = appSource.match(
  /<ScheduleView[\s\S]*?:blocked="([\s\S]*?)"/,
)?.[1];
assert.ok(scheduleBlocked, "actual ScheduleView blocked binding exists");
function parentSetup(options: any = {}) {
  const mutations = new MutationRegistry();
  const root = {
    busy: false,
    uncertainPlan: null,
    wafDirty: false,
    ftpDirty: false,
  };
  const mounted: { current?: ReturnType<typeof setup> } = {};
  const project = () =>
    runInNewContext("(" + scheduleBlocked + ")", {
      ...root,
      mutations,
      modulePending: mutations.pending,
      moduleUnknown: mutations.unknown,
    });
  const sync = () => {
    if (mounted.current) mounted.current.view.props.blocked = project();
  };
  const x = setup({
    ...options,
    onMutationState: (
      pending: boolean,
      unknown: boolean,
      awaiting: boolean,
    ) => {
      mutations.state("schedule", pending, unknown, awaiting);
      sync();
    },
    onReceipt: (id: string) => {
      mutations.receipt("schedule", id);
      sync();
    },
  });
  mounted.current = x;
  sync();
  return { x, mutations, root, sync, project };
}
test("actual App binding and registry preserve own preview/cancel/execute/receipt feedback", async () => {
  const p = parentSetup({ waitPreview: true, waitCancel: true, lose: true }),
    x = p.x;
  try {
    await flush();
    let job = remove(x).props.onClick();
    await flush();
    assert.equal(p.mutations.pending, true);
    x.pending.shift()();
    await job;
    await flush();
    assert.ok(x.host.id("schedule-review"));
    job = button(x, messages.en.cancel).props.onClick();
    await flush();
    assert.equal(p.mutations.pending, true);
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "schedule-review"),
      false,
    );
    job = remove(x).props.onClick();
    await flush();
    x.pending.shift()();
    await job;
    await flush();
    await button(x, "Remove schedule").props.onClick();
    await flush();
    assert.equal(p.mutations.unknown, true);
    assert.ok(x.host.id("schedule-receipt"));
    assert.equal(x.host.id("schedule-preview").props.disabled, undefined); // fieldset owns disablement
    const fieldset = x.host.nodes().find((n) => n.type === "fieldset")!;
    assert.equal(fieldset.props.disabled, true);
    await x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(x.recoveries.at(-1), null);
    assert.equal(p.mutations.unknown, false);
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("actual App external module pending invalidates in-flight preview without disabling its blocker", async () => {
  const p = parentSetup({ waitPreview: true }),
    x = p.x;
  try {
    await flush();
    const job = remove(x).props.onClick();
    await flush();
    p.mutations.state("grpc", true, false, false);
    p.sync();
    await flush();
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "schedule-review"),
      false,
    );
    assert.equal(remove(x).props.disabled, true);
    assert.equal(p.mutations.modules.grpc?.pending, true);
  } finally {
    x.view.app.unmount();
  }
});
test("actual App external blocker denies queued execution without original evidence loss or dispatch", async () => {
  let queued = false;
  const queue: any[] = [];
  const p = parentSetup({
      transaction: (action: any, current: any) =>
        queued
          ? new Promise((resolve, reject) =>
              queue.push(() =>
                current()
                  ? resolve(action())
                  : reject(Error("authentication_superseded")),
              ),
            )
          : action(),
    }),
    x = p.x;
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    queued = true;
    const job = button(x, "Remove schedule").props.onClick();
    await flush();
    p.root.busy = true;
    p.sync();
    await flush();
    queued = false;
    for (const q of queue.splice(0)) q();
    await job;
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
    assert.equal(x.recoveries.length, 0);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "schedule-review"),
      false,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("actual App keeps every prior external/root/awaiting/dirty restriction", () => {
  const p = parentSetup();
  try {
    assert.equal(p.project(), false);
    for (const id of [
      "bulkStop",
      "grpc",
      "oidc",
      "dlna",
      "rclone",
      "webdav",
      "waf",
      "ftp",
      "passkey",
      "terminal",
      "deviceIdentity",
      "cloudflared",
      "docker",
      "files",
    ]) {
      p.mutations.state(id, false, false, true);
      assert.equal(p.project(), true, id);
      p.mutations.state(id, false, false, false);
    }
    for (const key of ["busy", "uncertainPlan", "wafDirty", "ftpDirty"]) {
      (p.root as any)[key] = true;
      assert.equal(p.project(), true, key);
      (p.root as any)[key] = false;
    }
    p.mutations.state("other", false, true, false);
    assert.equal(p.project(), true);
    p.mutations.state("other", false, false, false);
    p.mutations.state("schedule", true, true, true);
    assert.equal(
      p.project(),
      false,
      "self state is enforced by mounted ScheduleView, not circular aggregate",
    );
  } finally {
    p.x.view.app.unmount();
  }
});

test("history distinguishes due from receipt observation without losing either DST-fold run", async () => {
  const first = "2026-11-01T01:30:00-04:00",
    second = "2026-11-01T01:30:00-05:00",
    observed = "2026-11-01T05:30:00.000314Z";
  const common = { name: "old-task", service: "missing-service" };
  const x = setup({
    owner: false,
    runs: [
      {
        ...common,
        id: "first",
        dueAt: first,
        status: "succeeded",
        result: { runtime: "running", configVersion: 2, observedAt: observed },
      },
      { ...common, id: "second", dueAt: second, status: "skipped" },
    ],
  });
  try {
    await flush();
    const timeNodes = () =>
      x.host.nodes().filter((node) => node.type === "time");
    assert.equal(timeNodes().length, 3);
    for (const value of [first, second, observed]) {
      const matches = timeNodes().filter(
        (node) => node.props.datetime === value,
      );
      assert.equal(matches.length, 1, value);
      assert.equal(matches[0].text, value);
    }
    const observedCells = () =>
      x.host
        .nodes()
        .filter((node) =>
          String(node.props.class)
            .split(" ")
            .includes("schedule-observed-time"),
        );
    assert.equal(observedCells().length, 2);
    assert.ok(
      observedCells().some(
        (cell) => !cell.children.some((n) => n.type === "time"),
      ),
    );
    for (const locale of localeKeys) {
      x.view.props.locale = locale;
      await flush();
      for (const key of [
        "scheduleDueTime",
        "scheduleObservedTime",
        "scheduleNoObservation",
      ] as const)
        assert.ok(text(x).includes(messages[locale][key]), key);
    }
    assert.deepEqual(
      x.calls.map((call) => call.path),
      ["schedules"],
    );
  } finally {
    x.view.app.unmount();
  }
});

test("retained run filters combine exact task instance and status before paging for viewers", async () => {
  const first = "a".repeat(48);
  const second = "b".repeat(48);
  const common = {
    name: "old-task",
    service: "missing-service",
    status: "skipped",
  };
  const rows = Array.from({ length: 13 }, (_, i) => ({
    ...common,
    id: "run-" + i,
    dueAt: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString(),
    ...(i === 10 ? {} : { instanceId: i < 10 ? first : second }),
    ...(i === 12 ? { status: "blocked" } : {}),
  }));
  const x = setup({ owner: false, runs: rows });
  try {
    await flush();
    const times = () =>
      x.host
        .nodes()
        .filter((n) => n.type === "time")
        .map((n) => n.props.datetime);
    assert.equal(times().length, 10);
    await button(x, messages.en.auditNext).props.onClick();
    await flush();
    assert.equal(times().length, 3);
    const task = x.host.id("schedule-run-task-filter");
    const status = x.host.id("schedule-run-status-filter");
    assert.ok(task);
    assert.ok(status);
    await set(task, JSON.stringify(["old-task", second]));
    assert.deepEqual(times(), [rows[11].dueAt, rows[12].dueAt]);
    await set(status, "blocked");
    assert.deepEqual(times(), [rows[12].dueAt]);
    await set(task, JSON.stringify(["old-task", null]));
    assert.deepEqual(times(), []);
    await set(status, "");
    assert.deepEqual(times(), [rows[10].dueAt]);
    await set(task, "");
    assert.deepEqual(
      times(),
      rows.slice(0, 10).map((r) => r.dueAt),
    );
    assert.deepEqual(
      x.calls.map((c) => c.path),
      ["schedules"],
    );
  } finally {
    x.view.app.unmount();
  }
});
