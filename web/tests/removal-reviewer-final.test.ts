/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic owned Vue renderer and API fixture, not browser/server qualification. */
import test from "node:test";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { MutationRegistry } from "../src/mutation-registry.ts";
import assert from "node:assert/strict";
import { harness, flush } from "./auth-static-harness.ts";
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
    onUnauthorized: () => unauthorized.push(true),
    onMutationState: options.onMutationState,
    onReceipt: options.onReceipt,
  });
  return { host, view, calls, pending, recoveries, item, unauthorized };
}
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
test("independent queued preview denied after leave and return sends no request", async () => {
  let queued = false;
  const queue: (() => void)[] = [];
  const x = setup({
    transaction: (action: any, current: any) =>
      !queued
        ? action()
        : new Promise((resolve, reject) =>
            queue.push(() =>
              current()
                ? resolve(action())
                : reject(Error("authentication_superseded")),
            ),
          ),
  });
  try {
    await flush();
    queued = true;
    const job = remove(x).props.onClick();
    await flush();
    x.view.props.active = false;
    await flush();
    x.view.props.active = true;
    await flush();
    queued = false;
    for (const q of queue.splice(0)) q();
    await job;
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-preview")).length,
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

test("independent late execute 401 cannot log out replacement or discard original tuple", async () => {
  const x = setup({ waitExecute: true, executeError: "unauthorized" });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    const job = button(x, "Remove schedule").props.onClick();
    await flush();
    const original = JSON.stringify(x.recoveries.at(-1));
    x.view.props.state = {
      ...x.view.props.state,
      sessionStamp: "d".repeat(64),
    };
    await flush();
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(x.unauthorized.length, 0);
    assert.equal(JSON.stringify(x.recoveries.at(-1)), original);
    assert.ok(x.host.id("schedule-receipt"));
  } finally {
    x.view.app.unmount();
  }
});

test("independent pending cancel invalidated by leave-return does not steal new focus", async () => {
  const x = setup({ waitCancel: true });
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    const cancel = button(x, messages.en.cancel);
    cancel.focus();
    const job = cancel.props.onClick();
    await flush();
    x.view.props.active = false;
    await flush();
    x.view.props.active = true;
    await flush();
    x.host.id("schedule-name").focus();
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(x.host.focused, "schedule-name");
    assert.equal(
      x.host.nodes().find((n) => n.props.id === "schedule-review"),
      undefined,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("independent shared default and danger intents preserve busy and uncertain behavior in six locales", async () => {
  for (const locale of localeKeys) {
    const host = harness(async () => ({}));
    const view = host.mount("ApprovalReview.vue", {
      locale,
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
          .some(
            (n) =>
              n.type === "button" &&
              n.props.class === "primary" &&
              n.text === messages[locale].execute,
          ),
      );
      view.props.intent = "danger";
      view.props.executeLabel = messages[locale].scheduleRemove;
      view.props.busy = true;
      await flush();
      assert.ok(
        host
          .nodes()
          .some(
            (n) =>
              n.type === "button" &&
              n.props.class === "danger" &&
              n.props.disabled &&
              n.text === messages[locale].pending,
          ),
      );
      view.props.uncertain = true;
      await flush();
      assert.equal(host.nodes().filter((n) => n.type === "button").length, 0);
    } finally {
      view.app.unmount();
    }
  }
});

const expr = readFileSync(
  new URL("../src/App.vue", import.meta.url),
  "utf8",
).match(/<ScheduleView[\s\S]*?:blocked="([\s\S]*?)"/)?.[1];
assert.ok(expr);
function wired(options: any = {}) {
  const registry = new MutationRegistry();
  const root: any = {
    busy: false,
    uncertainPlan: null,
    wafDirty: false,
    ftpDirty: false,
  };
  const holder: { x?: ReturnType<typeof setup> } = {};
  const project = () =>
    runInNewContext("(" + expr + ")", {
      ...root,
      mutations: registry,
      modulePending: registry.pending,
      moduleUnknown: registry.unknown,
    });
  const sync = () => {
    if (holder.x) holder.x.view.props.blocked = project();
  };
  holder.x = setup({
    ...options,
    onMutationState: (p: boolean, u: boolean, a: boolean) => {
      registry.state("schedule", p, u, a);
      sync();
    },
    onReceipt: (id: string) => {
      registry.receipt("schedule", id, "core-job");
      sync();
    },
  });
  sync();
  return { x: holder.x, registry, root, sync, project };
}
test("independent exact App binding settles successful removal with real receipt feedback", async () => {
  const p = wired({ waitPreview: true, waitExecute: true }),
    x = p.x;
  try {
    await flush();
    let job = remove(x).props.onClick();
    await flush();
    assert.equal(p.registry.pending, true);
    assert.equal(p.project(), false);
    x.pending.shift()();
    await job;
    await flush();
    assert.ok(x.host.id("schedule-review"));
    const action = button(x, "Remove schedule");
    action.focus();
    job = action.props.onClick();
    await flush();
    assert.ok(p.registry.modules.schedule?.receipts.length);
    assert.equal(p.project(), false);
    await action.props.onClick();
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(remove(x), undefined);
    assert.equal(p.registry.unknown, false);
    assert.equal(p.registry.pending, false);
    assert.equal(x.host.focused, "schedule-heading");
  } finally {
    x.view.app.unmount();
  }
});
test("independent exact App external unknown during dispatched execute preserves original evidence", async () => {
  const p = wired({ waitExecute: true }),
    x = p.x;
  try {
    await flush();
    await remove(x).props.onClick();
    await flush();
    const job = button(x, "Remove schedule").props.onClick();
    await flush();
    const saved = JSON.stringify(x.recoveries.at(-1));
    p.registry.state("files", false, true, false);
    p.sync();
    await flush();
    assert.equal(p.project(), true);
    x.pending.shift()();
    await job;
    await flush();
    assert.equal(JSON.stringify(x.recoveries.at(-1)), saved);
    assert.ok(x.host.id("schedule-receipt"));
    assert.equal(p.registry.modules.files?.unknown, true);
    await x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(x.recoveries.at(-1), null);
    assert.equal(p.registry.modules.files?.unknown, true);
    assert.equal(
      x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      1,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("independent exact App unknown survives same-owner remount without execute replay", async () => {
  const p = wired({ lose: true, receiptMissing: true });
  let evidence: any;
  try {
    await flush();
    await remove(p.x).props.onClick();
    await flush();
    await button(p.x, "Remove schedule").props.onClick();
    await flush();
    evidence = p.x.recoveries.at(-1);
    assert.equal(p.registry.unknown, true);
  } finally {
    p.x.view.app.unmount();
  }
  const q = wired({ recovery: evidence, receiptMissing: true });
  try {
    await flush();
    await q.x.host.id("schedule-receipt").props.onClick();
    await flush();
    assert.equal(q.x.recoveries.includes(null), false);
    assert.equal(
      q.x.calls.filter((c) => c.path.endsWith("remove-execute")).length,
      0,
    );
    const request = q.x.calls.find((c) => c.path.endsWith("remove-receipt"));
    assert.equal(request.body.planId, evidence.plan.id);
    assert.equal(request.body.key, evidence.key);
  } finally {
    q.x.view.app.unmount();
  }
});
