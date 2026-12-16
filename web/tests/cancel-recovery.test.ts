/* eslint-disable @typescript-eslint/no-explicit-any -- The existing mounted Vue host adapter supplies native controls and API boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import { messages } from "../src/locales.ts";

function deferred() {
  let resolve!: (value: any) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<any>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
const variants = [
  { file: "ScheduleView.vue", prefix: "schedule", api: "schedules" },
  { file: "AccessLogView.vue", prefix: "access", api: "access-log" },
];
function setup(variant: (typeof variants)[number], recovery: any = null) {
  const state = {
    version: 3,
    identityVersion: 2,
    sessionStamp: "a".repeat(64),
    ownerStamp: "c".repeat(64),
    canManageSchedules: true,
    canManageAccessLog: true,
    writeBlocked: false,
    services: [{ name: "owned-web" }],
  };
  const calls: { path: string; body: any }[] = [];
  const mutations: boolean[][] = [],
    receipts: string[] = [],
    recoveries: any[] = [];
  const policy = { enabled: false, retentionHours: 24, maxEntries: 1024 };
  const pending = {
    cancel: [] as ReturnType<typeof deferred>[],
    preview: [] as ReturnType<typeof deferred>[],
    execute: [] as ReturnType<typeof deferred>[],
    receipt: [] as ReturnType<typeof deferred>[],
  };
  const transaction = {
    hold: false,
    queued: [] as ReturnType<typeof deferred>[],
  };
  let ordinal = 0;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      const operation = path.split("/").at(-1);
      if (
        operation === "cancel" ||
        operation === "execute" ||
        operation === "receipt"
      ) {
        const next = pending[operation].shift();
        assert.ok(
          next,
          "every mutation/receipt has an explicitly controlled response",
        );
        return next.promise;
      }
      if (path.endsWith("/preview")) {
        const plan = {
          id: "review-" + ++ordinal,
          version: body.version,
          configVersion: v.props.state.version,
          before: variant.prefix === "schedule" ? null : { ...policy },
          after: structuredClone(body.spec ?? body.policy),
          expires: "2099-01-01T00:00:00Z",
        };
        const next = pending.preview.shift();
        return next ? next.promise.then(() => plan) : plan;
      }
      if (path === "schedules")
        return { version: 4, status: "ready", items: [], runs: [] };
      if (path === "access-log/policy")
        return {
          version: 4,
          status: "ready",
          policy: { ...policy },
          dropped: 0,
          retained: 0,
        };
      if (path === "access-log/query")
        return { cursor: "", entries: [], snapshotAt: "2026-11-11T00:00:00Z" };
      throw new Error("unexpected request " + path);
    },
    async (action, current) => {
      if (transaction.hold) {
        const queued = deferred();
        transaction.queued.push(queued);
        await queued.promise;
      }
      if (current && !current())
        throw new APIError("authentication_superseded");
      return action();
    },
    { api: { APIError } },
  );
  // Add native focusin delivery to the shared host adapter without changing it.
  const probe = h.mount("ApprovalReview.vue", {
    locale: "en",
    busy: false,
    uncertain: false,
    expires: "2099-01-01T00:00:00Z",
    version: 4,
  });
  const doc = h.id("review").getRootNode();
  probe.app.unmount();
  const listeners = new Set<(event: { target: N }) => void>();
  doc.addEventListener = (type: string, fn: (event: { target: N }) => void) => {
    if (type === "focusin") listeners.add(fn);
  };
  doc.removeEventListener = (
    type: string,
    fn: (event: { target: N }) => void,
  ) => {
    if (type === "focusin") listeners.delete(fn);
  };
  const v = h.mount(variant.file, {
    locale: "en",
    state,
    active: true,
    blocked: false,
    recovery,
    "onMutation-state": (...values: boolean[]) => mutations.push(values),
    onReceipt: (id: string) => receipts.push(id),
    onRecovery: (value: any) => recoveries.push(value),
    onUnauthorized: () => unauthorized++,
  });
  let unauthorized = 0;
  const find = (id: string) => h.nodes().find((n) => n.props.id === id);
  const button = (text: string) => {
    const n = h
      .nodes()
      .find((n) => n.type === "button" && n.text?.trim() === text);
    assert.ok(n, text + " button exists");
    return n;
  };
  const preview = () => {
    const form = h.id(variant.prefix + "-preview").parent;
    let node = form;
    while (node?.type !== "form") node = node?.parent;
    assert.ok(node);
    return node.props.onSubmit({ preventDefault() {} });
  };
  return {
    ...variant,
    h,
    v,
    calls,
    mutations,
    receipts,
    recoveries,
    pending,
    find,
    button,
    preview,
    transaction,
    doc,
    listeners,
    get unauthorized() {
      return unauthorized;
    },
    async review() {
      await flush();
      if (variant.prefix === "schedule") {
        await set(h.id("schedule-name"), "retained-draft");
        await set(h.id("schedule-service"), "owned-web");
        await set(h.id("schedule-everySeconds"), 73);
      } else {
        await set(h.id("access-hours"), 96);
        await set(h.id("access-max"), 2048);
      }
      await preview();
      await flush();
      assert.ok(
        find(variant.prefix + "-review"),
        "real model accepts matching preview",
      );
    },
    cancel() {
      button(messages.en.cancel).props.onClick();
    },
    focus(node: N) {
      node.focus();
      for (const listener of listeners) listener({ target: node });
    },
  };
}
function disabled(n: N) {
  for (let current: N | undefined = n; current; current = current.parent)
    if (current.props.disabled) return true;
  return false;
}
function assertNoSuccess(x: ReturnType<typeof setup>) {
  assert.deepEqual(x.receipts, []);
  assert.deepEqual(x.recoveries, []);
  assert.equal(
    x.calls.some((c) => /\/(execute|receipt)$/.test(c.path)),
    false,
  );
  assert.equal(
    x.h
      .nodes()
      .some(
        (n) =>
          n.props.role === "status" && n.text?.includes(messages.en.succeeded),
      ),
    false,
  );
}
for (const variant of variants) {
  test(
    variant.file +
      ": lost cancel reply then explicit exact plan_missing preserves draft and unlocks new preview",
    async (t) => {
      const x = setup(variant);
      t.after(() => x.v.app.unmount());
      await x.review();
      const first = deferred();
      x.pending.cancel.push(first);
      x.cancel();
      x.cancel();
      await flush();
      assert.equal(x.calls.filter((c) => c.path.endsWith("/cancel")).length, 1);
      first.reject(new APIError("connection_unknown"));
      await flush();
      assert.ok(x.find(x.prefix + "-review"));
      assert.equal(disabled(x.h.id(x.prefix + "-preview")), true);
      const retry = deferred();
      x.pending.cancel.push(retry);
      x.cancel();
      await flush();
      retry.reject(new APIError("plan_missing"));
      await flush();
      assert.equal(
        !!x.find(x.prefix + "-review"),
        false,
        "unavailable original review is dismissed",
      );
      assert.equal(disabled(x.h.id(x.prefix + "-preview")), false);
      assert.equal(!!x.find(x.prefix + "-error"), false);
      if (x.prefix === "schedule") {
        assert.equal(x.h.id("schedule-name").value, "retained-draft");
        assert.equal(x.h.id("schedule-everySeconds").value, 73);
      } else {
        assert.equal(x.h.id("access-hours").value, 96);
        assert.equal(x.h.id("access-max").value, 2048);
      }
      const cancels = x.calls.filter((c) => c.path.endsWith("/cancel"));
      assert.deepEqual(
        cancels.map((c) => c.body),
        [{ planId: "review-1" }, { planId: "review-1" }],
      );
      assertNoSuccess(x);
      await x.preview();
      await flush();
      assert.ok(x.find(x.prefix + "-review"));
      assert.equal(
        x.calls.filter((c) => c.path.endsWith("/preview")).length,
        2,
      );
      assertNoSuccess(x);
    },
  );

  test(
    variant.file +
      ": successful explicit cancel dismisses only review, without configuration receipt",
    async (t) => {
      const x = setup(variant);
      t.after(() => x.v.app.unmount());
      await x.review();
      const response = deferred();
      x.pending.cancel.push(response);
      x.cancel();
      await flush();
      response.resolve({});
      await flush();
      assert.equal(!!x.find(x.prefix + "-review"), false);
      assert.equal(disabled(x.h.id(x.prefix + "-preview")), false);
      assertNoSuccess(x);
    },
  );

  test(
    variant.file +
      ": current errors retain review and only current unauthorized emits authentication event",
    async (t) => {
      for (const reason of [
        new APIError("forbidden"),
        new APIError("approval_binding"),
        new APIError("connection_unknown"),
        new APIError("unauthorized"),
        new APIError("plan_missing_extra"),
        new Error("plan_missing"),
        { code: "plan_missing" },
      ]) {
        await t.test(String(reason), async () => {
          const x = setup(variant);
          try {
            await x.review();
            const response = deferred();
            x.pending.cancel.push(response);
            x.cancel();
            await flush();
            response.reject(reason);
            await flush();
            assert.ok(x.find(x.prefix + "-review"));
            assert.ok(x.find(x.prefix + "-error"));
            assert.equal(disabled(x.button(messages.en.cancel)), false);
            assert.equal(
              x.unauthorized,
              reason instanceof APIError && reason.code === "unauthorized"
                ? 1
                : 0,
            );
            assertNoSuccess(x);
          } finally {
            x.v.app.unmount();
          }
        });
      }
    },
  );

  for (const context of [
    "navigation",
    "identityVersion",
    "version",
    "sessionStamp",
  ]) {
    for (const result of [
      "success",
      "plan_missing",
      "unauthorized",
      "connection_unknown",
    ]) {
      test(
        variant.file +
          ": stale " +
          result +
          " after " +
          context +
          " round trip cannot touch replacement review/cancel",
        async (t) => {
          const x = setup(variant);
          t.after(() => x.v.app.unmount());
          await x.review();
          const old = deferred();
          x.pending.cancel.push(old);
          x.focus(x.button(messages.en.cancel));
          x.cancel();
          await flush();
          const original =
            context === "navigation" ? true : (x.v.props.state as any)[context];
          if (context === "navigation") x.v.props.active = false;
          else
            (x.v.props.state as any)[context] =
              context === "sessionStamp" ? "b".repeat(64) : original + 1;
          await flush();
          if (context === "navigation") x.v.props.active = true;
          else (x.v.props.state as any)[context] = original;
          await flush();
          assert.equal(
            !!x.find(x.prefix + "-review"),
            false,
            "ordinary obsolete cancellation review is discarded",
          );
          assert.equal(
            disabled(x.h.id(x.prefix + "-preview")),
            false,
            "invalidated cancel does not strand busy",
          );
          await x.review();
          const newer = deferred();
          x.pending.cancel.push(newer);
          x.cancel();
          await flush();
          const before = x.mutations.length;
          x.doc.activeElement = x.doc.body;
          if (result === "success") old.resolve({});
          else old.reject(new APIError(result));
          await flush();
          assert.ok(
            x.find(x.prefix + "-review"),
            "old completion cannot clear replacement plan",
          );
          assert.equal(
            disabled(x.button(messages.en.cancel)),
            true,
            "old finally cannot release newer cancellation",
          );
          assert.equal(x.mutations.length, before);
          assert.equal(!!x.find(x.prefix + "-error"), false);
          assert.equal(x.unauthorized, 0);
          assert.equal(
            x.doc.activeElement === x.doc.body,
            true,
            "old callback cannot restore focus",
          );
          assert.deepEqual(
            x.calls
              .filter((c) => c.path.endsWith("/cancel"))
              .map((c) => c.body),
            [{ planId: "review-1" }, { planId: "review-2" }],
          );
          newer.resolve({});
          await flush();
          assert.equal(!!x.find(x.prefix + "-review"), false);
          assertNoSuccess(x);
        },
      );
    }
  }

  test(
    variant.file +
      ": old cancellation finalizer cannot release newer pending preview",
    async (t) => {
      const x = setup(variant);
      t.after(() => x.v.app.unmount());
      await x.review();
      const old = deferred();
      x.pending.cancel.push(old);
      x.cancel();
      await flush();
      x.v.props.active = false;
      await flush();
      x.v.props.active = true;
      await flush();
      const newer = deferred();
      x.pending.preview.push(newer);
      const previewing = x.preview();
      await flush();
      old.reject(new APIError("plan_missing"));
      await flush();
      assert.equal(disabled(x.h.id(x.prefix + "-preview")), true);
      assert.equal(x.mutations.at(-1)?.[0], true);
      assert.equal(!!x.find(x.prefix + "-error"), false);
      newer.resolve({});
      await previewing;
      await flush();
      assert.ok(x.find(x.prefix + "-review"));
      assertNoSuccess(x);
    },
  );

  test(
    variant.file +
      ": auth-lock queued cancel checks original context before dispatch",
    async (t) => {
      const x = setup(variant);
      t.after(() => x.v.app.unmount());
      await x.review();
      x.transaction.hold = true;
      x.cancel();
      await flush();
      assert.equal(x.transaction.queued.length, 1);
      x.transaction.hold = false;
      // Synchronous leave/return also has to invalidate ownership.
      x.v.props.active = false;
      await flush();
      x.v.props.active = true;
      await flush();
      await x.review();
      x.transaction.queued[0]!.resolve({});
      await flush();
      assert.equal(x.calls.filter((c) => c.path.endsWith("/cancel")).length, 0);
      assert.ok(x.find(x.prefix + "-review"));
      assert.equal(disabled(x.button(messages.en.cancel)), false);
      assert.equal(!!x.find(x.prefix + "-error"), false);
      assertNoSuccess(x);
    },
  );

  for (const result of [
    "success",
    "plan_missing",
    "unauthorized",
    "connection_unknown",
  ]) {
    test(
      variant.file + ": unmounted cancel ignores late " + result,
      async () => {
        const x = setup(variant);
        await x.review();
        const old = deferred();
        x.pending.cancel.push(old);
        x.cancel();
        await flush();
        x.v.app.unmount();
        const before = x.mutations.length;
        assert.equal(x.listeners.size, 0, "unmount releases focus listener");
        x.doc.activeElement = x.doc.body;
        if (result === "success") old.resolve({});
        else old.reject(new APIError(result));
        await flush();
        assert.equal(x.mutations.length, before);
        assert.equal(x.unauthorized, 0);
        assert.equal(x.doc.activeElement === x.doc.body, true);
        assertNoSuccess(x);
      },
    );
  }

  for (const moved of [false, true]) {
    test(
      variant.file +
        ": cancellation focus lease " +
        (moved
          ? "respects newer focus even after body"
          : "returns to unlocked launcher"),
      async (t) => {
        const x = setup(variant);
        t.after(() => x.v.app.unmount());
        await x.review();
        const response = deferred();
        x.pending.cancel.push(response);
        x.focus(x.button(messages.en.cancel));
        const launcher = x.h.id(x.prefix + "-preview");
        let restored = 0;
        const focus = launcher.focus;
        launcher.focus = () => {
          restored++;
          assert.equal(
            disabled(launcher),
            false,
            "focus only after fieldset unlock",
          );
          focus();
        };
        x.cancel();
        await flush();
        if (moved)
          x.focus(
            x.h.id(
              x.prefix === "schedule" ? "schedule-heading" : "access-service",
            ),
          );
        // The host does not model native focus fallback on detached controls.
        x.doc.activeElement = x.doc.body;
        response.reject(new APIError("plan_missing"));
        await flush();
        assert.equal(restored, moved ? 0 : 1);
        assertNoSuccess(x);
      },
    );
  }

  test(
    variant.file +
      ": restored unknown evidence stays read-only across contexts and checks original receipt",
    async (t) => {
      const recovery = {
        key: "original-private-key",
        plan: {
          id: "original-submitted-plan",
          version: 4,
          configVersion: 3,
          expires: "2020-01-01T00:00:00Z",
          before:
            variant.prefix === "schedule"
              ? null
              : { enabled: false, retentionHours: 24, maxEntries: 1024 },
          after:
            variant.prefix === "schedule"
              ? {
                  name: "original",
                  type: "service_status",
                  service: "owned-web",
                  enabled: false,
                  timing: { mode: "interval", zone: "UTC", everySeconds: 60 },
                  until: "2026-11-12T00:00:00Z",
                }
              : { enabled: true, retentionHours: 48, maxEntries: 2048 },
        },
      };
      const x = setup(variant, recovery);
      t.after(() => x.v.app.unmount());
      await flush();
      const contexts = ["navigation", "identityVersion", "version"];
      if (variant.prefix === "access") contexts.push("sessionStamp");
      for (const context of contexts) {
        if (context === "navigation") {
          x.v.props.active = false;
          await flush();
          x.v.props.active = true;
        } else
          (x.v.props.state as any)[context] =
            context === "sessionStamp"
              ? "b".repeat(64)
              : (x.v.props.state as any)[context] + 1;
        await flush();
        assert.ok(x.find(x.prefix + "-review"));
        assert.ok(x.find(x.prefix + "-receipt"));
        assert.equal(
          x.h
            .nodes()
            .some(
              (n) =>
                n.type === "button" &&
                [messages.en.cancel, messages.en.execute].includes(
                  n.text?.trim() ?? "",
                ),
            ),
          false,
        );
        assert.equal(disabled(x.h.id(x.prefix + "-preview")), true);
      }
      if (variant.prefix === "schedule") {
        for (const stamp of ["sessionStamp", "ownerStamp"] as const) {
          const original = x.v.props.state[stamp];
          const oldCheck = x.h.id("schedule-receipt").props.onClick;
          assert.equal(typeof oldCheck, "function");
          x.v.props.state[stamp] = "d".repeat(64);
          await flush();
          const unavailable = x.h.id("schedule-receipt");
          assert.equal(disabled(unavailable), true);
          assert.equal(unavailable.props.onClick, undefined);
          await oldCheck();
          await flush();
          assertNoSuccess(x);
          assert.ok(x.find("schedule-review"));
          x.v.props.state[stamp] = original;
          await flush();
          assert.equal(disabled(x.h.id("schedule-receipt")), false);
        }
      }
      const response = deferred();
      x.pending.receipt.push(response);
      const checking = x.h.id(x.prefix + "-receipt").props.onClick();
      await flush();
      response.resolve({
        id: "receipt",
        planId: recovery.plan.id,
        status: "succeeded",
        version: 5,
      });
      await checking;
      await flush();
      assert.deepEqual(
        x.calls.filter((c) => c.path.endsWith("/receipt")).map((c) => c.body),
        [{ planId: recovery.plan.id, key: recovery.key }],
      );
      assert.equal(
        x.calls.some((c) => /\/(execute|cancel)$/.test(c.path)),
        false,
      );
      assert.deepEqual(x.receipts, [""]);
      assert.deepEqual(x.recoveries, [null]);
      assert.equal(!!x.find(x.prefix + "-review"), false);
    },
  );

  test(
    variant.file +
      ": unresolved submitted execution cannot be cancelled away on navigation",
    async (t) => {
      const x = setup(variant);
      t.after(() => x.v.app.unmount());
      await x.review();
      const originalCancel = x.button(messages.en.cancel);
      assert.equal(disabled(originalCancel), false);
      const assertCancellationUnavailable = () => {
        const current = x.h
          .nodes()
          .find(
            (n) => n.type === "button" && n.text?.trim() === messages.en.cancel,
          );
        if (x.prefix === "schedule")
          assert.equal(
            current,
            undefined,
            "dispatch captures the exact recovery tuple and removes Cancel",
          );
        else if (current)
          assert.equal(
            disabled(current),
            true,
            "a pending operation cannot be cancelled",
          );
        // Also challenge the original mounted handler; unavailable controls may
        // not cancel the submitted operation even if a click was already queued.
        originalCancel.props.onClick();
      };
      const executing = deferred();
      x.pending.execute.push(executing);
      x.button(messages.en.execute).props.onClick();
      await flush();
      assertCancellationUnavailable();
      x.v.props.active = false;
      await flush();
      x.v.props.active = true;
      await flush();
      assertCancellationUnavailable();
      assert.equal(x.calls.filter((c) => c.path.endsWith("/cancel")).length, 0);
      assert.equal(
        x.calls.filter((c) => c.path.endsWith("/execute")).length,
        1,
      );
      assert.deepEqual(x.receipts, ["review-1"]);
      assert.equal(x.recoveries[0].plan.id, "review-1");
      assert.equal(x.recoveries[0].key, "root-test-key");
      executing.reject(new APIError("connection_unknown"));
      await flush();
      assert.ok(x.find(x.prefix + "-review"));
      assert.ok(x.find(x.prefix + "-receipt"));
      assert.equal(disabled(x.h.id(x.prefix + "-preview")), true);
      assert.equal(
        x.h
          .nodes()
          .some(
            (n) => n.type === "button" && n.text?.trim() === messages.en.cancel,
          ),
        false,
      );
    },
  );
}
