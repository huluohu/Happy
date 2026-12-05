/* eslint-disable @typescript-eslint/no-explicit-any -- Controlled real Vue renderer/transport fixtures, not browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const golden = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f(), "bounded mounted state reached");
}
function proof(kind: "create" | "get") {
  return {
    type: "public-key",
    id: golden.assertion.options.publicKey.allowCredentials[0].id,
    rawId: golden.assertion.options.publicKey.allowCredentials[0].id,
    clientExtensionResults: {},
    response:
      kind === "create"
        ? { clientDataJSON: "e30", attestationObject: "AQ" }
        : { clientDataJSON: "e30", authenticatorData: "AQ", signature: "AQ" },
  };
}
function login(t: test.TestContext, patch: any = {}) {
  const calls: any[] = [],
    authenticated: any[] = [],
    uncertain: any[] = [];
  let respond = async (
    a: string,
    _b: any,
    _s: AbortSignal | undefined,
    hook?: () => void,
  ): Promise<unknown> => {
    if (a === "mode") return { available: true };
    if (a === "login-begin") return structuredClone(golden.assertion);
    if (a === "login-finish") {
      hook?.();
      return { ok: true };
    }
    return { cancelled: true };
  };
  const h = harness(async () => ({}), undefined, {
    origin: golden.plan.origin,
    api: { APIError },
  });
  const v = h.mount("PasskeyLogin.vue", {
    active: true,
    blocked: false,
    locale: "en",
    intentEpoch: 1,
    request: async (a: string, b: any, s?: AbortSignal, hook?: () => void) => {
      calls.push({ a, b, s });
      return respond(a, b, s, hook);
    },
    browser: {
      create: async () => proof("create"),
      get: async () => proof("get"),
    },
    onAuthenticated: (e: any) => authenticated.push(e),
    onUncertain: (e: any) => uncertain.push(e),
    ...patch,
  });
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    calls,
    authenticated,
    uncertain,
    respond: (f: typeof respond) => {
      respond = f;
    },
  };
}
test("actual detached Passkey login is disabled by capability and requires explicit username/browser/server finish", async (t) => {
  const x = login(t);
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  assert.equal(x.calls.filter((c) => c.a === "login-finish").length, 0);
  await click(x.h.id("passkey-login-begin"));
  await until(() => x.authenticated.length === 1);
  assert.deepEqual(x.authenticated, [1]);
  assert.equal(x.calls.filter((c) => c.a === "login-finish").length, 1);
  assert.equal(x.h.storage.length, 0);
});
test("late browser result after intent change cannot submit a credential or authenticate a new view", async (t) => {
  let finish!: (v: unknown) => void;
  const x = login(t, {
    browser: {
      get: () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
      create: async () => proof("create"),
    },
  });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const pending = click(x.h.id("passkey-login-begin"));
  await until(() => !!finish);
  x.v.props.intentEpoch = 2;
  await flush();
  finish(proof("get"));
  await pending;
  assert.equal(x.calls.filter((c) => c.a === "login-finish").length, 0);
  assert.equal(x.authenticated.length, 0);
});
test("lost dispatched login finish is not automatically replayed and requests a fresh session check", async (t) => {
  const x = login(t);
  x.respond(async (a, _b, _s, hook) =>
    a === "mode"
      ? { available: true }
      : a === "login-begin"
        ? golden.assertion
        : a === "login-finish"
          ? (hook?.(), Promise.reject(new APIError("connection_unknown")))
          : { cancelled: true },
  );
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  await click(x.h.id("passkey-login-begin"));
  await until(() => x.uncertain.length === 1);
  assert.equal(x.calls.filter((c) => c.a === "login-finish").length, 1);
  assert.equal(x.authenticated.length, 0);
  assert.ok(x.h.id("passkey-login-check"));
  assert.ok(text(x.h.nodes()[0]).includes("Check"));
});

test("disabled Passkey capability never offers a browser credential action", async (t) => {
  const x = login(t, { request: async () => ({ available: false }) });
  await until(() =>
    x.h.nodes().some((n) => text(n).includes("not configured")),
  );
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
    false,
  );
  assert.equal(x.authenticated.length, 0);
});

import {
  passkeyRecoveryFromPlan,
  passkeyRecoveryKey,
} from "../src/passkey-model.ts";
import { messages } from "../src/locales.ts";
function management(
  t: test.TestContext,
  patch: any = {},
  initialView?: unknown,
) {
  t.mock.method(Date, "now", () => Date.parse(golden.plan.expires) - 60000);
  const calls: any[] = [],
    events: any[][] = [],
    settled: any[][] = [],
    rejected: { e: any; proof: unknown }[] = [];
  let executed = false;
  let respond = async (
    a: string,
    _b: any,
    _s: AbortSignal | undefined,
    hook?: () => void,
  ): Promise<unknown> => {
    if (a === "devices" && initialView !== undefined && !executed)
      return structuredClone(initialView);
    if (a === "devices")
      return {
        ...structuredClone(golden.view),
        version: executed ? 1 : 0,
        devices: executed ? golden.view.devices : [],
      };
    if (a === "enroll-begin") return structuredClone(golden.registration);
    if (a === "enroll-preview") return structuredClone(golden.plan);
    if (a === "execute") {
      hook?.();
      executed = true;
      return structuredClone(golden.job);
    }
    if (a === "receipt") return structuredClone(golden.job);
    return { cancelled: true };
  };
  const h = harness(async () => ({}), undefined, {
    components: ["./ApprovalReview.vue"],
    origin: golden.plan.origin,
    api: { APIError },
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
  });
  const v = h.mount("PasskeyManagement.vue", {
    active: true,
    canManage: true,
    externallyBlocked: false,
    sessionStamp: "a".repeat(64),
    ownerStamp: "c".repeat(64),
    version: 0,
    identityVersion: 1,
    locale: "en",
    jobs: [],
    recoveries: [],
    request: async (a: string, b: any, s?: AbortSignal, hook?: () => void) => {
      calls.push({ a, b: structuredClone(b), s });
      return respond(a, b, s, hook);
    },
    browser: {
      create: async () => proof("create"),
      get: async () => proof("get"),
    },
    onUnresolved: (e: any[]) => events.push(structuredClone(e)),
    onSettled: (e: any, j: any) =>
      settled.push([structuredClone(e), structuredClone(j)]),
    onNotAccepted: (e: any, proof: unknown) =>
      rejected.push({ e: structuredClone(e), proof }),
    ...patch,
  });
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    calls,
    events,
    settled,
    rejected,
    respond: (f: typeof respond) => {
      respond = f;
    },
    async prepare() {
      await until(() =>
        h
          .nodes()
          .some((n) => n.props.id === "passkey-prepare" && !n.props.disabled),
      );
      await set(h.id("passkey-label"), golden.plan.label);
      await set(h.id("passkey-password"), "synthetic UI fixture password");
      await click(h.id("passkey-prepare"));
      await until(() => h.nodes().some((n) => n.props.id === "passkey-review"));
    },
    reviewButton(kind: "execute" | "cancel") {
      const walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
      const n = walk(h.id("passkey-review")).find(
        (n) => n.type === "button" && text(n) === messages.en[kind],
      );
      assert.ok(n);
      return n;
    },
  };
}
test("actual self-key Vue requires recent password and shared approval, then fresh receipt before success", async (t) => {
  const x = management(t);
  await x.prepare();
  assert.equal(x.h.id("passkey-password").value, "");
  assert.equal(x.calls.filter((c) => c.a === "execute").length, 0);
  x.reviewButton("execute").focus();
  await click(x.reviewButton("execute"));
  await until(() => x.settled.length === 1);
  assert.equal(x.calls.filter((c) => c.a === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.a === "receipt").length, 1);
  assert.equal(x.settled[0][0].planId, golden.plan.id);
  assert.equal(x.settled[0][1].actor, golden.plan.actor);
  assert.ok(
    x.events.some((rows) => rows.length === 1 && rows[0].module === "passkey"),
  );
  assert.equal(x.h.storage.length, 0);
});
test("public succeeded jobs cannot settle unknown and fresh proof clears only one retained receipt", async (t) => {
  const e = passkeyRecoveryFromPlan(golden.plan, "c".repeat(64));
  const other = {
    ...e,
    planId: "e".repeat(48),
    deviceId: "d".repeat(48),
    label: "Other key",
  };
  let finish!: (value: unknown) => void;
  const x = management(t, { recoveries: [e, other], jobs: [golden.job] });
  x.respond(async (a) =>
    a === "devices"
      ? golden.view
      : a === "receipt"
        ? new Promise((resolve) => {
            finish = resolve;
          })
        : { cancelled: true },
  );
  await until(() =>
    x.h
      .nodes()
      .some(
        (n) => n.props.id === "passkey-read-" + e.planId && !n.props.disabled,
      ),
  );
  assert.equal(x.settled.length, 0);
  const pending = click(x.h.id("passkey-read-" + e.planId));
  await until(() => !!finish);
  assert.equal(x.settled.length, 0);
  finish(golden.job);
  await pending;
  await until(() => x.settled.length === 1);
  assert.equal(passkeyRecoveryKey(x.settled[0][0]), passkeyRecoveryKey(e));
  assert.ok(x.events.at(-1)?.some((row) => row.planId === other.planId));
  assert.equal(x.events.at(-1)?.length, 1);
});
test("ambiguous public jobs and old-owner late receipts fail closed", async (t) => {
  const e = {
    ...passkeyRecoveryFromPlan(golden.plan, "c".repeat(64)),
    jobId: golden.job.id,
  };
  const x = management(t, { recoveries: [e], jobs: [golden.job, golden.job] });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-read-" + e.planId),
  );
  assert.equal(x.h.id("passkey-read-" + e.planId).props.disabled, true);
  assert.equal(x.settled.length, 0);
  x.v.props.jobs = [golden.job];
  let finish!: (v: unknown) => void;
  x.respond(async (a) =>
    a === "devices"
      ? golden.view
      : a === "receipt"
        ? new Promise((resolve) => {
            finish = resolve;
          })
        : { cancelled: true },
  );
  await flush();
  const pending = click(x.h.id("passkey-read-" + e.planId));
  await until(() => !!finish);
  x.v.props.ownerStamp = "f".repeat(64);
  x.v.props.sessionStamp = "d".repeat(64);
  await flush();
  finish(golden.job);
  await pending;
  assert.equal(x.settled.length, 0);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "passkey-read-" + e.planId),
    false,
  );
});
test("queued-before-dispatch route cancellation does not retain a fictitious unknown", async (t) => {
  const x = management(t);
  await x.prepare();
  let release!: (v?: unknown) => void, dispatch: (() => void) | undefined;
  let sent = 0;
  x.respond(async (a, _b, s, hook) => {
    if (a === "execute") {
      dispatch = hook;
      return new Promise((resolve, reject) => {
        release = () => {
          try {
            if (s?.aborted) throw Error("queue cancelled");
            dispatch?.();
            sent++;
            resolve(golden.job);
          } catch (e) {
            reject(e);
          }
        };
      });
    }
    return a === "devices" ? golden.view : { cancelled: true };
  });
  const pending = click(x.reviewButton("execute"));
  await until(() => !!release);
  x.v.props.active = false;
  await flush();
  release();
  await pending;
  assert.equal(sent, 0);
  assert.equal(x.events.flat().length, 0);
  assert.equal(x.settled.length, 0);
});

import { locales } from "../src/preferences.ts";
import { passkeyMessages } from "../src/passkey-locales.ts";
test("self-key deletion uses the selected opaque device, cancellation focus and fresh confirmed receipt", async (t) => {
  const x = management(t, {}, golden.view);
  let removed = false,
    created = 0;
  const plan = {
    ...golden.plan,
    id: "f".repeat(48),
    operation: "identity.passkey.delete",
    passkeyVersion: 1,
    digest: "e".repeat(64),
  };
  const job = {
    ...golden.job,
    id: "d".repeat(48),
    planId: plan.id,
    operation: plan.operation,
    digest: plan.digest,
  };
  x.v.props.browser = {
    create: async () => {
      created++;
      return proof("create");
    },
    get: async () => proof("get"),
  };
  x.respond(async (a, _b, _s, hook) =>
    a === "devices"
      ? {
          ...golden.view,
          version: removed ? 2 : 1,
          devices: removed ? [] : golden.view.devices,
        }
      : a === "delete-preview"
        ? plan
        : a === "execute"
          ? (hook?.(), (removed = true), job)
          : a === "receipt"
            ? job
            : { cancelled: true },
  );
  await until(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-action" && !n.props.disabled),
  );
  await set(x.h.id("passkey-action"), "delete");
  await set(x.h.id("passkey-device"), golden.plan.deviceId);
  await set(x.h.id("passkey-password"), "synthetic password");
  await click(x.h.id("passkey-prepare"));
  await until(() => x.h.nodes().some((n) => n.props.id === "passkey-review"));
  x.reviewButton("cancel").focus();
  await click(x.reviewButton("cancel"));
  assert.equal(x.h.focused, "passkey-prepare");
  assert.equal(x.calls.filter((c) => c.a === "execute").length, 0);
  await set(x.h.id("passkey-password"), "synthetic password");
  await click(x.h.id("passkey-prepare"));
  await until(() => x.h.nodes().some((n) => n.props.id === "passkey-review"));
  await click(x.reviewButton("execute"));
  await until(() => x.settled.length === 1);
  assert.equal(created, 0);
  assert.equal(x.settled[0][0].deviceId, golden.plan.deviceId);
  assert.equal(x.settled[0][1].operation, "identity.passkey.delete");
});
test("six locale dictionaries preserve safe drafts without dispatching a key change", async (t) => {
  const x = management(t);
  await until(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-label" && !n.props.disabled),
  );
  await set(x.h.id("passkey-label"), "Retained &钥");
  for (const locale of locales) {
    x.v.props.locale = locale;
    await flush();
    assert.equal(x.h.id("passkey-label").value, "Retained &钥");
    assert.ok(text(x.h.nodes()[0]).includes(passkeyMessages[locale].title));
    assert.deepEqual(
      Object.keys(passkeyMessages[locale]).sort(),
      Object.keys(passkeyMessages.en).sort(),
    );
  }
  assert.equal(
    x.calls.filter((c) =>
      ["enroll-begin", "delete-preview", "execute"].includes(c.a),
    ).length,
    0,
  );
});

test("independent review: old login finalizer cannot cancel a newer login attempt", async (t) => {
  const finishes: ((v: unknown) => void)[] = [];
  let begun = 0;
  const x = login(t, {
    browser: {
      get: () => new Promise((r) => finishes.push(r)),
      create: async () => proof("create"),
    },
  });
  x.respond(async (a, _b, _s, hook) => {
    if (a === "mode") return { available: true };
    if (a === "login-begin") {
      begun++;
      return {
        ...structuredClone(golden.assertion),
        id: String(begun).repeat(48),
      };
    }
    if (a === "login-finish") {
      hook?.();
      return { ok: true };
    }
    return { cancelled: true };
  });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const first = click(x.h.id("passkey-login-begin"));
  await until(() => finishes.length === 1);
  x.v.props.intentEpoch = 2;
  await flush();
  await until(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-login-begin" && !n.props.disabled),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const second = click(x.h.id("passkey-login-begin"));
  await until(() => finishes.length === 2);
  finishes[0](proof("get"));
  await first;
  await flush();
  assert.equal(
    x.calls.some(
      (c) => c.a === "login-cancel" && c.b.attemptId === "2".repeat(48),
    ),
    false,
    "old finalizer cancelled new flow",
  );
  finishes[1](proof("get"));
  await second;
});

test("independent review: external mutation lock prevents queued dispatch", async (t) => {
  const x = management(t);
  await x.prepare();
  let release!: (v?: unknown) => void, dispatch: (() => void) | undefined;
  let sent = 0;
  x.respond(async (a, _b, s, hook) => {
    if (a === "execute") {
      dispatch = hook;
      return new Promise((resolve, reject) => {
        release = () => {
          try {
            if (s?.aborted) throw Error("queue cancelled");
            dispatch?.();
            sent++;
            resolve(golden.job);
          } catch (e) {
            reject(e);
          }
        };
      });
    }
    return a === "devices" ? golden.view : { cancelled: true };
  });
  const pending = click(x.reviewButton("execute"));
  await until(() => !!release);
  x.v.props.externallyBlocked = true;
  await flush();
  release();
  await pending;
  assert.equal(sent, 0);
  assert.equal(x.events.flat().length, 0);
  assert.equal(x.settled.length, 0);
});

test("login external auth lock is rechecked at actual finish dispatch", async (t) => {
  const x = login(t);
  let release!: (v?: unknown) => void,
    sent = 0;
  x.respond(async (a, _b, _s, hook) =>
    a === "mode"
      ? { available: true }
      : a === "login-begin"
        ? golden.assertion
        : a === "login-finish"
          ? new Promise((resolve, reject) => {
              release = () => {
                try {
                  hook?.();
                  sent++;
                  resolve({ ok: true });
                } catch (e) {
                  reject(e);
                }
              };
            })
          : { cancelled: true },
  );
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const pending = click(x.h.id("passkey-login-begin"));
  await until(() => !!release);
  x.v.props.blocked = true;
  await flush();
  release();
  await pending;
  assert.equal(sent, 0);
  assert.equal(x.uncertain.length, 0);
  assert.equal(x.authenticated.length, 0);
});

import {
  passkeyRequest,
  verifyPasskeyNotAcceptedProof,
} from "../src/passkey-api.ts";
test("exact trusted execute refusals clear only this tuple and preserve another unresolved receipt", async (t) => {
  for (const [code, status] of [
    ["approval_binding", 403],
    ["approval_expired", 400],
  ] as const) {
    await t.test(code, async (t) => {
      const x = management(t);
      await x.prepare();
      const other = {
        ...passkeyRecoveryFromPlan(golden.plan, "c".repeat(64)),
        planId: "e".repeat(48),
        deviceId: "f".repeat(48),
        label: "Another original change",
      };
      t.mock.method(
        globalThis,
        "fetch",
        async () =>
          new Response(JSON.stringify({ code }), {
            status,
            headers: { "Content-Type": "application/json" },
          }),
      );
      x.respond(async (a, b, s, hook) => {
        if (a === "execute")
          return passkeyRequest("execute", b, s, () => {
            hook?.();
            x.v.props.recoveries = [other];
          });
        return a === "devices" ? golden.view : { cancelled: true };
      });
      await click(x.reviewButton("execute"));
      await until(() => x.rejected.length === 1);
      assert.equal(x.settled.length, 0);
      assert.equal(x.rejected[0].e.planId, golden.plan.id);
      assert.equal(
        verifyPasskeyNotAcceptedProof(x.rejected[0].proof, x.rejected[0].e),
        true,
      );
      assert.equal(x.events.at(-1)?.length, 1);
      assert.equal(x.events.at(-1)?.[0].planId, other.planId);
      assert.equal(x.calls.filter((c) => c.a === "execute").length, 1);
    });
  }
});
test("ordinary errors, mismatched status, receipt-stage refusal and timeout retain dispatched evidence", async (t) => {
  for (const kind of [
    "ordinary",
    "wrong-status",
    "receipt",
    "timeout",
    "other-code",
  ]) {
    await t.test(kind, async (t) => {
      const x = management(t);
      await x.prepare();
      t.mock.method(
        globalThis,
        "fetch",
        async () =>
          new Response(
            JSON.stringify({
              code: kind === "other-code" ? "plan_missing" : "approval_binding",
            }),
            {
              status:
                kind === "wrong-status" || kind === "other-code" ? 400 : 403,
              headers: { "Content-Type": "application/json" },
            },
          ),
      );
      x.respond(async (a, b, s, hook) => {
        if (a === "execute") {
          if (kind === "ordinary" || kind === "timeout") {
            hook?.();
            throw new APIError(
              kind === "timeout" ? "connection_unknown" : "approval_binding",
            );
          }
          if (kind === "receipt") {
            hook?.();
            return golden.job;
          }
          return passkeyRequest("execute", b, s, hook);
        }
        if (a === "receipt") return passkeyRequest("receipt", b, s);
        return a === "devices" ? golden.view : { cancelled: true };
      });
      await click(x.reviewButton("execute"));
      await until(() => x.events.length > 0);
      assert.equal(x.rejected.length, 0);
      assert.equal(x.settled.length, 0);
      assert.equal(x.events.at(-1)?.length, 1);
      assert.equal(x.events.at(-1)?.[0].planId, golden.plan.id);
    });
  }
});

test("passkey row preselects the exact owned key without any request or credential prompt", async (t) => {
  const first = golden.view.devices[0];
  const second = { ...first, id: "e".repeat(48) };
  const x = management(
    t,
    {},
    { ...golden.view, version: 2, devices: [first, second] },
  );
  await until(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-action" && !n.props.disabled),
  );
  await set(x.h.id("passkey-label"), "unsent enrollment name");
  const before = x.calls.length;
  const row = x.h.id("passkey-select-remove-" + second.id);
  row.focus();
  await row.props.onClick({ currentTarget: row, target: row });
  await flush();
  const selected = x.h.id("passkey-selected-details");
  assert.ok(text(selected).includes(second.label));
  assert.ok(text(selected).includes(second.id));
  assert.ok(!text(selected).includes(first.id));
  assert.ok(text(selected).includes(second.origin));
  assert.equal(x.h.focused, "passkey-password");
  assert.equal(x.calls.length, before);
  await click(x.h.id("passkey-prepare"));
  assert.equal(x.calls.length, before, "fresh password is still required");
  await click(x.h.id("passkey-refresh-devices"));
  await until(
    () => !x.h.nodes().some((n) => n.props.id === "passkey-selected-details"),
  );
  assert.equal(x.calls.at(-1)?.a, "devices");
});

test("row preselection is inert behind the existing operation fence", async (t) => {
  const d = golden.view.devices[0];
  const x = management(t, { externallyBlocked: true }, golden.view);
  await until(() =>
    x.h
      .nodes()
      .some((node) => node.props.id === "passkey-select-remove-" + d.id),
  );
  const row = x.h.id("passkey-select-remove-" + d.id);
  assert.equal(row.props.disabled, true);
  const reads = x.calls.length;
  await row.props.onClick({ currentTarget: row, target: row });
  await flush();
  assert.equal(x.calls.length, reads);
  assert.ok(
    !x.h.nodes().some((node) => node.props.id === "passkey-selected-details"),
  );
});

test("passkey inventory filters only displayed owned rows, preserving the full removal selector and local drafts", async (t) => {
  const first = golden.view.devices[0];
  const second = {
    ...first,
    id: "e".repeat(48),
    label: "Travel spare",
    active: false,
  };
  const x = management(
    t,
    {},
    { ...golden.view, version: 2, devices: [first, second] },
  );
  const show = (id: string) => x.h.nodes().some((n) => n.props.id === id);
  const firstRow = "passkey-select-remove-" + first.id;
  const secondRow = "passkey-select-remove-" + second.id;
  await until(() => show(firstRow) && show(secondRow));
  const requests = x.calls.length;
  await set(x.h.id("passkey-label"), "unsent enrollment name");
  await set(x.h.id("passkey-inventory-state"), "inactive");
  assert.ok(!show(firstRow) && show(secondRow));
  assert.equal(x.h.id("passkey-label").value, "unsent enrollment name");
  await set(x.h.id("passkey-inventory-query"), "TRAVEL");
  assert.ok(show(secondRow));
  await set(x.h.id("passkey-inventory-query"), "no such key");
  assert.ok(!show(secondRow) && show("passkey-inventory-empty"));
  await set(x.h.id("passkey-action"), "delete");
  const options = x.h
    .id("passkey-device")
    .children.filter((n) => n.type === "option");
  assert.deepEqual(
    options.map((n) => n.props.value),
    ["", first.id, second.id],
  );
  assert.equal(x.calls.length, requests);
  await click(x.h.id("passkey-inventory-reset"));
  assert.ok(show(firstRow) && show(secondRow));
  await set(x.h.id("passkey-inventory-query"), "Travel");
  x.v.props.canManage = false;
  await flush();
  assert.ok(!show("passkey-inventory-query") && !show(secondRow));
  x.v.props.canManage = true;
  await until(() => show(firstRow) && show(secondRow));
  assert.equal(x.h.id("passkey-inventory-query").value, "");
});
