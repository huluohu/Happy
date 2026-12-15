import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";

const owner = {
  id: "a".repeat(64),
  username: "synthetic-owner",
  displayName: "Synthetic owner",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 4,
  authVersion: 2,
};
const other = {
  ...owner,
  id: "b".repeat(64),
  username: "synthetic-viewer",
  displayName: "Synthetic viewer",
  role: "viewer",
};
const sessions = (account: typeof owner) => ({
  account,
  identityVersion: 7,
  sessions: [
    {
      id: (account === owner ? "1" : "2").repeat(48),
      current: account === owner,
      createdAt: "2026-11-22T04:00:00Z",
      expiresAt: "2026-11-22T04:30:00Z",
    },
  ],
  jobs: [],
  more: false,
});
async function setup(
  t: TestContext,
  canManageAccounts = true,
  pendingOwn?: Promise<ReturnType<typeof sessions>>,
  failTarget = false,
  list?: () => unknown,
) {
  const calls: string[] = [];
  const h = harness(async (path, body) => {
    assert.equal(
      body,
      undefined,
      "target selection must not send a write or password",
    );
    calls.push(path);
    if (path === "account/list")
      return list ? list() : { accounts: [owner, other], identityVersion: 7 };
    if (path === "account/sessions")
      return calls.length > 1 && pendingOwn ? pendingOwn : sessions(owner);
    if (failTarget && path.startsWith("account/sessions?"))
      throw Error("account_access_failed");
    if (path === "account/sessions?accountId=" + other.id)
      return sessions(other);
    throw Error("unexpected " + path);
  });
  const v = h.mount("AccountSessionsView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    state: {
      version: 2,
      identityVersion: 7,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canEditProfile: true,
      canManageAccounts,
      writeBlocked: false,
      jobs: [],
    },
  });
  t.after(() => v.app.unmount());
  await flush();
  return { calls, h, v };
}
const visible = (h: ReturnType<typeof harness>, id: string) =>
  h.nodes().some((n) => n.props.id === id);
async function selectOther(h: ReturnType<typeof harness>) {
  await h.id("sessions-target").props.onChange({ target: { value: other.id } });
  await flush();
}
test("owner can return to their own sessions from another authorized target without submitting revocation", async (t) => {
  const x = await setup(t);
  assert.equal(visible(x.h, "sessions-return-own"), false);
  await selectOther(x.h);
  await set(x.h.id("sessions-password"), "synthetic unsent password");
  const action = x.h.id("sessions-return-own");
  action.focus();
  await click(action);
  assert.deepEqual(x.calls, [
    "account/sessions",
    "account/list",
    "account/sessions?accountId=" + other.id,
    "account/list",
    "account/sessions",
    "account/list",
  ]);
  assert.equal(x.h.id("sessions-password").value, "");
  assert.equal(visible(x.h, "sessions-choice-" + "1".repeat(48)), true);
  assert.equal(visible(x.h, "sessions-return-own"), false);
  assert.equal(x.h.focused, "sessions-heading");
});
test("a failed targeted read can return via the authenticated self endpoint without replay", async (t) => {
  const { h, v, calls } = await setup(t, true, undefined, true);
  await selectOther(h);
  assert.equal(visible(h, "sessions-error"), true);
  const action = h.id("sessions-return-own");
  v.props.blocked = true;
  await flush();
  await click(action);
  assert.equal(calls.length, 4);
  v.props.blocked = false;
  await flush();
  assert.equal(action.props.disabled, false);
  await click(action);
  assert.deepEqual(calls.slice(4), ["account/sessions", "account/list"]);
  assert.equal(visible(h, "sessions-choice-" + "1".repeat(48)), true);
  assert.equal(visible(h, "sessions-choice-" + "2".repeat(48)), false);
  assert.equal(visible(h, "sessions-return-own"), false);
  assert.equal(visible(h, "sessions-error"), false);
});
test("a different account cannot be displayed as the caller on return", async (t) => {
  const { h } = await setup(t, true, Promise.resolve(sessions(other)), true);
  await selectOther(h);
  await click(h.id("sessions-return-own"));
  assert.equal(visible(h, "sessions-error"), true);
  assert.equal(visible(h, "sessions-choice-" + "2".repeat(48)), false);
  assert.equal(h.id("sessions-mode").props.disabled, true);
});
test("no return action for non-administrative self-view", async (t) => {
  const x = await setup(t, false);
  assert.deepEqual(x.calls, ["account/sessions"]);
  assert.equal(visible(x.h, "sessions-target"), false);
  assert.equal(visible(x.h, "sessions-return-own"), false);
});

test("read cannot outlive the active scope or restore a prior target", async (t) => {
  let finish!: (value: ReturnType<typeof sessions>) => void;
  const pending = new Promise<ReturnType<typeof sessions>>((resolve) => {
    finish = resolve;
  });
  const x = await setup(t, true, pending);
  await selectOther(x.h);
  await click(x.h.id("sessions-return-own"));
  x.v.props.active = false;
  await flush();
  finish(sessions(owner));
  await flush();
  assert.equal(visible(x.h, "sessions-choice-" + "1".repeat(48)), false);
  assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
});

test("held scope and owner role loss cannot invoke the return read", async (t) => {
  const x = await setup(t);
  await selectOther(x.h);
  const action = x.h.id("sessions-return-own");
  x.v.props.blocked = true;
  await flush();
  assert.equal(action.props.disabled, true);
  await click(action);
  assert.equal(x.calls.length, 4);
  x.v.props.blocked = false;
  x.v.props.state = { ...x.v.props.state, canManageAccounts: false };
  await flush();
  const callsAfterLoss = x.calls.length;
  await click(action);
  assert.equal(visible(x.h, "sessions-return-own"), false);
  assert.equal(x.calls.length, callsAfterLoss);
});

type TestJob = { id: string; planId: string; status: string; at: string };
async function dispatchUncertainSessionRevoke(
  t: TestContext,
  account: typeof owner,
  chosen?: "current" | "other",
  earlyReceipt?: "unmatched" | "fetch-loss",
  cancelReply?: "lost" | "ok" | "wrong-visit" | "self-busy",
  replyMode?: "direct-success" | "replacement-session",
) {
  const planId = "3".repeat(48);
  const calls: { path: string; body?: unknown }[] = [];
  const events: string[] = [];
  let readJobs: TestJob[] = [];
  let listVersion = 7;
  let subjectVersion = 7;
  let subject = other;
  let afterCommit = false;
  let resolveCancel: (() => void) | undefined;
  const now = Date.now();
  const current = {
    id: "1".repeat(48),
    current: true,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 1800000).toISOString(),
  };
  const second = { ...current, id: "2".repeat(48), current: false };
  const selection = {
    mode: "one",
    targetId: account.id,
    ids: [chosen === "current" ? current.id : second.id],
    actorSelected: chosen === "current",
  };
  class FixtureAPIError extends Error {
    readonly code = "connection_unknown";
  }
  const h = harness(
    async (path, body) => {
      calls.push({ path, body });
      if (path === "account/list")
        return { accounts: [owner, subject], identityVersion: listVersion };
      if (
        path === "account/sessions" ||
        path === "account/sessions?accountId=" + owner.id
      )
        return {
          ...sessions(owner),
          ...(chosen ? { sessions: [current, second] } : {}),
          jobs: readJobs,
        };
      if (path === "account/sessions?accountId=" + other.id)
        return {
          ...sessions(subject),
          identityVersion: subjectVersion,
          jobs: readJobs,
          ...(afterCommit
            ? { sessions: [] }
            : chosen
              ? { sessions: [second] }
              : {}),
        };
      if (path === "account/sessions-selective-preview") {
        assert.equal(body.targetId, account.id);
        assert.equal(body.sessionId, selection.ids[0]);
        return {
          id: planId,
          actor: owner.id,
          operation:
            account === owner
              ? "identity.sessions.selected.self"
              : "identity.sessions.selected.admin",
          version: 2,
          identityVersion: 7,
          before: account,
          after: account,
          sessionSelection: selection,
          expires: new Date(Date.now() + 60000).toISOString(),
          digest: "d".repeat(64),
        };
      }
      if (path === "account/sessions-preview") {
        assert.equal(body.targetId, account.id);
        return {
          id: planId,
          actor: owner.id,
          operation:
            account === owner
              ? "identity.sessions.self"
              : "identity.sessions.admin",
          version: 2,
          identityVersion: 7,
          before: account,
          after: {
            ...account,
            revision: account.revision + 1,
            authVersion: account.authVersion + 1,
          },
          expires: new Date(Date.now() + 60_000).toISOString(),
          digest: "d".repeat(64),
        };
      }
      if (
        path === "account/sessions-cancel" ||
        path === "account/sessions-selective-cancel"
      ) {
        assert.ok(cancelReply);
        assert.deepEqual({ ...body }, { planId });
        if (cancelReply === "lost") throw new FixtureAPIError();
        if (cancelReply === "self-busy") {
          // The actual parent includes this module's busy flag in blocked.
          v.props.blocked = true;
          await flush();
          v.props.blocked = false;
          await flush();
          throw new FixtureAPIError();
        }
        if (cancelReply === "wrong-visit") {
          await new Promise<void>((resolve) => {
            resolveCancel = resolve;
          });
          throw Object.assign(new FixtureAPIError(), { code: "unauthorized" });
        }
        return {};
      }
      if (
        path === "account/sessions-execute" ||
        path === "account/sessions-selective-execute"
      ) {
        assert.equal(body.planId, planId);
        assert.equal(body.confirm, true);
        if (earlyReceipt) {
          v.props.state = { ...v.props.state, jobs: [receipt("succeeded")] };
          await flush();
          if (earlyReceipt === "fetch-loss") throw new FixtureAPIError();
        }
        if (replyMode === "replacement-session") {
          v.props.state = { ...v.props.state, sessionStamp: "9".repeat(64) };
          await flush();
        }
        if (replyMode) return receipt("succeeded");
        return {}; // no authoritative matching result in dispatch response
      }
      throw Error("unexpected " + path);
    },
    undefined,
    { api: { APIError: FixtureAPIError } },
  );
  const v = h.mount("AccountSessionsView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    onReceipt: (id: string) => events.push("receipt:" + id),
    onUnauthorized: () => events.push("unauthorized"),
    state: {
      version: 2,
      identityVersion: 7,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canEditProfile: true,
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
    },
  });
  t.after(() => v.app.unmount());
  await flush();
  if (account === other) await selectOther(h);
  if (chosen)
    h.id("sessions-choice-" + selection.ids[0]).props.onChange({
      target: { name: "sessions-choice", value: selection.ids[0] },
    });
  else h.id("sessions-mode").props.onChange({ target: { value: "all" } });
  await set(h.id("sessions-password"), "synthetic current password");
  const form = h.nodes().find((n) => n.type === "form");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  const review = h.id("sessions-review");
  const execute = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(execute);
  const receipt = (status: string, id = planId) => ({
    id: "4".repeat(48),
    planId: id,
    status,
    at: new Date().toISOString(),
    ...(chosen ? { sessionSelection: selection } : {}),
  });
  if (cancelReply) {
    const cancel = h
      .nodes()
      .find((n) => n.type === "button" && !n.props.class && review.contains(n));
    assert.ok(cancel);
    if (cancelReply === "wrong-visit") {
      const cancelling = click(cancel);
      try {
        await flush();
        assert.ok(resolveCancel);
        v.props.active = false;
        await flush();
        v.props.active = true;
        await flush();
      } finally {
        resolveCancel?.();
        await cancelling;
      }
    } else await click(cancel);
    await click(execute); // detached or still-present old button, never re-review
  } else {
    await click(execute);
    if (!earlyReceipt && !replyMode)
      assert.deepEqual(events, ["receipt:" + planId]);
  }
  const writes = () => calls.filter(({ body }) => body !== undefined);
  const refresh = async (rows: TestJob[], version = 7) => {
    listVersion = version;
    readJobs = rows;
    const button = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.parent?.type === "section" &&
          !n.parent?.props.id &&
          typeof n.props.onClick === "function",
      );
    assert.ok(button);
    await click(button);
  };
  async function advance(replacement = false) {
    subject = replacement
      ? { ...other, id: "f".repeat(64) }
      : chosen
        ? other
        : {
            ...other,
            authVersion: other.authVersion + 1,
            revision: other.revision + 1,
          };
    listVersion = subjectVersion = 8;
    afterCommit = true;
    v.props.state = { ...v.props.state, identityVersion: 8 };
    await flush();
  }
  return { h, v, events, calls, writes, receipt, refresh, advance, planId };
}

test("own revoke recovered from exact account read retires current UI without replay", async (t) => {
  const x = await dispatchUncertainSessionRevoke(t, owner);
  await x.refresh([x.receipt("succeeded", "5".repeat(48))]);
  assert.ok(visible(x.h, "sessions-review"));
  assert.deepEqual(x.events, ["receipt:" + x.planId]);
  await x.refresh([x.receipt("succeeded")]);
  assert.deepEqual(x.events, [
    "receipt:" + x.planId,
    "receipt:",
    "unauthorized",
  ]);
  assert.equal(visible(x.h, "sessions-choice-" + "1".repeat(48)), false);
  assert.equal(visible(x.h, "sessions-review"), false);
  assert.equal(x.writes().length, 2);
});

test("own revoke recovered from exact root job retires current UI before another read", async (t) => {
  const x = await dispatchUncertainSessionRevoke(t, owner);
  const callsBefore = x.calls.length;
  x.v.props.state = { ...x.v.props.state, jobs: [x.receipt("succeeded")] };
  await flush();
  assert.deepEqual(x.events, [
    "receipt:" + x.planId,
    "receipt:",
    "unauthorized",
  ]);
  assert.equal(x.calls.length, callsBefore);
  assert.equal(x.writes().length, 2);
});

test("failed own receipt or successful other-account receipt keeps current UI available", async (t) => {
  for (const [account, status] of [
    [owner, "failed"],
    [other, "succeeded"],
  ] as const) {
    await t.test(status + " " + account.role, async (t) => {
      const x = await dispatchUncertainSessionRevoke(t, account);
      await x.refresh([x.receipt(status)]);
      assert.deepEqual(x.events, ["receipt:" + x.planId, "receipt:"]);
      assert.equal(visible(x.h, "sessions-review"), false);
      assert.equal(x.writes().length, 2);
      if (account === other) await x.advance();
      assert.equal(x.h.id("sessions-mode").props.disabled, false);
    });
  }
});

test("selective recovered receipt ends only the explicitly chosen current session", async (t) => {
  for (const choice of ["current", "other"] as const) {
    await t.test(choice, async (t) => {
      const x = await dispatchUncertainSessionRevoke(t, owner, choice);
      await x.refresh([x.receipt("succeeded")]);
      assert.deepEqual(x.events, [
        "receipt:" + x.planId,
        "receipt:",
        ...(choice === "current" ? ["unauthorized"] : []),
      ]);
      assert.deepEqual(
        x.writes().map(({ path }) => path),
        [
          "account/sessions-selective-preview",
          "account/sessions-selective-execute",
        ],
      );
    });
  }
});

test("a matching receipt seen before the execute reply settles without a second observation", async (t) => {
  for (const reply of ["unmatched", "fetch-loss"] as const) {
    await t.test(reply, async (t) => {
      const x = await dispatchUncertainSessionRevoke(
        t,
        owner,
        "current",
        reply,
      );
      assert.deepEqual(x.events, [
        "receipt:" + x.planId,
        "receipt:",
        "unauthorized",
      ]);
      assert.equal(visible(x.h, "sessions-review"), false);
      assert.equal(x.writes().length, 2);
      assert.equal(
        x.calls.filter(
          ({ path }) =>
            path.startsWith("account/sessions") && !path.includes("-"),
        ).length,
        1,
      );
    });
  }
});

test("losing manage-accounts authority clears another target and reloads own sessions", async (t) => {
  const x = await setup(t);
  await selectOther(x.h);
  assert.ok(visible(x.h, "sessions-choice-" + "2".repeat(48)));
  x.v.props.state = { ...x.v.props.state, canManageAccounts: false };
  await flush();
  assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
  assert.ok(visible(x.h, "sessions-choice-" + "1".repeat(48)));
  assert.equal(x.calls.at(-1), "account/sessions");
});

test("a receipt for another selective session cannot sign out the current client", async (t) => {
  const x = await dispatchUncertainSessionRevoke(t, owner, "current");
  const exact = x.receipt("succeeded");
  const wrong = {
    ...exact,
    sessionSelection: {
      ...exact.sessionSelection!,
      ids: ["2".repeat(48)],
      actorSelected: false,
    },
  };
  await x.refresh([wrong]);
  assert.deepEqual(x.events, ["receipt:" + x.planId]);
  x.v.props.state = { ...x.v.props.state, jobs: [wrong, exact] };
  await flush();
  assert.deepEqual(x.events, ["receipt:" + x.planId]);
  await x.refresh([exact]);
  assert.deepEqual(x.events, [
    "receipt:" + x.planId,
    "receipt:",
    "unauthorized",
  ]);
  assert.equal(x.writes().length, 2);
});

test("cancelled session revocation cannot execute after an ambiguous cancel", async (t) => {
  for (const [choice, cancelReply] of [
    [undefined, "lost"],
    ["other", "lost"],
    ["other", "ok"],
    ["other", "wrong-visit"],
    ["other", "self-busy"],
  ] as const) {
    const route = choice ? "sessions-selective" : "sessions";
    await t.test(route + ":" + cancelReply, async (t) => {
      const x = await dispatchUncertainSessionRevoke(
        t,
        owner,
        choice,
        undefined,
        cancelReply,
      );
      assert.deepEqual(
        x.writes().map(({ path }) => path),
        ["account/" + route + "-preview", "account/" + route + "-cancel"],
        "a cancelled review may not dispatch a revocation",
      );
      assert.equal(visible(x.h, "sessions-review"), false);
      assert.equal(x.h.id("sessions-mode").props.disabled, false);
      assert.deepEqual(
        x.events,
        [],
        "no execution receipt or reauthentication",
      );
      assert.equal(
        x.h
          .nodes()
          .some((n) =>
            n.text?.includes("The server did not confirm cancellation"),
          ),
        cancelReply === "lost" || cancelReply === "self-busy",
      );
    });
  }
});

test("a managed target needs a matching account list", async (t) => {
  const valid = { accounts: [owner, other], identityVersion: 7 };
  for (const [name, value] of [
    ["missing response", null],
    ["duplicate", { ...valid, accounts: [other, other] }],
    ["older", { ...valid, identityVersion: 6 }],
    ["newer", { ...valid, identityVersion: 8 }],
    ["missing target", { ...valid, accounts: [owner] }],
    ["role", { ...valid, accounts: [owner, { ...other, role: "owner" }] }],
    [
      "label",
      { ...valid, accounts: [owner, { ...other, displayName: "New" }] },
    ],
  ] as const) {
    await t.test(name, async (t) => {
      let reply: unknown = valid;
      const x = await setup(t, true, undefined, false, () => reply);
      const old = x.h.id("sessions-target").props.onChange;
      reply = value;
      await selectOther(x.h);
      assert.equal(visible(x.h, "sessions-error"), true);
      assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
      assert.equal(x.h.id("sessions-mode").props.disabled, true);
      assert.equal(x.h.id("sessions-target").props.disabled, true);
      await old({ target: { value: other.id } });
      await flush();
      assert.equal(x.calls.length, 4);
      reply = valid;
      await click(x.h.id("sessions-refresh"));
      assert.equal(visible(x.h, "sessions-error"), false);
      assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), true);
      assert.equal(x.h.id("sessions-mode").props.disabled, false);
      assert.equal(x.calls.length, 6);
    });
  }
});

test("a late list cannot replace the current self view after a role change", async (t) => {
  let finish!: (raw: unknown) => void;
  const pending = new Promise((resolve) => {
    finish = resolve;
  });
  const valid = { accounts: [owner, other], identityVersion: 7 };
  let wait = false;
  const x = await setup(t, true, undefined, false, () =>
    wait ? pending : valid,
  );
  wait = true;
  await selectOther(x.h);
  x.v.props.state = { ...x.v.props.state, canManageAccounts: false };
  await flush();
  finish(valid);
  await flush();
  assert.equal(visible(x.h, "sessions-target"), false);
  assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
  assert.equal(visible(x.h, "sessions-choice-" + "1".repeat(48)), true);
  assert.equal(x.calls.at(-1), "account/sessions");
});

test("a stale list neither clears an unknown result nor hides the exact receipt", async (t) => {
  const x = await dispatchUncertainSessionRevoke(t, other);
  await x.refresh([], 6);
  assert.deepEqual(x.events, ["receipt:" + x.planId]);
  assert.equal(visible(x.h, "sessions-review"), true);
  assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
  await x.refresh([x.receipt("failed")], 6);
  assert.deepEqual(x.events, ["receipt:" + x.planId, "receipt:"]);
  assert.equal(visible(x.h, "sessions-review"), false);
  assert.equal(x.h.id("sessions-mode").props.disabled, true);
  await x.refresh([]);
  assert.equal(x.h.id("sessions-mode").props.disabled, false);
  assert.equal(x.writes().length, 2);
});

for (const replacement of [false, true]) {
  test(
    "confirmed revoke suppresses an old matching sessions and accounts view: " +
      replacement,
    async (t) => {
      const x = await dispatchUncertainSessionRevoke(t, other);
      await x.refresh([x.receipt("succeeded")]);
      const originalSession = "sessions-choice-" + "2".repeat(48);
      assert.deepEqual(x.events, ["receipt:" + x.planId, "receipt:"]);
      assert.equal(visible(x.h, "sessions-review"), false);
      assert.equal(visible(x.h, originalSession), false);
      assert.equal(x.h.id("sessions-mode").props.disabled, true);
      await x.refresh([]);
      assert.equal(visible(x.h, originalSession), false);
      await x.advance(replacement);
      assert.equal(visible(x.h, originalSession), false);
      assert.equal(x.h.id("sessions-mode").props.disabled, replacement);
      assert.equal(x.writes().length, 2);
    },
  );
}

for (const replyMode of [
  "direct-success",
  "replacement-session",
  "selective-success",
] as const) {
  test(
    "direct revoke reply follows the original managing session: " + replyMode,
    async (t) => {
      const x = await dispatchUncertainSessionRevoke(
        t,
        other,
        replyMode === "selective-success" ? "second" : undefined,
        undefined,
        undefined,
        replyMode === "selective-success" ? "direct-success" : replyMode,
      );
      const confirmed = replyMode !== "replacement-session";
      assert.deepEqual(
        x.events,
        confirmed
          ? ["receipt:" + x.planId, "receipt:"]
          : ["receipt:" + x.planId],
      );
      assert.equal(
        x.calls.at(-1)?.path,
        confirmed ? "account/list" : "account/sessions-execute",
      );
      if (confirmed) {
        assert.equal(visible(x.h, "sessions-choice-" + "2".repeat(48)), false);
        await x.advance();
        assert.equal(x.h.id("sessions-mode").props.disabled, false);
      }
      assert.equal(x.writes().length, 2);
    },
  );
}
