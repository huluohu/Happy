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
      return { accounts: [owner, other], identityVersion: 7 };
    if (path === "account/sessions") return sessions(owner);
    if (path === "account/sessions?accountId=" + owner.id)
      return pendingOwn ?? sessions(owner);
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
    "account/sessions?accountId=" + owner.id,
    "account/list",
  ]);
  assert.equal(x.h.id("sessions-password").value, "");
  assert.equal(visible(x.h, "sessions-choice-" + "1".repeat(48)), true);
  assert.equal(visible(x.h, "sessions-return-own"), false);
  assert.equal(x.h.focused, "sessions-heading");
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
  await click(action);
  assert.equal(visible(x.h, "sessions-return-own"), false);
  assert.equal(x.calls.length, 4);
});
