import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

const owner = {
  id: "a".repeat(64),
  username: "fixture-owner",
  displayName: "Owned fixture",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 2,
  authVersion: 1,
};
const other = {
  ...owner,
  id: "b".repeat(64),
  username: "fixture-viewer",
  displayName: "Owned viewer",
  role: "viewer",
};
const receiptID = "1".repeat(48);
const fingerprint = "d".repeat(64);

const receipt = {
  id: "3".repeat(48),
  planId: receiptID,
  operation: "identity.password",
  digest: "e".repeat(64),
  version: 2,
  status: "succeeded",
};

async function setup(
  t: test.TestContext,
  target: typeof owner,
  reply?: unknown,
) {
  let drop!: () => void;
  const calls: string[] = [];
  const events: string[] = [];
  class FixtureAPIError extends Error {
    readonly code: string;
    constructor(code: string) {
      super(code);
      this.code = code;
    }
  }
  const host = harness(
    async (path) => {
      calls.push(path);
      if (path === "account/credential-preview")
        return {
          id: receiptID,
          operation: "identity.password",
          actor: owner.id,
          version: 2,
          identityVersion: 3,
          before: target,
          after: {
            ...target,
            revision: target.revision + 1,
            authVersion: target.authVersion + 1,
          },
          passwordPolicy: fingerprint,
          digest: "e".repeat(64),
          expires: new Date(Date.now() + 120000).toISOString(),
        };
      assert.equal(path, "account/credential-execute");
      if (reply) return reply;
      return new Promise((_resolve, reject) => {
        drop = () => reject(new FixtureAPIError("connection_unknown"));
      });
    },
    undefined,
    { api: { APIError: FixtureAPIError } },
  );
  const view = host.mount("AccountCredentialView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    mode: "password",
    target,
    state: {
      version: 2,
      identityVersion: 3,
      canManageAccounts: true,
      writeBlocked: false,
      services: [],
      jobs: [],
    },
    accounts: {
      identityVersion: 3,
      canWriteCredentials: true,
      accounts: [owner, other],
      passwordPolicy: { fingerprint, source: "Owned fixture", license: "CC0" },
    },
    onUnauthorized: () => events.push("reauthenticate"),
    onReceipt: (id: string) => events.push("receipt:" + id),
    onRefresh: () => events.push("refresh"),
  });
  t.after(() => view.app.unmount());
  await flush();
  const fields = [
    "credential-current-password",
    "credential-new-password",
    "credential-confirm-password",
  ];
  await set(host.id(fields[0]), "owned old fixture password");
  await set(host.id(fields[1]), "owned distinct new fixture password");
  await set(host.id(fields[2]), "owned distinct new fixture password");
  await host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({
      preventDefault() {},
    });
  await flush();
  assert.ok(host.id("credential-review"));
  for (const field of fields) assert.equal(host.id(field).value, "");
  const launch = () =>
    click(
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!,
    );
  const publishJobs = (jobs: unknown[]) => {
    view.props.state = { ...view.props.state, jobs };
  };
  const publishReceipt = (planId: string, status: string) =>
    publishJobs([{ ...receipt, planId, status }]);
  return {
    host,
    calls,
    events,
    launch,
    publishJobs,
    publishReceipt,
    drop: () => drop(),
  };
}

for (const { early, target, status, relogin } of [
  { early: true, target: owner, status: "succeeded", relogin: true },
  { early: false, target: owner, status: "succeeded", relogin: true },
  { early: false, target: other, status: "succeeded", relogin: false },
  { early: false, target: owner, status: "failed", relogin: false },
]) {
  test(`credential loss: ${early ? "early" : "late"} ${status} ${target.username} distinguishes current session`, async (t) => {
    const x = await setup(t, target);
    const completing = x.launch();
    await flush();
    if (early) {
      x.publishReceipt(receiptID, status);
      await flush();
    }
    x.drop();
    await completing;
    await flush();
    if (!early) {
      x.publishReceipt("2".repeat(48), "succeeded");
      await flush();
      assert.deepEqual(x.events, ["receipt:" + receiptID, "refresh"]);
      x.publishReceipt(receiptID, status);
      await flush();
    }
    assert.equal(
      x.events.filter((e) => e === "reauthenticate").length,
      relogin ? 1 : 0,
    );
    assert.equal(x.events.filter((e) => e === "receipt:").length, 1);
    assert.deepEqual(x.calls, [
      "account/credential-preview",
      "account/credential-execute",
    ]);
    if (relogin) {
      assert.equal(
        x.host.id("credential-new-password").parent?.parent?.parent?.props
          .disabled,
        true,
      );
      x.publishReceipt(receiptID, status);
      await flush();
      assert.equal(x.events.filter((e) => e === "reauthenticate").length, 1);
    }
  });
}

test("password changes require one matching reviewed job before retiring the session", async (t) => {
  const x = await setup(t, owner, { ...receipt, operation: "identity.create" });
  await x.launch();
  await flush();
  const pending = ["receipt:" + receiptID, "refresh"];
  assert.deepEqual(x.events, pending);
  for (const jobs of [
    [{ ...receipt, version: 3 }],
    [{ ...receipt, digest: "a".repeat(64) }],
    [{ ...receipt, operation: "identity.create" }],
    [{ ...receipt, id: "" }],
    [{ planId: receiptID, status: "succeeded" }],
    [receipt, { ...receipt, status: "failed" }],
  ]) {
    x.publishJobs(jobs);
    await flush();
    assert.deepEqual(x.events, pending);
  }
  x.publishJobs([receipt]);
  await flush();
  assert.deepEqual(x.events, [...pending, "receipt:", "reauthenticate"]);
  assert.deepEqual(x.calls, [
    "account/credential-preview",
    "account/credential-execute",
  ]);
});
