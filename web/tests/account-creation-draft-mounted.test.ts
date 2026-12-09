import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

const actor = "a".repeat(64);
const planId = "1".repeat(48);
const digest = "d".repeat(64);
const fingerprint = "c".repeat(64);
const job = {
  id: "2".repeat(48),
  planId,
  operation: "identity.create",
  version: 3,
  digest,
  status: "succeeded",
};

async function setup(t: test.TestContext, reply: unknown) {
  const calls: { path: string; body: unknown }[] = [];
  const tracked: string[] = [];
  const host = harness(async (path, body) => {
    calls.push({ path, body });
    if (path === "account/credential-preview")
      return {
        id: planId,
        actor,
        operation: "identity.create",
        version: 3,
        identityVersion: 4,
        passwordPolicy: fingerprint,
        digest,
        expires: new Date(Date.now() + 60_000).toISOString(),
        before: {
          id: "",
          username: "",
          displayName: "",
          role: "",
          scoped: false,
          serviceNames: [],
          disabled: false,
          deleted: false,
          revision: 0,
          authVersion: 0,
        },
        after: {
          id: "b".repeat(64),
          username: body.username,
          displayName: body.displayName,
          role: body.role,
          scoped: body.scoped,
          serviceNames: body.serviceNames,
          disabled: false,
          deleted: false,
          revision: 1,
          authVersion: 1,
        },
      };
    assert.equal(path, "account/credential-execute");
    return reply;
  });
  const view = host.mount("AccountCredentialView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    target: null,
    mode: "create",
    state: {
      version: 3,
      identityVersion: 4,
      writeBlocked: false,
      canManageAccounts: true,
      services: [{ name: "owned-one" }],
      jobs: [],
    },
    accounts: {
      identityVersion: 4,
      canWriteCredentials: true,
      accounts: [],
      passwordPolicy: { fingerprint, source: "Owned fixture", license: "CC0" },
    },
    onReceipt: (receipt: string) => tracked.push(receipt),
    onUnauthorized: () =>
      assert.fail("creating another account must not sign out the owner"),
  });
  t.after(() => view.app.unmount());
  const prepare = async (username: string) => {
    await set(host.id("credential-username"), username);
    await set(host.id("credential-display-name"), "Synthetic selected account");
    await set(host.id("credential-current-password"), "owned existing secret");
    await set(
      host.id("credential-new-password"),
      "owned distinct account password",
    );
    await set(
      host.id("credential-confirm-password"),
      "owned distinct account password",
    );
    await host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  await flush();
  await set(host.id("credential-role"), "owner");
  await set(host.id("credential-services"), ["owned-one"]);
  await prepare("first-owned-account");
  assert.ok(host.id("credential-review"));
  const confirm = () =>
    click(
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!,
    );
  const observe = (jobs: unknown[]) => {
    view.props.state = { ...view.props.state, jobs };
  };
  return { host, calls, tracked, confirm, observe, prepare };
}

test("successful creation resets next account to a blank scoped viewer draft", async (t) => {
  const x = await setup(t, job);
  await x.confirm();
  await flush();
  assert.equal(x.host.id("credential-username").value, "");
  assert.equal(x.host.id("credential-display-name").value, "");
  assert.equal(x.host.id("credential-role").value, "viewer");
  assert.equal(x.host.id("credential-new-password").value, "");
  await x.prepare("second-owned-account");
  assert.deepEqual(
    x.calls.map((c) => c.path),
    [
      "account/credential-preview",
      "account/credential-execute",
      "account/credential-preview",
    ],
  );
  const next = x.calls.at(-1)!.body as {
    role: string;
    scoped: boolean;
    serviceNames: string[];
  };
  assert.equal(next.role, "viewer");
  assert.equal(next.scoped, true);
  assert.deepEqual(next.serviceNames, []);
});

test("same-plan wrong operation and altered digest do not settle creation or reset its draft", async (t) => {
  const x = await setup(t, { ...job, operation: "identity.password" });
  await x.confirm();
  await flush();
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  assert.equal(x.host.id("credential-username").value, "first-owned-account");
  assert.equal(x.host.id("credential-role").value, "owner");
  x.observe([{ ...job, digest: "f".repeat(64) }]);
  await flush();
  assert.ok(x.host.id("credential-review"));
  x.observe([job, job]);
  await flush();
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  x.observe([job]);
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.equal(x.host.id("credential-username").value, "");
  assert.equal(x.host.id("credential-role").value, "viewer");
  assert.equal(
    x.calls.filter((c) => c.path === "account/credential-execute").length,
    1,
  );
});

test("a terminal failed creation leaves the reviewed metadata available for correction", async (t) => {
  const x = await setup(t, { ...job, status: "failed" });
  await x.confirm();
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.equal(x.host.id("credential-username").value, "first-owned-account");
  assert.equal(x.host.id("credential-role").value, "owner");
  assert.equal(x.host.id("credential-new-password").value, "");
  assert.equal(
    x.calls.filter((c) => c.path === "account/credential-execute").length,
    1,
  );
});
