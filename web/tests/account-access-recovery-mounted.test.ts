import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

const owner = {
  id: "a".repeat(64),
  username: "fixture-owner",
  displayName: "Owned owner",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 1,
  authVersion: 1,
};
const planId = "1".repeat(48);
const digest = "d".repeat(64);
const jobId = "2".repeat(48);
const scopeField = "access-services";

async function setup(t: test.TestContext, operation: "scope" | "access") {
  const target = {
    ...owner,
    id: "b".repeat(64),
    username: "fixture-target",
    displayName: "Owned target",
    role: operation === "scope" ? "viewer" : "owner",
    scoped: true,
    serviceNames: ["old-scope"],
  };
  const after = {
    ...target,
    role: "viewer",
    serviceNames: operation === "scope" ? ["new-scope"] : ["old-scope"],
    revision: 2,
    authVersion: 2,
  };
  const receipt = {
    id: jobId,
    planId,
    operation: "identity." + operation,
    status: "succeeded",
    digest,
    version: 7,
  };
  const receipts: string[] = [];
  const calls: string[] = [];
  const secret = "isolated account reauthentication fixture";
  let identityVersion = 3;
  let accounts = [owner, target];
  let drop!: () => void;
  class FixtureAPIError extends Error {
    readonly code = "connection_unknown";
  }
  const host = harness(
    async (path) => {
      calls.push(path);
      if (path === "account/list")
        return { identityVersion, accounts, canWriteCredentials: false };
      if (path === "account/" + operation + "-preview")
        return {
          actor: owner.id,
          id: planId,
          operation: "identity." + operation,
          before: target,
          after,
          version: 7,
          identityVersion: 3,
          expires: new Date(Date.now() + 120000).toISOString(),
          digest,
        };
      assert.equal(path, "account/" + operation + "-execute");
      return new Promise((_resolve, reject) => {
        drop = () => reject(new FixtureAPIError());
      });
    },
    undefined,
    {
      api: { APIError: FixtureAPIError },
      components: ["./AccountCredentialView.vue"],
    },
  );
  const view = host.mount("AccountAccessView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    state: {
      version: 7,
      identityVersion,
      canManageAccounts: true,
      writeBlocked: false,
      services: [{ name: "old-scope" }, { name: "new-scope" }],
      jobs: [],
    },
    onReceipt: (id: string) => receipts.push(id),
    onUnauthorized: () =>
      assert.fail("editing another account cannot sign out the owner"),
  });
  t.after(() => view.app.unmount());
  await flush();
  const choose = host
    .nodes()
    .filter(
      (n) => n.type === "button" && n.props["aria-pressed"] !== undefined,
    );
  await click(choose[1]!);
  if (operation === "scope") {
    await click(
      host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text === messages.en.accountScopeEdit,
        )!,
    );
    await set(host.id(scopeField), ["new-scope"]);
  } else await set(host.id("access-role"), "viewer");
  await set(host.id("access-password"), secret);
  const form = host
    .nodes()
    .find((n) => n.type === "form" && n.parent?.props.class === "surface");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(host.id("access-review"));
  assert.equal(host.id("access-password").value, "");
  const launch = () =>
    click(
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!,
    );
  const observe = (jobs: unknown[]) => {
    view.props.state = { ...view.props.state, identityVersion, jobs };
  };
  const commitMetadata = () => {
    identityVersion = 4;
    accounts = [owner, after];
  };
  return {
    host,
    calls,
    receipts,
    receipt,
    launch,
    observe,
    commitMetadata,
    drop: () => drop(),
  };
}

test("unknown scope edit retains exact review and rejects wrong-family or wrong-digest evidence", async (t) => {
  const x = await setup(t, "scope");
  const execution = x.launch();
  await flush();
  x.commitMetadata();
  x.observe([{ ...x.receipt, digest: "f".repeat(64) }]);
  await flush();
  x.drop();
  await execution;
  await flush();
  assert.ok(x.host.id("access-review"));
  assert.equal(x.host.id("access-original-plan").text, planId);
  assert.deepEqual(x.receipts, [planId]);
  x.observe([{ ...x.receipt, operation: "identity.access" }]);
  await flush();
  assert.ok(x.host.id("access-review"));
  assert.deepEqual(x.receipts, [planId]);
  x.observe([x.receipt]);
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "access-review"),
    false,
  );
  assert.deepEqual(x.receipts, [planId, ""]);
  assert.equal(x.host.id("access-audit-receipt").text, jobId);
  assert.equal(
    x.calls.filter((path) => path === "account/scope-execute").length,
    1,
  );
});

test("a role-change job observed before a lost execute reply settles the original audit with no replay", async (t) => {
  const x = await setup(t, "access");
  const execution = x.launch();
  await flush();
  x.commitMetadata();
  x.observe([x.receipt]);
  await flush();
  x.drop();
  await execution;
  await flush();
  assert.deepEqual(x.receipts, [planId, ""]);
  assert.equal(x.host.id("access-audit-receipt").text, jobId);
  assert.equal(
    x.calls.filter((path) => path === "account/access-execute").length,
    1,
  );
});
