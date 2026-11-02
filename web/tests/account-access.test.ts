import { accountRoute } from "../src/account-access-model.ts";
import test from "node:test";
import assert from "node:assert/strict";
import {
  accessPayload,
  parseAccountsState,
  parseAccessPlan,
} from "../src/account-access-model.ts";
const a = {
  id: "a".repeat(64),
  username: "fixture-owner",
  displayName: "Synthetic owner",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 1,
  authVersion: 1,
};
test("owner access payload binds exact target and retains password whitespace without profile authority", () => {
  assert.deepEqual(
    accessPayload(a.id, "viewer", true, " synthetic password "),
    {
      operation: "access",
      targetId: a.id,
      role: "viewer",
      disabled: true,
      currentPassword: " synthetic password ",
    },
  );
  assert.throws(() => accessPayload("bad", "owner", false, "password"));
});
test("account list is bounded safe metadata and rejects duplicate or malformed identities", () => {
  assert.equal(
    parseAccountsState({
      identityVersion: 2,
      accounts: [{ ...a, disabled: true }],
    }).accounts[0]?.disabled,
    true,
  );
  assert.throws(() =>
    parseAccountsState({ identityVersion: 2, accounts: [a, a] }),
  );
  assert.throws(() =>
    parseAccountsState({
      identityVersion: 2,
      accounts: [{ ...a, serviceNames: ["hidden"] }],
    }),
  );
});
test("access review cannot silently change identity, scope or verifier authority", () => {
  const p = {
    id: "1".repeat(48),
    actor: "b".repeat(64),
    operation: "identity.access",
    version: 0,
    identityVersion: 2,
    before: a,
    after: {
      ...a,
      role: "viewer",
      disabled: true,
      revision: 2,
      authVersion: 2,
    },
    expires: new Date(Date.now() + 180000).toISOString(),
    digest: "d".repeat(64),
  };
  assert.equal(
    parseAccessPlan(p, a, "viewer", true, 0, 2).after.role,
    "viewer",
  );
  for (const bad of [
    { ...p, after: { ...p.after, scoped: true } },
    { ...p, identityVersion: 3 },
    { ...p, before: { ...a, displayName: "Other" } },
  ])
    assert.throws(() => parseAccessPlan(bad, a, "viewer", true, 0, 2));
});

test("a relogin with reduced capabilities returns from a stale account route to overview", () => {
  assert.equal(
    accountRoute("accounts", {
      canManageAccounts: false,
      canEditProfile: true,
    }),
    "overview",
  );
  assert.equal(
    accountRoute("profile", {
      canManageAccounts: false,
      canEditProfile: false,
    }),
    "overview",
  );
  assert.equal(
    accountRoute("accounts", { canManageAccounts: true, canEditProfile: true }),
    "accounts",
  );
  assert.equal(accountRoute("history", {}), "history");
});

test("scope payload and review bind exact names and preserve role, status and identity", async () => {
  const { scopePayload, parseScopePlan } = await import(
    "../src/account-access-model.ts"
  );
  const payload = scopePayload(a.id, true, ["alpha"], " synthetic password ", [
    "alpha",
  ]);
  assert.equal(payload.operation, "scope");
  assert.equal(payload.currentPassword, " synthetic password ");
  assert.deepEqual(payload.serviceNames, ["alpha"]);
  for (const names of [["missing"], ["alpha", "alpha"]])
    assert.throws(() => scopePayload(a.id, true, names, "secret", ["alpha"]));
  assert.throws(() =>
    scopePayload(a.id, false, ["alpha"], "secret", ["alpha"]),
  );
  const p = {
    id: "1".repeat(48),
    actor: "b".repeat(64),
    operation: "identity.scope",
    version: 0,
    identityVersion: 2,
    before: a,
    after: {
      ...a,
      scoped: true,
      serviceNames: ["alpha"],
      revision: 2,
      authVersion: 2,
    },
    expires: new Date(Date.now() + 180000).toISOString(),
    digest: "d".repeat(64),
  };
  assert.deepEqual(
    parseScopePlan(p, a, true, ["alpha"], 0, 2).after.serviceNames,
    ["alpha"],
  );
  for (const bad of [
    { ...p, after: { ...p.after, role: "viewer" } },
    { ...p, after: { ...p.after, serviceNames: ["other"] } },
    { ...p, operation: "identity.access" },
  ])
    assert.throws(() => parseScopePlan(bad, a, true, ["alpha"], 0, 2));
});
