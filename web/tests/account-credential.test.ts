import test from "node:test";
import assert from "node:assert/strict";
import {
  credentialPayload,
  parseCredentialPlan,
} from "../src/account-credential-model.ts";
import { parseAccountsState } from "../src/account-access-model.ts";
const draft = {
  operation: "create" as const,
  username: "new-fixture",
  displayName: "New fixture",
  role: "viewer" as const,
  scoped: true,
  serviceNames: [],
  disabled: false,
};
const owner = {
  id: "a".repeat(64),
  username: "fixture-owner",
  displayName: "Owner fixture",
  role: "owner" as const,
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false as const,
  revision: 2,
  authVersion: 1,
};
test("credential ingress validates Unicode bounds and exact confirmation while preserving chosen secret", () => {
  const chosen = "  independent chosen secret  ";
  const payload = credentialPayload(
    draft,
    " owner current secret ",
    chosen,
    chosen,
    [],
  );
  assert.equal(payload.newPassword, chosen);
  assert.equal(payload.currentPassword, " owner current secret ");
  assert.equal("targetId" in payload, false);
  assert.throws(() =>
    credentialPayload(draft, "current", chosen, chosen + "x", []),
  );
  assert.throws(() =>
    credentialPayload(draft, "current", "short", "short", []),
  );
  assert.throws(() =>
    credentialPayload(
      draft,
      "current",
      "independent \ud800 malformed",
      "independent \ud800 malformed",
      [],
    ),
  );
  assert.throws(() =>
    credentialPayload(
      { ...draft, serviceNames: ["unknown"] },
      "current",
      chosen,
      chosen,
      [],
    ),
  );
});
test("credential capability requires explicit valid local policy without inventing admission readiness", () => {
  assert.equal(
    parseAccountsState({ identityVersion: 2, accounts: [owner] })
      .canWriteCredentials,
    false,
  );
  assert.throws(() =>
    parseAccountsState({
      identityVersion: 2,
      accounts: [owner],
      canWriteCredentials: true,
    }),
  );
  const policy = {
    fingerprint: "d".repeat(64),
    source: "Synthetic tests",
    license: "CC0",
  };
  assert.equal(
    parseAccountsState({
      identityVersion: 2,
      accounts: [owner],
      canWriteCredentials: true,
      passwordPolicy: policy,
    }).passwordPolicy?.source,
    "Synthetic tests",
  );
});
test("credential review binds policy, metadata, reserved identity and auth version without retaining payload secrets", () => {
  const after = {
    ...owner,
    id: "b".repeat(64),
    username: draft.username,
    displayName: draft.displayName,
    role: "viewer",
    scoped: true,
    revision: 1,
    authVersion: 1,
  };
  const before = {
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
  };
  const plan = {
    id: "1".repeat(48),
    actor: owner.id,
    operation: "identity.create",
    version: 0,
    identityVersion: 2,
    before,
    after,
    passwordPolicy: "d".repeat(64),
    digest: "e".repeat(64),
    expires: new Date(Date.now() + 180000).toISOString(),
  };
  assert.equal(
    parseCredentialPlan(plan, draft, null, 0, 2, "d".repeat(64)).before,
    null,
  );
  assert.throws(() =>
    parseCredentialPlan(
      { ...plan, passwordPolicy: "f".repeat(64) },
      draft,
      null,
      0,
      2,
      "d".repeat(64),
    ),
  );
  assert.throws(() =>
    parseCredentialPlan(
      { ...plan, after: { ...after, role: "owner" } },
      draft,
      null,
      0,
      2,
      "d".repeat(64),
    ),
  );
  const reset = { operation: "password" as const, targetId: owner.id };
  const changed = {
    ...plan,
    operation: "identity.password",
    before: owner,
    after: { ...owner, revision: 3, authVersion: 2 },
  };
  assert.equal(
    parseCredentialPlan(changed, reset, owner, 0, 2, "d".repeat(64)).operation,
    "identity.password",
  );
  assert.throws(() =>
    parseCredentialPlan(
      { ...changed, after: { ...changed.after, scoped: true } },
      reset,
      owner,
      0,
      2,
      "d".repeat(64),
    ),
  );
});
