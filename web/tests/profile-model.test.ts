import test from "node:test";
import assert from "node:assert/strict";
import {
  ProfileGate,
  parseProfileState,
  profilePayload,
  profileOutcome,
  parseProfilePlan,
} from "../src/profile-model.ts";
import { parseAccount } from "../src/account-model.ts";

test("own-profile payload preserves Unicode name and password without hidden authority fields", () => {
  assert.deepEqual(profilePayload("新显示名", " synthetic current password "), {
    operation: "profile",
    displayName: "新显示名",
    currentPassword: " synthetic current password ",
  });
  for (const name of ["", " ".repeat(2), "a".repeat(81), "invisible\u200bname"])
    assert.throws(() => profilePayload(name, "synthetic password"));
  assert.throws(() => profilePayload("Valid", ""));
  assert.throws(() => profilePayload("Valid", "界".repeat(400)));
});
test("profile previews bind both versions and exact current input, unknown replies never become success", () => {
  const gate = new ProfileGate();
  const request = gate.begin(1, 2, "Profile");
  assert.equal(gate.accepts(request, 1, 2, "Profile"), true);
  assert.equal(gate.accepts(request, 1, 3, "Profile"), false);
  assert.equal(gate.accepts(request, 2, 2, "Profile"), false);
  assert.equal(gate.accepts(request, 1, 2, "Changed"), false);
  gate.invalidate();
  assert.equal(gate.accepts(request, 1, 2, "Profile"), false);
  assert.equal(
    profileOutcome("original", { planId: "other", status: "succeeded" }),
    "unknown",
  );
  assert.equal(
    profileOutcome("original", { planId: "original", status: "unknown" }),
    "unknown",
  );
  assert.equal(
    profileOutcome("original", { planId: "original", status: "succeeded" }),
    "succeeded",
  );
});
test("actual profile reads and review cannot silently invent account administration", () => {
  const profile = parseProfileState({
    username: "fixture-reader",
    displayName: "演示访客",
    revision: 1,
    identityVersion: 2,
    jobs: [],
    more: false,
  });
  const account = {
    id: "a".repeat(64),
    username: profile.username,
    displayName: profile.displayName,
    role: "viewer",
    scoped: true,
    serviceNames: ["synthetic-service"],
    disabled: false,
    deleted: false,
    revision: 1,
    authVersion: 1,
  };
  const wire = {
    id: "b".repeat(48),
    actor: account.id,
    operation: "identity.profile",
    version: 0,
    identityVersion: 2,
    before: account,
    after: { ...account, displayName: "Changed", revision: 2 },
    expires: new Date(Date.now() + 60000).toISOString(),
    digest: "c".repeat(64),
  };
  assert.equal(
    parseProfilePlan(wire, "Changed", profile, 0, 2).after.displayName,
    "Changed",
  );
  assert.throws(() =>
    parseProfilePlan(
      { ...wire, after: { ...wire.after, role: "owner" } },
      "Changed",
      profile,
      0,
      2,
    ),
  );
  assert.throws(() => parseProfilePlan(wire, "Other", profile, 0, 2));
  assert.throws(() => parseProfilePlan(wire, "Changed", profile, 0, 3));
  assert.throws(() =>
    parseProfileState({ ...profile, jobs: Array(21).fill({}) }),
  );
  const named = {
    identity: {
      label: "Reader",
      username: "fixture-reader",
      role: "viewer",
      scoped: true,
      kind: "local-account",
    },
    session: {
      stamp: "a".repeat(64),
      expiresAt: new Date(Date.now() + 60000).toISOString(),
    },
    capabilities: {
      profileEdit: true,
      accountsManage: false,
      sessionsManage: false,
    },
  };
  assert.equal(parseAccount(named).capabilities.profileEdit, true);
  assert.throws(() =>
    parseAccount({
      ...named,
      capabilities: { ...named.capabilities, accountsManage: true },
    }),
  );
  assert.throws(() =>
    parseAccount({
      ...named,
      identity: { ...named.identity, kind: "bootstrap-token", username: "" },
    }),
  );
});
