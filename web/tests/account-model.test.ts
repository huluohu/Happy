import test from "node:test";
import assert from "node:assert/strict";
import {
  accountPosition,
  accountInitial,
  parseAccount,
  menuIndex,
} from "../src/account-model.ts";
import { ReadEpoch } from "../src/request-gate.ts";
const profile = () => ({
  identity: {
    label: "local-owner",
    username: "",
    scoped: false,
    role: "owner",
    kind: "bootstrap-token",
  },
  session: {
    expiresAt: new Date(Date.now() + 60000).toISOString(),
    stamp: "a".repeat(64),
  },
  capabilities: {
    profileEdit: false,
    accountsManage: false,
    sessionsManage: false,
  },
});
test("stored local identity requires actual username, scope flag and opaque session binding", () => {
  const named = profile();
  named.identity = {
    label: "演示管理员",
    username: "demo-owner",
    scoped: false,
    role: "owner",
    kind: "local-account",
  };
  assert.equal(parseAccount(named).identity.kind, "local-account");
  assert.equal(parseAccount(named).identity.username, "demo-owner");
  assert.throws(() =>
    parseAccount({ ...named, identity: { ...named.identity, username: "" } }),
  );
  assert.throws(() =>
    parseAccount({
      ...named,
      identity: { ...named.identity, scoped: "false" },
    }),
  );
  assert.throws(() =>
    parseAccount({
      ...named,
      session: { ...named.session, stamp: "raw-cookie" },
    }),
  );
});
test("account entry parses actual role/expiry without inventing account capabilities", () => {
  const result = parseAccount(profile());
  assert.equal(result.identity.label, "local-owner");
  assert.equal(result.identity.role, "owner");
  const viewer = profile();
  viewer.identity.role = "viewer";
  assert.equal(parseAccount(viewer).identity.role, "viewer");
  for (const bad of [
    {},
    null,
    {
      ...profile(),
      identity: { label: "fake", role: "admin", kind: "bootstrap-token" },
    },
    { ...profile(), session: { expiresAt: "invalid" } },
    { ...profile(), capabilities: { profileEdit: true } },
  ])
    assert.throws(() => parseAccount(bad));
});
test("initials are bounded Unicode text and keyboard menu movement cycles", () => {
  assert.equal(accountInitial("local-owner"), "LO");
  assert.equal(accountInitial("张 三"), "张三");
  assert.equal(accountInitial(""), "?");
  assert.ok(Array.from(accountInitial("ß alpha")).length <= 2);
  assert.equal(menuIndex(0, 3, "ArrowUp"), 2);
  assert.equal(menuIndex(-1, 3, "ArrowUp"), 2);
  assert.equal(menuIndex(2, 3, "ArrowDown"), 0);
  assert.equal(menuIndex(1, 3, "Home"), 0);
  assert.equal(menuIndex(0, 3, "End"), 2);
  assert.equal(menuIndex(0, 0, "ArrowDown"), -1);
});
test("late identity reads cannot restore an expired or unmounted session", () => {
  const gate = new ReadEpoch();
  const first = gate.begin();
  const second = gate.begin();
  assert.equal(gate.accepts(first), false);
  gate.invalidate();
  assert.equal(gate.accepts(second), false);
});

test("account popup keeps its trigger uncovered on short screens", () => {
  for (const [trigger, height, viewport] of [
    [{ top: 100, bottom: 152, right: 352 }, 246, { width: 390, height: 320 }],
    [{ top: 32, bottom: 84, right: 1200 }, 246, { width: 1280, height: 720 }],
    [{ top: 500, bottom: 552, right: 380 }, 246, { width: 390, height: 600 }],
  ] as const) {
    const p = accountPosition(trigger, height, viewport);
    assert.ok(p.top >= 12);
    assert.ok(p.top + Math.min(height, p.maxHeight) <= viewport.height - 12);
    assert.ok(
      p.top >= trigger.bottom + 8 ||
        p.top + Math.min(height, p.maxHeight) <= trigger.top - 8,
    );
    assert.ok(p.right >= 12);
  }
});

test("session management capability is accepted only for enrolled identities", () => {
  const p = profile();
  p.identity = {
    ...p.identity,
    kind: "local-account",
    username: "synthetic-owner",
  };
  p.capabilities.sessionsManage = true;
  assert.equal(parseAccount(p).capabilities.sessionsManage, true);
  assert.throws(() =>
    parseAccount({
      ...profile(),
      capabilities: { ...profile().capabilities, sessionsManage: true },
    }),
  );
});
