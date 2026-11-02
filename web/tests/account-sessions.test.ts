import test from "node:test";
import assert from "node:assert/strict";
import {
  parseSessionsState,
  sessionRevokePayload,
  parseSessionPlan,
  parseSelectiveSessionPlan,
  selectiveSessionPayload,
} from "../src/account-sessions-model.ts";
const a = {
  id: "a".repeat(64),
  username: "synthetic-owner",
  displayName: "Synthetic owner",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 1,
  authVersion: 1,
};
test("session list uses bounded independent labels and safe receipt metadata", () => {
  const now = Date.now(),
    createdAt = new Date(now).toISOString(),
    expiresAt = new Date(now + 1800000).toISOString();
  const data = {
    account: a,
    identityVersion: 1,
    sessions: [{ id: "1".repeat(48), current: true, createdAt, expiresAt }],
    jobs: [],
    more: false,
  };
  assert.equal(parseSessionsState(data).sessions[0].current, true);
  for (const bad of [
    { ...data, sessions: [data.sessions[0], data.sessions[0]] },
    { ...data, sessions: [{ ...data.sessions[0], id: "raw-cookie" }] },
    { ...data, sessions: [{ ...data.sessions[0], expiresAt: createdAt }] },
  ])
    assert.throws(() => parseSessionsState(bad));
  const p = sessionRevokePayload(a.id, " existing password ");
  assert.equal(p.currentPassword, " existing password ");
  assert.equal(p.operation, "sessions");
  assert.throws(() => sessionRevokePayload("bad", "secret"));
});
test("session review cannot change credentials, metadata, target or authority kind", () => {
  const p = {
    id: "1".repeat(48),
    actor: a.id,
    operation: "identity.sessions.self",
    version: 0,
    identityVersion: 1,
    before: a,
    after: { ...a, revision: 2, authVersion: 2 },
    expires: new Date(Date.now() + 180000).toISOString(),
    digest: "d".repeat(64),
  };
  assert.equal(parseSessionPlan(p, a, a.id, 0, 1).after.authVersion, 2);
  for (const bad of [
    { ...p, operation: "identity.sessions.admin" },
    { ...p, after: { ...p.after, role: "viewer" } },
    { ...p, actor: "b".repeat(64) },
  ])
    assert.throws(() => parseSessionPlan(bad, a, a.id, 0, 1));
});

test("selective review preserves account metadata and binds exact session scope", () => {
  const now = Date.now(),
    createdAt = new Date(now).toISOString(),
    expiresAt = new Date(now + 1800000).toISOString(),
    first = { id: "1".repeat(48), current: true, createdAt, expiresAt },
    second = { ...first, id: "2".repeat(48), current: false },
    source = parseSessionsState({
      account: a,
      identityVersion: 1,
      sessions: [first, second],
      jobs: [],
      more: false,
    }),
    selection = {
      mode: "others",
      targetId: a.id,
      ids: [second.id],
      actorSelected: false,
    },
    p = {
      id: "3".repeat(48),
      actor: a.id,
      operation: "identity.sessions.selected.self",
      version: 0,
      identityVersion: 1,
      before: a,
      after: a,
      expires: new Date(now + 180000).toISOString(),
      digest: "d".repeat(64),
      sessionSelection: selection,
    };
  assert.equal(
    parseSelectiveSessionPlan(p, source, a.id, 0, 1, "others", "")
      .sessionSelection.ids[0],
    second.id,
  );
  for (const bad of [
    { ...p, operation: "identity.sessions.self" },
    { ...p, after: { ...a, authVersion: 2, revision: 2 } },
    { ...p, sessionSelection: { ...selection, ids: [first.id] } },
    { ...p, sessionSelection: { ...selection, ids: [second.id, second.id] } },
    { ...p, sessionSelection: { ...selection, actorSelected: true } },
    { ...p, sessionSelection: { ...selection, targetId: "b".repeat(64) } },
    { ...p, expires: new Date(now - 1).toISOString() },
  ])
    assert.throws(() =>
      parseSelectiveSessionPlan(bad, source, a.id, 0, 1, "others", ""),
    );
  assert.equal(
    selectiveSessionPayload(a.id, "one", first.id, " existing ").sessionId,
    first.id,
  );
  assert.throws(() =>
    selectiveSessionPayload(a.id, "others", first.id, " existing "),
  );
  assert.throws(() =>
    parseSelectiveSessionPlan(
      p,
      { ...source, sessions: [first] },
      a.id,
      0,
      1,
      "others",
      "",
    ),
  );
});

test("selective receipts retain validated scope without token or mutable aliases", () => {
  const selection = {
      mode: "one",
      targetId: a.id,
      ids: ["1".repeat(48)],
      actorSelected: true,
    },
    receipt = {
      id: "2".repeat(48),
      planId: "3".repeat(48),
      status: "succeeded",
      at: new Date().toISOString(),
      sessionSelection: selection,
    },
    data = {
      account: a,
      identityVersion: 2,
      sessions: [],
      jobs: [receipt],
      more: false,
    };
  const parsed = parseSessionsState(data);
  assert.equal(parsed.jobs[0].sessionSelection?.ids[0], selection.ids[0]);
  selection.ids[0] = "mutated";
  assert.equal(parsed.jobs[0].sessionSelection?.ids[0], "1".repeat(48));
  assert.throws(() => parseSessionsState(data));
});
