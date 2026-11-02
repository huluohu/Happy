import test from "node:test";
import assert from "node:assert/strict";
import {
  parseAuthMode,
  loginPayload,
  SessionWorkspace,
} from "../src/login-model.ts";

test("authentication mode cannot silently fall back to bootstrap or mix credentials", () => {
  assert.equal(parseAuthMode({ kind: "local-account" }), "local-account");
  for (const value of [{ kind: "root" }, {}, null])
    assert.throws(() => parseAuthMode(value));
  assert.deepEqual(
    loginPayload("local-account", {
      username: "OWNER",
      password: " synthetic phrase ",
      token: "other",
    }),
    { username: "OWNER", password: " synthetic phrase " },
  );
  assert.deepEqual(
    loginPayload("bootstrap-token", {
      username: "other",
      password: "other",
      token: "fixture-only",
    }),
    { token: "fixture-only" },
  );
  assert.throws(() =>
    loginPayload("recovery", {
      username: "owner",
      password: "secret",
      token: "fixture",
    }),
  );
});

test("session-owned views clear before changing owner while same-authority receipts survive relogin", () => {
  let receipt = { ids: [] as string[] };
  let draft: string;
  let clears = 0;
  const workspace = new SessionWorkspace(
    () => receipt,
    (next) => {
      clears++;
      draft = "";
      receipt = next;
    },
    () => ({ ids: [] as string[] }),
  );
  const stamp = (s: string, o: string) => ({
    sessionStamp: s.repeat(64),
    ownerStamp: o.repeat(64),
  });
  workspace.adopt(stamp("a", "1"));
  draft = "private first-account input";
  receipt.ids.push("pending-real-receipt");
  let called = 0;
  const oldHandler = workspace.bind(() => called++);
  workspace.clear();
  assert.equal(draft, "");
  assert.deepEqual(receipt.ids, []);
  oldHandler();
  assert.equal(called, 0);
  workspace.adopt(stamp("b", "2"));
  assert.deepEqual(receipt.ids, []);
  draft = "second-account input";
  workspace.adopt(stamp("c", "1"));
  assert.equal(draft, "");
  assert.deepEqual(receipt.ids, ["pending-real-receipt"]);
  const sameHandler = workspace.bind(() => called++);
  workspace.adopt(stamp("c", "1"));
  sameHandler();
  assert.equal(called, 1);
  assert.equal(clears, 4);
  assert.throws(() =>
    workspace.adopt({ sessionStamp: "raw-cookie", ownerStamp: "1".repeat(64) }),
  );
});
