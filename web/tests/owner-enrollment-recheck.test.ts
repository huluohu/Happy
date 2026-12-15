import { test } from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush, set } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";

for (const [initial, next] of [
  ["bootstrap-token", "local-account"],
  ["bootstrap-token", "recovery"],
  ["bootstrap-token", "bootstrap-token"],
  ["recovery", "local-account"],
  ["recovery", "bootstrap-token"],
  ["recovery", "recovery"],
  ["bootstrap-token", "failed"],
  ["bootstrap-token", "invalid"],
  ["bootstrap-token", "stale"],
  ["local-account", "none"],
]) {
  test("owner login check: " + initial + " → " + next, async (t) => {
    const calls: [string, unknown][] = [];
    let answer = () => Promise.resolve({ kind: initial });
    const h = harness(
      async (path, body) => {
        calls.push([path, body]);
        if (path === "auth/mode") return answer();
        if (path === "state") throw new APIError("unauthorized");
        throw Error("unexpected call: " + path);
      },
      undefined,
      {
        api: { APIError },
        expose: ["authMode", "token", "loadAuthenticationMode"],
      },
    );
    const view = h.mount("App.vue");
    t.after(() => view.app.unmount());
    await flush();
    const current = view.exposed.value.testState;
    const has = (id: string) => h.nodes().some((n) => n.props.id === id);
    const action = "owner-enrollment-recheck";
    assert.equal(current.authMode.value, initial);
    if (initial === "local-account") {
      assert.equal(has(action), false);
      return;
    }
    assert.equal(has(action), true);
    const draft = initial === "bootstrap-token" ? "draft" : "";
    if (draft) await set(h.id("token"), draft);
    calls.length = 0;
    const read = h.id(action);
    assert.equal(read.props.type, "button");
    let finish!: (v: { kind: string }) => void;
    answer = () =>
      new Promise((resolve, reject) => {
        finish = (v) =>
          next === "failed" ? reject(new Error("offline")) : resolve(v);
      });
    const pending = click(read);
    await flush();
    assert.equal(has(action), false);
    await click(read);
    assert.deepEqual(calls, [["auth/mode", undefined]]);
    if (next === "stale") {
      answer = async () => ({ kind: "recovery" });
      await current.loadAuthenticationMode();
      await flush();
      finish({ kind: "local-account" });
      await pending;
      assert.equal(current.authMode.value, "recovery");
      assert.equal(has("login-username"), false);
      return;
    }
    finish({ kind: next });
    await pending;
    if (next === "failed" || next === "invalid") {
      assert.equal(current.token.value, draft);
      assert.equal(has("token"), false);
      assert.equal(has("login-username"), false);
      answer = async () => ({ kind: "local-account" });
      await click(h.id(action));
      assert.equal(current.token.value, "");
      assert.equal(has("login-username"), true);
      assert.deepEqual(calls, [
        ["auth/mode", undefined],
        ["auth/mode", undefined],
      ]);
      return;
    }
    assert.equal(current.authMode.value, next);
    assert.equal(has("token"), next === "bootstrap-token");
    assert.equal(has("login-username"), next === "local-account");
    assert.equal(current.token.value, initial === next ? draft : "");
    if (next === "local-account") await click(read);
    assert.deepEqual(calls, [["auth/mode", undefined]]);
  });
}

test("unchanged enrollment recheck keeps the chosen CLI input method only until mode changes or becomes unavailable", async (t) => {
  const calls: string[] = [];
  let mode = "bootstrap-token";
  const recheckGate: { wait?: Promise<void> } = {};
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "state") throw new APIError("unauthorized");
      if (path !== "auth/mode" || !mode) throw Error("unavailable");
      await recheckGate.wait;
      return { kind: mode };
    },
    undefined,
    { api: { APIError }, components: ["./LocalIdentityGuide.vue"] },
  );
  const view = h.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  calls.length = 0;
  const commands = () =>
    h
      .nodes()
      .filter((n) => n.type === "code")
      .map((n) => n.text)
      .join(" ");
  const recheck = () => click(h.id("owner-enrollment-recheck"));
  const chooseFile = async () => {
    const toggle = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "secondary" &&
          n.parent?.type === "li",
      );
    assert.ok(toggle);
    await click(toggle);
    assert.match(commands(), /initialize -identity-input INPUTJSON/);
  };
  await chooseFile();
  const guide = () =>
    h.nodes().find((n) => n.props.class === "local-identity-guide");
  let finish!: () => void;
  recheckGate.wait = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const pending = recheck();
  await flush();
  assert.ok(!guide() || guide()?.props.hidden);
  finish();
  await pending;
  assert.match(commands(), /initialize -identity-input INPUTJSON/);
  assert.doesNotMatch(commands(), /initialize-interactive/);
  assert.equal(guide()?.props.hidden, false);
  for (const next of ["recovery", ""]) {
    mode = next;
    await recheck();
    assert.doesNotMatch(commands(), /-identity-action|INPUTJSON/);
    mode = "bootstrap-token";
    await recheck();
    assert.match(commands(), /initialize-interactive/);
    await chooseFile();
  }
  assert.deepEqual(calls, Array(5).fill("auth/mode"));
});
