import test from "node:test";
import assert from "node:assert/strict";
import { APIError, api } from "../src/api.ts";
import { parseAuthMode } from "../src/login-model.ts";
import { harness, click, flush, set } from "./auth-static-harness.ts";

function reply(raw: string, status = 200, extra: Record<string, string> = {}) {
  return new Response(raw, {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extra,
    },
  });
}

test("an incomplete owner recheck must not switch bootstrap to account login", async (t) => {
  const replies = [
    reply('{"kind":"bootstrap-token"}'),
    reply('{"kind":"local-account"}', 202),
    new Response(null, { status: 304 }),
    null,
    reply('{"kind":"recovery"}'),
    reply('{"kind":"local-account"}'),
    reply('{"kind":"local-account"}', 206),
  ];
  const seen: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    seen.push(url);
    const response = replies.shift();
    if (!response) throw new TypeError("network unavailable");
    return response;
  });
  const calls: string[] = [];
  const h = harness(
    (path) => {
      calls.push(path);
      if (path === "state") return Promise.reject(new APIError("unauthorized"));
      assert.equal(path, "auth/mode");
      return api(path);
    },
    undefined,
    { api: { APIError }, components: ["./LocalIdentityGuide.vue"] },
  );
  const view = h.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  const present = (id: string) => h.nodes().some((n) => n.props.id === id);
  const recheck = () => click(h.id("owner-enrollment-recheck"));
  const guide = () =>
    h.nodes().some((n) => n.props.class === "local-identity-guide");
  assert.ok(present("token") && guide());
  for (const failure of ["accepted", "not modified", "offline"]) {
    await recheck();
    assert.equal(present("login-username"), false, failure);
    assert.equal(present("token"), false, failure);
    assert.equal(guide(), false, failure);
  }
  await recheck();
  assert.equal(present("login-username"), false);
  assert.equal(present("token"), false);
  await recheck();
  assert.ok(present("login-username") && present("login-password"));
  assert.equal(present("owner-enrollment-recheck"), false);
  await set(h.id("login-username"), "fixture");
  await set(h.id("login-password"), "synthetic-only");
  const form = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(present("token") || guide(), false);
  assert.equal(calls.includes("login"), false);
  assert.deepEqual(seen, Array(7).fill("/api/auth/mode"));
});

test("owner mode reads reject nonfinal, ambiguous and redirected replies", async (t) => {
  const raw = '{"kind":"local-account"}';
  const moved = reply(raw);
  Object.defineProperty(moved, "redirected", { value: true });
  let current = reply(raw);
  const requests: RequestInit[] = [];
  t.mock.method(
    globalThis,
    "fetch",
    async (_url: string, init: RequestInit) => {
      requests.push(init);
      return current;
    },
  );
  const read = async () => parseAuthMode(await api("auth/mode"));
  for (const bad of [
    reply(raw, 202),
    reply(raw, 206),
    reply(raw, 200, { "Content-Range": "bytes 0-23/100" }),
    reply(raw, 200, { "Content-Type": "text/plain" }),
    new Response(null, { status: 304 }),
    moved,
    reply('{"kind":"recovery","kind":"local-account"}'),
    reply('{"kind":"bootstrap-token","pending":true}'),
    reply('{"kind":"unknown"}'),
    reply(" ".repeat(4096) + raw),
  ]) {
    current = bad;
    await assert.rejects(read);
  }
  for (const kind of ["local-account", "recovery", "bootstrap-token"]) {
    current = reply(JSON.stringify({ kind }) + "\n");
    assert.equal(await read(), kind);
  }
  for (const request of requests) {
    assert.equal(request.method, "GET");
    assert.equal(request.redirect, "error");
    assert.equal(request.cache, "no-store");
    assert.equal(request.mode, "same-origin");
    assert.equal(request.body, undefined);
  }
});
