import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";

const owner = "a".repeat(64),
  session = "b".repeat(64);
const approved = { service: "service-A", version: 1, port: 18443 };
const token = "P".repeat(26);

function setup(
  t: TestContext,
  status: string,
  origin = "https://127.0.0.1:8443",
  service = approved.service,
) {
  const calls: RequestInit[] = [];
  const h = harness(
    async () => {
      throw Error("unexpected generic API");
    },
    undefined,
    {
      origin,
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          assert.equal(path, "/api/frp-peer/managed-stcp");
          assert.equal(r.redirect, "error");
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            owner,
          );
          calls.push(r);
          const body = JSON.parse(String(r.body ?? "{}"));
          const value =
            r.method === "GET"
              ? { ...approved, status }
              : body.confirm
                ? { ...approved, status: "retired", version: 2 }
                : { ...approved, status: "preview", preview: token, service };
          return { ok: true, json: async () => value };
        },
      },
    },
  );
  const mounted = h.mount("FRPManagedSTCPPanel.vue", {
    locale: "en",
    owner,
    session,
  });
  t.after(() => mounted.app.unmount());
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  return { h, calls, has, props: mounted.props };
}

test("a bound listener only allows the approved target after a separate review", async (t) => {
  const { h, calls, has } = setup(t, "bound");
  await flush();
  assert.equal(calls.length, 1);
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), true);
  assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action: "retire" });
  await click(h.id("stcp-confirm"));
  assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
    action: "retire",
    confirm: true,
    preview: token,
  });
  assert.equal(has("stcp-confirm"), false);
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-result"), true);
});
test("not an approved native listener: no controls and no mutation", async (t) => {
  const { calls, has } = setup(t, "bound", "https://management.test");
  await flush();
  assert.equal(calls.length, 0);
  assert.equal(has("stcp-review"), false);
});
test("a different returned target cannot be confirmed", async (t) => {
  const { h, has, calls } = setup(t, "bound", undefined, "service-B");
  await flush();
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), false);
  assert.equal(calls.length, 2);
});
test("hiding or replacing a session drops the prior confirmation", async (t) => {
  const { h, calls, has, props } = setup(t, "bound");
  await flush();
  await click(h.id("stcp-review"));
  h.setVisibility("hidden");
  h.setVisibility("visible");
  await flush();
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  props.session = "c".repeat(64);
  await flush();
  assert.equal(has("stcp-confirm"), false);
  assert.equal(
    calls.filter((r) => r.body && JSON.parse(String(r.body)).confirm).length,
    0,
  );
});
for (const [status, action] of [
  ["new", "enroll"],
  ["enrolled", "start"],
  ["resume", "start"],
  ["recorded", ""],
  ["unconfirmed", ""],
  ["stopped", ""],
]) {
  test("only the reviewed next action for " + status, async (t) => {
    const { h, has, calls } = setup(t, status!);
    await flush();
    assert.equal(has("stcp-review"), !!action);
    if (action) {
      await click(h.id("stcp-review"));
      assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action });
      await click(h.id("stcp-cancel"));
      assert.equal(calls.length, 2);
    } else assert.equal(calls.length, 1);
  });
}
