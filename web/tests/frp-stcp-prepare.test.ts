import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
const pins = ["1", "2", "3", "4", "5"].map((s) => s.repeat(64));
const owner = "a".repeat(64),
  session = "b".repeat(64);
function fixture(t: TestContext, wrongTarget = false) {
  const calls: Record<string, unknown>[] = [];
  const h = harness(
    async () => {
      throw Error("unexpected API");
    },
    undefined,
    {
      origin: "https://127.0.0.1:8443",
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      components: ["./FRPManagedSTCPSetup.vue"],
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          assert.equal(path, "/api/frp-peer/managed-stcp");
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            owner,
          );
          if (r.method === "GET")
            return {
              ok: true,
              json: async () => ({ status: "prepare", pins }),
            };
          const q = JSON.parse(String(r.body));
          calls.push(q);
          const view = {
            pins,
            first: q.first,
            second: q.second,
            target: wrongTarget ? "a" : q.target,
            port: q.port,
            digest: "c".repeat(64),
            manifest: "d".repeat(64),
          };
          return {
            ok: true,
            json: async () =>
              q.confirm
                ? { ...view, status: "prepared" }
                : { ...view, status: "review", preview: "N".repeat(26) },
          };
        },
      },
    },
  );
  const { app } = h.mount("FRPManagedSTCPPanel.vue", {
    owner,
    session,
    locale: "en",
  });
  t.after(() => app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  const fill = async () => {
    await flush();
    await set(h.id("stcp-first"), "alpha");
    await set(h.id("stcp-second"), "beta");
    await set(h.id("stcp-port"), "18443");
    assert.equal(h.id("stcp-prepare-review").props.disabled, true);
    await click(h.id("stcp-choose-b"));
    await click(h.id("stcp-prepare-review"));
  };
  return { h, calls, fill, exists };
}
test("prepare B requires review of both mappings and never enrolls or starts", async (t) => {
  const { h, calls, fill, exists } = fixture(t);
  await fill();
  assert.deepEqual(calls, [
    {
      action: "prepare",
      first: "alpha",
      second: "beta",
      target: "b",
      port: 18443,
    },
  ]);
  assert.ok(exists("stcp-prepare-confirm"));
  await click(h.id("stcp-prepare-confirm"));
  assert.deepEqual(calls[1], {
    ...calls[0],
    confirm: true,
    preview: "N".repeat(26),
  });
  assert.equal(calls.length, 2);
  assert.ok(exists("stcp-prepare-digest"));
  assert.equal(exists("stcp-review"), false);
  assert.equal(exists("stcp-prepare-confirm"), false);
});
test("unreviewed target cannot be approved", async (t) => {
  const f = fixture(t, true);
  await f.fill();
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.calls.length, 1);
});
test("backgrounding destroys pending preparation", async (t) => {
  const f = fixture(t);
  await f.fill();
  f.h.setVisibility("hidden");
  await flush();
  f.h.setVisibility("visible");
  await flush();
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.calls.length, 1);
});
