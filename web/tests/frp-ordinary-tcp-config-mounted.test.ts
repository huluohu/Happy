import assert from "node:assert/strict";
import test from "node:test";
import { click, harness, set } from "./auth-static-harness.ts";

test("FRP settings select only a granted tuple and save only the exact server-reviewed edit", async (t) => {
  const owner = "a".repeat(64);
  const session = "b".repeat(64);
  const revision = "c".repeat(32);
  const nextRevision = "d".repeat(32);
  const plan = "e".repeat(32);
  const calls: Array<{ path: string; body?: Record<string, unknown> }> = [];
  const api = "/api/frp-peer/ordinary-tcp/config";
  const grants = [
    { id: "alpha", relayPort: 24442, targetPort: 24452 },
    { id: "spare", relayPort: 24443, targetPort: 24453 },
  ];
  const before = {
    available: true,
    blocked: false,
    revision,
    grants,
    rows: [{ id: "alpha", grant: "alpha", label: "", busy: false }],
  };
  const host = harness(
    async () => assert.fail("unexpected operation API"),
    undefined,
    {
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        TextDecoder,
        fetch: async (path: string, init: RequestInit) => {
          assert.equal(new Headers(init.headers).get("X-Happy-Owner"), owner);
          assert.equal(
            new Headers(init.headers).get("X-Happy-Session"),
            session,
          );
          const body =
            typeof init.body === "string" ? JSON.parse(init.body) : undefined;
          calls.push({ path, body });
          let result: unknown = before;
          if (path === api + "/preview") {
            assert.deepEqual(body, {
              id: "alpha",
              action: "edit",
              grant: "spare",
              label: "客厅",
              revision,
              confirm: false,
            });
            result = { ...body, plan };
          } else if (body) {
            assert.equal(path, api);
            assert.deepEqual(body, {
              id: "alpha",
              action: "edit",
              grant: "spare",
              label: "客厅",
              revision,
              confirm: true,
              plan,
            });
            result = {
              applied: plan,
              view: {
                ...before,
                revision: nextRevision,
                rows: [
                  { id: "alpha", grant: "spare", label: "客厅", busy: false },
                ],
              },
            };
          }
          const bytes = new TextEncoder().encode(JSON.stringify(result));
          return new Response(bytes, {
            headers: {
              "Content-Length": String(bytes.length),
              "Content-Type": "application/json",
            },
          });
        },
      },
    },
  );
  const h = host.mount("FRPOrdinaryTCPConfig.vue", {
    owner,
    session,
    locale: "en",
    blocked: false,
  });
  t.after(() => h.app.unmount());
  await click(host.id("frp-ordinary-config-open"));
  assert.deepEqual(calls, [{ path: api, body: undefined }]);
  await click(host.id("frp-ordinary-config-edit-alpha"));
  await set(host.id("frp-ordinary-config-label"), "客厅");
  await set(host.id("frp-ordinary-config-grant"), "spare");
  await click(host.id("frp-ordinary-config-preview"));
  assert.equal(calls.length, 2);
  await click(host.id("frp-ordinary-config-confirm"));
  assert.equal(calls.length, 3);
  assert.equal(
    host.id("frp-ordinary-config-notice").props["data-outcome"],
    "saved",
  );
});
