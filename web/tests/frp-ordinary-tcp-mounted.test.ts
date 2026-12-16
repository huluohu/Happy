import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const loseReceipt of [false, true]) {
  test(
    "ordinary TCP stops only the selected owned worker; lost replies are never repeated: " +
      loseReceipt,
    async (t) => {
      const owner = "a".repeat(64);
      const session = "b".repeat(64);
      const revisionA = "1".repeat(32);
      const revisionB = "2".repeat(32);
      const stopped = "3".repeat(32);
      const plan = "4".repeat(32);
      const calls: { method: string; body?: unknown }[] = [];
      const rows = [
        {
          id: "alpha",
          revision: revisionA,
          state: "running",
          relayPort: 24441,
          targetPort: 24451,
        },
        {
          id: "beta",
          revision: revisionB,
          state: "running",
          relayPort: 24442,
          targetPort: 24452,
        },
      ];
      const host = harness(
        async () => assert.fail("unexpected API"),
        undefined,
        {
          components: ["./FRPOrdinaryTCPPanel.vue"],
          api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
          globals: {
            AbortSignal,
            TextDecoder,
            fetch: async (path: string, init: RequestInit) => {
              assert.ok(
                [
                  "/api/frp-peer/ordinary-tcp",
                  "/api/frp-peer/ordinary-tcp/preview",
                ].includes(path),
              );
              assert.equal(
                new Headers(init.headers).get("X-Happy-Owner"),
                owner,
              );
              assert.equal(
                new Headers(init.headers).get("X-Happy-Session"),
                session,
              );
              const method = init.method ?? "GET";
              const body =
                typeof init.body === "string"
                  ? JSON.parse(init.body)
                  : undefined;
              calls.push({ method, body });
              let payload: unknown = rows;
              if (path.endsWith("/preview")) {
                assert.deepEqual(body, {
                  id: "alpha",
                  revision: revisionA,
                  action: "stop",
                  confirm: false,
                });
                payload = {
                  id: "alpha",
                  revision: revisionA,
                  action: "stop",
                  plan,
                };
              } else if (method === "POST") {
                assert.deepEqual(body, {
                  id: "alpha",
                  revision: revisionA,
                  action: "stop",
                  plan,
                  confirm: true,
                });
                rows[0] = { ...rows[0], revision: stopped, state: "stopped" };
                if (loseReceipt) throw Error("owned synthetic response lost");
                payload = {
                  ...rows[0],
                  stoppedFromRevision: revisionA,
                  actionPlan: plan,
                  relayPortObservation: "refused",
                };
              }
              const bytes = new TextEncoder().encode(JSON.stringify(payload));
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
      const m = host.mount("FRPDashboard.vue", {
        owner,
        session,
        locale: "en",
      });
      t.after(() => m.app.unmount());
      await flush();
      await click(host.id("frp-ordinary-stop-alpha"));
      assert.equal(calls.length, 2);
      assert.equal(rows[0].state, "running");
      await click(host.id("frp-ordinary-confirm"));
      assert.equal(
        host.id("frp-ordinary-state-beta").props["data-state"],
        "running",
      );
      assert.equal(calls.length, 3);
      if (loseReceipt) {
        assert.equal(
          host.id("frp-ordinary-outcome").props["data-outcome"],
          "unknown",
        );
        assert.equal(host.id("frp-ordinary-stop-alpha").props.disabled, true);
        await click(host.id("frp-ordinary-refresh"));
        assert.equal(
          host.id("frp-ordinary-state-alpha").props["data-state"],
          "stopped",
        );
        assert.equal(
          host.id("frp-ordinary-outcome").props["data-outcome"],
          "unknown",
        );
        assert.deepEqual(
          calls.map((c) => c.method),
          ["GET", "POST", "POST", "GET"],
        );
      } else {
        assert.equal(
          host.id("frp-ordinary-state-alpha").props["data-state"],
          "stopped",
        );
        assert.equal(
          host.id("frp-ordinary-outcome").props["data-outcome"],
          "refused",
        );
      }
    },
  );
}
