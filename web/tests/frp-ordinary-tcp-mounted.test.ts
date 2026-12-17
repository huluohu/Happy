import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";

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
      let available = true;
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
              if (!available) return new Response(null, { status: 404 });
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
        available = false;
        await click(host.id("frp-ordinary-refresh"));
        assert.equal(
          host.nodes().some((node) => node.text === "Acknowledge readback"),
          false,
        );
        available = true;
        await click(host.id("frp-ordinary-refresh"));
        assert.equal(
          host.nodes().some((node) => node.text === "Acknowledge readback"),
          true,
        );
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
          ["GET", "POST", "POST", "GET", "GET"],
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

test("saving an owned FRP selection replaces a status read begun before the save", async (t) => {
  const owner = "a".repeat(64);
  const session = "b".repeat(64);
  const path = "/api/frp-peer/ordinary-tcp";
  const configPath = path + "/config";
  const change = Promise.withResolvers<void>();
  const prior = Promise.withResolvers<void>();
  const saveSent = Promise.withResolvers<void>();
  const priorSent = Promise.withResolvers<void>();
  const newRead = Promise.withResolvers<void>();
  const a = {
    id: "alpha",
    revision: "1".repeat(32),
    state: "stopped",
    relayPort: 24441,
    targetPort: 24451,
  };
  const b = {
    id: "beta",
    revision: "2".repeat(32),
    state: "running",
    relayPort: 24442,
    targetPort: 24452,
  };
  const cfg = {
    available: true,
    blocked: false,
    revision: "3".repeat(32),
    grants: [
      { id: a.id, relayPort: a.relayPort, targetPort: a.targetPort },
      { id: b.id, relayPort: b.relayPort, targetPort: b.targetPort },
    ],
    rows: [{ id: b.id, grant: b.id, label: "", busy: true }],
  };
  const savePlan = "4".repeat(32);
  const startPlan = "5".repeat(32);
  let count = 0;
  let saved = false;
  const calls: { path: string; method: string; body: unknown }[] = [];
  const host = harness(
    async () => assert.fail("unexpected alternate API"),
    undefined,
    {
      components: ["./FRPOrdinaryTCPPanel.vue", "./FRPOrdinaryTCPConfig.vue"],
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        TextDecoder,
        fetch: async (route: string, init: RequestInit) => {
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Owner"), owner);
          assert.equal(headers.get("X-Happy-Session"), session);
          const method = init.method ?? "GET";
          const body =
            typeof init.body === "string" ? JSON.parse(init.body) : undefined;
          calls.push({ path: route, method, body });
          let payload: unknown;
          if (route === configPath && method === "GET") payload = cfg;
          else if (route === configPath + "/preview")
            payload = { ...body, plan: savePlan };
          else if (route === configPath && method === "POST") {
            assert.deepEqual(body, {
              id: "alpha",
              grant: "alpha",
              label: "Living room",
              action: "add",
              revision: cfg.revision,
              plan: savePlan,
              confirm: true,
            });
            saveSent.resolve();
            await change.promise;
            saved = true;
            payload = {
              applied: savePlan,
              view: {
                ...cfg,
                revision: "6".repeat(32),
                rows: [
                  ...cfg.rows,
                  {
                    id: "alpha",
                    grant: "alpha",
                    label: "Living room",
                    busy: false,
                  },
                ],
              },
            };
          } else if (route === path && method === "GET") {
            const snapshot = saved ? [a, b] : [b];
            count++;
            if (count === 2) {
              priorSent.resolve();
              await prior.promise;
            }
            if (count === 3) await newRead.promise;
            payload = snapshot;
          } else if (route === path + "/preview") {
            assert.deepEqual(body, {
              id: a.id,
              revision: a.revision,
              action: "start",
              confirm: false,
            });
            payload = { ...body, plan: startPlan };
          } else if (route === path && method === "POST") {
            assert.deepEqual(body, {
              id: a.id,
              revision: a.revision,
              action: "start",
              confirm: true,
              plan: startPlan,
            });
            payload = {
              ...a,
              label: "Living room",
              revision: "7".repeat(32),
              state: "starting",
              actionPlan: startPlan,
            };
          } else assert.fail("unexpected route: " + route);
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
  const m = host.mount("FRPDashboard.vue", { owner, session, locale: "en" });
  t.after(() => m.app.unmount());
  await flush();
  assert.equal(
    host.id("frp-ordinary-state-beta").props["data-state"],
    "running",
  );
  await click(host.id("frp-ordinary-config-open"));
  await click(host.id("frp-ordinary-config-add"));
  await set(host.id("frp-ordinary-config-id"), "alpha");
  await set(host.id("frp-ordinary-config-label"), "Living room");
  await set(host.id("frp-ordinary-config-grant"), "alpha");
  await click(host.id("frp-ordinary-config-preview"));
  const save = click(host.id("frp-ordinary-config-confirm"));
  await saveSent.promise;
  const outdated = click(host.id("frp-ordinary-refresh"));
  await priorSent.promise;
  change.resolve();
  await save;
  await flush();
  assert.equal(
    host.id("frp-ordinary-config-notice").props["data-outcome"],
    "saved",
  );
  prior.resolve();
  await outdated;
  await flush();
  assert.equal(
    count,
    3,
    "a fresh status read must follow successful configuration",
  );
  assert.ok(
    !host.nodes().some((n) => n.props.id === "frp-ordinary-start-alpha"),
    "the old read cannot expose controls before the new read is confirmed",
  );
  newRead.resolve();
  await flush();
  assert.equal(
    host.id("frp-ordinary-state-alpha").props["data-state"],
    "stopped",
  );
  assert.equal(
    host.id("frp-ordinary-state-beta").props["data-state"],
    "running",
  );
  assert.ok(calls.every((r) => r.path !== path || r.method === "GET"));
  await click(host.id("frp-ordinary-start-alpha"));
  await click(host.id("frp-ordinary-confirm"));
  assert.equal(
    host.id("frp-ordinary-state-alpha").props["data-state"],
    "starting",
  );
  assert.equal(
    host.id("frp-ordinary-state-beta").props["data-state"],
    "running",
  );
  assert.equal(
    calls.filter((r) => r.path === path && r.method === "POST").length,
    1,
  );
});

test("first use distinguishes an unavailable worker manager from an empty approved profile", async (t) => {
  const owner = "a".repeat(64);
  const session = "b".repeat(64);
  const base = "/api/frp-peer/ordinary-tcp";
  let available = false;
  const calls: string[] = [];
  const host = harness(async () => assert.fail("unexpected API"), undefined, {
    components: ["./FRPOrdinaryTCPPanel.vue", "./FRPOrdinaryTCPConfig.vue"],
    api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
    globals: {
      AbortSignal,
      TextDecoder,
      fetch: async (path: string, init: RequestInit) => {
        assert.equal(init.method, "GET");
        calls.push(path);
        if (path === base && !available)
          return new Response(null, { status: 404 });
        assert.ok(path === base || path === base + "/config");
        const bytes = new TextEncoder().encode(
          JSON.stringify(
            path === base
              ? []
              : {
                  available: true,
                  blocked: false,
                  revision: "1".repeat(32),
                  grants: [
                    { id: "alpha", relayPort: 24441, targetPort: 24451 },
                  ],
                  rows: [],
                },
          ),
        );
        return new Response(bytes, {
          headers: {
            "Content-Length": String(bytes.length),
            "Content-Type": "application/json",
          },
        });
      },
    },
  });
  const mounted = host.mount("FRPOrdinaryTCPPanel.vue", {
    owner,
    session,
    locale: "zh-Hans",
  });
  t.after(() => mounted.app.unmount());
  await flush();
  assert.ok(
    host.nodes().some((node) => node.text?.includes("--frp-ordinary-profile")),
  );
  available = true;
  await click(host.id("frp-ordinary-refresh"));
  assert.ok(
    host.nodes().some((node) => node.text?.includes("从已授权的端口对添加")),
  );
  assert.ok(
    !host.nodes().some((node) => node.text?.includes("--frp-ordinary-profile")),
  );
  await click(host.id("frp-ordinary-config-open"));
  assert.equal(host.id("frp-ordinary-config-add").props.disabled, false);
  assert.deepEqual(calls, [base, base, base + "/config"]);
});

for (const transition of [
  "different service",
  "same service new revision",
  "new session",
  "delayed preview",
]) {
  test(
    "ordinary TCP review actions never apply to a replacement: " + transition,
    async (t) => {
      const owner = "a".repeat(64);
      let session = "b".repeat(64);
      const base = "/api/frp-peer/ordinary-tcp";
      const alpha = {
        id: "alpha",
        revision: "1".repeat(32),
        state: "running",
        relayPort: 24441,
        targetPort: 24451,
      };
      const beta = {
        id: "beta",
        revision: "2".repeat(32),
        state: "running",
        relayPort: 24442,
        targetPort: 24452,
      };
      let rows = [alpha, beta];
      let previewCount = 0;
      const dispatches: unknown[] = [];
      const delayed = Promise.withResolvers<void>();
      const started = Promise.withResolvers<void>();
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
              const body =
                typeof init.body === "string"
                  ? JSON.parse(init.body)
                  : undefined;
              let payload: unknown = rows;
              if (path === base + "/preview") {
                const plan = String(++previewCount + 4).repeat(32);
                if (transition === "delayed preview" && previewCount === 1) {
                  started.resolve();
                  await delayed.promise;
                }
                payload = { ...body, plan };
              } else if (path === base && init.method === "POST") {
                dispatches.push(body);
                const row = rows.find((r) => r.id === body.id)!;
                payload = {
                  ...row,
                  revision: "9".repeat(32),
                  state: body.action === "start" ? "starting" : "stopped",
                  actionPlan: body.plan,
                  ...(body.action === "stop"
                    ? {
                        stoppedFromRevision: body.revision,
                        relayPortObservation: "refused",
                      }
                    : {}),
                };
              } else assert.equal(path, base);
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
      const mounted = host.mount("FRPOrdinaryTCPPanel.vue", {
        owner,
        session,
        locale: "en",
      });
      t.after(() => mounted.app.unmount());
      await flush();

      const first = click(host.id("frp-ordinary-stop-alpha"));
      if (transition === "delayed preview") await started.promise;
      else await first;
      const previousConfirm = host
        .nodes()
        .find((n) => n.props.id === "frp-ordinary-confirm");
      const previousGroup = previousConfirm?.parent;
      const staleConfirm = previousConfirm?.props.onClick;
      const staleCancel = host
        .nodes()
        .find((n) => n.type === "button" && n.text === "Cancel")?.props.onClick;
      if (transition !== "delayed preview") {
        assert.ok(previousGroup);
        assert.equal(typeof staleConfirm, "function");
        assert.equal(typeof staleCancel, "function");
      }
      if (transition === "same service new revision") {
        rows = [{ ...alpha, revision: "3".repeat(32), state: "stopped" }, beta];
      }
      if (transition === "new session" || transition === "delayed preview") {
        session = "c".repeat(64);
        mounted.props.session = session;
        await flush();
      } else await click(host.id("frp-ordinary-refresh"));

      const replacement =
        transition === "same service new revision" ? rows[0] : beta;
      const action = replacement.state === "stopped" ? "start" : "stop";
      await click(host.id("frp-ordinary-" + action + "-" + replacement.id));
      if (transition === "delayed preview") {
        delayed.resolve();
        await first;
      } else {
        assert.notEqual(host.id("frp-ordinary-confirm").parent, previousGroup);
        assert.ok(!host.nodes().includes(previousGroup!));
        if (transition === "same service new revision") {
          await staleCancel();
          await flush();
          assert.ok(
            host.id("frp-ordinary-confirm"),
            "earlier cancel must leave the replacement review open",
          );
        }
        await staleConfirm();
        await flush();
        assert.deepEqual(
          dispatches,
          [],
          "earlier confirmation must not apply the current review",
        );
        await staleCancel();
        await flush();
      }
      await click(host.id("frp-ordinary-confirm"));
      assert.deepEqual(dispatches, [
        {
          id: replacement.id,
          revision: replacement.revision,
          action,
          plan: "6".repeat(32),
          confirm: true,
        },
      ]);
      const unaffected = replacement.id === alpha.id ? beta.id : alpha.id;
      assert.equal(
        host.id("frp-ordinary-state-" + unaffected).props["data-state"],
        "running",
      );
    },
  );
}
