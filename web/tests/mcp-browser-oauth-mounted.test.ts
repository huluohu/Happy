import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";
import * as actualOAuth from "../src/mcp-external-api.ts";

test("owner can retire a missing browser OAuth review using only an authoritative status read", async (t) => {
  const issuer = "https://localhost:19433";
  const endpoint = issuer + "/mcp";
  const seen: string[] = [];
  let fault = "network interrupted";
  const host = harness(
    async () => {
      throw Error("no ambient request");
    },
    undefined,
    {
      imports: {
        "./mcp-external-api": {
          ...actualOAuth,
          previewMCPBrowserOAuth: async () => {
            seen.push("preview");
            return {
              id: "a".repeat(48),
              issuer,
              endpoint,
              scope: "tools:read",
            };
          },
          startMCPBrowserOAuth: async () => {
            seen.push("start");
            return issuer + "/authorize";
          },
          checkMCPBrowserOAuth: async () => {
            seen.push("status");
            if (fault === "mcp_external_review_required")
              throw new actualOAuth.MissingBrowserOAuthReview(fault);
            if (fault) throw Error(fault);
            return "ready";
          },
          endMCPBrowserOAuth: async (action: string) => {
            seen.push(action);
            throw Error("no mutation authorized");
          },
        },
      },
    },
  );
  const panel = host.mount("ExternalMCPOAuthPanel.vue", {
    locale: "en",
    identity: { owner: "b".repeat(64), session: "c".repeat(64) },
    source: { state: "oauth_pending", issuer, endpoint, scope: "tools:read" },
    blocked: false,
    onConnected: () => seen.push("connected"),
  });
  t.after(() => panel.app.unmount());
  const element = (name: string) =>
    host
      .nodes()
      .find(
        (node) => node.props["data-testid"] === "external-mcp-oauth-" + name,
      );
  async function click(name: string) {
    const found = element(name);
    assert.ok(found, name);
    found.props.onClick();
    await flush();
  }
  await click("preview");
  await click("start");
  assert.ok(element("consent"));
  await click("status");
  assert.ok(element("status"), "network ambiguity retains the review");
  assert.equal(element("preview"), undefined);
  assert.equal(element("consent"), undefined);
  fault = "mcp_external_review_required";
  await click("status");
  assert.ok(
    element("preview"),
    "confirmed missing review must not strand owner",
  );
  assert.equal(element("finish"), undefined);
  assert.equal(element("cancel"), undefined);
  assert.equal(element("status"), undefined);
  assert.ok(host.nodes().some((node) => node.props.role === "alert"));
  assert.deepEqual(seen, ["preview", "start", "status", "status"]);
  await click("preview");
  assert.deepEqual(seen, ["preview", "start", "status", "status", "preview"]);
  fault = "";
  await click("start");
  await click("status");
  const oldFinish = element("finish")!;
  await click("finish");
  assert.ok(element("status"), "lost finish must remain uncertain");
  await click("status");
  assert.ok(!element("finish"), "ready is not a save receipt");
  assert.ok(element("status"), "the original outcome is still checkable");
  oldFinish.props.onClick();
  await flush();
  assert.equal(seen.filter((action) => action === "finish").length, 1);
  fault = "mcp_external_review_required";
  await click("status");
  assert.ok(element("preview"));
  assert.equal(element("finish"), undefined);
  assert.deepEqual(seen.slice(5), [
    "start",
    "status",
    "finish",
    "status",
    "status",
  ]);
});

test("browser OAuth start across a hold never restores a consent URL or repeats start", async (t) => {
  for (const scenario of ["release", "held", "uninterrupted"] as const) {
    await t.test(scenario, async (t) => {
      const issuer = "https://localhost:19433";
      const endpoint = issuer + "/mcp";
      const seen: string[] = [];
      const identity = { owner: "b".repeat(64), session: "c".repeat(64) };
      const origin = "https://happy.test:16666";
      const id = "a".repeat(48);
      const scope = "tools:read";
      const query = new URLSearchParams({
        response_type: "code",
        client_id: "owned-test",
        scope,
        resource: endpoint,
        redirect_uri: origin + "/api/mcp/external/oauth/callback",
        state: "a".repeat(43),
        code_challenge: "b".repeat(43),
        code_challenge_method: "S256",
      });
      let receiveStart!: () => void;
      const json = (value: unknown) => {
        const body = JSON.stringify(value);
        return new Response(body, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(new TextEncoder().encode(body).length),
          },
        });
      };
      setExpectedSession(identity.session);
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (path: string, init: RequestInit) => {
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Owner"), identity.owner);
          assert.equal(headers.get("X-Happy-Session"), identity.session);
          if (path === "/api/mcp/external/oauth/preview") {
            seen.push("preview");
            assert.equal(init.method, "POST");
            assert.deepEqual(JSON.parse(String(init.body)), {});
            return json({
              id,
              issuer,
              endpoint,
              scope,
              expires: "2030-01-01T00:00:00Z",
            });
          }
          if (path === "/api/mcp/external/oauth/start") {
            seen.push("start");
            assert.equal(init.method, "POST");
            assert.deepEqual(JSON.parse(String(init.body)), {
              id,
              confirm: true,
            });
            return new Promise<Response>((resolve) => {
              receiveStart = () =>
                resolve(
                  json({
                    state: "waiting",
                    link: issuer + "/consent?" + query,
                  }),
                );
            });
          }
          if (path === "/api/mcp/external/oauth/cancel") {
            seen.push("cancel");
            assert.equal(init.method, "POST");
            assert.deepEqual(JSON.parse(String(init.body)), {
              id,
              confirm: true,
            });
            return json({ state: "cancelled" });
          }
          assert.equal(path, "/api/mcp/external/oauth/status");
          assert.equal(init.method, "GET");
          seen.push("status");
          return json({ state: "waiting" });
        },
      );
      const host = harness(
        async () => {
          throw Error("unexpected harness-only request");
        },
        undefined,
        { origin, imports: { "./mcp-external-api": actualOAuth } },
      );
      const panel = host.mount("ExternalMCPOAuthPanel.vue", {
        locale: "en",
        identity,
        source: {
          state: "oauth_pending",
          issuer,
          endpoint,
          scope: "tools:read",
        },
        blocked: false,
      });
      const element = (name: string) =>
        host
          .nodes()
          .find(
            (node) =>
              node.props["data-testid"] === "external-mcp-oauth-" + name,
          );
      try {
        element("preview")!.props.onClick();
        await flush();
        const staleButton = element("start")!;
        staleButton.props.onClick();
        await flush();
        assert.deepEqual(seen, ["preview", "start"]);
        if (scenario === "uninterrupted") {
          receiveStart();
          await flush();
          assert.equal(new URL(element("consent")!.props.href).origin, issuer);
          assert.deepEqual(seen, ["preview", "start"]);
          return; // Never follow the provider URL.
        }
        panel.props.blocked = true;
        await flush();
        if (scenario === "release") {
          panel.props.blocked = false;
          await flush();
        }
        receiveStart();
        await flush();
        panel.props.blocked = false;
        await flush();
        assert.ok(!element("consent"), "old start reexposed a consent link");
        assert.ok(!element("start"), "dispatched start became clickable again");
        assert.equal(element("finish"), undefined);
        staleButton.props.onClick();
        await flush();
        assert.deepEqual(
          seen,
          ["preview", "start"],
          "no automatic request or replay",
        );
        const statusButton = element("status")!;
        const cancelButton = element("cancel")!;
        panel.props.blocked = true;
        await flush();
        statusButton.props.onClick();
        cancelButton.props.onClick();
        await flush();
        assert.deepEqual(
          seen,
          ["preview", "start"],
          "held context cannot check or cancel",
        );
        panel.props.blocked = false;
        await flush();
        element("status")!.props.onClick();
        await flush();
        assert.deepEqual(seen, ["preview", "start", "status"]);
        assert.equal(
          element("consent"),
          undefined,
          "read-only status must not reconstruct the old link",
        );
        element("cancel")!.props.onClick();
        await flush();
        assert.deepEqual(seen, ["preview", "start", "status", "cancel"]);
        assert.ok(
          element("preview"),
          "only explicit cancellation permits a new review",
        );
      } finally {
        panel.app.unmount();
      }
    });
  }
});

test("only an authoritative status may retire a spent browser save", async (t) => {
  const issuer = "https://localhost:19433";
  const source = {
    state: "oauth_pending",
    issuer,
    endpoint: issuer + "/mcp",
    scope: "tools:read",
  };
  const identity = { owner: "b".repeat(64), session: "c".repeat(64) };
  const old = "a".repeat(48);
  const fresh = "d".repeat(48);
  const missing = { code: "mcp_external_review_required" };
  const json = (data: unknown, status = 200, cache = "no-store") => {
    const body = JSON.stringify(data);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(body.length),
        "Cache-Control": cache,
      },
    });
  };
  for (const scenario of [
    "held",
    "release",
    "lost",
    "renew",
    "hold-after-consent",
    "other-session",
    "denied",
    "extra",
    "cached",
    "redirect",
    "session-drift",
    "503",
    "thrown",
  ]) {
    await t.test(scenario, async (t) => {
      const calls: string[] = [];
      let id = old;
      let status = () => json({ state: "ready" });
      let reply!: (r: Response) => void;
      setExpectedSession(identity.session);
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (path: string, init: RequestInit) => {
          const action = path.split("/").at(-1)!;
          calls.push(action);
          assert.equal(path, "/api/mcp/external/oauth/" + action);
          if (action === "status") {
            assert.equal(init.method, "GET");
            return status();
          }
          assert.equal(init.method, "POST");
          if (action === "preview")
            return json({
              issuer,
              endpoint: source.endpoint,
              scope: source.scope,
              id,
              expires: "2030-01-01T00:00:00Z",
            });
          assert.equal(action, "finish");
          assert.deepEqual(JSON.parse(String(init.body)), {
            id,
            confirm: true,
          });
          if (id === fresh) return json({ state: "connected" });
          return new Promise<Response>((resolve) => {
            reply = resolve;
          });
        },
      );
      const host = harness(
        async () => {
          throw Error("no ambient request");
        },
        undefined,
        {
          imports: {
            "./mcp-external-api": {
              ...actualOAuth,
              startMCPBrowserOAuth: async (
                r: actualOAuth.BrowserOAuthReview,
              ) => {
                calls.push("start");
                assert.equal(r.id, id);
                return issuer + "/consent";
              },
            },
          },
        },
      );
      const panel = host.mount("ExternalMCPOAuthPanel.vue", {
        locale: "en",
        identity: { ...identity },
        source: { ...source },
        blocked: false,
        onConnected: () => calls.push("connected"),
      });
      t.after(() => panel.app.unmount());
      const button = (key: string) =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "external-mcp-oauth-" + key);
      const click = async (key: string) => {
        const b = button(key);
        assert.ok(b, key);
        b.props.onClick();
        await flush();
      };
      await click("preview");
      await click("start");
      if (scenario === "hold-after-consent") {
        assert.ok(button("consent"));
        panel.props.blocked = true;
        await flush();
        panel.props.blocked = false;
        await flush();
        assert.ok(!button("consent") && button("status"));
        assert.deepEqual(calls, ["preview", "start"]);
        return;
      }
      await click("status");
      const stale = button("finish")!;
      await click("finish");
      if (scenario === "held" || scenario === "release") {
        panel.props.blocked = true;
        await flush();
        if (scenario === "release") {
          panel.props.blocked = false;
          await flush();
        }
        reply(json({ state: "connected" }));
        await flush();
        panel.props.blocked = false;
        await flush();
      } else if (scenario === "other-session") {
        panel.props.identity = { ...identity, session: "f".repeat(64) };
        await flush();
        reply(json({ state: "connected" }));
        await flush();
        stale.props.onClick();
        await flush();
        assert.deepEqual(calls, ["preview", "start", "status", "finish"]);
        assert.ok(!button("status") && !button("finish") && !button("consent"));
        return;
      } else reply(json(missing, 409));
      await flush();
      assert.deepEqual(calls, ["preview", "start", "status", "finish"]);
      assert.ok(
        button("status") && !button("finish") && !button("consent"),
        "spent save must be checkable, not clickable",
      );
      status = () => {
        if (scenario === "503") return json(missing, 503);
        if (scenario === "cached") return json(missing, 409, "private");
        if (scenario === "denied") return json({ state: "denied" });
        if (scenario === "extra") return json({ ...missing, extra: true }, 409);
        if (scenario === "thrown") throw Error(missing.code);
        if (scenario === "session-drift") {
          setExpectedSession("f".repeat(64));
          return json(missing, 409);
        }
        if (scenario === "redirect")
          return Object.defineProperty(json(missing, 409), "redirected", {
            value: true,
          });
        return json({ state: "ready" });
      };
      await click("status");
      setExpectedSession(identity.session);
      assert.ok(
        button("status") && !button("preview") && !button("finish"),
        "ambiguous status must retain the old review",
      );
      if (scenario !== "lost" && scenario !== "renew") return;
      if (scenario === "lost") {
        panel.props.source = { ...source };
        await flush();
        assert.ok(
          button("status"),
          "same-source refresh cannot forget an unresolved save",
        );
      }
      status = () => json(missing, 409);
      await click("status");
      assert.ok(button("preview") && !button("finish"));
      if (scenario === "lost") {
        await click("preview");
        assert.ok(!button("start") && button("preview"), "old id is spent");
      }
      id = fresh;
      await click("preview");
      await click("start");
      status = () => json({ state: "ready" });
      await click("status");
      assert.ok(button("finish"), "a different review has its own approval");
      stale.props.onClick();
      await flush();
      assert.deepEqual(calls, [
        "preview",
        "start",
        "status",
        "finish",
        "status",
        "status",
        ...(scenario === "lost" ? ["preview"] : []),
        "preview",
        "start",
        "status",
      ]);
      await click("finish");
      assert.deepEqual(calls.slice(-2), ["finish", "connected"]);
    });
  }
});
