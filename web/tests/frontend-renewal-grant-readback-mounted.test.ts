import assert from "node:assert/strict";
import test from "node:test";
import { messages } from "../src/locales.ts";
import {
  api,
  APIError,
  ManagementAPIError,
  frontendGrantRecoveryPreview,
  setExpectedSession,
} from "../src/api.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

test("a lost renewal-authorization extension confirmation survives a failed or stale parent status read", async (t) => {
  const base = Date.UTC(2026, 11, 9, 12);
  const when = (n: number) => new Date(base + n * 86_400_000).toISOString();
  const listener = "127.0.0.1:18443";
  const binding = "a".repeat(64);
  const leaf = "b".repeat(64);
  const token = "c".repeat(48);
  const paused: FrontendPairRenewal = {
    listen: listener,
    hosts: ["owned.test", "edge.owned.test"],
    binding,
    revision: 6,
    enabled: false,
    phase: "paused",
    activeLeafSHA256: leaf,
    grantExpires: when(1),
    grantExtendable: true,
  };
  const requested = when(7);
  const saved = { ...paused, revision: 7, grantExpires: requested };
  const calls: string[] = [];
  let failed = false;
  let readback = paused;
  const host = harness(
    async (route, body) => {
      if (route === "http/tls") {
        calls.push("read");
        if (failed) throw Error("owned listener status connection unavailable");
        return {
          mode: "short-term-sealed-memory",
          version: 7,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [],
          pairRenewal: readback,
        };
      }
      assert.equal(route, "http/tls/pair-renewal");
      calls.push(body.action);
      if (body.action === "extend-preview") {
        assert.deepEqual(JSON.parse(JSON.stringify(body)), {
          action: "extend-preview",
          binding,
          revision: 6,
          renewalDays: 7,
        });
        return {
          ...paused,
          grantReview: {
            token,
            current: paused.grantExpires,
            proposed: requested,
            confirmationUntil: new Date(base + 120_000).toISOString(),
            activeLeafSHA256: leaf,
          },
        };
      }
      assert.deepEqual(JSON.parse(JSON.stringify(body)), {
        action: "extend-confirm",
        binding,
        revision: 6,
        review: token,
        confirm: true,
      });
      failed = true;
      throw Error("confirmation response lost");
    },
    undefined,
    {
      components: ["./ComposePairGrantExtension.vue"],
      globals: {
        Date: class extends Date {
          static now() {
            return base;
          }
        },
        setTimeout() {
          return 1;
        },
        clearTimeout() {},
      },
    },
  );
  const mounted = host.mount("FrontendTLSView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 7,
      identityVersion: 1,
      sessionStamp: "d".repeat(64),
      ownerStamp: "e".repeat(64),
      canManageAccounts: true,
      writeBlocked: false,
      services: [],
      jobs: [],
    },
  });
  t.after(() => mounted.app.unmount());
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const exists = (id: string) => host.nodes().some((n) => n.props.id === id);
  const uncertain = () =>
    assert.ok(text().includes(messages.en.frontendRenewalUnknown));
  const refresh = () => click(host.id("frontend-tls-refresh"));
  await flush();
  assert.deepEqual(calls, ["read"]);
  await set(host.id("compose-grant-extend-days"), 7);
  host
    .id("compose-grant-extend-review")
    .parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  const oldEnable = host.id("frontend-pair-renewal-action").props.onClick;
  await click(host.id("compose-grant-extend-confirm"));
  assert.deepEqual(calls, ["read", "extend-preview", "extend-confirm", "read"]);
  uncertain();
  assert.ok(!exists("compose-grant-extend-review"));
  failed = false;
  await refresh(); // valid status response, but only the original paused revision
  uncertain();
  assert.equal(
    host.id("compose-grant-extend-review").props.disabled,
    false,
    "only a new recovery preview is allowed",
  );
  assert.ok(!exists("compose-grant-extend-confirm"));
  assert.ok(host.id("frontend-pair-renewal-action").props.disabled);
  await oldEnable();
  assert.ok(!exists("frontend-pair-renewal-apply"));
  readback = { ...saved, grantExpires: when(8) }; // a different save is not this receipt
  await refresh();
  uncertain();
  assert.ok(host.id("compose-grant-extend-review").props.disabled);
  readback = {
    ...saved,
    binding: "f".repeat(64),
    activeLeafSHA256: "1".repeat(64),
  };
  await refresh();
  assert.ok(!text().includes(messages.en.frontendRenewalUnknown));
  assert.ok(
    !host.id("compose-grant-extend-review").props.disabled,
    "another pair is not held by the old action",
  );
  readback = paused;
  await refresh();
  uncertain();
  assert.ok(
    host.id("frontend-pair-renewal-action").props.disabled,
    "a foreign snapshot did not clear the pending receipt",
  );
  readback = saved;
  await refresh();
  assert.ok(!text().includes(messages.en.frontendRenewalUnknown));
  assert.ok(!host.id("compose-grant-extend-review").props.disabled);
  assert.ok(text().includes(messages.en.frontendRenewalPaused));
  assert.deepEqual(calls, [
    "read",
    "extend-preview",
    "extend-confirm",
    "read",
    "read",
    "read",
    "read",
    "read",
    "read",
  ]);
});

for (const scenario of [
  "approval binding",
  "configuration conflict",
  "foreign response",
  "duplicate code",
  "unknown",
  "network",
] as const) {
  test(`a renewal extension admits deliberate review only after an authoritative refusal: ${scenario}`, async (t) => {
    const origin = "https://management.test";
    const session = "d".repeat(64);
    const owner = "e".repeat(64);
    const base = Date.UTC(2026, 11, 9, 12);
    const expires = (days: number) =>
      new Date(base + days * 86400000).toISOString();
    const originalFetch = globalThis.fetch;
    const originalLocation = Object.getOwnPropertyDescriptor(
      globalThis,
      "location",
    );
    Object.defineProperty(globalThis, "location", {
      configurable: true,
      value: new URL(origin),
    });
    setExpectedSession(session);
    const pair = {
      listen: "127.0.0.1:18443",
      hosts: ["owned.test", "edge.owned.test"],
      binding: "a".repeat(64),
      revision: 6,
      enabled: false,
      phase: "paused",
      activeLeafSHA256: "b".repeat(64),
      grantExpires: expires(1),
      grantExtendable: true,
    };
    const review = {
      token: "c".repeat(48),
      current: pair.grantExpires,
      proposed: expires(7),
      confirmationUntil: new Date(base + 120000).toISOString(),
      activeLeafSHA256: pair.activeLeafSHA256,
    };
    const routes: string[] = [];
    let recoveryReply: "foreign" | "stale" | "network" | "valid" = "foreign";
    const replacementToken = "f".repeat(48);
    let reported = pair;
    globalThis.fetch = async (url, init) => {
      const path = String(url);
      assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
      const body = init?.body && JSON.parse(String(init.body));
      const respond = (
        value: unknown,
        status: number,
        statusOrigin = origin,
      ) => {
        const response = new Response(
          typeof value === "string" ? value : JSON.stringify(value),
          {
            status,
            headers: {
              "Cache-Control": "no-store",
              "Content-Type": "application/json",
            },
          },
        );
        Object.defineProperties(response, {
          type: { value: "basic" },
          url: { value: statusOrigin + path },
        });
        return response;
      };
      if (path === "/api/http/tls") {
        routes.push("read");
        return respond(
          {
            mode: "short-term-sealed-memory",
            version: 7,
            canManage: true,
            privateKeyMaxBytes: 4096,
            items: [],
            pairRenewal: reported,
          },
          200,
        );
      }
      assert.equal(path, "/api/http/tls/pair-renewal");
      routes.push(body.action);
      if (body.action === "extend-preview") {
        if (init?.cache !== "no-store")
          return respond({ ...pair, grantReview: review }, 200);
        assert.equal(init?.mode, "same-origin");
        assert.equal(init?.redirect, "error");
        if (recoveryReply === "network") throw Error("preview response lost");
        if (recoveryReply === "foreign")
          return respond(
            { ...pair, grantReview: review },
            200,
            "https://another-owned.test",
          );
        if (recoveryReply === "stale")
          return respond({ ...pair, revision: 5, grantReview: review }, 200);
        return respond(
          {
            ...pair,
            grantReview: { ...review, token: replacementToken },
          },
          200,
        );
      }
      assert.equal(init?.redirect, "error");
      if (body.review === replacementToken) {
        assert.deepEqual(body, {
          action: "extend-confirm",
          binding: pair.binding,
          revision: 6,
          review: replacementToken,
          confirm: true,
        });
        reported = { ...pair, revision: 7, grantExpires: review.proposed };
        return respond(reported, 200);
      }
      assert.deepEqual(body, {
        action: "extend-confirm",
        binding: pair.binding,
        revision: 6,
        review: review.token,
        confirm: true,
      });
      if (scenario === "network") throw Error("listener unavailable");
      if (scenario === "unknown")
        return respond({ code: "outcome_unknown" }, 503);
      if (scenario === "foreign response")
        return respond(
          { code: "approval_binding" },
          403,
          "https://another-owned.test",
        );
      if (scenario === "configuration conflict")
        return respond({ code: "config_conflict" }, 409);
      if (scenario === "duplicate code")
        return respond(
          '{"code":"config_conflict","code":"config_conflict"}',
          409,
        );
      return respond({ code: "approval_binding" }, 403);
    };
    const host = harness(api, undefined, {
      api: { APIError, ManagementAPIError, frontendGrantRecoveryPreview },
      components: ["./ComposePairGrantExtension.vue"],
      globals: {
        Date: class extends Date {
          static now() {
            return base;
          }
        },
        setTimeout() {
          return 1;
        },
        clearTimeout() {},
      },
    });
    const mounted = host.mount("FrontendTLSView.vue", {
      locale: "en",
      active: true,
      blocked: false,
      recovery: null,
      state: {
        version: 7,
        identityVersion: 1,
        sessionStamp: session,
        ownerStamp: owner,
        canManageAccounts: true,
        writeBlocked: false,
        services: [],
        jobs: [],
      },
    });
    t.after(() => {
      mounted.app.unmount();
      globalThis.fetch = originalFetch;
      if (originalLocation)
        Object.defineProperty(globalThis, "location", originalLocation);
      else Reflect.deleteProperty(globalThis, "location");
      setExpectedSession("");
    });
    const preview = async () => {
      await set(host.id("compose-grant-extend-days"), 7);
      host
        .id("compose-grant-extend-review")
        .parent!.props.onSubmit({ preventDefault() {} });
      await flush();
    };
    await flush();
    await preview();
    const staleClick = host.id("compose-grant-extend-confirm").props.onClick;
    await click(host.id("compose-grant-extend-confirm"));
    const allowed =
      scenario === "approval binding" || scenario === "configuration conflict";
    assert.deepEqual(routes, [
      "read",
      "extend-preview",
      "extend-confirm",
      "read",
    ]);
    assert.equal(
      host.id("frontend-pair-renewal-action").props.disabled,
      !allowed,
    );
    assert.equal(
      host.nodes().some((n) => n.text === messages.en.frontendRenewalUnknown),
      !allowed,
    );
    if (allowed) {
      await preview();
      assert.deepEqual(routes, [
        "read",
        "extend-preview",
        "extend-confirm",
        "read",
        "extend-preview",
      ]);
    } else if (scenario === "network") {
      const exists = (id: string) =>
        host.nodes().some((n) => n.props.id === id);
      for (const next of ["foreign", "stale", "network"] as const) {
        recoveryReply = next;
        await preview();
        assert.ok(!exists("compose-grant-extend-confirm"));
        assert.ok(host.id("frontend-pair-renewal-action").props.disabled);
      }
      recoveryReply = "valid";
      await preview();
      assert.ok(exists("compose-grant-extend-confirm"));
      await staleClick();
      await flush();
      assert.equal(
        routes.filter((route) => route === "extend-confirm").length,
        1,
      );
      await click(host.id("compose-grant-extend-confirm"));
      assert.deepEqual(routes, [
        "read",
        "extend-preview",
        "extend-confirm",
        "read",
        "extend-preview",
        "extend-preview",
        "extend-preview",
        "extend-preview",
        "extend-confirm",
        "read",
      ]);
      assert.equal(
        host.id("frontend-pair-renewal-action").props.disabled,
        false,
      );
    }
  });
}
