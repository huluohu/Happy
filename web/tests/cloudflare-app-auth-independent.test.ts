/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App, controlled typed operation transport and captured core DTO. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { APIError } from "../src/api.ts";
import { harness, flush, click } from "./auth-static-harness.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
for (const leaveReturn of [false, true])
  test(`independent App descriptor401 ${leaveReturn ? "retired route must not revive" : "current must sign out"}`, async (t) => {
    t.mock.method(Date, "now", () => Date.parse(f.review.observedAt));
    const state = {
      ...f.state,
      identityVersion: f.review.identityVersion,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageMCPGrants: true,
      canManageAccounts: true,
      canWrite: true,
      jobs: [],
      audit: [],
    };
    let reject!: (e: unknown) => void;
    const calls: any[] = [];
    const h = harness(
      async (path) => {
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(state);
        if (path === "cancel") return { cancelled: true };
        throw Error(path);
      },
      undefined,
      {
        api: { APIError },
        components: ["./CloudflareOperation.vue", "./ApprovalReview.vue"],
        imports: {
          "./cloudflare-operation-api": {
            cloudflareRequest: async (
              action: any,
              body: any,
              _c: any,
              _s: any,
              dispatch: any,
            ) => {
              dispatch?.();
              calls.push({ action, body });
              if (action === "descriptor")
                return new Promise((_r, no) => {
                  reject = no;
                });
              if (action === "preview") return f.review;
              if (action === "execute") return { job: f.receipt };
              throw Error(action);
            },
          },
        },
        expose: ["navigate", "prefs", "plan", "mutations", "authenticated"],
      },
    );
    const m = h.mount("App.vue", {});
    t.after(() => m.app.unmount());
    await flush();
    m.exposed.value.testState.prefs.locale = "en";
    m.exposed.value.testState.navigate("ddns");
    await flush();
    const pending = click(h.id("cf-operation-load"));
    await flush();
    assert.equal(typeof reject, "function");
    if (leaveReturn) {
      assert.equal(m.exposed.value.testState.navigate("overview"), true);
      await flush();
      assert.equal(m.exposed.value.testState.navigate("ddns"), true);
      await flush();
    }
    reject(new APIError("unauthorized"));
    await pending;
    await flush();
    assert.equal(
      m.exposed.value.testState.authenticated.value,
      leaveReturn,
      "only still-current request401 may revoke current UI authentication",
    );
  });
