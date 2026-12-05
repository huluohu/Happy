/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App, controlled typed operation transport and captured core DTO. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, set, click } from "./auth-static-harness.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
test("actual App offers provider review separate from passive config and confirms one original tuple", async (t) => {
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
              return {
                available: true,
                provider: "cloudflare-v1",
                maxConcurrent: 2,
                credentials: [
                  { ref: f.review.credentialRef, zoneId: f.review.zoneId },
                ],
              };
            if (action === "preview") return f.review;
            if (action === "execute") return { job: f.receipt };
            throw Error(action);
          },
        },
      },
      expose: ["navigate", "prefs", "plan", "mutations"],
    },
  );
  const m = h.mount("App.vue", {});
  t.after(() => m.app.unmount());
  await flush();
  m.exposed.value.testState.prefs.locale = "en";
  m.exposed.value.testState.navigate("ddns");
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), f.review.service);
  await set(h.id("cf-operation-consent"), true);
  await h
    .id("cf-operation-preview")
    .parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(h.id("cf-operation-review"));
  assert.equal(m.exposed.value.testState.plan.value, null);
  const confirm = h
    .nodes()
    .find((n) => n.type === "button" && n.text === "Confirm one DNS PATCH");
  assert.ok(confirm);
  await Promise.all([click(confirm), click(confirm)]);
  await flush();
  assert.equal(calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(
    calls.find((c) => c.action === "execute").body.confirm,
    f.review.id,
  );
  assert.equal(m.exposed.value.testState.mutations.pending, false);
});
