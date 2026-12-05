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
test("independent actual App logout and same-owner new session retain original unknown tuple", async (t) => {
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
      if (path === "login" || path === "logout") return {};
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
            if (action === "execute") throw Error("lost-response");
            if (action === "receipt")
              return {
                job: {
                  ...f.receipt,
                  status: "unknown",
                  code: "ddns_provider_unknown",
                },
              };
            throw Error(action);
          },
        },
      },
      expose: [
        "navigate",
        "prefs",
        "plan",
        "mutations",
        "signIn",
        "signOut",
        "username",
        "password",
        "authenticated",
        "cloudflareOperationRecovery",
      ],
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
  const root = m.exposed.value.testState;
  const original = calls.find((c) => c.action === "execute").body;
  assert.equal(
    root.cloudflareOperationRecovery.value[state.ownerStamp].key,
    original.key,
  );
  await root.signOut();
  await flush();
  assert.equal(root.authenticated.value, false);
  state.sessionStamp = "c".repeat(64);
  root.username.value = "owner";
  root.password.value = "synthetic-password";
  await root.signIn();
  await flush();
  assert.equal(root.authenticated.value, true);
  root.navigate("ddns");
  await flush();
  assert.equal(calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(
    calls.filter((c) => c.action === "receipt").length,
    0,
    "no automatic receipt or execution on relogin",
  );
  await click(h.id("cf-operation-recover"));
  await flush();
  const receipt = calls.find((c) => c.action === "receipt");
  assert.ok(receipt);
  assert.deepEqual(receipt.body, {
    planId: original.planId,
    key: original.key,
  });
  assert.equal(calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(
    root.cloudflareOperationRecovery.value[state.ownerStamp].job.status,
    "unknown",
  );
});
