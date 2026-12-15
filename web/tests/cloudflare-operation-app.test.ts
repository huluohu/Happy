/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App, controlled typed operation transport and captured core DTO. */
import test from "node:test";
import { APIError, setExpectedSession } from "../src/api.ts";
import { authenticationRequest } from "../src/auth-transport.ts";
import { cloudflareRequest } from "../src/cloudflare-operation-api.ts";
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

for (const outcome of [
  "approval_stale",
  "plan_missing",
  "missing-wrong-status",
  "missing-new-key",
  "missing-other-session",
  "cloudflare_dns_unknown_fenced",
  "wrong-fence-status",
  "fenced-new-key",
  "fenced-other-session",
  "other-409",
  "lost",
  "wrong-status",
  "new-key",
  "other-session",
  "left-before-dispatch",
  "lock-unavailable",
]) {
  test(
    "App preserves the right Cloudflare recovery after navigation: " + outcome,
    async (t) => {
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
      setExpectedSession(state.sessionStamp);
      t.after(() => setExpectedSession(""));
      const calls: string[] = [];
      let observed: any;
      let replacement: any;
      let retained: any;
      let queue = false,
        entered = 0;
      const lock = Promise.withResolvers<void>();
      const cancelled =
        outcome === "left-before-dispatch" || outcome === "lock-unavailable";
      const queued = cancelled || outcome === "lost";
      t.mock.method(globalThis, "fetch", async (url, init) => {
        const action = String(url).split("/").pop()!;
        calls.push(action);
        let status = 200,
          raw: unknown;
        if (action === "descriptor")
          raw = {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              { ref: f.review.credentialRef, zoneId: f.review.zoneId },
            ],
          };
        else if (action === "preview") raw = f.review;
        else if (action === "execute") {
          const saved = retained.value[state.ownerStamp];
          const body = JSON.parse(String(init?.body));
          observed = { saved, body };
          if (outcome === "lost") throw Error("lost");
          if (
            outcome.endsWith("new-key") ||
            outcome.endsWith("other-session")
          ) {
            replacement = {
              ...saved,
              key: outcome.endsWith("new-key")
                ? "other-pending-key"
                : saved.key,
              context: {
                ...saved.context,
                session: outcome.endsWith("other-session")
                  ? "f".repeat(64)
                  : saved.context.session,
              },
            };
            retained.value = { [state.ownerStamp]: replacement };
          }
          const missing =
            outcome === "plan_missing" || outcome.startsWith("missing-");
          status = missing
            ? outcome === "missing-wrong-status"
              ? 409
              : 400
            : outcome === "wrong-status" || outcome === "wrong-fence-status"
              ? 503
              : 409;
          raw = {
            code: missing
              ? "plan_missing"
              : outcome === "other-409"
                ? "outcome_unknown"
                : outcome.startsWith("fenced-") ||
                    outcome === "wrong-fence-status" ||
                    outcome === "cloudflare_dns_unknown_fenced"
                  ? "cloudflare_dns_unknown_fenced"
                  : "approval_stale",
          };
        } else throw Error(action);
        return new Response(JSON.stringify(raw), {
          status,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          },
        });
      });
      const h = harness(
        async (path) => {
          if (path === "auth/mode") return { kind: "local-account" };
          if (path === "state") return structuredClone(state);
          if (path === "cancel") return { cancelled: true };
          throw Error(path);
        },
        queued
          ? (action, current) =>
              authenticationRequest(
                {
                  async request(_name, enter) {
                    if (queue) {
                      entered++;
                      await lock.promise;
                      if (outcome === "lock-unavailable")
                        throw Error("no lock");
                    }
                    return enter();
                  },
                },
                action,
                current,
              )
          : undefined,
        {
          api: { APIError },
          components: ["./CloudflareOperation.vue", "./ApprovalReview.vue"],
          imports: { "./cloudflare-operation-api": { cloudflareRequest } },
          expose: ["navigate", "prefs", "cloudflareOperationRecovery"],
        },
      );
      const m = h.mount("App.vue", {});
      t.after(() => m.app.unmount());
      await flush();
      const view = m.exposed.value.testState;
      retained = view.cloudflareOperationRecovery;
      view.prefs.locale = "en";
      view.navigate("ddns");
      await flush();
      const prepare = async () => {
        await click(h.id("cf-operation-load"));
        await set(h.id("cf-operation-service"), f.review.service);
        await set(h.id("cf-operation-consent"), true);
        await h
          .id("cf-operation-preview")
          .parent!.props.onSubmit({ preventDefault() {} });
        await flush();
      };
      await prepare();
      queue = queued;
      const submitting = click(
        h
          .nodes()
          .find(
            (n) => n.type === "button" && n.text === "Confirm one DNS PATCH",
          )!,
      );
      if (queued) {
        await flush();
        const premature = !!retained.value[state.ownerStamp];
        const phantom = h
          .nodes()
          .some((n) => n.props.id === "cf-operation-recover");
        if (outcome === "left-before-dispatch") {
          view.navigate("overview");
          await flush();
        }
        queue = false;
        lock.resolve();
        assert.equal(entered, 1);
        assert.equal(premature, false);
        assert.equal(phantom, false);
      }
      await submitting;
      await flush();
      if (cancelled) {
        view.navigate("overview");
        await flush();
        view.navigate("ddns");
        await flush();
        assert.deepEqual(calls, ["descriptor", "preview"]);
        assert.ok(!retained.value[state.ownerStamp]);
        assert.ok(
          h.nodes().every((n) => n.props.id !== "cf-operation-recover"),
        );
        await prepare();
        assert.ok(h.id("cf-operation-review"));
        assert.deepEqual(calls, [
          "descriptor",
          "preview",
          "descriptor",
          "preview",
        ]);
        return;
      }
      assert.equal(observed.saved.key, observed.body.key);
      assert.equal(observed.saved.review.id, observed.body.planId);
      assert.equal(observed.saved.dispatched, true);
      assert.equal(observed.saved.uncertain, true);
      view.navigate("overview");
      await flush();
      view.navigate("ddns");
      await flush();
      const recover = h
        .nodes()
        .some((n) => n.props.id === "cf-operation-recover");
      assert.deepEqual(calls, ["descriptor", "preview", "execute"]);
      if (
        outcome === "approval_stale" ||
        outcome === "cloudflare_dns_unknown_fenced" ||
        outcome === "plan_missing"
      ) {
        assert.equal(recover, false);
        assert.equal(retained.value[state.ownerStamp], undefined);
        await prepare();
        assert.ok(h.id("cf-operation-review"));
        assert.deepEqual(calls, [
          "descriptor",
          "preview",
          "execute",
          "descriptor",
          "preview",
        ]);
      } else {
        assert.ok(recover);
        assert.equal(h.id("cf-operation-preview").props.disabled, true);
        if (replacement) {
          assert.equal(retained.value[state.ownerStamp].key, replacement.key);
          assert.equal(
            retained.value[state.ownerStamp].context.session,
            replacement.context.session,
          );
        }
      }
    },
  );
}
