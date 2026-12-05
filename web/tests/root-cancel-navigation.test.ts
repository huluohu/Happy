/* eslint-disable @typescript-eslint/no-explicit-any -- Real App host renderer and controlled HTTP boundary, not native delivery. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const captured = JSON.parse(
  readFileSync(
    new URL("./fixtures/assistant-native-udp-review.json", import.meta.url),
    "utf8",
  ),
);
function setup(
  t: test.TestContext,
  mutate?: (value: any) => any,
  options: {
    canWrite?: boolean;
    lose?: boolean;
    cancel?: () => Promise<unknown>;
  } = {},
) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: captured.version,
    appliedVersion: captured.version,
    identityVersion: captured.identityVersion,
    canWrite: options.canWrite ?? true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [structuredClone(captured.before)],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: { "native-udp": "stopped" },
  };
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      if (path === "preview") {
        reviewed = {
          ...structuredClone(captured),
          // Actual Go Spec marshal omits zero/false websocket fields present in
          // the editor request; use the captured native response, not a JS echo.
          after: { ...structuredClone(captured.after), enabled: body.enabled },
          expires: "2099-01-01T00:00:00Z",
        };
        return mutate ? mutate(reviewed) : reviewed;
      }
      if (path === "execute") {
        const job = {
          id: "d".repeat(48),
          planId: reviewed.id,
          service: reviewed.after.name,
          digest: reviewed.digest,
          version: reviewed.version + 1,
          status: "succeeded",
          at: "2026-11-18T10:00:00Z",
        };
        current.services = [reviewed.after];
        current.version = current.appliedVersion = job.version;
        // Simulate a lost response with the exact job not yet available in readback.
        // A matching job would correctly settle the root receipt, not stay unknown.
        current.jobs = options.lose ? [] : [job];
        if (options.lose) throw Error("lost response");
        return job;
      }
      if (path === "cancel") return options.cancel ? options.cancel() : {};
      throw new APIError("not_found");
    },
    undefined,
    {
      api: { APIError },
      components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"],
      expose: [
        "prefs",
        "cancel",
        "navigate",
        "tab",
        "authenticated",
        "query",
        "ask",
        "assistantOpen",
        "plan",
        "uncertainPlan",
        "mutations",
        "lastServiceResult",
        "closePanel",
        "form",
        "serviceReplacement",
      ],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return { h, v, calls, current, root: () => v.exposed.value.testState };
}
test("actual forwarding root pending cancellation401 after navigation cannot log out the current page", async (t) => {
  let reject!: (e: unknown) => void;
  const pending = new Promise((_, r) => {
    reject = r;
  });
  const x = setup(t, undefined, { cancel: () => pending });
  await flush();
  const r = x.root();
  r.prefs.locale = "en";
  r.assistantOpen.value = true;
  await flush();
  r.query.value = "Enable service native-udp";
  await r.ask();
  await flush();
  assert.ok(r.plan.value);
  const cancelling = r.cancel();
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "cancel").length, 1);
  assert.equal(r.navigate("overview"), true);
  assert.equal(r.tab.value, "overview");
  reject(new APIError("unauthorized"));
  await cancelling;
  await flush();
  assert.equal(r.authenticated.value, true);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
});

for (const returnToEditor of [false, true])
  test(
    returnToEditor
      ? "root cancellation leaving and returning cannot revive the old generation"
      : "current root cancel401 still invalidates the authenticated session",
    async (t) => {
      let reject!: (e: unknown) => void;
      const pending = new Promise((_, r) => {
        reject = r;
      });
      const x = setup(t, undefined, { cancel: () => pending });
      await flush();
      const r = x.root();
      r.prefs.locale = "en";
      r.assistantOpen.value = true;
      await flush();
      r.query.value = "Enable service native-udp";
      await r.ask();
      await flush();
      assert.ok(r.plan.value);
      const cancelling = r.cancel();
      await flush();
      assert.equal(x.calls.filter((c) => c.path === "cancel").length, 1);
      if (returnToEditor) {
        assert.equal(r.navigate("overview"), true);
        assert.equal(r.navigate("forwarding"), true);
        assert.equal(r.tab.value, "forwarding");
      }
      reject(new APIError("unauthorized"));
      await cancelling;
      await flush();
      assert.equal(r.authenticated.value, returnToEditor);
      assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
    },
  );
