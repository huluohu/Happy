/* eslint-disable @typescript-eslint/no-explicit-any -- Real App host renderer and controlled HTTP boundary, not native delivery. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click } from "./auth-static-harness.ts";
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
  options: { canWrite?: boolean; lose?: boolean } = {},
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
      if (path === "cancel") return {};
      throw new APIError("not_found");
    },
    undefined,
    {
      api: { APIError },
      components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"],
      expose: [
        "state",
        "authenticated",
        "execute",
        "refresh",
        "tab",
        "prefs",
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

async function open(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
}
test("independent closed conversation ignores delayed preview 401 without signing out current actor", async (t) => {
  let reject!: (e: unknown) => void;
  const waiting = new Promise((_, r) => {
    reject = r;
  });
  const x = setup(t, async () => await waiting);
  await open(x);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.root().closePanel();
  await flush();
  reject(new APIError("unauthorized"));
  await flush();
  assert.equal(x.root().authenticated.value, true);
  assert.equal(x.root().plan.value, null);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
});
for (const change of ["version", "authority", "navigation"] as const) {
  test(`independent ${change} change cannot execute previously displayed conversation review`, async (t) => {
    const x = setup(t);
    await open(x);
    assert.ok(x.root().plan.value);
    if (change === "version") {
      x.current.version++;
      await x.root().refresh();
    }
    if (change === "authority") {
      x.current.canWrite = false;
      await x.root().refresh();
    }
    if (change === "navigation") x.root().tab.value = "overview";
    await flush();
    await x.root().execute();
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  });
}
test("independent close while dirty confirmation pending cannot later turn discard into service preview", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  x.root().form.name = "manual-draft";
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.ok(x.root().serviceReplacement.value);
  x.root().closePanel();
  await flush();
  await click(x.h.id("service-draft-discard"));
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
});
