/* eslint-disable @typescript-eslint/no-explicit-any -- Real compiled App with a controlled strict transport, not native/browser inference. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import { LOCAL_AI_MODEL } from "../src/local-ai-model.ts";
const budget = {
  maxConcurrent: 1,
  windowSeconds: 300,
  maxRequests: 6,
  remaining: 6,
  retryAt: "0001-01-01T00:00:00Z",
};
function setup(t: test.TestContext, options: { failPreview?: boolean } = {}) {
  const values = new Map<string, string>();
  const calls: any[] = [];
  const state: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 2,
    version: 3,
    appliedVersion: 3,
    canWrite: true,
    writeBlocked: false,
    services: [
      {
        name: "alpha",
        kind: "udp",
        enabled: false,
        listen: "127.0.0.1:12345",
        target: "127.0.0.1:12346",
      },
    ],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: { alpha: "stopped" },
  };
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw Error("unexpected generic " + path);
    },
    undefined,
    {
      globals: {
        localStorage: {
          getItem: (k: string) => values.get(k) ?? null,
          setItem: (k: string, v: string) => values.set(k, v),
        },
      },
      components: [
        "./LocalAIConversation.vue",
        "./ApprovalReview.vue",
        "./AssistantEvents.vue",
      ],
      imports: {
        "./local-ai-api": {
          localAIRequest: async (
            action: any,
            body: any,
            context: any,
            _signal: any,
            dispatch: any,
          ) => {
            calls.push({ action, body: structuredClone(body), context });
            dispatch?.();
            if (action === "descriptor")
              return {
                available: true,
                model: LOCAL_AI_MODEL,
                budget,
                writesAvailable: false,
                cloudSending: false,
              };
            if (action === "preview" && options.failPreview)
              throw new Error("controlled preview failure");
            if (action === "preview")
              return {
                id: "c".repeat(48),
                modelId: LOCAL_AI_MODEL.ID,
                version: 3,
                identityVersion: 2,
                question: body.question,
                inputText: body.question,
                evidence: [],
                budget,
                expires: "2099-01-01T00:00:00Z",
              };
            if (action === "execute")
              return {
                jobId: "d".repeat(48),
                status: "running",
                expires: "2099-01-01T00:00:00Z",
              };
            if (action === "status")
              return {
                jobId: "d".repeat(48),
                status: "succeeded",
                expires: "2099-01-01T00:00:00Z",
              };
            if (action === "result")
              return {
                jobId: "d".repeat(48),
                status: "succeeded",
                expires: "2099-01-01T00:00:00Z",
                text: "Model says Enable service alpha, but this is only text.",
                finish: "unspecified",
                modelId: LOCAL_AI_MODEL.ID,
              };
            if (action === "cancel")
              return {
                jobId: "d".repeat(48),
                status: "cancelled",
                expires: "2099-01-01T00:00:00Z",
              };
            if (action === "review-cancel") return { ok: true };
            throw Error("unexpected local action");
          },
        },
      },
      expose: [
        "query",
        "ask",
        "assistantOpen",
        "prefs",
        "closePanel",
        "localAIReady",
        "state",
        "stateReadStatus",
      ],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return { h, v, calls, root: () => v.exposed.value.testState };
}
test("actual floating App sends unsupported user question to real local review and renders one result without executing model text", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  assert.equal(x.root().localAIReady.value, true);
  x.root().query.value = "Explain the server";
  await x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
  assert.equal(x.root().query.value, "Explain the server");
  const r = x.h.id("local-ai-review");
  await click(
    x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.props.class === "primary" && r.contains(n),
      )!,
  );
  await click(x.h.id("local-ai-check"));
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "result").length, 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes("Model says Enable")));
  assert.equal(x.root().state.value.services[0].enabled, false);
  x.root().closePanel();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.text?.includes("Model says Enable")),
    false,
  );
});
test("actual floating App keeps deterministic preference commands separate from inference", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Set assistant name to Lantern";
  await x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 0);
  assert.ok(x.h.id("assistant-preference-review"));
});
test("actual floating App projects only safe authorized event metadata and hides it when closed or stale", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().state.value.jobs = [
    {
      id: "e".repeat(48),
      planId: "c".repeat(48),
      service: "alpha",
      digest: "9".repeat(64),
      actor: "private-actor-must-not-display",
      version: 4,
      status: "unknown",
      at: "2026-11-18T08:01:02.000000001+08:00",
    },
  ];
  await flush();
  const texts = () =>
    x.h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.ok(texts().includes("alpha"));
  assert.equal(texts().includes("private-actor-must-not-display"), false);
  assert.equal(texts().includes("9".repeat(64)), false);
  x.root().stateReadStatus.value = "reading";
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.type === "time"),
    false,
  );
  x.root().closePanel();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-events-title"),
    false,
  );
});

for (const failure of ["invalid", "preview"] as const)
  test(`actual App preserves input after ${failure} failure for correction, but clears private input on close`, async (t) => {
    const x = setup(t, { failPreview: failure === "preview" });
    await flush();
    x.root().prefs.locale = "en";
    x.root().assistantOpen.value = true;
    await flush();
    const question =
      failure === "invalid" ? "<|reserved|>" : "Explain the selected state";
    x.root().query.value = question;
    await x.root().ask();
    await flush();
    assert.equal(
      x.root().query.value,
      question,
      "failed review must not swallow the user's question",
    );
    assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
    assert.equal(
      x.calls.filter((c) => c.action === "preview").length,
      failure === "preview" ? 1 : 0,
    );
    x.root().closePanel();
    await flush();
    assert.equal(x.root().query.value, "");
  });

test("editing preserved input invalidates the exact old review without execution", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Explain old state";
  await x.root().ask();
  await flush();
  assert.ok(x.h.id("local-ai-review"));
  x.root().query.value = "Explain new state";
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "local-ai-review"),
    false,
  );
  assert.equal(x.calls.filter((c) => c.action === "review-cancel").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
});
for (const change of ["identityVersion", "version"] as const)
  test(`preserved private input clears on ${change} change`, async (t) => {
    const x = setup(t);
    await flush();
    x.root().prefs.locale = "en";
    x.root().assistantOpen.value = true;
    await flush();
    x.root().query.value = "Private local question";
    x.root().state.value[change]++;
    await flush();
    assert.equal(x.root().query.value, "");
    assert.equal(
      x.calls.some((c) => c.action === "execute"),
      false,
    );
  });
