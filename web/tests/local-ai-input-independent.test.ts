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
function setup(
  t: test.TestContext,
  options: {
    failPreview?: boolean;
    waitPreview?: Promise<void>;
    loseExecute?: boolean;
  } = {},
) {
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
            if (action === "preview" && options.waitPreview)
              await options.waitPreview;
            if (action === "execute" && options.loseExecute)
              throw Error("lost accepted response");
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

async function open(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
}
test("independent preserved edited input never starts a second inference while original tuple is unknown", async (t) => {
  const x = setup(t, { loseExecute: true });
  await open(x);
  x.root().query.value = "Original private question";
  await x.root().ask();
  await flush();
  const r = x.h.id("local-ai-review");
  await click(
    x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.props.class === "primary" && r.contains(n),
      )!,
  );
  await flush();
  const first = x.calls.find((c) => c.action === "execute").body;
  x.root().query.value = "Edited replacement question";
  await x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  await click(x.h.id("local-ai-recover"));
  await flush();
  assert.deepEqual(
    x.calls.filter((c) => c.action === "execute").map((c) => c.body),
    [first, first],
  );
  x.root().closePanel();
  await flush();
  assert.equal(x.root().query.value, "");
  x.root().assistantOpen.value = true;
  await flush();
  assert.equal(x.root().query.value, "");
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 2);
});
test("independent late preview after close never refills preserved private question or review", async (t) => {
  let release!: () => void;
  const waitPreview = new Promise<void>((r) => (release = r));
  const x = setup(t, { waitPreview });
  await open(x);
  x.root().query.value = "Private waiting question";
  const pending = x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 1);
  x.root().closePanel();
  await flush();
  assert.equal(x.root().query.value, "");
  release();
  await pending;
  await flush();
  x.root().assistantOpen.value = true;
  await flush();
  assert.equal(x.root().query.value, "");
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "local-ai-review"),
    false,
  );
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});
test("independent original answer remains visibly bound after editable query changes during its running job", async (t) => {
  const x = setup(t);
  await open(x);
  const original = "Original private question about alpha";
  x.root().query.value = original;
  await x.root().ask();
  await flush();
  const r = x.h.id("local-ai-review");
  await click(
    x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.props.class === "primary" && r.contains(n),
      )!,
  );
  await flush();
  x.root().query.value = "Different question about beta";
  await flush();
  await click(x.h.id("local-ai-check"));
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes("Model says Enable")));
  assert.ok(
    x.h.nodes().some((n) => n.text?.includes(original)),
    "answer must visibly identify original question rather than pair with edited draft",
  );
});
