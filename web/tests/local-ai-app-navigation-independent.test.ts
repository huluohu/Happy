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
function setup(t: test.TestContext, transaction?: any) {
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
    transaction,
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
        "jobHistoryCriteria",
        "historyView",
        "tab",
        "refresh",
        "fileView",
        "fileDiscardResult",
        "jobHistoryPage",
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
  return { h, v, calls, state, root: () => v.exposed.value.testState };
}

test("independent event inspect respects existing child discard veto without changing history filters or replaying selection", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  const job = {
    id: "e".repeat(48),
    planId: "c".repeat(48),
    service: "alpha",
    digest: "9".repeat(64),
    actor: "masked",
    version: 4,
    status: "unknown",
    at: "2026-11-18T08:00:00Z",
  };
  x.root().state.value.jobs = [job];
  await flush();
  x.root().jobHistoryCriteria.idPrefix = "1234";
  x.root().historyView.value = "audit";
  x.root().jobHistoryPage.value = 2;
  let discardID = 0;
  x.root().fileView.value = {
    requestDiscard: (id: number) => {
      discardID = id;
      return true;
    },
  };
  const beforeTab = x.root().tab.value;
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        typeof n.props["aria-label"] === "string" &&
        n.props["aria-label"].endsWith(job.id.slice(0, 12)),
    )!;
  await click(button);
  await flush();
  assert.ok(discardID > 0);
  assert.equal(x.root().tab.value, beforeTab);
  assert.equal(x.root().jobHistoryCriteria.idPrefix, "1234");
  assert.equal(x.root().jobHistoryPage.value, 2);
  x.root().fileView.value = { requestDiscard: () => false };
  x.root().fileDiscardResult("discard", discardID);
  await flush();
  assert.equal(x.root().tab.value, "history");
  assert.equal(x.root().jobHistoryCriteria.idPrefix, "1234");
});

test("explicit event audit only focuses one exact current row and respects newer focus", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  const job = {
    id: "e".repeat(48),
    planId: "c".repeat(48),
    service: "alpha",
    digest: "9".repeat(64),
    actor: "masked",
    version: 4,
    status: "unknown",
    at: "2026-11-18T08:00:00Z",
  };
  const button = () =>
    x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          typeof n.props["aria-label"] === "string" &&
          n.props["aria-label"].endsWith(job.id.slice(0, 12)),
      )!;
  x.root().state.value.jobs = [job, { ...job, id: job.id + "0" }];
  await flush();
  const originalTab = x.root().tab.value;
  await click(button());
  assert.equal(
    x.root().tab.value,
    originalTab,
    "an ambiguous history prefix is not an exact audit handoff",
  );

  x.root().state.value.jobs = [job];
  await flush();
  const launch = button();
  launch.focus();
  launch.props.onClick({ target: launch, preventDefault() {} });
  x.h.id("assistant-panel").focus();
  await flush();
  assert.equal(x.root().tab.value, "history");
  assert.equal(x.root().jobHistoryCriteria.idPrefix, job.id);
  assert.equal(x.h.focused, "assistant-panel", "a newer focus must win");
  await click(button());
  assert.equal(x.h.focused, "job-history-row-" + job.id);
  assert.equal(
    x.calls.some(({ action }) =>
      ["preview", "execute", "cancel"].includes(action),
    ),
    false,
  );
});
