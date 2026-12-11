import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import {
  cloudConsent,
  cloudModel,
  type CloudRequest,
} from "../src/cloud-ai-model.ts";

test("distinct cloud view displays exact outbound text and disclosure before its one mounted send", async (t) => {
  const is = harness(async () => {
    throw Error("unexpected generic request");
  });
  const calls: string[] = [];
  const prompt = " Exact 原文 ";
  const id = "a".repeat(48);
  const request: CloudRequest = async (action, body) => {
    calls.push(action);
    if (action === "descriptor")
      return {
        available: true,
        provider: "openai",
        model: cloudModel,
        maxInputBytes: 4000,
      };
    if (action === "preview")
      return {
        id,
        provider: "openai",
        consent: cloudConsent,
        model: cloudModel,
        prompt: String(body?.prompt),
        expires: "2099-01-01T00:00:00Z",
      };
    if (action === "execute") {
      assert.deepEqual(body, {
        reviewId: id,
        provider: "openai",
        consent: cloudConsent,
        confirm: true,
      });
      return { status: "running" };
    }
    if (action === "result")
      return { status: "succeeded", text: "<b>plain result</b>" };
    return { status: "cancelled_locally" };
  };
  const mounted = is.mount("CloudAIConsent.vue", {
    active: true,
    scope: "current",
    locale: "en",
    request,
  });
  t.after(() => mounted.app.unmount());
  await flush();
  await click(is.id("cloud-ai-toggle"));
  is.id("cloud-ai-prompt").props.onInput({ target: { value: prompt } });
  await flush();
  await click(is.id("cloud-ai-preview"));
  await flush();
  assert.ok(
    is.nodes().some((v) => v.text?.includes("OpenAI may retain the prompt")),
  );
  assert.ok(is.nodes().some((v) => v.text === prompt));
  assert.deepEqual(calls, ["descriptor", "preview"]);
  await click(is.id("cloud-ai-execute"));
  assert.deepEqual(calls, ["descriptor", "preview"]);
  is.id("cloud-ai-acknowledge").props.onChange({ target: { checked: true } });
  await flush();
  await click(is.id("cloud-ai-execute"));
  await flush();
  await click(is.id("cloud-ai-result"));
  await flush();
  assert.deepEqual(calls, ["descriptor", "preview", "execute", "result"]);
  assert.ok(is.nodes().some((v) => v.text === "<b>plain result</b>"));
  assert.equal(
    is.nodes().some((v) => v.type === "b"),
    false,
  );
});

test("lost execute is not retried and a new scope erases prior plain text", async (t) => {
  const ui = harness(async () => {
    throw Error("unexpected generic request");
  });
  const calls: string[] = [];
  const request: CloudRequest = async (action, body) => {
    calls.push(action);
    if (action === "descriptor")
      return {
        available: true,
        provider: "openai",
        model: cloudModel,
        maxInputBytes: 4000,
      };
    if (action === "preview")
      return {
        id: "c".repeat(48),
        provider: "openai",
        model: cloudModel,
        consent: cloudConsent,
        prompt: String(body?.prompt),
        expires: "2099-01-01T00:00:00Z",
      };
    if (action === "execute") throw Error("admission response lost");
    return { status: "no_result" };
  };
  const mounted = ui.mount("CloudAIConsent.vue", {
    active: true,
    scope: "original",
    locale: "en",
    request,
  });
  t.after(() => mounted.app.unmount());
  await flush();
  await click(ui.id("cloud-ai-toggle"));
  ui.id("cloud-ai-prompt").props.onInput({
    target: { value: "private exact old prompt" },
  });
  await click(ui.id("cloud-ai-preview"));
  ui.id("cloud-ai-acknowledge").props.onChange({ target: { checked: true } });
  await click(ui.id("cloud-ai-execute"));
  assert.deepEqual(calls, ["descriptor", "preview", "execute"]);
  assert.ok(
    ui
      .nodes()
      .some((n) => n.text?.includes("OpenAI may already have processed it")),
  );
  await click(ui.id("cloud-ai-result"));
  assert.deepEqual(calls, ["descriptor", "preview", "execute", "result"]);
  mounted.props.scope = "newer";
  await flush();
  assert.equal(
    ui.nodes().some((n) => n.text?.includes("private exact old prompt")),
    false,
  );
  assert.deepEqual(calls, [
    "descriptor",
    "preview",
    "execute",
    "result",
    "descriptor",
  ]);
});

test("a queued confirmation from the old owner scope cannot be readmitted during a view update", async (t) => {
  const calls: string[] = [];
  const state = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 2,
    version: 3,
    appliedVersion: 3,
    canWrite: true,
    writeBlocked: false,
    services: [],
    runtime: {},
    snapshots: [],
    jobs: [],
    audit: [],
  };
  const ui = harness(
    async (p) => {
      if (p === "auth/mode") return { kind: "local-account" };
      if (p === "state") return structuredClone(state);
      throw Error("unexpected request " + p);
    },
    undefined,
    {
      components: ["./CloudAIConsent.vue"],
      expose: ["assistantOpen", "state", "cloudAIScope"],
      imports: {
        "./cloud-ai-api": {
          cloudAIRequest: async (
            action: string,
            body: Record<string, unknown> | undefined,
          ) => {
            calls.push(action);
            if (action === "descriptor")
              return {
                available: true,
                provider: "openai",
                model: cloudModel,
                maxInputBytes: 4000,
              };
            if (action === "preview")
              return {
                id: "d".repeat(48),
                provider: "openai",
                model: cloudModel,
                consent: cloudConsent,
                prompt: body?.prompt,
                expires: "2099-01-01T00:00:00Z",
              };
            return { status: "no_result" };
          },
        },
      },
    },
  );
  const mounted = ui.mount("App.vue");
  t.after(() => mounted.app.unmount());
  await flush();
  const root = mounted.exposed.value.testState;
  root.assistantOpen.value = true;
  await flush();
  await click(ui.id("cloud-ai-toggle"));
  ui.id("cloud-ai-prompt").props.onInput({
    target: { value: "old owner synthetic review" },
  });
  await click(ui.id("cloud-ai-preview"));
  ui.id("cloud-ai-acknowledge").props.onChange({ target: { checked: true } });
  await flush();
  assert.deepEqual(calls, ["descriptor", "preview"]);
  const approveFromOldRender = ui.id("cloud-ai-execute").props.onClick;
  const oldScope = root.cloudAIScope.value;
  // Parent authority changes synchronously; the queued child render has not
  // yet removed the old button/props.
  root.state.value.identityVersion++;
  assert.notEqual(root.cloudAIScope.value, oldScope);
  await approveFromOldRender();
  await flush();
  assert.equal(calls.includes("execute"), false);
  assert.equal(
    ui.nodes().some((node) => node.text === "old owner synthetic review"),
    false,
  );
  await click(ui.id("cloud-ai-toggle"));
  ui.id("cloud-ai-prompt").props.onInput({
    target: { value: "new owner synthetic review" },
  });
  await click(ui.id("cloud-ai-preview"));
  assert.equal(calls.includes("execute"), false);
  ui.id("cloud-ai-acknowledge").props.onChange({ target: { checked: true } });
  await click(ui.id("cloud-ai-execute"));
  assert.equal(calls.filter((action) => action === "execute").length, 1);
});
