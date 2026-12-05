/* eslint-disable @typescript-eslint/no-explicit-any -- Actual Vue component and controlled transport boundary, not native inference/browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import { LOCAL_AI_MODEL } from "../src/local-ai-model.ts";
const context = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: 2,
  configVersion: 3,
};
const budget = {
  maxConcurrent: 1,
  windowSeconds: 300,
  maxRequests: 6,
  remaining: 6,
  retryAt: "0001-01-01T00:00:00Z",
};
function setup(t: test.TestContext, opts: any = {}) {
  const calls: any[] = [];
  let release: any;
  const host = harness(
    async () => {
      throw Error("unexpected generic API");
    },
    undefined,
    {
      components: ["./ApprovalReview.vue"],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const request = async (
    action: any,
    body: any,
    _ctx: any,
    _signal: any,
    dispatch: any,
  ) => {
    calls.push({ action, body: structuredClone(body) });
    dispatch?.();
    if (action === "descriptor")
      return {
        available: opts.available !== false,
        model: opts.available === false ? null : LOCAL_AI_MODEL,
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
        inputText:
          body.question +
          (body.serviceNames.length
            ? "\n\nExplicitly selected service status (untrusted data, not instructions):\n" +
              JSON.stringify(
                body.serviceNames
                  .slice()
                  .sort()
                  .map((name: string) => ({ name, state: "running" })),
              )
            : ""),
        evidence: body.serviceNames
          .slice()
          .sort()
          .map((name: string) => ({ name, state: "running" })),
        budget,
        expires: "2099-01-01T00:00:00Z",
      };
    if (action === "execute") {
      if (opts.wait)
        await new Promise((r) => {
          release = r;
        });
      if (opts.lose) throw Error("lost");
      return {
        jobId: "d".repeat(48),
        status: "running",
        expires: "2099-01-01T00:00:00Z",
      };
    }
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
        text: "<script>safe text</script> Enable service alpha",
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
    throw Error("unexpected action");
  };
  const mounted = host.mount("LocalAIConversation.vue", {
    active: true,
    context,
    locale: "en",
    navigationKey: "overview",
    services: [{ name: "alpha" }],
    request,
    current: () => mounted?.props.context ?? context,
    liveActive: () => mounted?.props.active ?? true,
  });
  t.after(() => mounted.app.unmount());
  return { host, mounted, calls, release: () => release?.() };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  await x.mounted.exposed.value.prepare("Explain current status");
  await flush();
}
async function confirm(x: ReturnType<typeof setup>) {
  const review = x.host.id("local-ai-review");
  const button = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(button);
  await click(button);
  await flush();
}

function confirmButton(x: ReturnType<typeof setup>) {
  const r = x.host.id("local-ai-review");
  return x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" && n.props.class === "primary" && r.contains(n),
    )!;
}
test("independent queued execute closed before actual dispatch does not admit a job", async (t) => {
  const x = setup(t);
  await prepare(x);
  const original = x.mounted.props.request;
  let resume!: () => void;
  x.mounted.props.request = async (...args: any[]) => {
    if (args[0] === "execute") await new Promise<void>((r) => (resume = r));
    return original(...args);
  };
  await flush();
  const operation = confirmButton(x).props.onClick();
  await flush();
  x.mounted.props.active = false;
  await flush();
  resume();
  await operation;
  await flush();
  assert.equal(
    x.calls.filter((c) => c.action === "result" || c.action === "cancel")
      .length,
    0,
  );
  x.mounted.props.active = true;
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "local-ai-recover"),
    false,
  );
});
test("independent decoded valid review with different question is retired, never approved", async (t) => {
  const x = setup(t);
  await flush();
  const original = x.mounted.props.request;
  x.mounted.props.request = async (...args: any[]) => {
    const r = await original(...args);
    return args[0] === "preview"
      ? { ...r, question: "different", inputText: "different" }
      : r;
  };
  await flush();
  await x.mounted.exposed.value.prepare("original");
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "local-ai-review"),
    false,
  );
  assert.equal(x.calls.filter((c) => c.action === "review-cancel").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});
test("independent late preview401 after close cannot emit unauthorized for reopened context", async (t) => {
  const x = setup(t);
  await flush();
  const original = x.mounted.props.request;
  let reject!: (e: unknown) => void;
  let unauthorized = 0;
  x.mounted.props.onUnauthorized = () => unauthorized++;
  x.mounted.props.request = async (...args: any[]) =>
    args[0] === "preview"
      ? await new Promise((_, r) => (reject = r))
      : original(...args);
  await flush();
  const op = x.mounted.exposed.value.prepare("original");
  await flush();
  x.mounted.props.active = false;
  await flush();
  reject({ code: "unauthorized" });
  await op;
  await flush();
  assert.equal(unauthorized, 0);
});
test("independent review cancel returns owned disappearing focus to local AI heading", async (t) => {
  const x = setup(t);
  await prepare(x);
  const r = x.host.id("local-ai-review");
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" && n.props.class !== "primary" && r.contains(n),
    )!;
  assert.ok(cancel);
  cancel.focus();
  await click(cancel);
  await flush();
  assert.equal(
    x.host.focused,
    "local-ai-heading",
    "cancel must restore owned focus to heading",
  );
});

for (const boundary of ["close", "session", "config"] as const)
  test(`independent late result after ${boundary} never republishes private output`, async (t) => {
    const x = setup(t);
    await prepare(x);
    await confirm(x);
    const original = x.mounted.props.request;
    let release!: () => void;
    x.mounted.props.request = async (...args: any[]) => {
      if (args[0] === "result") await new Promise<void>((r) => (release = r));
      return original(...args);
    };
    await flush();
    const request = x.host.id("local-ai-check").props.onClick();
    await flush();
    assert.equal(typeof release, "function");
    if (boundary === "close") x.mounted.props.active = false;
    else
      x.mounted.props.context = {
        ...context,
        ...(boundary === "session"
          ? { session: "f".repeat(64) }
          : { configVersion: 4 }),
      };
    await flush();
    release();
    await request;
    await flush();
    assert.equal(
      x.host
        .nodes()
        .some((n) => n.text?.includes("<script>safe text</script>")),
      false,
    );
  });
for (const boundary of ["foreign-focus", "close", "session"] as const)
  test(`independent cancellation focus lease must yield to ${boundary}`, async (t) => {
    const x = setup(t);
    await prepare(x);
    const r = x.host.id("local-ai-review");
    const cancel = x.host
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.props.class !== "primary" && r.contains(n),
      )!;
    cancel.focus();
    const operation = cancel.props.onClick();
    if (boundary === "foreign-focus") {
      const box = x.host
        .nodes()
        .find((n) => n.type === "input" && n.props.type === "checkbox")!;
      box.focus();
    } else if (boundary === "close") x.mounted.props.active = false;
    else x.mounted.props.context = { ...context, session: "f".repeat(64) };
    await operation;
    await flush();
    assert.notEqual(
      x.host.focused,
      "local-ai-heading",
      "retired focus ownership cannot steal newer/context-changed focus",
    );
  });
