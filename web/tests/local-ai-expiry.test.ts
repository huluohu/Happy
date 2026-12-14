import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";
import { authenticationRequest } from "../src/auth-transport.ts";
import { localAIRequest } from "../src/local-ai-api.ts";
import { LOCAL_AI_MODEL } from "../src/local-ai-model.ts";

async function mount(t: TestContext) {
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: 5,
    configVersion: 2,
  };
  const budget = {
    maxConcurrent: 1,
    windowSeconds: 300,
    maxRequests: 6,
    remaining: 6,
    retryAt: "2030-01-01T00:00:00Z",
  };
  const deadline = Date.parse("2030-01-01T00:01:00Z");
  let now = deadline - 1000;
  const clock = new Map<number, () => void>();
  let serial = 0;
  const original = globalThis.fetch;
  const calls: string[] = [];
  const sent: string[] = [];
  let previews = 0;
  setExpectedSession(context.session);
  t.after(() => {
    globalThis.fetch = original;
    setExpectedSession("");
  });
  globalThis.fetch = async (url, init) => {
    const action = String(url).replace(/^\/api\/assistant\/local\//, "");
    calls.push(action);
    const json = (value: unknown) =>
      Response.json(value, { headers: { "Cache-Control": "no-store" } });
    if (action === "descriptor")
      return json({
        available: true,
        model: LOCAL_AI_MODEL,
        budget,
        writesAvailable: false,
        cloudSending: false,
      });
    if (action === "preview") {
      const { question } = JSON.parse(String(init?.body));
      return json({
        id: (++previews === 1 ? "c" : "d").repeat(48),
        modelId: LOCAL_AI_MODEL.ID,
        version: context.configVersion,
        identityVersion: context.identityVersion,
        question,
        inputText: question,
        evidence: [],
        budget,
        expires: new Date(deadline + (previews - 1) * 10000).toISOString(),
      });
    }
    if (action === "execute") sent.push(String(init?.body));
    throw Error("offline");
  };
  let blocked: Promise<void> | undefined;
  let release!: () => void;
  let queued = 0;
  const request: typeof localAIRequest = (...args) =>
    authenticationRequest(
      {
        async request(name, action) {
          assert.equal(name, "happy-auth-transition-v1");
          if (blocked) {
            queued++;
            await blocked;
          }
          return action();
        },
      },
      () => localAIRequest(...args),
    );
  const host = harness(async () => assert.fail(), undefined, {
    randomUUID: () => "11111111-2222-3333-4444-555555555555",
    globals: {
      Date: class extends Date {
        static now() {
          return now;
        }
      },
      setTimeout(fn: () => void) {
        clock.set(++serial, fn);
        return serial;
      },
      clearTimeout(id: number) {
        clock.delete(id);
      },
    },
  });
  const view = host.mount("LocalAIConversation.vue", {
    active: true,
    context,
    navigationKey: "overview",
    locale: "en",
    services: [],
    request,
    current: () => context,
    liveActive: () => true,
  });
  t.after(() => view.app.unmount());
  await flush();
  const preview = async () => {
    await view.exposed.value.prepare("Explain this setting.");
    await flush();
  };
  return {
    host,
    view,
    calls,
    sent,
    preview,
    has: (id: string) => host.nodes().some((n) => n.props.id === id),
    confirm() {
      const review = host.id("local-ai-review");
      const node = host
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            n.props.class === "primary" &&
            review.contains(n),
        );
      assert.ok(node);
      return node;
    },
    expire(tick = false) {
      now = deadline;
      if (tick) for (const fn of [...clock.values()]) fn();
    },
    hold() {
      blocked = new Promise<void>((resolve) => {
        release = resolve;
      });
    },
    resume() {
      assert.equal(queued, 1);
      blocked = undefined;
      release();
    },
  };
}

for (const stage of ["response", "timer", "click", "queue"]) {
  test("local AI withdraws an unsent expired review at " + stage, async (t) => {
    const x = await mount(t);
    if (stage === "response") x.expire();
    await x.preview();
    if (stage === "timer") {
      x.confirm();
      x.expire(true);
    } else if (stage === "click") {
      x.expire();
      await click(x.confirm());
    } else if (stage === "queue") {
      x.hold();
      const pending = click(x.confirm());
      await flush();
      x.expire();
      x.resume();
      await pending;
    }
    await flush();
    assert.deepEqual(x.calls, ["descriptor", "preview"]);
    assert.equal(x.has("local-ai-review"), false);
    assert.equal(x.has("local-ai-recover"), false);
    assert.equal(x.has("local-ai-original-input"), false);
    await x.preview();
    await click(x.confirm());
    assert.equal(x.sent.length, 1);
    assert.equal(JSON.parse(x.sent[0]!).planId, "d".repeat(48));
  });
}

test("local AI retains a dispatched unknown across expiry for manual recovery", async (t) => {
  const x = await mount(t);
  await x.preview();
  await click(x.confirm());
  x.expire(true);
  await flush();
  assert.deepEqual(x.calls, ["descriptor", "preview", "execute"]);
  assert.ok(x.has("local-ai-original-input"));
  await click(x.host.id("local-ai-recover"));
  assert.equal(x.sent.length, 2);
  assert.equal(x.sent[0], x.sent[1]);
});

test("a queued first send still works before its original deadline", async (t) => {
  const x = await mount(t);
  await x.preview();
  x.hold();
  const pending = click(x.confirm());
  await flush();
  assert.deepEqual(x.calls, ["descriptor", "preview"]);
  x.resume();
  await pending;
  assert.deepEqual(x.calls, ["descriptor", "preview", "execute"]);
  assert.equal(JSON.parse(x.sent[0]!).planId, "c".repeat(48));
});

test("a later identity cannot inherit the old review or expiry alarm", async (t) => {
  const x = await mount(t);
  await x.preview();
  const stale = x.confirm();
  x.view.props.context.identityVersion++;
  await flush();
  assert.equal(x.has("local-ai-review"), false);
  await x.preview();
  x.expire(true);
  await flush();
  await click(stale);
  assert.equal(x.sent.length, 0);
  await click(x.confirm());
  assert.equal(JSON.parse(x.sent[0]!).planId, "d".repeat(48));
});
