import test from "node:test";
import assert from "node:assert/strict";
import { setExpectedSession, APIError } from "../src/api.ts";
import { localAIRequest } from "../src/local-ai-api.ts";
import { LOCAL_AI_MODEL } from "../src/local-ai-model.ts";
const context = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: 2,
  configVersion: 3,
};
const status = {
  jobId: "c".repeat(48),
  status: "running",
  expires: "2026-11-18T18:01:00Z",
};
function response(value: unknown, code = 200) {
  return new Response(
    typeof value === "string" ? value : JSON.stringify(value),
    {
      status: code,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      },
    },
  );
}
function setup(t: test.TestContext) {
  setExpectedSession(context.session);
  t.after(() => setExpectedSession(""));
}
test("execute uses fixed same-origin route, tracked session, once-sealed body and exact202 status", async (t) => {
  setup(t);
  let dispatched = 0;
  const body = {
    planId: "d".repeat(48),
    key: "1234567890abcdef",
    confirm: true,
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/assistant/local/execute");
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.cache, "no-store");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      context.session,
    );
    assert.equal(JSON.parse(String(init?.body)).key, "1234567890abcdef");
    assert.equal(dispatched, 1);
    return response(status, 202);
  });
  assert.deepEqual(
    await localAIRequest("execute", body, context, undefined, () => {
      dispatched++;
      body.key = "changed-after-dispatch";
    }),
    status,
  );
});
test("execute cannot dispatch without uncertainty callback or with stale tracked session", async (t) => {
  setup(t);
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    return response(status, 202);
  });
  const body = {
    planId: "d".repeat(48),
    key: "1234567890abcdef",
    confirm: true,
  };
  await assert.rejects(localAIRequest("execute", body, context));
  setExpectedSession("f".repeat(64));
  await assert.rejects(
    localAIRequest("execute", body, context, undefined, () => {}),
  );
  assert.equal(calls, 0);
});
test("strict transport rejects duplicate keys, wrong202 and private raw error text without echo", async (t) => {
  setup(t);
  for (const value of [
    response(status, 200),
    response(
      '{"jobId":"' +
        status.jobId +
        '","jobId":"' +
        status.jobId +
        '","status":"running","expires":"' +
        status.expires +
        '"}',
      202,
    ),
    response({ code: "private question / stderr" }, 400),
  ]) {
    t.mock.method(globalThis, "fetch", async () => value);
    await assert.rejects(
      localAIRequest(
        "execute",
        { planId: "d".repeat(48), key: "1234567890abcdef", confirm: true },
        context,
        undefined,
        () => {},
      ),
      (e) =>
        e instanceof APIError &&
        e.code === "localai_invalid_response" &&
        !e.message.includes("private question"),
    );
  }
});
test("bounded result permits worst-case JSON escaping without exceeding actual UTF8 text budget", async (t) => {
  setup(t);
  const text = "\u0001".repeat(16384),
    value = {
      ...status,
      status: "succeeded",
      text,
      finish: "unspecified",
      modelId: LOCAL_AI_MODEL.ID,
    };
  t.mock.method(globalThis, "fetch", async () => response(value));
  assert.deepEqual(
    await localAIRequest("result", { jobId: status.jobId }, context),
    value,
  );
});
test("408 is preserved as a fixed ambiguous code, never a synthetic no-execution success", async (t) => {
  setup(t);
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "localai_request_expired" }, 408),
  );
  await assert.rejects(
    localAIRequest(
      "execute",
      { planId: "d".repeat(48), key: "1234567890abcdef", confirm: true },
      context,
      undefined,
      () => {},
    ),
    (e) => e instanceof APIError && e.code === "localai_request_expired",
  );
});

test("loopback provider review and result pass the transport envelope but unknown models fail", async (t) => {
  setup(t);
  const chosen = "local-loopback-inference";
  const question = "Review one local operation?";
  const model = {
    id: "e".repeat(48),
    modelId: chosen,
    version: 3,
    identityVersion: 2,
    question,
    inputText: question,
    evidence: [],
    budget: {
      maxConcurrent: 1,
      windowSeconds: 300,
      maxRequests: 6,
      remaining: 5,
      retryAt: "2026-11-18T18:01:00Z",
    },
    expires: "2026-11-18T18:01:00Z",
  };
  let advertised = chosen;
  t.mock.method(globalThis, "fetch", async (url) => {
    if (url === "/api/assistant/local/preview")
      return response({ ...model, modelId: advertised });
    return response({
      jobId: status.jobId,
      status: "succeeded",
      expires: status.expires,
      text: "owned answer",
      finish: "unspecified",
      modelId: advertised,
    });
  });
  assert.equal(
    (
      (await localAIRequest(
        "preview",
        { question, serviceNames: [] },
        context,
      )) as { modelId: string }
    ).modelId,
    chosen,
  );
  assert.equal(
    (
      (await localAIRequest("result", { jobId: status.jobId }, context)) as {
        modelId: string;
      }
    ).modelId,
    chosen,
  );
  advertised = "unconfigured-model";
  await assert.rejects(
    localAIRequest("preview", { question, serviceNames: [] }, context),
    /localai_invalid_response/,
  );
  await assert.rejects(
    localAIRequest("result", { jobId: status.jobId }, context),
    /localai_invalid_response/,
  );
});
