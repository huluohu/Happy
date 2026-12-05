import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../src/api.ts";
import {
  decodeDockerStatus,
  decodeDockerSnapshot,
  decodeDockerReview,
  decodeDockerJob,
  decodeDockerReceipt,
} from "../src/docker-model.ts";
const wire = JSON.parse(
  readFileSync(new URL("./docker-go-golden.json", import.meta.url), "utf8"),
);
const context = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: wire.startReview.identityVersion,
  configVersion: wire.startReview.configVersion,
};
const request = (...args: unknown[]) =>
  (
    api as unknown as {
      dockerManagementRequest: (...args: unknown[]) => Promise<unknown>;
    }
  ).dockerManagementRequest(...args);
const response = (v: unknown, status = 200) =>
  new Response(JSON.stringify(v), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const body: Record<string, unknown> = {
  status: {},
  inspect: { target: wire.snapshot.target },
  preview: {
    target: wire.startReview.target,
    operation: wire.startReview.operation,
    version: wire.startReview.version,
  },
  execute: {
    planId: wire.startReview.id,
    digest: wire.startReview.digest,
    key: "12345678-1234-4234-8234-123456789abc",
    confirm: true,
  },
  cancel: { planId: wire.startReview.id },
  receipt: { planId: wire.startReview.id, digest: wire.startReview.digest },
};
const replies: Record<string, unknown> = {
  status: wire.configured,
  inspect: wire.snapshot,
  preview: wire.startReview,
  execute: wire.startExecute,
  cancel: { cancelled: true },
  receipt: wire.startReceipt,
};
test("Docker exact six-POST transport consumes genuine Engine public DTOs with original owner stamps", async (t) => {
  api.setExpectedSession(context.sessionStamp);
  t.after(() => api.setExpectedSession(""));
  for (const action of Object.keys(body)) {
    t.mock.method(globalThis, "fetch", async (url, init) => {
      assert.equal(url, "/api/docker/" + action);
      assert.equal(init?.method, "POST");
      assert.equal(init?.credentials, "same-origin");
      assert.equal(init?.mode, "same-origin");
      assert.equal(init?.redirect, "error");
      assert.equal(
        (init?.headers as Record<string, string>)["X-Happy-Session"],
        context.sessionStamp,
      );
      assert.equal(
        (init?.headers as Record<string, string>)["X-Happy-Owner"],
        context.ownerStamp,
      );
      assert.deepEqual(JSON.parse(String(init?.body)), body[action]);
      return response(replies[action]);
    });
    const value = await request("docker/" + action, body[action], context);
    assert.deepEqual(value, replies[action]);
    if (action === "status") decodeDockerStatus(value);
    if (action === "inspect") decodeDockerSnapshot(value);
    if (action === "preview") decodeDockerReview(value);
    if (action === "execute") decodeDockerJob(value);
    if (action === "receipt") decodeDockerReceipt(value);
  }
});
test("Docker snapshots wire payload before hook and rejects aliases/native inputs without dispatch", async (t) => {
  api.setExpectedSession(context.sessionStamp);
  t.after(() => api.setExpectedSession(""));
  let calls = 0,
    hooks = 0;
  const original = { ...(body.execute as object) } as Record<string, unknown>;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    calls++;
    assert.equal(JSON.parse(String(init?.body)).planId, wire.startReview.id);
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      context.ownerStamp,
    );
    return response(wire.startExecute);
  });
  await request("docker/execute", original, context, undefined, () => {
    hooks++;
    original.planId = "c".repeat(48);
  });
  for (const path of [
    "docker/status?x",
    "docker/STATUS",
    "docker/%73tatus",
    "docker/status/",
    "docker/create",
    "https://elsewhere",
  ])
    await assert.rejects(request(path, {}, context));
  for (const bad of [
    undefined,
    null,
    false,
    0,
    "",
    { toJSON: () => null },
    { target: wire.snapshot.target, endpoint: "unix:///var/run/docker.sock" },
    { target: wire.snapshot.target, containerId: "a".repeat(64) },
  ])
    await assert.rejects(
      request("docker/inspect", bad, context, undefined, () => {
        hooks++;
      }),
    );
  assert.equal(calls, 1);
  assert.equal(hooks, 1);
  await request("docker/status", {}, context, undefined, () => false);
  assert.equal(calls, 1);
});
test("Docker bounded strict JSON/UTF8 and endpoint caps cannot turn arbitrary error status into authority", async (t) => {
  api.setExpectedSession(context.sessionStamp);
  t.after(() => api.setExpectedSession(""));
  for (const raw of [
    '{"available":true,"\\u0061vailable":false}',
    '{"n":-1}',
    '{"n":1e2}',
    '{"n":9007199254740992}',
    '{"s":"\\ud800"}',
    "{} true",
    " ".repeat(262145),
  ]) {
    t.mock.method(
      globalThis,
      "fetch",
      async () =>
        new Response(raw, { headers: { "Content-Type": "application/json" } }),
    );
    await assert.rejects(request("docker/status", {}, context));
  }
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(" ".repeat(131072) + "{}", {
        headers: { "Content-Type": "application/json" },
      }),
  );
  assert.deepEqual(await request("docker/status", {}, context), {});
  await assert.rejects(request("docker/inspect", body.inspect, context));
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(new Uint8Array([0xc3, 0x28]), {
        headers: { "Content-Type": "application/json" },
      }),
  );
  await assert.rejects(request("docker/status", {}, context));
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "approval_binding" }, 500),
  );
  await assert.rejects(
    request("docker/status", {}, context),
    (e: unknown) =>
      e instanceof api.APIError && e.code === "connection_unknown",
  );
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "docker_recovery_required" }, 503),
  );
  await assert.rejects(
    request("docker/status", {}, context),
    (e: unknown) =>
      e instanceof api.APIError && e.code === "docker_recovery_required",
  );
});
