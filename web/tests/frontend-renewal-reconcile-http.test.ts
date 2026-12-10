import assert from "node:assert/strict";
import { createServer } from "node:http";
import { setTimeout as wait } from "node:timers/promises";
import test, { type TestContext } from "node:test";
import { APIError, api, setExpectedSession } from "../src/api.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";
import { messages } from "../src/locales.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

type ReceiptFault = "lost body" | "different leaf" | "different grant";
async function checkReceipt(t: TestContext, fault: ReceiptFault) {
  const session = "a".repeat(64);
  const binding = "b".repeat(64);
  const mappingDirectory = "/fixture/app-data/certificate-exports/consumer";
  let durable: FrontendPairRenewal = {
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    binding,
    revision: 2,
    enabled: true,
    grantExpires: "2099-01-01T00:00:00Z",
    phase: "scheduled",
    activeLeafSHA256: "c".repeat(64),
    mappingDirectory,
    mappingPhase: "current",
    handoff: {
      label: "Owned receiver",
      service: "receiver.test",
      phase: "live",
    },
  };
  const writes: Record<string, unknown>[] = [];
  let reads = 0;
  let fixtureError: unknown;
  let receiptInterrupted = false;
  const server = createServer(async (request, response) => {
    try {
      assert.equal(request.headers["x-happy-session"], session);
      const reply = (body: unknown) => {
        response.setHeader("Content-Type", "application/json");
        response.end(JSON.stringify(body));
      };
      if (request.method === "GET") {
        assert.equal(request.url, "/api/http/tls");
        reads++;
        reply({
          mode: "short-term-sealed-memory",
          // A read from the wrong configuration cannot reconcile the mutation.
          version: reads === 2 ? 8 : 9,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [],
          pairRenewal: durable,
        });
        return;
      }
      assert.equal(request.method, "POST");
      assert.equal(request.url, "/api/http/tls/pair-renewal");
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk);
      const mutation = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      writes.push(mutation);
      assert.equal(mutation.binding, binding);
      assert.equal(mutation.revision, durable.revision);
      assert.equal(mutation.confirm, true);
      if (mutation.action === "revoke-handoff") {
        durable = {
          ...durable,
          revision: 3,
          handoff: { ...durable.handoff!, phase: "revoked" },
        };
        if (fault === "different leaf") {
          reply({ ...durable, activeLeafSHA256: "d".repeat(64) });
          return;
        }
        if (fault === "different grant") {
          reply({ ...durable, grantExpires: "2099-01-02T00:00:00Z" });
          return;
        }
        // Respond with valid headers, then lose the receipt body after commit.
        // Do not model the before-headers retry behavior of HTTP clients here.
        response.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": 200,
        });
        response.write("{");
        await wait(20);
        receiptInterrupted = true;
        response.destroy();
        return;
      }
      assert.equal(mutation.action, "pause");
      durable = {
        ...durable,
        revision: 4,
        enabled: false,
        phase: "paused",
        mappingPhase: "paused",
      };
      reply(durable);
    } catch (err) {
      fixtureError = err;
      response.destroy();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const origin = "http://127.0.0.1:" + address.port;
  const originalFetch = globalThis.fetch;
  setExpectedSession(session);
  globalThis.fetch = (path, options) => {
    assert.equal(typeof path, "string");
    assert.match(String(path), /^\/api\/http\/tls(?:\/pair-renewal)?$/);
    return originalFetch(origin + String(path), options);
  };
  t.after(() => {
    globalThis.fetch = originalFetch;
    setExpectedSession("");
    server.closeAllConnections();
    return new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const h = harness(
    async () => {
      throw Error("mounted view must use the real HTTP API");
    },
    undefined,
    { api: { api, APIError } },
  );
  const v = h.mount("FrontendTLSView.vue", {
    state: {
      version: 9,
      identityVersion: 4,
      sessionStamp: session,
      ownerStamp: "fixture-owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
  });
  t.after(() => v.app.unmount());
  const status = () =>
    h.nodes().find((n) => n.props.id === "frontend-pair-renewal-status")?.text;
  for (let i = 0; i < 100 && !status(); i++) {
    await wait(10);
    await flush();
  }
  assert.equal(status(), messages.en.frontendRenewalScheduled);
  const confirm = () => click(h.id("frontend-pair-renewal-apply"));
  const refresh = () => click(h.id("frontend-tls-refresh"));
  await click(h.id("frontend-pair-handoff-revoke"));
  await confirm();
  assert.equal(receiptInterrupted, fault === "lost body");
  assert.equal(status(), messages.en.frontendRenewalUnknown);
  assert.equal(h.id("frontend-pair-renewal-action").props.disabled, true);
  assert.deepEqual(writes, [
    { action: "revoke-handoff", binding, revision: 2, confirm: true },
  ]);

  await refresh();
  assert.equal(status(), messages.en.frontendRenewalUnknown);
  assert.equal(writes.length, 1);
  await refresh();
  assert.equal(status(), messages.en.frontendRenewalScheduled);
  assert.equal(
    h.nodes().some((n) => n.props.id === "frontend-pair-handoff-revoke"),
    false,
  );
  assert.equal(writes.length, 1);
  assert.equal(durable.enabled, true);
  assert.equal(durable.mappingDirectory, mappingDirectory);

  await click(h.id("frontend-pair-renewal-action"));
  assert.equal(writes.length, 1);
  await confirm();
  assert.equal(status(), messages.en.frontendRenewalPaused);
  assert.deepEqual(writes[1], {
    action: "pause",
    binding,
    revision: 3,
    confirm: true,
  });
  assert.equal(durable.handoff?.phase, "revoked");
  assert.equal(durable.mappingDirectory, mappingDirectory);
  assert.equal(fixtureError, undefined);
  assert.equal(reads, 3);
}

for (const fault of [
  "lost body",
  "different leaf",
  "different grant",
] as const) {
  test(`HTTP ${fault} reconciles remote revocation without repeating it or pausing local renewal`, (t) =>
    checkReceipt(t, fault));
}
