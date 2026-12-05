import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../src/api.ts";
import {
  decodeDeviceRegistration,
  decodeDeviceProofChallenge,
  decodeDeviceRequestStatus,
  decodeDeviceReview,
  deviceEvidence,
  deviceReceiptJob,
  decodeDevicePage,
} from "../src/device-identity-model.ts";
const { wire, origin } = JSON.parse(
  readFileSync(
    new URL("./fixtures/device-identity-http-wire.json", import.meta.url),
    "utf8",
  ),
);
const request = (...args: unknown[]) =>
  (
    api as unknown as {
      deviceIdentityRequest: (...args: unknown[]) => Promise<unknown>;
    }
  ).deviceIdentityRequest(...args);
const context = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: wire.approveReview.identityVersion,
  configVersion: wire.approveReview.version,
};
const response = (v: unknown, status = 200) =>
  new Response(JSON.stringify(v), {
    status,
    headers: { "Content-Type": "application/json" },
  });
test("device canonical transport consumes genuine dual-jar ES256 HTTP public options without issuing login authority", async (t) => {
  api.setExpectedSession("");
  t.after(() => api.setExpectedSession(""));
  const controls: [
    [string, unknown, unknown],
    ...Array<[string, unknown, unknown]>,
  ] = [
    ["mode", undefined, wire.mode],
    [
      "request/begin",
      { username: "owner", label: "new browser" },
      wire.registration,
    ],
    ["request/status", { requestId: wire.ready.requestId }, wire.ready],
    ["request/cancel", { requestId: wire.ready.requestId }, wire.approved],
  ];
  for (const [action, body, value] of controls) {
    t.mock.method(globalThis, "fetch", async (url, init) => {
      assert.equal(url, "/api/device-identity/" + action);
      assert.equal(init?.credentials, "same-origin");
      assert.equal(init?.mode, "same-origin");
      assert.equal(init?.redirect, "error");
      assert.equal(
        Object.hasOwn(init?.headers ?? {}, "X-Happy-Session"),
        false,
      );
      assert.equal(Object.hasOwn(init?.headers ?? {}, "X-Happy-Owner"), false);
      return response(value);
    });
    assert.deepEqual(await request(action, body, null), value);
  }
  const reg = decodeDeviceRegistration(wire.registration, origin);
  assert.ok(
    reg.registration.options.publicKey.pubKeyCredParams.some(
      (p) => p.alg === -7,
    ),
  );
  decodeDeviceProofChallenge(wire.proofChallenge, reg.requestId, origin);
  assert.equal(
    decodeDeviceRequestStatus(wire.approved, reg.requestId).state,
    "approved",
  );
});
test("device owner controls carry immutable original session/owner and only dedicated receipt binds the real review", async (t) => {
  api.setExpectedSession(context.sessionStamp);
  t.after(() => api.setExpectedSession(""));
  const body = {
    planId: wire.approveReview.id,
    key: "k-" + "c".repeat(32),
    confirm: true,
  };
  let sent = "";
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/device-identity/execute");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      context.sessionStamp,
    );
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Owner"],
      context.ownerStamp,
    );
    sent = String(init?.body);
    return response(wire.execute);
  });
  await request("execute", body, context, undefined, () => {
    body.planId = "d".repeat(48);
  });
  assert.equal(JSON.parse(sent).planId, wire.approveReview.id);
  const r = decodeDeviceReview(wire.approveReview, context),
    e = deviceEvidence(r, context);
  assert.equal(deviceReceiptJob(wire.receipt, e).status, "succeeded");
  decodeDevicePage(wire.page, 0, 0);
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    return response({});
  });
  for (const action of [
    "execute?x",
    "request/%62egin",
    "devices/",
    "https://elsewhere",
    "unknown",
  ])
    await assert.rejects(request(action, {}, context));
  for (const bad of [
    null,
    false,
    0,
    "",
    { toJSON: () => null },
    { planId: r.id, key: "k-" + "a".repeat(32), confirm: false },
  ])
    await assert.rejects(request("execute", bad, context));
  await assert.rejects(
    request("request/begin", { username: "owner", label: "new" }, null),
  );
  assert.equal(calls, 0);
});
test("device transport rejects ambiguous JSON, oversized or invalid UTF8 responses and mismatched error status", async (t) => {
  api.setExpectedSession("");
  t.after(() => api.setExpectedSession(""));
  for (const raw of [
    " ".repeat(65537),
    '{"available":true,"\\u0061vailable":false}',
    '{"n":9007199254740992}',
    '{"n":-0}',
    '{"s":"\\ud800"}',
    "{} true",
  ]) {
    t.mock.method(
      globalThis,
      "fetch",
      async () =>
        new Response(raw, { headers: { "Content-Type": "application/json" } }),
    );
    await assert.rejects(request("mode", undefined, null));
  }
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(new Uint8Array([0xc3, 0x28]), {
        headers: { "Content-Type": "application/json" },
      }),
  );
  await assert.rejects(request("mode", undefined, null));
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "approval_binding" }, 500),
  );
  await assert.rejects(
    request("mode", undefined, null),
    (e: unknown) =>
      e instanceof api.APIError && e.code === "connection_unknown",
  );
  t.mock.method(globalThis, "fetch", async () =>
    response({ code: "slow_down" }, 429),
  );
  await assert.rejects(
    request("mode", undefined, null),
    (e: unknown) => e instanceof api.APIError && e.code === "slow_down",
  );
});

test("independent review genuine signed COSE options remain closed and negatives do not expand owner integer fields", async (t) => {
  api.setExpectedSession("");
  t.after(() => api.setExpectedSession(""));
  for (const patch of [{ alg: -123 }, { alg: "-7" }, { alg: 7 }]) {
    const candidate = structuredClone(wire.registration);
    candidate.registration.options.publicKey.pubKeyCredParams[0].alg =
      patch.alg;
    assert.throws(() =>
      decodeDeviceRegistration(candidate, "https://localhost"),
    );
  }
  for (const field of ["residentKey", "userVerification"]) {
    const candidate = structuredClone(wire.registration);
    candidate.registration.options.publicKey.authenticatorSelection[field] =
      "preferred";
    assert.throws(() =>
      decodeDeviceRegistration(candidate, "https://localhost"),
    );
  }
  const noncanonical = JSON.stringify(wire.registration).replace(
    '"alg":-7',
    '"alg":-7.0',
  );
  assert.notEqual(noncanonical, JSON.stringify(wire.registration));
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(noncanonical, {
        headers: { "Content-Type": "application/json" },
      }),
  );
  await assert.rejects(
    request("request/begin", { username: "owner", label: "new" }, null),
  );
  api.setExpectedSession(context.sessionStamp);
  t.mock.method(globalThis, "fetch", async () =>
    response({ ...wire.approveReview, version: -7 }),
  );
  const value = await request(
    "approve/preview",
    {
      code: wire.approveReview.code,
      expiresAt: wire.approveReview.grantExpires,
    },
    context,
  );
  assert.throws(
    () => decodeDeviceReview(value, context),
    "signed COSE grammar must not allow negative owner versions",
  );
});
