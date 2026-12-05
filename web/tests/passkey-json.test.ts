import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parsePasskeyJSON } from "../src/passkey-json.ts";
import { passkeyRequest } from "../src/passkey-api.ts";
import { decodePasskeyRegistration } from "../src/passkey-model.ts";

const golden = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
const response = (raw: string) =>
  new Response(raw, { headers: { "Content-Type": "application/json" } });

test("canonical transport accepts actual Go registration wire with signed COSE algorithms", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    response(JSON.stringify(golden.registration)),
  );
  const value = await passkeyRequest("enroll-begin", {
    currentPassword: "owned-test-fixture-only",
    label: golden.plan.label,
  });
  assert.deepEqual(value, golden.registration);
  const registration = decodePasskeyRegistration(value, golden.plan.origin);
  assert.ok(
    registration.options.publicKey.pubKeyCredParams.some((p) => p.alg === -7),
  );
  assert.ok(
    registration.options.publicKey.pubKeyCredParams.some((p) => p.alg === -257),
  );
});

test("wire parser admits only bounded signed safe integers, scalar strings and depth sixteen", async (t) => {
  for (const raw of [
    '{"n":-9007199254740991,"max":9007199254740991,"label":"钥😀"}',
    "[".repeat(16) + "0" + "]".repeat(16),
  ]) {
    t.mock.method(globalThis, "fetch", async () => response(raw));
    assert.deepEqual(await passkeyRequest("mode"), JSON.parse(raw));
  }
  for (const raw of [
    '{"n":9007199254740992}',
    '{"n":-9007199254740992}',
    '{"n":1.0}',
    '{"n":-1.5}',
    '{"n":1e2}',
    '{"n":-0}',
    '{"n":01}',
    '{"n":+1}',
    '{"n":NaN}',
    '{"n":Infinity}',
    '{"a":1,"\\u0061":2}',
    '{"v":"\\ud800"}',
    '{"\\udfff":0}',
    "[".repeat(17) + "0" + "]".repeat(17),
    '{"x":0,}',
    "[0,]",
    "true false",
    " ".repeat(65537),
  ]) {
    t.mock.method(globalThis, "fetch", async () => response(raw));
    await assert.rejects(passkeyRequest("mode"), undefined, raw.slice(0, 100));
  }
});

test("signed wire grammar does not relax closed registration field semantics", async (t) => {
  for (const mutate of [
    (v: typeof golden.registration) => {
      v.options.publicKey.timeout = -1;
    },
    (v: typeof golden.registration) => {
      v.options.publicKey.pubKeyCredParams[0].alg = -999;
    },
  ]) {
    const changed = structuredClone(golden.registration);
    mutate(changed);
    t.mock.method(globalThis, "fetch", async () =>
      response(JSON.stringify(changed)),
    );
    const value = await passkeyRequest("enroll-begin", {
      currentPassword: "owned-test-fixture-only",
      label: golden.plan.label,
    });
    assert.throws(() => decodePasskeyRegistration(value, golden.plan.origin));
  }
});

// Direct checks also cover lone JS surrogates before UTF-8 encoding replaces
// them. passkeyRequest itself retains fatal UTF-8 decoding.
test("Passkey grammar bounds raw scalar strings and its caller limit", () => {
  assert.deepEqual(parsePasskeyJSON('{"x":"😀","n":null}'), {
    x: "😀",
    n: null,
  });
  for (const raw of ['"\ud800"', '"\udfff"', '"\\ud800"', '"\\udfff"'])
    assert.throws(() => parsePasskeyJSON(raw));
  for (const limit of [0, -1, 1.5, 65537, Number.NaN, Number.POSITIVE_INFINITY])
    assert.throws(() => parsePasskeyJSON("0", limit));
  assert.equal(parsePasskeyJSON("0", 1), 0);
  assert.throws(() => parsePasskeyJSON('"钥"', 4));
  assert.equal(parsePasskeyJSON('"钥"', 5), "钥");
});
