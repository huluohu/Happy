/* eslint-disable @typescript-eslint/no-explicit-any -- Deliberately malformed browser result fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeBase64URL,
  encodeBase64URL,
  createPasskeyBrowser,
  type PasskeyBrowserBridge,
} from "../src/passkey-browser.ts";
const origin = "http://localhost:16666";
const challenge = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE";
const id = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI";
const array = (v: number[]) => new Uint8Array(v).buffer;
const client = (kind: string) =>
  new TextEncoder().encode(
    JSON.stringify({ type: kind, challenge, origin, crossOrigin: false }),
  ).buffer;
export const creation = () => ({
  id: "a".repeat(48),
  options: {
    publicKey: {
      rp: { id: "localhost", name: "Happy" },
      user: { id, name: "fixture-owner", displayName: "Fixture owner" },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      timeout: 120000,
      authenticatorSelection: {
        residentKey: "required",
        userVerification: "required",
      },
      attestation: "none",
    },
  },
});
export const assertion = () => ({
  id: "b".repeat(48),
  options: {
    publicKey: {
      challenge,
      rpId: "localhost",
      timeout: 120000,
      allowCredentials: [{ id, type: "public-key" }],
      userVerification: "required",
    },
  },
});
const rawID = () => decodeBase64URL(id, 1, 1024).buffer;
function credential(kind: "create" | "get") {
  return {
    id,
    type: "public-key",
    rawId: rawID(),
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response:
      kind === "create"
        ? {
            clientDataJSON: client("webauthn.create"),
            attestationObject: array([1, 2, 3]),
            getTransports: () => ["internal"],
          }
        : {
            clientDataJSON: client("webauthn.get"),
            authenticatorData: array([1, 2, 3]),
            signature: array([4, 5]),
            userHandle: null,
          },
  };
}
function bridge(patch: Partial<PasskeyBrowserBridge> = {}) {
  const calls: { kind: string; options: unknown }[] = [];
  const b: PasskeyBrowserBridge = {
    origin,
    secureContext: true,
    topLevel: true,
    create: async (options) => {
      calls.push({ kind: "create", options });
      return credential("create");
    },
    get: async (options) => {
      calls.push({ kind: "get", options });
      return credential("get");
    },
    ...patch,
  };
  return { browser: createPasskeyBrowser(b), calls };
}
test("strict unpadded base64url roundtrips owned bytes and rejects alternate encodings", () => {
  const value = new Uint8Array([0, 255, 1, 254]);
  const raw = encodeBase64URL(value.buffer);
  assert.deepEqual(decodeBase64URL(raw, 1, 4), value);
  for (const bad of ["Zg==", "Zh", "Zg=", "+g", "/g", "a", "", "Zg\n"]) {
    assert.throws(() => decodeBase64URL(bad, 1, 4));
  }
});
test("browser adapter invokes real-shaped create/get with binary options and exact safe JSON conversion", async () => {
  const x = bridge();
  const created = await x.browser.create(creation());
  assert.equal(created.type, "public-key");
  assert.equal(created.rawId, id);
  assert.deepEqual(created.clientExtensionResults, {});
  assert.equal(
    created.response.clientDataJSON,
    encodeBase64URL(client("webauthn.create")),
  );
  const first = x.calls[0].options as CredentialCreationOptions;
  assert.ok(first.publicKey?.challenge instanceof ArrayBuffer);
  assert.ok(first.publicKey?.user.id instanceof ArrayBuffer);
  assert.equal(
    first.publicKey?.authenticatorSelection?.userVerification,
    "required",
  );
  assert.equal(first.publicKey?.attestation, "none");
  assert.equal(first.publicKey?.extensions, undefined);
  const got = await x.browser.get(assertion());
  assert.equal(got.response.signature, "BAU");
  assert.equal("userHandle" in got.response, false);
  assert.ok(
    (x.calls[1].options as CredentialRequestOptions).publicKey
      ?.allowCredentials?.[0].id instanceof ArrayBuffer,
  );
});
test("browser adapter never downgrades RP/origin/UV/extensions or accepts secret extension outputs", async () => {
  for (const mutate of [
    (v: any) => (v.options.publicKey.rp.id = "example.test"),
    (v: any) =>
      (v.options.publicKey.authenticatorSelection.userVerification =
        "preferred"),
    (v: any) => (v.options.publicKey.attestation = "direct"),
    (v: any) => (v.options.publicKey.extensions = { prf: {} }),
    (v: any) => (v.options.publicKey.user.id += "="),
    (v: any) => (v.options.publicKey.challenge = "Zh"),
  ]) {
    const x = bridge(),
      v = creation();
    mutate(v);
    await assert.rejects(x.browser.create(v));
    assert.equal(x.calls.length, 0);
  }
  for (const patch of [
    { secureContext: false },
    { origin: "http://management.test" },
    { topLevel: false },
  ]) {
    const x = bridge(patch);
    await assert.rejects(x.browser.create(creation()));
    assert.equal(x.calls.length, 0);
  }
  const x = bridge({
    create: async () => ({
      ...credential("create"),
      getClientExtensionResults: () => ({
        prf: { results: { first: array([9]) } },
      }),
    }),
  });
  await assert.rejects(x.browser.create(creation()));
});
test("browser conversion rejects mismatched credential ID, wrong client origin and invalid buffers", async () => {
  for (const mutate of [
    (v: any) => (v.id = "AA"),
    (v: any) => (v.rawId = new Uint8Array([1])),
    (v: any) => (v.response.signature = new Uint8Array([1])),
    (v: any) =>
      (v.response.clientDataJSON = new TextEncoder().encode(
        JSON.stringify({
          type: "webauthn.get",
          challenge,
          origin: "https://evil.test",
        }),
      ).buffer),
  ]) {
    const v = credential("get");
    mutate(v);
    const x = bridge({ get: async () => v });
    await assert.rejects(x.browser.get(assertion()));
  }
});
test("already aborted and late browser results cannot produce dispatchable proof", async () => {
  const controller = new AbortController();
  controller.abort();
  const x = bridge();
  await assert.rejects(x.browser.get(assertion(), controller.signal));
  assert.equal(x.calls.length, 0);
  let finish!: (value: unknown) => void;
  let nativeCalls = 0;
  const y = bridge({
    get: () => {
      nativeCalls++;
      return new Promise((resolve) => {
        finish = resolve;
      });
    },
  });
  const pendingController = new AbortController();
  const pending = y.browser.get(assertion(), pendingController.signal);
  pendingController.abort();
  await assert.rejects(pending);
  finish(credential("get"));
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(nativeCalls, 1);
});

test("empty optional browser userHandle is omitted without inventing an account mapping", async () => {
  const v = credential("get");
  v.response.userHandle = new ArrayBuffer(0);
  const x = bridge({ get: async () => v });
  const result = await x.browser.get(assertion());
  assert.equal("userHandle" in result.response, false);
});
