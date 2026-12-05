/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled Vue with synthetic browser adapter, not hardware/browser proof. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
const { wire } = JSON.parse(
  readFileSync(
    new URL("./fixtures/device-identity-http-wire.json", import.meta.url),
    "utf8",
  ),
);
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f());
}
function proof(kind: "create" | "get") {
  const id =
    wire.proofChallenge.assertion.options.publicKey.allowCredentials[0].id;
  return {
    type: "public-key",
    id,
    rawId: id,
    clientExtensionResults: {},
    response:
      kind === "create"
        ? { clientDataJSON: "e30", attestationObject: "AQ" }
        : { clientDataJSON: "e30", authenticatorData: "AQ", signature: "AQ" },
  };
}
function setup(t: test.TestContext, options: any = {}) {
  t.mock.method(Date, "now", () => Date.parse(wire.ready.expires) - 60000);
  const calls: any[] = [],
    events: any[] = [],
    browserCalls: string[] = [];
  let v: any = null;
  const h = harness(
    async () => {
      throw Error("ordinary API forbidden");
    },
    undefined,
    { origin: "https://localhost" },
  );
  const request = async (a: string, b: any) => {
    calls.push({ a, b });
    if (options.request) return options.request(a, b);
    return structuredClone(
      a === "mode"
        ? wire.mode
        : a === "request/begin"
          ? wire.registration
          : a === "request/register"
            ? wire.proofChallenge
            : a === "request/prove"
              ? wire.ready
              : a === "request/status"
                ? wire.approved
                : {
                    requestId: wire.ready.requestId,
                    state: "cancelled",
                    expires: wire.ready.expires,
                  },
    );
  };
  v = h.mount("DeviceAuthorizationRequest.vue", {
    locale: "en",
    active: true,
    blocked: false,
    intentEpoch: 1,
    currentIntent: () =>
      v ? (v.props.active ? v.props.intentEpoch : null) : 1,
    request,
    browser: {
      create: async () => {
        browserCalls.push("create");
        return options.create ? options.create() : proof("create");
      },
      get: async () => {
        browserCalls.push("get");
        return proof("get");
      },
    },
    onAuthenticated: () => events.push("authenticated"),
    onPending: (b: boolean) => events.push(b),
  });
  t.after(() => v.app.unmount());
  return { h, v, calls, events, browserCalls };
}
async function begin(x: ReturnType<typeof setup>) {
  await flush();
  await set(x.h.id("device-request-username"), "owner");
  await set(x.h.id("device-request-label"), "new browser");
  await x.h.id("device-request-form").props.onSubmit({ preventDefault() {} });
}
test("candidate create then independent possession proof displays code; approved poll never logs in", async (t) => {
  const x = setup(t);
  await begin(x);
  await until(() => x.h.nodes().map(text).join("").includes(wire.ready.code));
  assert.ok(x.h.nodes().map(text).join("").includes("Request expiry (UTC)"));
  assert.deepEqual(x.browserCalls, ["create", "get"]);
  assert.deepEqual(
    x.calls.map((c) => c.a),
    ["mode", "request/begin", "request/register", "request/prove"],
  );
  await click(x.h.id("device-request-check"));
  assert.ok(x.h.nodes().map(text).join("").includes("fresh passkey"));
  assert.equal(x.events.includes("authenticated"), false);
  assert.equal(
    x.calls.some((c) => c.a.startsWith("login")),
    false,
  );
  assert.equal(x.h.storage.length, 0);
});
test("candidate late authenticator result after intent replacement cannot register or resurrect prior code", async (t) => {
  let finish!: (v: unknown) => void;
  const x = setup(t, {
    create: () =>
      new Promise((r) => {
        finish = r;
      }),
  });
  const work = begin(x);
  await until(() => !!finish);
  x.v.props.intentEpoch = 2;
  await flush();
  finish(proof("create"));
  await work;
  assert.equal(
    x.calls.some((c) => c.a === "request/register"),
    false,
  );
  assert.equal(x.h.nodes().map(text).join("").includes(wire.ready.code), false);
  assert.equal(x.h.storage.length, 0);
});
test("candidate cancellation after durable approval cannot claim revocation", async (t) => {
  const x = setup(t, {
    request: (a: string) =>
      structuredClone(
        a === "mode"
          ? wire.mode
          : a === "request/begin"
            ? wire.registration
            : a === "request/register"
              ? wire.proofChallenge
              : a === "request/prove"
                ? wire.ready
                : wire.approved,
      ),
  });
  await begin(x);
  await click(x.h.id("device-request-cancel"));
  assert.ok(x.h.nodes().map(text).join("").includes("fresh passkey"));
  assert.equal(x.events.includes("authenticated"), false);
});
test("candidate absolute server expiry aborts a still-open first browser ceremony before late proof can submit", async (t) => {
  const original = globalThis.setTimeout;
  let expire: (() => void) | undefined, finish!: (v: unknown) => void;
  t.mock.method(globalThis, "setTimeout", ((
    fn: any,
    ms: any,
    ...args: any[]
  ) => {
    if (ms >= 10000) {
      expire = fn;
      return original(() => {}, 2147483647);
    }
    return original(fn, ms, ...args);
  }) as typeof setTimeout);
  const x = setup(t, {
    create: () =>
      new Promise((r) => {
        finish = r;
      }),
  });
  const work = begin(x);
  await until(() => !!finish);
  assert.ok(
    expire,
    "absolute expiry timer starts when server registration is known, not after proof",
  );
  expire!();
  finish(proof("create"));
  await work;
  assert.equal(
    x.calls.some((c) => c.a === "request/register"),
    false,
  );
  assert.ok(x.h.nodes().map(text).join("").includes("expired"));
});

test("independent review polling cannot renew the absolute request expiry", async (t) => {
  const extension = new Date(
    Date.parse(wire.ready.expires) + 60000,
  ).toISOString();
  const x = setup(t, {
    request: (a: string) =>
      structuredClone(
        a === "mode"
          ? wire.mode
          : a === "request/begin"
            ? wire.registration
            : a === "request/register"
              ? wire.proofChallenge
              : a === "request/prove"
                ? wire.ready
                : { ...wire.ready, expires: extension },
      ),
  });
  await begin(x);
  assert.ok(x.h.nodes().map(text).join("").includes(wire.ready.expires));
  await click(x.h.id("device-request-check"));
  assert.equal(
    x.h.nodes().map(text).join("").includes(extension),
    false,
    "status poll must not replace the original fixed expiry",
  );
});
test("independent review polling cannot substitute proven credential comparison metadata", async (t) => {
  const replacement = "3456-789A-BCDE";
  const x = setup(t, {
    request: (a: string) =>
      structuredClone(
        a === "mode"
          ? wire.mode
          : a === "request/begin"
            ? wire.registration
            : a === "request/register"
              ? wire.proofChallenge
              : a === "request/prove"
                ? wire.ready
                : {
                    ...wire.ready,
                    code: replacement,
                    keyDigest: "f".repeat(64),
                  },
      ),
  });
  await begin(x);
  await click(x.h.id("device-request-check"));
  assert.equal(
    x.h.nodes().map(text).join("").includes(replacement),
    false,
    "poll must retain the already proven request/key/code binding",
  );
  assert.deepEqual(x.browserCalls, ["create", "get"]);
});
test("candidate confirmed cancellation returns to an explicit new-request form without automatic retry", async (t) => {
  const x = setup(t);
  await begin(x);
  await click(x.h.id("device-request-cancel"));
  assert.ok(x.h.id("device-request-form"));
  assert.equal(x.calls.filter((c) => c.a === "request/begin").length, 1);
  await begin(x);
  assert.equal(x.calls.filter((c) => c.a === "request/begin").length, 2);
});

test("independent review confirmed cancel permits a complete new request with new pinned lifetime and comparison", async (t) => {
  let generation = 0;
  const nextId = "a".repeat(48),
    nextCode = "3456-789A-BCDE",
    nextExpiry = new Date(Date.parse(wire.ready.expires) + 1000).toISOString();
  const x = setup(t, {
    request: (action: string) => {
      if (action === "mode") return structuredClone(wire.mode);
      if (action === "request/begin") generation++;
      const id = generation < 2 ? wire.ready.requestId : nextId,
        expires = generation < 2 ? wire.ready.expires : nextExpiry;
      if (action === "request/begin")
        return {
          ...structuredClone(wire.registration),
          requestId: id,
          expires,
        };
      if (action === "request/register")
        return {
          ...structuredClone(wire.proofChallenge),
          requestId: id,
          expires,
        };
      if (action === "request/prove")
        return {
          ...structuredClone(wire.ready),
          requestId: id,
          expires,
          code: generation < 2 ? wire.ready.code : nextCode,
          keyDigest: generation < 2 ? wire.ready.keyDigest : "f".repeat(64),
        };
      return { requestId: id, expires, state: "cancelled" };
    },
  });
  await begin(x);
  await click(x.h.id("device-request-cancel"));
  assert.ok(x.h.id("device-request-form"));
  await begin(x);
  assert.deepEqual(
    x.browserCalls,
    ["create", "get", "create", "get"],
    "confirmed cancel must reset per-request binding, not trap the next real ceremony",
  );
  assert.ok(x.h.nodes().map(text).join("").includes(nextCode));
  assert.equal(x.calls.filter((v) => v.a === "request/prove").length, 2);
});
