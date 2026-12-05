/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App plus genuine HTTP DTO semantics, synthetic browser adapter, not hardware/browser verification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import {
  APIError,
  setExpectedSession,
  deviceIdentityRequest,
} from "../src/api.ts";
import { messages } from "../src/locales.ts";
const { wire } = JSON.parse(
  readFileSync(
    new URL("./fixtures/device-identity-http-wire.json", import.meta.url),
    "utf8",
  ),
);
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f(), "bounded actual App state reached");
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
  t.mock.method(
    Date,
    "now",
    () => Date.parse(wire.approveReview.expires) - 30000,
  );
  const state: any = {
    schema: 32,
    version: wire.approveReview.version,
    appliedVersion: 0,
    identityVersion: wire.approveReview.identityVersion,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: !options.viewer,
    canWrite: !options.viewer,
    canEditProfile: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  let executed = false;
  const calls: any[] = [];
  const api = async (path: string, body?: any) => {
    calls.push({ path, body });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") {
      if (options.stateRead) return options.stateRead();
      if (options.anonymous) throw new APIError("unauthorized");
      return copy(state);
    }
    throw new APIError("not_found");
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = String(url).replace("/api/", ""),
      body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ path, body });
    if (!path.startsWith("device-identity/")) throw Error("unexpected fetch");
    const action = path.slice(16);
    if (action.startsWith("request/") || action === "mode") {
      assert.equal(
        Object.hasOwn(init?.headers ?? {}, "X-Happy-Session"),
        false,
      );
    } else {
      assert.equal(
        (init?.headers as any)["X-Happy-Session"],
        state.sessionStamp,
      );
      assert.equal((init?.headers as any)["X-Happy-Owner"], state.ownerStamp);
    }
    const intercepted = await options.intercept?.(action, body, init);
    if (intercepted) return intercepted;
    let value: any;
    if (action === "mode") value = wire.mode;
    else if (action === "devices")
      value = executed
        ? wire.page
        : {
            ...wire.page,
            version: wire.approveReview.deviceVersion,
            devices: [],
            total: 0,
            nextOffset: 0,
          };
    else if (action === "approve/preview") value = wire.approveReview;
    else if (action === "execute") {
      if (options.lost) throw Error("connection_unknown");
      executed = true;
      value = wire.execute;
    } else if (action === "receipt") value = wire.receipt;
    else if (action === "request/begin") value = wire.registration;
    else if (action === "request/register") value = wire.proofChallenge;
    else if (action === "request/prove") value = wire.ready;
    else if (action === "request/status") value = wire.approved;
    else if (action === "request/cancel")
      value = { ...wire.approved, state: "cancelled" };
    else throw Error(action);
    return new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json" },
    });
  });
  const h = harness(api, options.transaction, {
    components: [
      "./DeviceIdentityManagement.vue",
      "./DeviceAuthorizationRequest.vue",
      "./PasskeyLogin.vue",
    ],
    routes: ["identity", "passkey", "terminal"],
    origin: "https://localhost",
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
    api: { APIError, setExpectedSession, deviceIdentityRequest },
    imports: {
      "./passkey-api": { passkeyRequest: async () => ({ available: false }) },
      "./passkey-browser": {
        browserPasskeys: () => ({
          create: async () =>
            options.create ? options.create() : proof("create"),
          get: async () => proof("get"),
        }),
      },
    },
    expose: [
      "state",
      "prefs",
      "navigate",
      "mutations",
      "publishState",
      "authenticated",
      "deviceIdentityRecoveries",
      "deviceIdentityEvents",
      "deviceCandidatePending",
      "canSignIn",
      "signIn",
      "deviceIdentityFreshContext",
      ...(options.extraExpose ?? []),
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    setExpectedSession("");
  });
  return { h, v, state, calls, root: () => v.exposed.value.testState };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-identity"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "device-approve-form"),
  );
  await set(x.h.id("device-approve-code"), wire.approveReview.code);
  await set(x.h.id("device-approve-expires"), wire.approveReview.grantExpires);
  await x.h.id("device-approve-form").props.onSubmit({ preventDefault() {} });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "device-approval-review"),
  );
}
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("device-approval-review"),
    b = x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          review.contains(n) &&
          text(n) === messages.en.execute,
      );
  assert.ok(b);
  await click(b);
}
test("actual App M18 owner entry uses canonical stamped transport and fresh original receipt", async (t) => {
  const x = setup(t);
  await prepare(x);
  await apply(x);
  await until(() => x.calls.some((c) => c.path === "device-identity/receipt"));
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(
    x.calls.filter((c) => c.path === "device-identity/execute").length,
    1,
  );
});
test("actual App M18 viewer self Passkey capability cannot enter owner authorizations", async (t) => {
  const x = setup(t, { viewer: true });
  await flush();
  assert.equal(x.root().navigate("identity"), false);
  assert.equal(
    x.calls.some((c) => c.path === "device-identity/devices"),
    false,
  );
});
test("actual App M18 dispatch loss preserves exact metadata despite generic state and empty events", async (t) => {
  const x = setup(t, { lost: true });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.deviceIdentityRecoveries.value[0]);
  assert.ok(original);
  assert.equal(Object.hasOwn(original, "key"), false);
  assert.equal(Object.hasOwn(original, "review"), false);
  x.state.jobs = [wire.receipt];
  x.state.identityVersion++;
  x.state.sessionStamp = "c".repeat(64);
  r.publishState(copy(x.state));
  r.deviceIdentityEvents().unresolved([]);
  await flush();
  assert.equal(r.mutations.unknown, true);
  assert.deepEqual(copy(r.deviceIdentityRecoveries.value[0]), original);
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Check original receipt");
  assert.ok(verify);
  await click(verify);
  assert.equal(r.mutations.unknown, false);
  assert.equal(
    x.calls.filter((c) => c.path === "device-identity/execute").length,
    1,
  );
});
test("actual App anonymous approval status never logs in and fences competing password intent until resolved", async (t) => {
  const x = setup(t, { anonymous: true });
  await flush();
  x.root().prefs.locale = "en";
  await set(x.h.id("device-request-username"), "owner");
  await set(x.h.id("device-request-label"), "new browser");
  await x.h.id("device-request-form").props.onSubmit({ preventDefault() {} });
  await until(() => x.h.nodes().map(text).join("").includes(wire.ready.code));
  assert.equal(x.root().deviceCandidatePending.value, true);
  assert.equal(x.root().canSignIn.value, false);
  const count = x.calls.length;
  await x.root().signIn();
  assert.equal(x.calls.length, count);
  await click(x.h.id("device-request-check"));
  assert.equal(x.root().authenticated.value, false);
  assert.equal(x.root().deviceCandidatePending.value, false);
  assert.equal(
    x.calls.some((c) => c.path === "passkey/login-finish"),
    false,
  );
  assert.ok(
    x.h.storage.every(
      (v) =>
        !v.includes(wire.ready.code) &&
        !v.includes(wire.ready.requestId) &&
        !v.includes("clientDataJSON") &&
        !v.includes("attestationObject"),
    ),
  );
});
test("actual App retains device context through schema 36 but rejects 29/30/37 and private device registry projection", async (t) => {
  const x = setup(t);
  await flush();
  x.root().navigate("identity");
  for (const schema of [29, 30]) {
    x.root().publishState({
      ...copy(x.state),
      schema,
      canManageMCPGrants: false,
    });
    await flush();
    assert.equal(x.root().deviceIdentityFreshContext(), null);
  }
  for (const schema of [28, 31, 32, 33, 34, 35, 36]) {
    x.root().publishState({
      ...copy(x.state),
      schema,
      canManageMCPGrants: false,
    });
    await flush();
    assert.ok(x.root().deviceIdentityFreshContext());
  }
  assert.throws(() =>
    x.root().publishState({
      ...copy(x.state),
      schema: 37,
      canManageMCPGrants: false,
    }),
  );
  for (const key of [
    "deviceAuthorizations",
    "DeviceAuthorizations",
    "deviceIdentity",
  ])
    assert.throws(() =>
      x.root().publishState({ ...copy(x.state), [key]: { private: true } }),
    );
});

test("actual App M18 queued route cancellation never dispatches execute or invents recovery", async (t) => {
  let hold = false,
    release: (() => void) | undefined;
  const x = setup(t, {
    transaction: (action: () => Promise<unknown>, current?: () => boolean) =>
      hold
        ? new Promise((resolve) => {
            release = () =>
              resolve(current && !current() ? undefined : action());
          })
        : current && !current()
          ? Promise.resolve(undefined)
          : action(),
  });
  await prepare(x);
  hold = true;
  const work = apply(x);
  await flush();
  assert.ok(release);
  x.root().navigate("overview");
  release!();
  await work;
  assert.equal(
    x.calls.some((c) => c.path === "device-identity/execute"),
    false,
  );
  assert.equal(x.root().deviceIdentityRecoveries.value.length, 0);
  assert.equal(x.root().mutations.unknown, false);
});

test("independent actual App queued approval is cancelled by new book or session before raw dispatch", async (t) => {
  for (const change of ["book", "session"])
    await t.test(change, async (child) => {
      let hold = false;
      const releases: Array<() => void> = [];
      const x = setup(child, {
        transaction: (
          action: () => Promise<unknown>,
          current?: () => boolean,
        ) =>
          hold
            ? new Promise((resolve) => {
                releases.push(() =>
                  resolve(current && !current() ? undefined : action()),
                );
              })
            : current && !current()
              ? Promise.resolve(undefined)
              : action(),
      });
      await prepare(x);
      hold = true;
      const work = apply(x);
      await until(() => releases.length > 0);
      if (change === "book") x.state.identityVersion++;
      else x.state.sessionStamp = "e".repeat(64);
      x.root().publishState(copy(x.state));
      await flush();
      hold = false;
      for (const release of releases.splice(0)) release();
      await work;
      await flush();
      assert.equal(
        x.calls.filter((c) => c.path === "device-identity/execute").length,
        0,
      );
      assert.equal(x.root().deviceIdentityRecoveries.value.length, 0);
      assert.equal(x.root().mutations.unknown, false);
    });
});
test("independent actual App receipt during reading cannot settle until a new fresh original read", async (t) => {
  let held = false,
    release: ((v: Response) => void) | undefined,
    completeState: ((v: unknown) => void) | undefined;
  const options: any = {
    lost: true,
    extraExpose: ["refresh", "stateReadStatus"],
    intercept: (action: string) =>
      held && action === "receipt"
        ? new Promise<Response>((resolve) => {
            release = resolve;
          })
        : undefined,
  };
  const x = setup(t, options);
  await prepare(x);
  await apply(x);
  const original = copy(x.root().deviceIdentityRecoveries.value[0]);
  held = true;
  const verify = x.h
    .nodes()
    .find((n) => n.type === "button" && text(n) === "Check original receipt")!;
  const work = click(verify);
  await until(() => !!release);
  options.stateRead = () =>
    new Promise((resolve) => {
      completeState = resolve;
    });
  const reading = x.root().refresh();
  await until(() => !!completeState);
  assert.equal(x.root().deviceIdentityFreshContext(), null);
  release!(
    new Response(JSON.stringify(wire.receipt), {
      headers: { "Content-Type": "application/json" },
    }),
  );
  await work;
  await flush();
  x.root().deviceIdentityEvents().settled(original, wire.receipt);
  assert.equal(x.root().mutations.unknown, true);
  assert.deepEqual(copy(x.root().deviceIdentityRecoveries.value[0]), original);
  options.stateRead = () => copy(x.state);
  completeState!(copy(x.state));
  await reading;
  await flush();
  held = false;
  await click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === "Check original receipt",
      )!,
  );
  await flush();
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(
    x.calls.filter((c) => c.path === "device-identity/execute").length,
    1,
  );
});
test("independent actual App prior owner inventory success or401 cannot leak or revoke replacement owner", async (t) => {
  for (const unauthorized of [false, true])
    await t.test(String(unauthorized), async (child) => {
      let first = true,
        release: ((v: Response) => void) | undefined;
      const x = setup(child, {
        intercept: (action: string) => {
          if (action !== "devices") return;
          if (first) {
            first = false;
            return new Promise<Response>((resolve) => {
              release = resolve;
            });
          }
          return new Response(
            JSON.stringify({
              ...wire.page,
              version: wire.approveReview.deviceVersion,
              devices: [],
              total: 0,
              nextOffset: 0,
            }),
            { headers: { "Content-Type": "application/json" } },
          );
        },
      });
      await flush();
      x.root().prefs.locale = "en";
      x.root().navigate("identity");
      await until(() => !!release);
      x.state.sessionStamp = "f".repeat(64);
      x.state.ownerStamp = "e".repeat(64);
      x.state.identityVersion++;
      x.root().publishState(copy(x.state));
      await until(
        () =>
          x.calls.filter((c) => c.path === "device-identity/devices").length >=
          2,
      );
      release!(
        new Response(
          unauthorized ? '{"code":"unauthorized"}' : JSON.stringify(wire.page),
          {
            status: unauthorized ? 401 : 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await flush();
      await flush();
      assert.equal(x.root().authenticated.value, true);
      assert.equal(x.root().state.value.ownerStamp, x.state.ownerStamp);
      assert.equal(
        x.h.nodes().map(text).join("").includes(wire.page.devices[0].keyDigest),
        false,
      );
    });
});
test("independent actual App queued anonymous begin is fenced by replacement native intent", async (t) => {
  let hold = false,
    creates = 0;
  const releases: Array<() => void> = [];
  const x = setup(t, {
    anonymous: true,
    extraExpose: ["oidcIntentEpoch"],
    create: () => {
      creates++;
      return proof("create");
    },
    transaction: (action: () => Promise<unknown>, current?: () => boolean) =>
      hold
        ? new Promise((resolve) => {
            releases.push(() =>
              resolve(current && !current() ? undefined : action()),
            );
          })
        : current && !current()
          ? Promise.resolve(undefined)
          : action(),
  });
  await flush();
  x.root().prefs.locale = "en";
  await set(x.h.id("device-request-username"), "owner");
  await set(x.h.id("device-request-label"), "new browser");
  hold = true;
  const work = x.h
    .id("device-request-form")
    .props.onSubmit({ preventDefault() {} });
  await until(() => releases.length > 0);
  x.root().oidcIntentEpoch.value++;
  await flush();
  hold = false;
  for (const release of releases.splice(0)) release();
  await work;
  await flush();
  assert.equal(
    x.calls.filter((c) => c.path === "device-identity/request/begin").length,
    0,
  );
  assert.equal(creates, 0);
  assert.equal(x.root().deviceCandidatePending.value, false);
  assert.equal(x.root().authenticated.value, false);
});
test("independent actual App owner replacement cannot adopt old receipt capsule or settle through stale bound events", async (t) => {
  const x = setup(t, { lost: true });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.deviceIdentityRecoveries.value[0]),
    oldEvents = r.deviceIdentityEvents(),
    ownerA = x.state.ownerStamp;
  x.state.ownerStamp = "f".repeat(64);
  x.state.sessionStamp = "e".repeat(64);
  x.state.identityVersion++;
  r.publishState(copy(x.state));
  await flush();
  oldEvents.unresolved([original]);
  oldEvents.settled(original, wire.receipt);
  await flush();
  assert.equal(r.deviceIdentityRecoveries.value.length, 0);
  assert.equal(r.mutations.unknown, false);
  x.state.ownerStamp = ownerA;
  x.state.sessionStamp = "d".repeat(64);
  x.state.jobs = [wire.receipt];
  r.publishState(copy(x.state));
  await flush();
  assert.deepEqual(copy(r.deviceIdentityRecoveries.value[0]), original);
  assert.equal(r.mutations.unknown, true);
  await click(
    x.h
      .nodes()
      .find(
        (n) => n.type === "button" && text(n) === "Check original receipt",
      )!,
  );
  await flush();
  assert.equal(r.mutations.unknown, false);
  assert.equal(
    x.calls.filter((c) => c.path === "device-identity/execute").length,
    1,
  );
});
