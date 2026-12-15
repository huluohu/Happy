/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App owns queue/session; browser and authority responses remain controlled fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError, setExpectedSession } from "../src/api.ts";
import * as passkeyAPI from "../src/passkey-api.ts";
import { messages } from "../src/locales.ts";
const golden = JSON.parse(
  readFileSync(new URL("./passkey-go-golden.json", import.meta.url), "utf8"),
);
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f(), "bounded App state reached");
}
function proof(kind: "create" | "get") {
  const id = golden.assertion.options.publicKey.allowCredentials[0].id;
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
  t.mock.method(Date, "now", () => Date.parse(golden.plan.expires) - 60000);
  const state: any = {
    schema: 27,
    version: 0,
    appliedVersion: 0,
    identityVersion: 1,
    sessionStamp: "a".repeat(64),
    ownerStamp: "c".repeat(64),
    canWrite: !options.viewer,
    canManageAccounts: !options.viewer,
    canEditProfile: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  const calls: any[] = [];
  let authenticated = !options.anonymous,
    executed = false;
  const raw = async (
    action: string,
    body?: any,
    _s?: AbortSignal,
    hook?: () => void,
  ): Promise<unknown> => {
    calls.push({ path: "passkey/" + action, body: copy(body ?? null) });
    if (action === "mode") return { available: true };
    if (action === "devices")
      return {
        ...copy(golden.view),
        version: executed ? 1 : 0,
        devices:
          executed && state.ownerStamp === "c".repeat(64)
            ? golden.view.devices
            : [],
      };
    if (action === "enroll-begin") return copy(golden.registration);
    if (action === "enroll-preview") return copy(golden.plan);
    if (action === "execute") {
      hook?.();
      executed = true;
      if (options.execute) return options.execute(body);
      return copy(golden.job);
    }
    if (action === "receipt")
      return options.receipt ? options.receipt(body) : copy(golden.job);
    if (action === "login-begin") return copy(golden.assertion);
    if (action === "login-finish") {
      hook?.();
      if (options.finish) return options.finish();
      authenticated = true;
      return { ok: true };
    }
    return { cancelled: true };
  };
  const request = async (path: string, body?: any) => {
    calls.push({ path, body: copy(body ?? null) });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") {
      if (executed && options.interruptState)
        throw new APIError("request_failed");
      if (!authenticated || options.stateFailure)
        throw new APIError("unauthorized");
      return copy(state);
    }
    if (path === "login") {
      authenticated = true;
      return { ok: true };
    }
    if (path === "logout") {
      authenticated = false;
      return { ok: true };
    }
    throw new APIError("not_found");
  };
  const h = harness(request, options.transaction, {
    components: ["./PasskeyLogin.vue", "./PasskeyManagement.vue"],
    routes: ["passkey"],
    origin: golden.plan.origin,
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
    api: {
      APIError,
      setExpectedSession: options.realTransport ? setExpectedSession : () => {},
    },
    imports: {
      "./passkey-api": {
        ...passkeyAPI,
        ...(options.api ?? {}),
        passkeyRequest: options.realTransport ? passkeyAPI.passkeyRequest : raw,
      },
      "./passkey-browser": {
        browserPasskeys: () => ({
          create: async () => proof("create"),
          get: options.get ?? (async () => proof("get")),
        }),
      },
    },
    expose: [
      "state",
      "authenticated",
      "prefs",
      "tab",
      "navigate",
      "mutations",
      "workspace",
      "publishState",
      "oidcIntentEpoch",
      ...(options.expose ?? []),
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return { h, v, state, calls, raw, root: () => v.exposed.value.testState };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-passkey"));
  await until(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-prepare" && !n.props.disabled),
  );
  await set(x.h.id("passkey-label"), golden.plan.label);
  await set(x.h.id("passkey-password"), "synthetic-only password");
  await click(x.h.id("passkey-prepare"));
  await until(() => x.h.nodes().some((n) => n.props.id === "passkey-review"));
}
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("passkey-review");
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        text(n) === messages.en.execute,
    );
  assert.ok(button);
  await click(button);
}
test("actual App mounts current SELF Passkey including viewer and settles only fresh original receipt", async (t) => {
  const x = setup(t, { viewer: true });
  await prepare(x);
  assert.equal(x.root().mutations.modules.passkey.awaiting, true);
  await apply(x);
  await until(() => x.calls.some((c) => c.path === "passkey/receipt"));
  assert.equal(x.calls.filter((c) => c.path === "passkey/execute").length, 1);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual App anonymous Passkey finish publishes only a fresh session state read", async (t) => {
  const x = setup(t, { anonymous: true });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  x.root().prefs.locale = "en";
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const before = x.calls.filter((c) => c.path === "state").length;
  await click(x.h.id("passkey-login-begin"));
  await until(() => x.root().authenticated.value);
  assert.equal(
    x.calls.filter((c) => c.path === "passkey/login-finish").length,
    1,
  );
  assert.equal(x.calls.filter((c) => c.path === "state").length, before + 1);
});

test("actual App known Passkey finish with failed state proof stays anonymous and offers check without replay", async (t) => {
  const x = setup(t, {
    anonymous: true,
    stateFailure: true,
    expose: ["passkeySessionCheckRequired"],
  });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  await click(x.h.id("passkey-login-begin"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-root-check-session"),
  );
  assert.equal(x.root().authenticated.value, false);
  assert.equal(
    x.calls.filter((c) => c.path === "passkey/login-finish").length,
    1,
  );
  await click(x.h.id("passkey-root-check-session"));
  assert.equal(x.root().authenticated.value, false);
  assert.equal(
    x.calls.filter((c) => c.path === "passkey/login-finish").length,
    1,
  );
});
test("actual App later auth intent suppresses stale browser finish before HTTP", async (t) => {
  let finish: (v: unknown) => void = () => {};
  const x = setup(t, {
    anonymous: true,
    get: () => new Promise((resolve) => (finish = resolve)),
  });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "passkey-login-username"),
  );
  await set(x.h.id("passkey-login-username"), "fixture-owner");
  const work = click(x.h.id("passkey-login-begin"));
  await flush();
  x.root().oidcIntentEpoch.value++;
  finish(proof("get"));
  await work;
  assert.equal(
    x.calls.filter((c) => c.path === "passkey/login-finish").length,
    0,
  );
  assert.equal(x.root().authenticated.value, false);
});
test("actual App Passkey unknown survives empty lists, generic jobs and newer same-owner book", async (t) => {
  const x = setup(t, {
    execute: () => {
      throw Error("lost");
    },
    expose: ["passkeyEvents", "passkeyRecoveries"],
  });
  await prepare(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.passkeyRecoveries.value[0]);
  assert.ok(original);
  r.passkeyEvents().unresolved([]);
  r.passkeyEvents()["mutation-state"](false, false, false);
  x.state.jobs = [copy(golden.job)];
  x.state.identityVersion = 2;
  x.state.sessionStamp = "b".repeat(64);
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.passkeyRecoveries.value.length, 1);
  assert.equal(r.mutations.unknown, true);
  r.passkeyEvents()["not-accepted"](original, {
    kind: "passkey.execute.not-accepted",
    code: "approval_expired",
    status: 400,
  });
  assert.equal(r.mutations.unknown, true);
  r.passkeyEvents().settled(original, { ...golden.job, extra: true });
  assert.equal(r.mutations.unknown, true);
  r.passkeyEvents().settled(original, golden.job);
  assert.equal(r.mutations.unknown, false);
});
test("actual App only opaque strict execute refusal proof can reject the exact Passkey attempt", async (t) => {
  const old = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response('{"code":"approval_expired"}', {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  try {
    const x = setup(t, {
      execute: (body: unknown) =>
        passkeyAPI.passkeyRequest("execute", body, undefined, () => {}),
      expose: ["passkeyRecoveries"],
    });
    await prepare(x);
    await apply(x);
    assert.equal(x.calls.filter((c) => c.path === "passkey/execute").length, 1);
    assert.equal(x.calls.filter((c) => c.path === "passkey/receipt").length, 0);
    assert.equal(x.root().passkeyRecoveries.value.length, 0);
    assert.equal(x.root().mutations.unknown, false);
  } finally {
    globalThis.fetch = old;
  }
});

test("actual installed Passkey root rejects unknown schema29 even with formal self capability", async (t) => {
  const x = setup(t);
  await flush();
  x.state.schema = 29;
  x.root().publishState(copy(x.state));
  await click(x.h.id("nav-passkey"));
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "passkey/devices").length, 0);
  assert.equal(
    x.h
      .nodes()
      .some((n) => n.props.id === "passkey-prepare" && !n.props.disabled),
    false,
  );
});

test("actual App Passkey canonical Response adapter accepts real Go registration COSE signed algorithms", async (t) => {
  const old = globalThis.fetch;
  const x = setup(t, { realTransport: true });
  globalThis.fetch = async (url, options) => {
    assert.match(String(url), /^\/api\/passkey\//);
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Session"],
      x.state.sessionStamp,
    );
    const body = options?.body ? JSON.parse(String(options.body)) : undefined;
    return new Response(
      JSON.stringify(await x.raw(String(url).slice(13), body)),
      { headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    await prepare(x);
    await apply(x);
    assert.equal(x.root().mutations.unknown, false);
    assert.equal(x.calls.filter((c) => c.path === "passkey/execute").length, 1);
    assert.equal(x.calls.filter((c) => c.path === "passkey/receipt").length, 1);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});

test("actual installed passkey remains usable under explicit Cloudflared schema28", async (t) => {
  const x = setup(t);
  await flush();
  x.state.schema = 28;
  x.root().publishState(copy(x.state));
  await click(x.h.id("nav-passkey"));
  await flush();
  assert.ok(x.calls.some((c) => c.path === "passkey/devices"));
});

test("lost passkey reply can find a later original job without repeating the change", async (t) => {
  const x = setup(t, {
    viewer: true,
    execute: () => {
      throw Error("lost");
    },
  });
  await prepare(x);
  await apply(x);
  await flush();
  const button = "passkey-find-original";
  const read = "passkey-read-" + golden.plan.id;
  assert.equal(x.h.id(read).props.disabled, true);
  const before = x.calls.length;
  x.state.jobs = [copy(golden.job), copy(golden.job)];
  await click(x.h.id(button));
  await flush();
  assert.equal(x.h.id(read).props.disabled, true);
  assert.equal(x.root().mutations.unknown, true);
  x.state.jobs = [copy(golden.job)];
  await click(x.h.id(button));
  await flush();
  assert.deepEqual(
    x.calls.slice(before).map((c) => c.path),
    ["state", "state"],
  );
  assert.equal(x.h.id(read).props.disabled, false);
  assert.equal(x.root().mutations.unknown, true);
  await click(x.h.id(read));
  await flush();
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "passkey/execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "passkey/receipt").length, 1);
});

for (const mode of ["confirmed", "pending", "other owner"] as const)
  test(
    "passkey page independently recovers interrupted state read · " + mode,
    async (t) => {
      let answered = mode !== "pending";
      const options = {
        interruptState: true,
        expose: ["stateReadStatus"],
        receipt: async () => {
          if (!answered) throw new APIError("request_failed");
          return copy(golden.job);
        },
      };
      const x = setup(t, options);
      await prepare(x);
      await apply(x);
      await until(() => x.root().stateReadStatus.value === "failed");
      await flush();
      const before = x.calls.length;
      assert.ok(!x.h.nodes().some((n) => n.props.id === "passkey-prepare"));
      assert.equal(
        text(x.h.id("passkey-refresh-devices")),
        "Check current session",
      );
      await click(x.h.id("passkey-refresh-devices"));
      await flush();
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.path),
        ["state"],
        "failed account refresh requires only a fresh session check",
      );
      assert.equal(x.root().stateReadStatus.value, "failed");
      options.interruptState = false;
      if (mode === "other owner") {
        x.state.sessionStamp = "d".repeat(64);
        x.state.ownerStamp = "e".repeat(64);
      }
      await click(x.h.id("passkey-refresh-devices"));
      await flush();
      assert.equal(x.root().stateReadStatus.value, "current");
      if (mode === "other owner") {
        assert.ok(
          !x.h.nodes().some((n) => n.props.id === "passkey-inventory-query"),
        );
        assert.ok(
          !x.h
            .nodes()
            .some((n) => n.text?.includes("Original operation confirmed")),
        );
        assert.ok(
          !x.h
            .nodes()
            .some((n) => n.props.id === "passkey-read-" + golden.job.planId),
        );
      } else {
        assert.deepEqual(
          x.calls.slice(before).map((c) => c.path),
          ["state", "state"],
        );
        if (mode === "pending") {
          answered = true;
          assert.equal(x.root().mutations.unknown, true);
          await click(x.h.id("passkey-read-" + golden.job.planId));
          await flush();
          assert.equal(
            x.calls.filter((c) => c.path === "passkey/receipt").length,
            2,
          );
        } else {
          await click(x.h.id("passkey-refresh-devices"));
          await flush();
          assert.deepEqual(
            x.calls.slice(before).map((c) => c.path),
            ["state", "state", "passkey/devices"],
          );
          assert.equal(
            x.calls.filter((c) => c.path === "passkey/receipt").length,
            1,
          );
        }
        assert.equal(x.root().mutations.unknown, false);
        assert.ok(
          x.h
            .nodes()
            .some((n) => n.text?.includes("Original operation confirmed")),
        );
        assert.ok(
          x.h.nodes().some((n) => n.props.id === "passkey-inventory-query"),
        );
      }
      for (const action of ["enroll-begin", "enroll-preview", "execute"])
        assert.equal(
          x.calls.filter((c) => c.path === "passkey/" + action).length,
          1,
        );
    },
  );
