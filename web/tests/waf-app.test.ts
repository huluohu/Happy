/* eslint-disable @typescript-eslint/no-explicit-any -- Actual mounted App owns session, route and transport boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import {
  APIError,
  ManagementAPIError,
  wafManagementRequest,
  setExpectedSession,
} from "../src/api.ts";
import { wafPolicyDraft, wafReceiptKey } from "../src/waf-model.ts";
import { messages } from "../src/locales.ts";
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function setup(t: test.TestContext, options: any = {}) {
  const service = {
    name: "protected-http",
    kind: "http",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
  };
  const state: any = {
    schema: 25,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 3,
    version: 7,
    appliedVersion: 7,
    canWrite: true,
    canManageAccounts: options.scoped ? false : true,
    writeBlocked: false,
    services: [service],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  let generation = 0;
  const calls: any[] = [];
  let policy = wafPolicyDraft();
  let view: any = {
    service: service.name,
    version: 7,
    enabled: false,
    status: "unconfigured",
    digest: "",
    engine: "coraza-v3.8.1",
    revision: 0,
    historyLimit: 8,
    versions: [],
    requests: 0,
    blocked: 0,
    last: { digest: "", mode: "", blocked: false, matches: null },
    restartLocked: false,
    ledgerRemaining: 16,
    ...options.view,
  };
  const plan = () => ({
    id: (generation === 1 ? "2" : "4").repeat(48),
    actor: "e".repeat(64),
    operation: "http.waf",
    identityVersion: state.identityVersion,
    version: state.version,
    before: service,
    after: service,
    expires: new Date(Date.now() + 60000).toISOString(),
    digest: "c".repeat(64),
    cancelled: false,
    waf: {
      service: service.name,
      enabled: true,
      digest: "d".repeat(64),
      engine: "coraza-v3.8.1",
      mode: policy.mode,
      rules: policy.rules.length,
      exceptions: policy.exceptions?.length ?? 0,
      specDigest: "f".repeat(64),
      restartRestore: view.restartLocked,
      policy,
    },
  });
  const job = () => ({
    id: "3".repeat(48),
    planId: (generation === 1 ? "2" : "4").repeat(48),
    actor: "actor-" + "e".repeat(24),
    operation: "http.waf",
    service: service.name,
    digest: "c".repeat(64),
    version: state.version + 1,
    status: "succeeded",
    at: "2026-11-17T10:20:30Z",
  });
  const request = async (path: string, body?: any) => {
    calls.push({ path, body: copy(body ?? null) });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return copy(state);
    if (path.startsWith("http/waf?")) return copy(view);
    if (path === "http/waf/stage") {
      policy = copy(body.policy);
      return {
        id: "1".repeat(48),
        service: service.name,
        digest: "d".repeat(64),
        version: state.version,
        expires: new Date(Date.now() + 60000).toISOString(),
      };
    }
    if (path === "http/waf/preview") {
      generation++;
      return copy(plan());
    }
    if (path === "http/waf/execute") {
      if (options.execute) return options.execute(body);
      return job();
    }
    if (path === "http/waf/receipt")
      return options.receipt ? options.receipt(body) : job();
    throw new APIError("not_found");
  };
  let uuid = 0;
  const h = harness(request, options.transaction, {
    randomUUID: () =>
      `12345678-1234-1234-1234-${String(++uuid).padStart(12, "0")}`,
    components: ["./WAFManagement.vue"],
    routes: ["waf", "dlna"],
    api: {
      APIError,
      setExpectedSession: options.realTransport ? setExpectedSession : () => {},
      wafManagementRequest: options.realTransport
        ? wafManagementRequest
        : (
            path: string,
            body: unknown,
            _owner: string,
            _signal?: AbortSignal,
            onDispatch?: () => boolean | void,
          ) =>
            onDispatch?.() === false
              ? Promise.resolve(undefined)
              : request(path, body),
    },
    expose: [
      "state",
      "authenticated",
      "tab",
      "navigate",
      "mutations",
      "publishState",
      "workspace",
      "moduleEvents",
      "prefs",
      ...(options.expose ?? []),
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    state,
    calls,
    job,
    root: () => v.exposed.value.testState,
    request,
    setView: (v: any) => (view = v),
  };
}
async function read(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-waf"));
  await set(x.h.id("waf-service"), "protected-http");
  await click(x.h.id("waf-read"));
}
async function prepare(x: ReturnType<typeof setup>) {
  await x.h.id("waf-form").props.onSubmit({ preventDefault() {} });
  await flush();
}
async function apply(x: ReturnType<typeof setup>) {
  const button = x.h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute);
  assert.ok(button);
  await click(button);
}
test("actual App mounts WAF, dispatches dedicated controls and settles only fresh typed receipt", async (t) => {
  const x = setup(t);
  await read(x);
  assert.ok(x.h.id("waf-heading"));
  await prepare(x);
  assert.ok(x.h.id("waf-review"));
  assert.equal(x.root().mutations.modules.waf.awaiting, true);
  await apply(x);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/receipt").length, 1);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual App does not require unrestricted account management for HTTP-scoped WAF owner", async (t) => {
  const x = setup(t, { scoped: true });
  await read(x);
  await prepare(x);
  assert.ok(x.h.id("waf-review"));
  await apply(x);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 1);
});
test("actual App WAF strict execute400 rejects only that dispatched tuple", async (t) => {
  const x = setup(t, {
    execute: () => {
      throw new ManagementAPIError("storage_limit", 400);
    },
  });
  await read(x);
  await prepare(x);
  await apply(x);
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/receipt").length, 0);
});
test("actual App retains WAF unknown across empty events, same-owner session/book and refuses generic Job settlement", async (t) => {
  const x = setup(t, {
    execute: () => {
      throw Error("lost");
    },
    expose: ["wafEvents", "wafRecovery", "wafContext"],
  });
  await read(x);
  await prepare(x);
  await apply(x);
  const r = x.root();
  assert.equal(r.mutations.unknown, true);
  const saved = copy(r.wafRecovery.value.receipts);
  r.wafEvents().recovery({ receipts: [] });
  r.wafEvents().receipts([]);
  r.wafEvents()["mutation-state"](false, false, false);
  assert.equal(r.wafRecovery.value.receipts.length, 1);
  assert.equal(r.mutations.unknown, true);
  x.state.jobs = [x.job()];
  x.state.identityVersion = 4;
  x.state.sessionStamp = "f".repeat(64);
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.wafRecovery.value.receipts.length, 1);
  assert.deepEqual(r.wafRecovery.value.receipts, saved);
  assert.equal(r.mutations.unknown, true);
  r.wafEvents().settled({ ...saved[0], service: "another-http" }, x.job());
  assert.equal(r.mutations.unknown, true);
  r.wafEvents().settled(wafReceiptKey(saved[0]), { ...x.job(), future: true });
  assert.equal(r.mutations.unknown, true);
  r.wafEvents().settled(wafReceiptKey(saved[0]), x.job());
  assert.equal(r.mutations.unknown, false);
  assert.equal(r.wafRecovery.value.receipts.length, 0);
});
test("actual App WAF recovery is fresh-read/service-bound and old unknown survives a new accepted recovery", async (t) => {
  let fail = true;
  const x = setup(t, {
    execute: () => {
      if (fail) throw Error("lost");
      return x.job();
    },
    expose: ["wafEvents", "wafRecovery", "canRecoverWAF", "wafContext"],
  });
  await read(x);
  await prepare(x);
  await apply(x);
  const r = x.root(),
    old = copy(r.wafRecovery.value.receipts[0]);
  const view = {
    service: "protected-http",
    version: 7,
    enabled: false,
    status: "unknown",
    digest: "",
    engine: "coraza-v3.8.1",
    revision: 0,
    historyLimit: 8,
    versions: [],
    requests: 0,
    blocked: 0,
    last: { digest: "", mode: "", blocked: false, matches: null },
    restartLocked: true,
    ledgerRemaining: 15,
  };
  x.setView(view);
  await click(x.h.id("waf-read"));
  const intent = {
    service: "protected-http",
    spec: x.state.services[0],
    read: view,
    context: r.wafContext(),
    originals: [old],
  };
  delete (intent.originals[0] as any).jobId;
  delete (intent.originals[0] as any).jobAt;
  delete (intent.originals[0] as any).state;
  assert.equal(r.canRecoverWAF(intent), true);
  assert.equal(r.canRecoverWAF({ ...intent, service: "not-protected" }), false);
  assert.equal(
    r.canRecoverWAF({ ...intent, read: { ...view, ledgerRemaining: 0 } }),
    false,
  );
  r.moduleEvents("rclone")["mutation-state"](false, false, true);
  await flush();
  assert.equal(r.canRecoverWAF(intent), false);
  r.moduleEvents("rclone")["mutation-state"](false, false, false);
  await flush();
  await click(x.h.id("waf-read"));
  assert.equal(
    x.h.id("waf-begin-recovery").props.disabled,
    false,
    JSON.stringify({
      c: r.wafContext(),
      saved: r.wafRecovery.value,
      can: r.canRecoverWAF({ ...intent, context: r.wafContext() }),
    }),
  );
  await click(x.h.id("waf-begin-recovery"));
  assert.equal(x.h.id("waf-prepare").props.disabled, false);
  await prepare(x);
  assert.ok(
    x.h.nodes().some((n) => n.props.id === "waf-review"),
    JSON.stringify(x.calls),
  );
  fail = false;
  await apply(x);
  assert.equal(r.wafRecovery.value.receipts.length, 1);
  assert.equal(r.wafRecovery.value.receipts[0].planId, old.planId);
  assert.equal(r.mutations.unknown, true);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 2);
});
test("actual App queued WAF confirm rechecks live route before HTTP or detached evidence", async (t) => {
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
    expose: ["wafRecovery"],
  });
  await read(x);
  await prepare(x);
  hold = true;
  const work = apply(x);
  await flush();
  assert.ok(release);
  x.root().navigate("overview");
  release!();
  await work;
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 0);
  assert.equal(x.root().wafRecovery.value?.receipts.length ?? 0, 0);
  assert.equal(x.root().mutations.unknown, false);
});

test("actual App WAF uses canonical strict streamed Response adapter without a parallel session source", async (t) => {
  const old = globalThis.fetch;
  const x = setup(t, { realTransport: true });
  globalThis.fetch = async (url, options) => {
    assert.match(String(url), /^\/api\/http\/waf/);
    assert.equal(options?.credentials, "same-origin");
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Session"],
      x.state.sessionStamp,
    );
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Owner"],
      undefined,
    );
    const body = options?.body ? JSON.parse(String(options.body)) : undefined;
    const value = await x.request(String(url).slice(5), body);
    return new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    await read(x);
    assert.ok(
      x.h.nodes().some((n) => n.props.id === "waf-form"),
      JSON.stringify({
        calls: x.calls,
        text: x.h
          .nodes()
          .map((n) => n.text)
          .filter(Boolean)
          .slice(-25),
      }),
    );
    await prepare(x);
    await apply(x);
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      1,
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/receipt").length,
      1,
    );
    assert.equal(x.root().mutations.unknown, false);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});

test("actual App accepts WAF on installed AutoDNS schema 36, not reserved or proof-only numbers", async (t) => {
  const x = setup(t, { scoped: true, realTransport: true });
  t.after(() => setExpectedSession(""));
  t.mock.method(globalThis, "fetch", async (url: string, opts: RequestInit) => {
    assert.ok(url.startsWith("/api/http/waf"));
    assert.equal(
      new Headers(opts.headers).get("X-Happy-Session"),
      x.state.sessionStamp,
    );
    return Response.json(
      await x.request(
        url.slice(5),
        opts.body ? JSON.parse(String(opts.body)) : undefined,
      ),
    );
  });
  await flush();
  const root = x.root();
  x.state.canManageMCPGrants = false;
  x.state.schema = 36;
  root.publishState(copy(x.state));
  await read(x);
  assert.ok(x.h.id("waf-form"));
  await prepare(x);
  assert.ok(x.h.id("waf-review"));
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 0);
  await apply(x);
  await flush();
  const paths = () =>
    x.calls.filter((c) => c.path.startsWith("http/waf")).map((c) => c.path);
  assert.deepEqual(paths(), [
    "http/waf?service=protected-http",
    "http/waf/stage",
    "http/waf/preview",
    "http/waf/execute",
    "http/waf/receipt",
  ]);
  assert.equal(root.mutations.unknown, false);
  for (const schema of [29, 30]) {
    delete x.state.canManageMCPGrants;
    x.state.schema = schema;
    root.publishState(copy(x.state));
    await flush();
    assert.equal(x.h.id("waf-read").props.disabled, true);
    await click(x.h.id("waf-read"));
    assert.equal(paths().length, 5);
  }
  assert.throws(
    () => root.publishState({ ...copy(x.state), schema: 37 }),
    /mcp_invalid_response/,
  );
});
test("actual App checks an existing WAF receipt after the AutoDNS schema transition without replay", async (t) => {
  const prior: { job: unknown } = { job: undefined };
  const x = setup(t, {
    expose: ["wafRecovery"],
    receipt: () => {
      if (!prior.job) throw Error("lost");
      return prior.job;
    },
  });
  await flush();
  const root = x.root();
  x.state.canManageMCPGrants = false;
  x.state.schema = 35;
  root.publishState(copy(x.state));
  await read(x);
  await prepare(x);
  await apply(x);
  await flush();
  const saved = copy(root.wafRecovery.value.receipts);
  assert.equal(saved.length, 1);
  assert.equal(saved[0].jobId, x.job().id);
  prior.job = x.job();
  x.state.jobs = [prior.job];
  x.state.version = x.state.appliedVersion = saved[0].version;
  x.state.schema = 36;
  root.publishState(copy(x.state));
  await flush();
  assert.deepEqual(copy(root.wafRecovery.value.receipts), saved);
  const check = x.h.id("waf-check-" + saved[0].planId);
  assert.equal(check.props.disabled, false);
  await click(check);
  await flush();
  assert.equal(root.mutations.unknown, false);
  assert.equal(root.wafRecovery.value.receipts.length, 0);
  assert.equal(x.calls.filter((c) => c.path === "http/waf/execute").length, 1);
  assert.deepEqual(
    x.calls.filter((c) => c.path === "http/waf/receipt").map((c) => c.body),
    [{ jobId: saved[0].jobId }, { jobId: saved[0].jobId }],
  );
});

for (const [field, value] of Object.entries({
  identityVersion: 4,
  version: 9,
  id: "6".repeat(48),
  at: "2026-11-17T10:20:31Z",
  actor: "actor-" + "7".repeat(24),
})) {
  test(
    "actual App checks the discovered WAF job's " +
      field +
      " after a lost execute response",
    async (t) => {
      let response: unknown;
      const x = setup(t, {
        scoped: true,
        realTransport: true,
        expose: ["wafRecovery"],
        execute: () => {
          throw Error("lost");
        },
        receipt: () => {
          if (
            x.state[field] !== value &&
            (field === "identityVersion" || field === "version")
          ) {
            x.state[field] = value;
            if (field === "version") x.state.appliedVersion = value;
            x.root().publishState(copy(x.state));
          }
          return response;
        },
      });
      t.after(() => setExpectedSession(""));
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, opts: RequestInit) => {
          assert.ok(url.startsWith("/api/http/waf"));
          assert.equal(
            new Headers(opts.headers).get("X-Happy-Session"),
            x.state.sessionStamp,
          );
          return Response.json(
            await x.request(
              url.slice(5),
              opts.body ? JSON.parse(String(opts.body)) : undefined,
            ),
          );
        },
      );
      await read(x);
      await prepare(x);
      await apply(x);
      await flush();
      const root = x.root(),
        saved = copy(root.wafRecovery.value.receipts),
        job = x.job();
      assert.equal(saved[0].jobId, "");
      x.state.jobs = [job];
      x.state.version = x.state.appliedVersion = job.version;
      root.publishState(copy(x.state));
      await flush();
      const check = async () => {
        await click(x.h.id("waf-check-" + job.planId));
        await flush();
      };
      response =
        field === "identityVersion" || field === "version"
          ? job
          : { ...job, [field]: value };
      await check();
      assert.equal(
        x.calls.filter((c) => c.path === "http/waf/receipt").length,
        1,
      );
      assert.equal(root.mutations.unknown, true);
      assert.deepEqual(copy(root.wafRecovery.value.receipts), saved);
      response = job;
      await check();
      assert.equal(root.mutations.unknown, false);
      assert.equal(root.wafRecovery.value.receipts.length, 0);
      assert.equal(
        x.calls.filter((c) => c.path === "http/waf/execute").length,
        1,
      );
      assert.deepEqual(
        x.calls.filter((c) => c.path === "http/waf/receipt").map((c) => c.body),
        [{ jobId: job.id }, { jobId: job.id }],
      );
    },
  );
}
