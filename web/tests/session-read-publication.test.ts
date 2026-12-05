// Actual App function bodies with modeled refs, synchronous auth watcher and reset.
// This does not mount Vue or qualify browser scheduling.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import { assertGrpcStateBoundary } from "../src/grpc-model.ts";
import { assertMCPStateBoundary } from "../src/mcp-model.ts";
import { SessionReadGate } from "../src/session-read-gate.ts";
import { SessionWorkspace } from "../src/login-model.ts";
import { MutationRegistry } from "../src/mutation-registry.ts";
import { accountRoute } from "../src/account-access-model.ts";
import { APIError, managementHeaders, setExpectedSession } from "../src/api.ts";
import {
  serviceReceiptJob,
  serviceReceiptOutcome,
} from "../src/service-receipt.ts";
import type { State } from "../src/api.ts";

type Entry = "refresh" | "restoreBrowserSession";
function deferred<T>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
const app = readFileSync(new URL("../src/App.vue", import.meta.url), "utf8");
const script = app.split('<script setup lang="ts">')[1]?.split("</script>")[0];
if (!script) throw new Error("App script setup is missing");
function extract(name: string) {
  const starts = script!.match(
    new RegExp(`^(?:async )?function ${name}\\(`, "gm"),
  );
  if (starts?.length !== 1) throw new Error(`Expected one actual App ${name}`);
  const body = script!.match(
    new RegExp(`^(?:async )?function ${name}\\([^]*?^}`, "m"),
  );
  if (!body) throw new Error(`Cannot extract complete App ${name}`);
  return body[0];
}
const names = [
  "refresh",
  "restoreBrowserSession",
  "publishState",
  "onError",
  "reconcileReceipts",
  "acceptServiceReceipt",
];
const actual = stripTypeScriptTypes(names.map(extract).join("\n"));
const ref = <T>(value: T) => ({ value });
function loaded(session = "a", owner = "b", version = 1): State {
  return {
    sessionStamp: session.repeat(64),
    ownerStamp: owner.repeat(64),
    version,
    appliedVersion: version,
    identityVersion: 1,
    canWrite: true,
    canManageAccounts: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  } as State;
}
function setup() {
  const sessionState = new SessionReadGate(),
    mutations = new MutationRegistry();
  const stateReadStatus = ref("idle");
  const state = ref(loaded()),
    sessionStamp = ref(""),
    sessionViewKey = ref("");
  const tab = ref("overview"),
    plan = ref<unknown>(null),
    errorCode = ref("");
  const notice = ref(""),
    uncertainPlan = ref(""),
    rootReceipt = ref(null);
  const executingReceipt = ref(""),
    editingName = ref(""),
    key = ref("");
  let signedIn = false,
    auditClears = 0,
    requests = 0,
    jobClears = 0,
    jobPrepared = false;
  let request = () => Promise.resolve(loaded());
  type Context = { modules: MutationRegistry["modules"]; uncertain: string };
  const workspace = new SessionWorkspace<Context>(
    () => {
      mutations.signedOut();
      return {
        modules: structuredClone(mutations.modules),
        uncertain: uncertainPlan.value,
      };
    },
    (context) => {
      // Narrow model of resetSessionViews: preserve its synchronous invalidation,
      // session-header clearing, receipt restoration and displayed read/error reset.
      sessionState.invalidate();
      setExpectedSession("");
      sessionStamp.value = sessionViewKey.value = "";
      state.value = { ...loaded(), version: 0, jobs: [] };
      stateReadStatus.value = "idle";
      plan.value = null;
      mutations.modules = context.modules;
      uncertainPlan.value = context.uncertain;
      errorCode.value = notice.value = "";
    },
    () => ({ modules: {}, uncertain: "" }),
  );
  const authenticated = {
    get value() {
      return signedIn;
    },
    set value(value: boolean) {
      const changed = value !== signedIn;
      signedIn = value;
      // Model App's flush:sync authenticated watcher, not Vue's scheduler.
      if (changed && !value) workspace.clear();
    },
  };
  const functions = runInNewContext(actual + `\n({ ${names.join(", ")} })`, {
    sessionState,
    stateReadStatus,
    workspace,
    mutations,
    state,
    sessionStamp,
    sessionViewKey,
    tab,
    plan,
    errorCode,
    notice,
    uncertainPlan,
    rootReceipt,
    executingReceipt,
    editingName,
    key,
    authenticated,
    form: { name: "" },
    accountRoute,
    assertGrpcStateBoundary,
    assertMCPStateBoundary,
    APIError,
    setExpectedSession,
    serviceReceiptJob,
    serviceReceiptOutcome,
    clearAuditArtifact: () => {
      auditClears++;
    },
    // Modeled dependency only: real refresh/publish call the job URL owner.
    clearJobHistoryArtifact: () => {
      jobClears++;
      jobPrepared = false;
    },
    api: (path: string) => {
      assert.equal(path, "state");
      requests++;
      return request(); // Return the actual promise, without an async wrapper.
    },
  }) as Record<
    Entry | "publishState" | "onError",
    (value?: unknown) => Promise<void> | void
  >;
  const snapshot = () => ({
    readStatus: stateReadStatus.value,
    version: state.value.version,
    stamp: sessionStamp.value,
    key: sessionViewKey.value,
    owner: workspace.owner,
    headers: managementHeaders(),
    authenticated: authenticated.value,
    error: errorCode.value,
    notice: notice.value,
  });
  return {
    ...functions,
    sessionState,
    workspace,
    mutations,
    state,
    errorCode,
    notice,
    authenticated,
    snapshot,
    get requests() {
      return requests;
    },
    get auditClears() {
      return auditClears;
    },
    get jobClears() {
      return jobClears;
    },
    get jobPrepared() {
      return jobPrepared;
    },
    prepareJob: () => {
      jobPrepared = true;
    },
    request: (next: () => Promise<State>) => {
      request = next;
    },
  };
}

for (const entry of ["refresh", "restoreBrowserSession"] as const) {
  for (const boundary of [
    "signout",
    "unauthorized",
    "relogin",
    "unmount",
  ] as const) {
    for (const outcome of ["success", "unauthorized", "other-error"] as const) {
      test(`actual ${entry}: settled ${outcome} cannot cross queued ${boundary}`, async (t) => {
        t.after(() => setExpectedSession(""));
        const h = setup(),
          transport = deferred<State>();
        h.publishState(loaded());
        h.request(() => transport.promise);
        const pending = h[entry]();
        if (outcome === "success") transport.resolve(loaded("c", "d", 99));
        else
          transport.reject(
            new APIError(outcome === "unauthorized" ? outcome : "conflict"),
          );
        let expected!: ReturnType<typeof h.snapshot>;
        queueMicrotask(() => {
          if (boundary === "signout") {
            h.sessionState.invalidate();
            h.authenticated.value = false;
          } else if (boundary === "unauthorized")
            h.onError(new APIError("unauthorized"));
          else if (boundary === "relogin") {
            h.authenticated.value = false;
            h.publishState(loaded("e", "f", 2));
          } else {
            h.sessionState.invalidate();
            h.workspace.clear();
          }
          expected = h.snapshot();
        });
        await pending;
        assert.deepEqual(h.snapshot(), expected);
        assert.equal(h.requests, 1, "no request replay");
        assert.equal(h.auditClears, entry === "refresh" ? 1 : 0);
      });
    }
  }
  for (const outcome of ["success", "unauthorized", "other-error"] as const) {
    test(`actual ${entry}: newer read supersedes queued old ${outcome}`, async (t) => {
      t.after(() => setExpectedSession(""));
      const h = setup(),
        old = deferred<State>(),
        newer = deferred<State>();
      h.publishState(loaded());
      h.request(() => old.promise);
      const pending = h[entry]();
      if (outcome === "success") old.resolve(loaded("c", "d", 99));
      else
        old.reject(
          new APIError(outcome === "unauthorized" ? outcome : "conflict"),
        );
      let next: Promise<void> | void, expected!: ReturnType<typeof h.snapshot>;
      queueMicrotask(() => {
        h.request(() => newer.promise);
        next = h.refresh();
        expected = h.snapshot();
      });
      await pending;
      assert.deepEqual(h.snapshot(), expected);
      newer.resolve(loaded("e", "f", 2));
      await next!;
      assert.equal(h.state.value.version, 2);
      assert.equal(managementHeaders()["X-Happy-Session"], "e".repeat(64));
      assert.equal(h.authenticated.value, true);
      assert.equal(h.errorCode.value, "");
      assert.equal(h.requests, 2);
    });
  }
  test(`actual ${entry}: legitimate session adoption still reconciles restored receipts`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup();
    h.publishState(loaded());
    h.mutations.receipt("ddns", "original-plan");
    h.mutations.state("ddns", false, true, false);
    const next = loaded("c", "b", 2);
    next.jobs = [
      { planId: "original-plan", status: "succeeded" },
    ] as State["jobs"];
    h.request(() => Promise.resolve(next));
    await h[entry]();
    assert.equal(h.mutations.modules.ddns?.receipt, "");
    assert.equal(h.mutations.unknown, false);
    assert.equal(h.notice.value, "succeeded");
    assert.equal(h.state.value.version, 2);
    assert.equal(managementHeaders()["X-Happy-Session"], "c".repeat(64));
  });
  test(`actual ${entry}: initial adoption publishes state and session header`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup();
    await h[entry]();
    assert.equal(h.state.value.version, 1);
    assert.equal(h.authenticated.value, true);
    assert.equal(managementHeaders()["X-Happy-Session"], "a".repeat(64));
  });
  for (const code of ["unauthorized", "conflict"]) {
    test(`actual ${entry}: current ${code} keeps entry-specific policy`, async (t) => {
      t.after(() => setExpectedSession(""));
      const h = setup();
      h.publishState(loaded());
      h.request(() => Promise.reject(new APIError(code)));
      await h[entry]();
      const ignored =
        entry === "restoreBrowserSession" && code === "unauthorized";
      assert.equal(h.authenticated.value, code !== "unauthorized" || ignored);
      assert.equal(
        h.errorCode.value,
        ignored ? "" : code === "unauthorized" ? "session_ended" : code,
      );
    });
  }
  test(`actual ${entry}: different owner does not inherit old receipts`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup();
    h.publishState(loaded());
    h.mutations.receipt("ddns", "old-owner-plan");
    h.request(() => Promise.resolve(loaded("c", "d", 2)));
    await h[entry]();
    assert.deepEqual(h.mutations.modules, {});
    assert.equal(h.notice.value, "");
    assert.equal(h.workspace.owner, "d".repeat(64));
  });
  test(`actual ${entry}: synchronous transport throw follows current error policy`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup();
    h.publishState(loaded());
    h.request(() => {
      throw new Error("transport");
    });
    await h[entry]();
    assert.equal(h.errorCode.value, "request_failed");
    assert.equal(h.authenticated.value, true);
    assert.equal(h.requests, 1);
  });
  test(`actual ${entry}: consumer unauthorized after adoption keeps entry policy`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup(),
      next = loaded("c", "d", 2);
    Object.defineProperty(next, "jobs", {
      get() {
        // Inject at the consumer phase, after real boundary validation/adoption.
        if (h.state.value !== next) return [];
        throw new APIError("unauthorized");
      },
    });
    h.request(() => Promise.resolve(next));
    await h[entry]();
    assert.equal(h.authenticated.value, entry === "restoreBrowserSession");
    assert.equal(
      h.errorCode.value,
      entry === "restoreBrowserSession" ? "" : "session_ended",
    );
  });
  test(`actual ${entry}: consumer error after adoption invalidates still reaches onError`, async (t) => {
    t.after(() => setExpectedSession(""));
    const h = setup(),
      next = loaded("c", "d", 2);
    Object.defineProperty(next, "jobs", {
      get() {
        // Inject at the consumer phase, after real boundary validation/adoption.
        if (h.state.value !== next) return [];
        throw new APIError("conflict");
      },
    });
    h.request(() => Promise.resolve(next));
    await h[entry]();
    assert.equal(h.state.value.version, 2);
    assert.equal(h.errorCode.value, "conflict");
    assert.equal(h.requests, 1);
  });
}

// The old publication assertions above remain unchanged. This checks only the
// newly injected local cleanup dependency, not Vue or native URL delivery.
test("actual refresh initiation and authorized publication synchronously clear job artifact", async (t) => {
  t.after(() => setExpectedSession(""));
  const h = setup(),
    transport = deferred<State>();
  h.publishState(loaded());
  h.prepareJob();
  const before = h.jobClears;
  h.request(() => transport.promise);
  const pending = h.refresh();
  assert.equal(h.jobPrepared, false, "cleared before awaiting transport");
  assert.equal(h.jobClears, before + 1);
  h.prepareJob(); // Capturing the still-authorized loaded page is allowed.
  transport.resolve(loaded("a", "b", 2));
  await pending;
  assert.equal(h.jobPrepared, false, "same-session replacement also clears");
  assert.equal(h.jobClears, before + 2);
});
