import test from "node:test";
import assert from "node:assert/strict";
import { readRunningBuild, setExpectedSession } from "../src/api.ts";
import { decodeRunningBuild } from "../src/running-build-model.ts";
import { flush, harness, click } from "./auth-static-harness.ts";

const owned = {
  goVersion: "go1.27.4",
  goos: "linux",
  goarch: "arm64",
  revision: "a".repeat(40),
  source: "clean",
};
test("running build reads one explicit exact owner request and never displays late authority", async (t) => {
  let scope = "a".repeat(64) + ":1",
    calls = 0;
  let complete!: (value: unknown) => void;
  const pending = new Promise<unknown>((resolve) => {
    complete = resolve;
  });
  const host = harness(async () => {
    throw Error("no generic transport");
  });
  const view = host.mount("RunningBuildView.vue", {
    scope,
    currentScope: () => scope,
    locale: "en",
    request: () => (++calls === 1 ? Promise.resolve(owned) : pending),
  });
  t.after(() => view.app.unmount());
  await flush();
  assert.equal(calls, 0);
  await click(host.id("running-build-read"));
  assert.equal(calls, 1);
  assert.equal(host.id("running-build-revision").text, owned.revision);
  const late = click(host.id("running-build-read"));
  await flush();
  scope = "";
  view.props.scope = scope;
  complete(owned);
  await late;
  assert.equal(calls, 2);
  assert.equal(
    host.nodes().some((n) => n.props.id === "running-build-revision"),
    false,
  );
});

test("bounded current-session GET binds the exact source and decodes only canonical build facts", async (t) => {
  const stamp = "2".repeat(64);
  t.after(() => setExpectedSession(""));
  setExpectedSession(stamp);
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(input, "/api/management/build");
      assert.equal(init?.method, "GET");
      assert.equal(init?.body, undefined);
      assert.equal(init?.redirect, "error");
      assert.equal(init?.credentials, "same-origin");
      assert.equal(init?.mode, "same-origin");
      assert.equal(init?.cache, "no-store");
      assert.equal(new Headers(init?.headers).get("X-Happy-Session"), stamp);
      return Response.json(owned);
    },
  );
  const signal = new AbortController().signal;
  await assert.rejects(readRunningBuild("3".repeat(64), signal));
  assert.equal(fetch.mock.callCount(), 0);
  assert.deepEqual(
    decodeRunningBuild(await readRunningBuild(stamp, signal)),
    owned,
  );
  assert.equal(fetch.mock.callCount(), 1);
  assert.throws(() =>
    decodeRunningBuild({ ...owned, modulePath: "never display" }),
  );
  assert.throws(() =>
    decodeRunningBuild({ ...owned, revision: "unknown", source: "clean" }),
  );
  assert.deepEqual(
    decodeRunningBuild({ ...owned, revision: "unknown", source: "unknown" }),
    {
      ...owned,
      revision: "unknown",
      source: "unknown",
    },
  );
});

test("actual Settings shows running build only for fresh enrolled owners and dispatches no startup read", async (t) => {
  const state = {
    schema: 33,
    version: 0,
    appliedVersion: 0,
    identityVersion: 1,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: true,
    canWrite: true,
    canEditProfile: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  let calls = 0;
  const host = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return { ...state };
      throw Error("unexpected path");
    },
    undefined,
    {
      components: ["./RunningBuildView.vue"],
      api: {
        readRunningBuild: async (stamp: string) => {
          assert.equal(stamp, state.sessionStamp);
          calls++;
          if (calls === 2) throw Error("offline");
          return calls === 1 ? owned : { ...owned, revision: "d".repeat(40) };
        },
      },
      expose: ["stateReadStatus", "state", "authenticated"],
    },
  );
  const view = host.mount("App.vue");
  t.after(() => view.app.unmount());
  const root = view.exposed.value.testState;
  for (let i = 0; i < 40 && !root.authenticated.value; i++) await flush();
  assert.equal(root.authenticated.value, true);
  assert.equal(calls, 0);
  await click(host.id("nav-settings"));
  assert.equal(calls, 0);
  await click(host.id("running-build-read"));
  assert.equal(calls, 1);
  assert.equal(host.id("running-build-revision").text, owned.revision);
  host.setVisibility("hidden");
  await flush();
  host.setVisibility("visible");
  await flush();
  const showsRevision = () => host.nodes().some(
    (n) => n.props.id === "running-build-revision",
  );
  assert.equal(showsRevision(), false);
  assert.equal(calls, 1);
  await click(host.id("running-build-read"));
  assert.equal(showsRevision(), false);
  assert.equal(calls, 2);
  await click(host.id("running-build-read"));
  assert.equal(host.id("running-build-revision").text, "d".repeat(40));
  root.state.value = { ...root.state.value, canManageAccounts: false };
  await flush();
  assert.equal(
    host.nodes().some((n) => n.props.id === "running-build-read"),
    false,
  );
  assert.equal(calls, 3);
});

test("a delayed prior process cannot replace the newly reviewed server build", async (t) => {
  const scope = "a".repeat(64) + ":1";
  const old = Promise.withResolvers<unknown>();
  const requests: AbortSignal[] = [];
  const host = harness(async () => {
    throw Error("no generic transport");
  });
  const view = host.mount("RunningBuildView.vue", {
    scope,
    currentScope: () => scope,
    locale: "en",
    request: (_: string, signal: AbortSignal) => {
      requests.push(signal);
      return requests.length === 1
        ? old.promise
        : Promise.resolve({ ...owned, revision: "f".repeat(40) });
    },
  });
  t.after(() => view.app.unmount());
  const late = click(host.id("running-build-read"));
  await flush();
  host.setVisibility("hidden");
  await flush();
  assert.equal(requests[0]?.aborted, true);
  await click(host.id("running-build-read"));
  host.setVisibility("visible");
  await flush();
  assert.equal(requests.length, 1);
  await click(host.id("running-build-read"));
  assert.equal(requests.length, 2);
  old.resolve(owned);
  await late;
  assert.equal(host.id("running-build-revision").text, "f".repeat(40));
});
