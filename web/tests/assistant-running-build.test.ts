import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness } from "./auth-static-harness.ts";

const owned = {
  goVersion: "go1.27.4",
  goos: "linux",
  goarch: "amd64",
  revision: "a".repeat(40),
  source: "clean",
};
const snapshot = {
  schema: 33,
  version: 4,
  appliedVersion: 4,
  identityVersion: 2,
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
async function setup(
  t: TestContext,
  options: {
    owner?: boolean;
    response?: (signal: AbortSignal) => Promise<unknown>;
  } = {},
) {
  const calls: string[] = [];
  let reads = 0,
    modelCalls = 0;
  const host = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state")
        return { ...snapshot, canManageAccounts: options.owner ?? true };
      throw Error("unexpected request");
    },
    undefined,
    {
      components: ["./RunningBuildView.vue"],
      api: {
        readRunningBuild: (stamp: string, signal: AbortSignal) => {
          assert.equal(stamp, snapshot.sessionStamp);
          assert.equal(signal.aborted, false);
          reads++;
          return options.response?.(signal) ?? Promise.resolve(owned);
        },
      },
      expose: [
        "prefs",
        "query",
        "ask",
        "assistantOpen",
        "state",
        "tab",
        "authenticated",
        "localAIReady",
        "localAIConversation",
      ],
    },
  );
  const view = host.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  const root = view.exposed.value.testState;
  for (let i = 0; i < 40 && !root.authenticated.value; i++) await flush();
  assert.equal(root.authenticated.value, true);
  root.prefs.locale = "zh-Hans";
  root.assistantOpen.value = true;
  await flush();
  const ask = async () => {
    root.localAIReady.value = true;
    root.localAIConversation.value = {
      prepare: async () => {
        modelCalls++;
      },
    };
    await root.ask();
  };
  return {
    host,
    calls,
    root,
    ask,
    reads: () => reads,
    modelCalls: () => modelCalls,
  };
}
const exists = (x: Awaited<ReturnType<typeof setup>>, id: string) =>
  x.host.nodes().some((n) => n.props.id === id);

test("assistant exact build read previews first, and displays one verified owner result after confirmation", async (t) => {
  const x = await setup(t);
  await click(x.host.id("nav-settings"));
  await click(x.host.id("assistant-command-build"));
  assert.equal(x.root.query.value, "查看当前运行版本");
  assert.equal(x.reads(), 0);
  await x.ask();
  await flush();
  assert.equal(x.reads(), 0);
  assert.ok(exists(x, "running-build-read"));
  assert.ok(exists(x, "assistant-running-build-read"));
  await click(x.host.id("assistant-running-build-read"));
  assert.equal(x.reads(), 1);
  assert.equal(x.root.tab.value, "settings");
  assert.equal(
    x.host.id("assistant-running-build-revision").text,
    owned.revision,
  );
  assert.equal(x.modelCalls(), 0);
  assert.ok(x.calls.every((p) => p === "auth/mode" || p === "state"));
});

test("scoped non-owner entering exact local build text cannot reach a read or model fallback", async (t) => {
  const x = await setup(t, { owner: false });
  x.root.query.value = "查看当前运行版本";
  await x.ask();
  await flush();
  assert.equal(x.reads(), 0);
  assert.equal(exists(x, "assistant-running-build-read"), false);
  assert.equal(x.modelCalls(), 0);
  assert.ok(x.calls.every((p) => p === "auth/mode" || p === "state"));
});

test("editing exact command aborts an in-flight read and late result stays hidden", async (t) => {
  let signal: AbortSignal | undefined;
  let finish!: (value: unknown) => void;
  const pending = new Promise((resolve) => (finish = resolve));
  const x = await setup(t, {
    response(s) {
      signal = s;
      return pending;
    },
  });
  x.root.query.value = "查看当前运行版本";
  await x.ask();
  await flush();
  const checking = click(x.host.id("assistant-running-build-read"));
  await flush();
  assert.ok(signal);
  x.root.query.value = "查看当前运行版本。";
  assert.equal(signal.aborted, true);
  finish(owned);
  await checking;
  assert.equal(x.reads(), 1);
  assert.equal(exists(x, "assistant-running-build-revision"), false);
  assert.equal(exists(x, "assistant-running-build-read"), false);
});

test("different text is not accepted as a build command; model routing is unchanged", async (t) => {
  const x = await setup(t);
  x.root.query.value = "查看当前运行版本。";
  await x.ask();
  await flush();
  assert.equal(x.reads(), 0);
  assert.equal(x.modelCalls(), 1);
  assert.equal(exists(x, "assistant-running-build-read"), false);
});

test("strict sanitized output rejects added fields instead of showing success", async (t) => {
  const x = await setup(t, {
    response: async () => ({ ...owned, extra: "not public" }),
  });
  x.root.query.value = "查看当前运行版本";
  await x.ask();
  await flush();
  await click(x.host.id("assistant-running-build-read"));
  assert.equal(x.reads(), 1);
  assert.equal(x.modelCalls(), 0);
  assert.equal(exists(x, "assistant-running-build-revision"), false);
  assert.equal(
    x.host
      .nodes()
      .some((n) => n.props.role === "alert" && n.text?.includes("无法核实")),
    true,
  );
});

test("preview does not return after an owner identity changes and comes back", async (t) => {
  const x = await setup(t);
  x.root.query.value = "查看当前运行版本";
  await x.ask();
  await flush();
  assert.equal(exists(x, "assistant-running-build-read"), true);
  const before = x.root.state.value;
  x.root.state.value = {
    ...before,
    identityVersion: before.identityVersion + 1,
  };
  x.root.state.value = before;
  await flush();
  assert.equal(x.reads(), 0);
  assert.equal(exists(x, "assistant-running-build-read"), false);
});
