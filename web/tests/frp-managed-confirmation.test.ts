import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { compileScript, parse } from "@vue/compiler-sfc";
import ts from "typescript";
import { createRenderer, h, nextTick, ref, type Component } from "vue";
import { messages } from "../src/locales.ts";
import { frpPeerCopy } from "../src/frp-peer-locales.ts";
import * as plans from "../src/frp-client-plan.ts";
import * as frpOutcomes from "../src/frp-operator-outcome.ts";
const { frpOutstanding } = frpOutcomes;

const require = createRequire(import.meta.url);
const { descriptor } = parse(
  readFileSync(new URL("../src/FRPVisitorPanel.vue", import.meta.url), "utf8"),
);
const script = compileScript(descriptor, { id: "frp", inlineTemplate: true });
const code = ts.transpileModule(script.content, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;
const owner = "a".repeat(64);
const session = "b".repeat(64);
const rev1 = "1".repeat(32);
const rev2 = "2".repeat(32);
type Role =
  | "relay"
  | "relay-secondary"
  | "connector"
  | "visitor"
  | "visitor-secondary"
  | "connector-secondary";
type Node = {
  props: Record<string, unknown>;
  children: Node[];
  parent?: Node;
  text?: string;
  value?: unknown;
  addEventListener(): void;
  removeEventListener(): void;
  getRootNode(): { activeElement: null };
};
const node = (): Node => ({
  props: {},
  children: [],
  addEventListener() {},
  removeEventListener() {},
  getRootNode: () => ({ activeElement: null }),
});

function mount(
  role: Role,
  fetcher: typeof fetch,
  actor = owner,
  clock: Pick<Performance, "now"> = performance,
  onStatus?: (status: { state: string; detail?: string }) => void,
  timers = { setTimeout, clearTimeout },
  wallClock = clock === performance ? Date.now : () => 10000,
) {
  const exports: Record<string, unknown> = {};
  runInNewContext(code, {
    exports,
    require(name: string) {
      if (name === "vue") return require(name);
      if (name === "./api")
        return { managementHeaders: () => ({ "X-Happy-Session": session }) };
      if (name === "./locales") return { messages };
      if (name === "./frp-peer-locales") return { frpPeerCopy };
      if (name === "./frp-client-plan") return plans;
      if (name === "./frp-operator-outcome") return frpOutcomes;
      throw Error(name);
    },
    AbortController,
    AbortSignal,
    fetch: fetcher,
    performance: clock,
    Date: { now: wallClock },
    ...timers,
  });
  const renderer = createRenderer<Node, Node>({
    createElement: node,
    createText(text) {
      return { ...node(), text };
    },
    createComment: node,
    setText(n, text) {
      n.text = text;
    },
    setElementText(n, text) {
      n.text = text;
    },
    parentNode: (n) => n.parent ?? null,
    nextSibling: (n) =>
      n.parent?.children[n.parent.children.indexOf(n) + 1] ?? null,
    patchProp(n, key, _current, next) {
      n.props[key] = next;
    },
    insert(n, p, a) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((x) => x !== n);
      n.parent = p;
      const i = a ? p.children.indexOf(a) : -1;
      if (i < 0) p.children.push(n);
      else p.children.splice(i, 0, n);
    },
    remove(n) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((x) => x !== n);
    },
  });
  const currentActor = ref(actor);
  const root = node();
  const app = renderer.createApp({
    render: () =>
      h(exports.default as Component, {
        role,
        session,
        owner: currentActor.value,
        locale: "en",
        onStatus,
      }),
  });
  app.mount(root);
  const prefix = role === "visitor" ? "frp-managed" : "frp-" + role;
  const find = (n: Node, id: string): Node | undefined =>
    n.props.id === id
      ? n
      : n.children.map((child) => find(child, id)).find(Boolean);
  const get = (suffix: string) => find(root, prefix + "-" + suffix);
  return {
    app,
    currentActor,
    get,
    async click(suffix: string) {
      const target = get(suffix);
      assert.ok(target, suffix);
      assert.notEqual(target.props.disabled, true);
      await (target.props.onClick as () => void | Promise<void>)();
      await flush();
    },
  };
}
const flush = async () => {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await nextTick();
};

test("dashboard observations distinguish local listening and never keep readiness after a failed status read", async () => {
  const observations: { state: string; detail?: string }[] = [];
  let call = 0;
  const m = mount(
    "visitor",
    async () => {
      if (++call === 1)
        return Response.json({
          state: "running",
          revision: rev1,
          readiness: "listener-bound",
          readinessValidForMS: 3000,
        });
      return new Response("", { status: 503 });
    },
    owner,
    performance,
    (status) => observations.push(status),
  );
  try {
    await flush();
    assert.equal(observations.at(-1)?.state, "running");
    assert.match(
      observations.at(-1)?.detail ?? "",
      /local listener verified.*remote service not checked/i,
    );
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(observations.at(-1)?.state, "unknown");
    assert.equal(observations.at(-1)?.detail, undefined);
  } finally {
    m.app.unmount();
  }
});

function captureTimers() {
  const scheduled = new Map<number, { cb: () => void; ms: number }>();
  let sequence = 0;
  return {
    timers: {
      setTimeout(cb: () => void, ms: number) {
        scheduled.set(++sequence, { cb, ms });
        return sequence;
      },
      clearTimeout(handle: number) {
        scheduled.delete(handle);
      },
    } as unknown as {
      setTimeout: typeof setTimeout;
      clearTimeout: typeof clearTimeout;
    },
    expire(ms: number) {
      const matches = Array.from(scheduled).filter(
        ([, active]) => active.ms === ms,
      );
      assert.ok(matches.length > 0, "missing expected timer: " + ms);
      for (const [id, active] of matches) {
        scheduled.delete(id);
        active.cb();
      }
    },
  };
}

test("relay overview reports only freshly saved distinct A and B listeners", async () => {
  const aStates: { state: string; savedListener?: string }[] = [];
  const bStates: { state: string; savedListener?: string }[] = [];
  const timerA = captureTimers(),
    timerB = captureTimers();
  let aReads = 0;
  const ip = "10.42.0.6";
  const a = mount(
    "relay",
    async (path, init) => {
      assert.equal(path, "/api/frp-peer/relay");
      assert.equal(init?.method, "GET");
      if (++aReads === 2) return new Response(null, { status: 503 });
      return Response.json({
        state: "stopped",
        revision: rev1,
        relayIP: ip,
        relayPort: 17451,
      });
    },
    owner,
    { now: () => 0 },
    (state) => aStates.push(state),
    timerA.timers,
  );
  const b = mount(
    "relay-secondary",
    async (path, init) => {
      assert.equal(path, "/api/frp-peer/relay-secondary");
      assert.equal(init?.method, "GET");
      return Response.json({
        state: "running",
        revision: rev2,
        relayIP: ip,
        relayPort: 17452,
      });
    },
    owner,
    { now: () => 0 },
    (state) => bStates.push(state),
    timerB.timers,
  );
  try {
    await flush();
    assert.equal(aStates.at(-1)?.state, "stopped");
    assert.equal(bStates.at(-1)?.state, "running");
    assert.equal(aStates.at(-1)?.savedListener, "10.42.0.6:17451");
    assert.equal(bStates.at(-1)?.savedListener, "10.42.0.6:17452");
    timerA.expire(1400);
    await flush();
    assert.equal(aStates.at(-1)?.state, "unknown");
    assert.equal(aStates.at(-1)?.savedListener, undefined);
    assert.equal(bStates.at(-1)?.savedListener, "10.42.0.6:17452");
    timerB.expire(3000);
    await flush();
    assert.equal(bStates.at(-1)?.state, "unknown");
    assert.equal(bStates.at(-1)?.savedListener, undefined);
  } finally {
    b.app.unmount();
    a.app.unmount();
  }
});

test("relay overview distinguishes first install from a stopped saved listener", async () => {
  const states: {
    state: string;
    savedListener?: string;
    readiness?: string;
  }[] = [];
  const timer = captureTimers();
  let reads = 0;
  const ip = "10.42.0.8";
  const m = mount(
    "relay-secondary",
    async (path, init) => {
      assert.equal(path, "/api/frp-peer/relay-secondary");
      assert.equal(init?.method, "GET");
      if (++reads === 1)
        return Response.json({
          state: "unconfigured",
          revision: rev1,
          bindAddresses: [ip],
        });
      return Response.json({
        state: "stopped",
        revision: rev2,
        bindAddresses: [ip],
        relayIP: ip,
        relayPort: 17454,
      });
    },
    owner,
    { now: () => 0 },
    (state) => states.push(state),
    timer.timers,
  );
  try {
    await flush();
    assert.equal(states.at(-1)?.state, "unconfigured");
    assert.equal(states.at(-1)?.savedListener, undefined);
    timer.expire(1400);
    await flush();
    assert.equal(states.at(-1)?.state, "stopped");
    assert.equal(states.at(-1)?.savedListener, "10.42.0.8:17454");
    assert.equal(states.at(-1)?.readiness, undefined);
  } finally {
    m.app.unmount();
  }
});

test("stalled role status retires stale details and a reviewed stop before it can dispatch", async () => {
  const timed = captureTimers();
  const visits: string[] = [];
  const observations: { state: string; detail?: string }[] = [];
  const m = mount(
    "visitor",
    async (url, init) => {
      assert.equal(url, "/api/frp-peer/visitor");
      visits.push(init!.method!);
      assert.equal(init!.method, "GET");
      if (visits.length === 2) return new Promise<Response>(() => {});
      return Response.json({
        state: "running",
        revision: rev1,
        readiness: "probe-match",
        readinessValidForMS: 3000,
        relayIP: "127.0.0.1",
        relayPort: 17441,
      });
    },
    "6".repeat(64),
    { now: () => 0 },
    (state) => observations.push(state),
    timed.timers,
  );
  try {
    await flush();
    assert.equal(m.get("state")?.props["data-state"], "running");
    assert.equal(m.get("readiness")?.props["data-readiness"], "probe-match");
    await m.click("stop");
    assert.ok(m.get("confirm"));
    timed.expire(1400); // A role poll genuinely stalls.
    await flush();
    timed.expire(3000);
    await flush();
    assert.equal(observations.at(-1)?.state, "unknown");
    assert.ok(m.get("status-unavailable"));
    assert.ok(!m.get("state"));
    assert.ok(!m.get("readiness"));
    assert.ok(!m.get("stop"));
    assert.ok(!m.get("confirm"));
    await m.click("retry-state");
    assert.equal(m.get("state")?.props["data-state"], "running");
    assert.ok(
      !m.get("confirm"),
      "an expired confirmation must be newly reviewed",
    );
    assert.deepEqual(visits, ["GET", "GET", "GET"]);
  } finally {
    m.app.unmount();
  }
});

test("a slow preflight cannot revive a stop decision even if the same revision returns", async () => {
  const timed = captureTimers();
  const calls: string[] = [];
  let release!: (value: Response) => void;
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      assert.equal(init!.method, "GET");
      if (calls.length === 2)
        return new Promise<Response>((done) => {
          release = done;
        });
      return Response.json({ state: "running", revision: rev1 });
    },
    "8".repeat(64),
    { now: () => 0 },
    undefined,
    timed.timers,
  );
  try {
    await flush();
    await m.click("stop");
    const pending = m.click("confirm");
    await flush();
    timed.expire(3000);
    await flush();
    assert.ok(!m.get("confirm"));
    release(Response.json({ state: "running", revision: rev1 }));
    await pending;
    assert.equal(m.get("state")?.props["data-state"], "running");
    assert.ok(!m.get("confirm"));
    assert.deepEqual(calls, ["GET", "GET"]);
  } finally {
    m.app.unmount();
  }
});

test("a clamped timer cannot extend the exact role confirmation beyond wall or monotonic time", async () => {
  for (const updated of [
    { monotonic: 100, wall: 14000 }, // The process slept; monotonic clock did not advance.
    { monotonic: 3500, wall: 9000 }, // Wall-clock rollback cannot restore monotonic time.
  ]) {
    const timed = captureTimers();
    const calls: string[] = [];
    let time = { monotonic: 100, wall: 10000 };
    const m = mount(
      "relay",
      async (path, init) => {
        assert.equal(path, "/api/frp-peer/relay");
        calls.push(init!.method!);
        return Response.json(
          init!.method === "POST"
            ? { state: "stopped", revision: rev2, stoppedFromRevision: rev1 }
            : { state: "running", revision: rev1 },
        );
      },
      "9".repeat(64),
      { now: () => time.monotonic },
      undefined,
      timed.timers,
      () => time.wall,
    );
    try {
      await flush();
      await m.click("stop");
      time = updated;
      await m.click("confirm");
      assert.deepEqual(
        calls,
        ["GET"],
        "stale confirmation must not dispatch or reread",
      );
      assert.ok(m.get("status-unavailable"));
      assert.ok(!m.get("state"));
      assert.ok(!m.get("confirm"));
      await m.click("retry-state");
      assert.equal(m.get("state")?.props["data-state"], "running");
      assert.ok(!m.get("confirm"));
      // A new positive review with healthy timing still uses the exact
      // authority and executes once through native revisions.
      await m.click("stop");
      await m.click("confirm");
      assert.deepEqual(calls, ["GET", "GET", "GET", "POST"]);
      assert.equal(m.get("state")?.props["data-state"], "stopped");
    } finally {
      m.app.unmount();
    }
  }
});

test("unknown stop remains unresolved when its manually reviewed view expires", async () => {
  const timed = captureTimers();
  const calls: string[] = [];
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      if (init!.method === "POST") throw Error("synthetic lost reply");
      return Response.json(
        calls.length > 2
          ? { state: "stopped", revision: rev2 }
          : { state: "running", revision: rev1 },
      );
    },
    "7".repeat(64),
    { now: () => 0 },
    undefined,
    timed.timers,
  );
  try {
    await flush();
    await m.click("stop");
    await m.click("confirm");
    await m.click("retry-state");
    assert.equal(m.get("review-outcome")?.props.disabled, false);
    timed.expire(3000);
    await flush();
    assert.equal(m.get("outcome")?.props["data-action"], "stop");
    assert.equal(m.get("review-outcome")?.props.disabled, true);
    assert.ok(!m.get("state"));
    await m.click("retry-state");
    assert.equal(m.get("review-outcome")?.props.disabled, false);
    await m.click("review-outcome");
    assert.ok(!m.get("outcome"));
    assert.deepEqual(calls, ["GET", "GET", "POST", "GET", "GET", "GET"]);
  } finally {
    m.app.unmount();
  }
});

test("exact connector B confirmation is discarded if fresh role revision changes, then retry is newly reviewed", async () => {
  const calls: { method: string; body?: string }[] = [];
  let current = rev1;
  const m = mount("connector-secondary", async (path, init) => {
    assert.equal(path, "/api/frp-peer/connector-secondary");
    const method = init!.method!;
    calls.push({ method, body: init!.body?.toString() });
    return Response.json({
      state: method === "POST" ? "starting" : "failed",
      revision: method === "POST" ? "9".repeat(32) : current,
    });
  });
  try {
    await flush();
    await m.click("start");
    current = rev2;
    await m.click("confirm");
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["GET", "GET"],
    );
    assert.equal(m.get("state")?.props["data-state"], "failed");
    assert.ok(!m.get("confirm"));
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["GET", "GET", "GET", "POST"],
    );
    assert.deepEqual(JSON.parse(calls.at(-1)!.body!), {
      action: "start",
      revision: rev2,
      confirm: true,
    });
  } finally {
    m.app.unmount();
  }
});

test("unavailable same-role read blocks confirmation without attempting a POST", async () => {
  const calls: string[] = [];
  const m = mount("visitor", async (path, init) => {
    assert.equal(path, "/api/frp-peer/visitor");
    calls.push(init!.method!);
    if (calls.length === 1)
      return Response.json({ state: "failed", revision: rev1 });
    return new Response(null, { status: 503 });
  });
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET"]);
    assert.ok(!m.get("confirm"));
    assert.ok(!m.get("start"));
  } finally {
    m.app.unmount();
  }
});

test("lost relay response requires exact read and acknowledgement without replay", async () => {
  const calls: string[] = [];
  const m = mount("relay", async (path, init) => {
    assert.equal(path, "/api/frp-peer/relay");
    calls.push(init!.method!);
    if (init!.method === "POST") throw Error("reply lost");
    return calls.length > 2
      ? Response.json({ state: "starting", revision: rev2 })
      : Response.json({ state: "failed", revision: rev1 });
  });
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST", "GET"]);
    assert.equal(m.get("state")?.props["data-state"], "starting");
    assert.ok(!m.get("confirm"));
    assert.equal(m.get("outcome")?.props["data-action"], "start");
    assert.ok(!m.get("stop"));
    assert.equal(m.get("review-outcome")?.props.disabled, true);
    await m.click("retry-state");
    assert.equal(m.get("review-outcome")?.props.disabled, false);
    await m.click("review-outcome");
    assert.ok(!m.get("outcome"));
    assert.ok(m.get("stop"));
    assert.deepEqual(calls, ["GET", "GET", "POST", "GET", "GET"]);
  } finally {
    m.app.unmount();
  }
});

test("a dispatched operation survives remount only for its original managed role and actor", async () => {
  let posted = false;
  const actor = "c".repeat(64);
  const fetcher: typeof fetch = async (_path, init) => {
    if (init!.method === "POST") {
      posted = true;
      throw Error("reply lost");
    }
    return Response.json({ state: "failed", revision: rev1 });
  };
  const first = mount("connector-secondary", fetcher, actor);
  try {
    await flush();
    await first.click("start");
    await first.click("confirm");
    assert.ok(posted);
  } finally {
    first.app.unmount();
  }
  const same = mount("connector-secondary", fetcher, actor);
  const sibling = mount("connector", fetcher, actor);
  try {
    await flush();
    assert.equal(same.get("outcome")?.props["data-action"], "start");
    assert.ok(!same.get("start"));
    assert.ok(!sibling.get("outcome"));
    assert.ok(sibling.get("start"));
  } finally {
    same.app.unmount();
    sibling.app.unmount();
  }
  const another = mount("connector-secondary", fetcher, "d".repeat(64));
  try {
    await flush();
    assert.ok(!another.get("outcome"));
    assert.ok(another.get("start"));
  } finally {
    another.app.unmount();
  }
});

test("a read-only outage clears after the same managed role returns healthy status", async () => {
  let reads = 0;
  const m = mount("relay", async (path, init) => {
    assert.equal(path, "/api/frp-peer/relay");
    assert.equal(init!.method, "GET");
    if (++reads === 1) return new Response(null, { status: 503 });
    return Response.json({ state: "running", revision: rev2 });
  });
  try {
    await flush();
    assert.ok(m.get("status-unavailable"));
    assert.ok(!m.get("state"));
    assert.ok(!m.get("operation-warning"));
    await m.click("retry-state");
    assert.equal(m.get("state")?.props["data-state"], "running");
    assert.ok(!m.get("status-unavailable"));
    assert.ok(!m.get("operation-warning"));
    assert.ok(m.get("stop"));
    assert.equal(reads, 2);
  } finally {
    m.app.unmount();
  }
});

test("missing FRP runtime stays parked until a role status read is explicitly requested", async () => {
  let reads = 0;
  let installed = false;
  const m = mount("relay", async (path, init) => {
    assert.equal(path, "/api/frp-peer/relay");
    assert.equal(init!.method, "GET");
    ++reads;
    if (!installed) return absentRole();
    return Response.json({ state: "stopped", revision: rev1 });
  });
  try {
    await flush();
    assert.equal(reads, 1);
    assert.ok(!m.get("state"));
    await new Promise<void>((resolve) => setTimeout(resolve, 1500));
    assert.equal(reads, 1, "uninstalled role should not poll");
    installed = true;
    await m.click("retry-state");
    assert.equal(m.get("state")?.props["data-state"], "stopped");
    assert.equal(reads, 2);
    await new Promise<void>((resolve) => setTimeout(resolve, 1500));
    assert.equal(reads, 3, "available role should resume polling");
  } finally {
    m.app.unmount();
  }
});

test("exact FRP validation rejection is shown without read-back or replay", async () => {
  const calls: string[] = [];
  const actor = "e".repeat(64);
  const m = mount(
    "relay",
    async (_path, init) => {
      const method = init!.method!;
      calls.push(method);
      if (method !== "POST")
        return Response.json({ state: "failed", revision: rev1 });
      const body = '{"code":"frp_visitor_credentials_invalid"}';
      return new Response(body, {
        status: 400,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(body.length),
        },
      });
    },
    actor,
  );
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST"]);
    assert.equal(
      m.get("validation-rejected")?.props["data-code"],
      "frp_visitor_credentials_invalid",
    );
    assert.ok(!m.get("outcome"));
    assert.ok(!m.get("confirm"));
    assert.ok(m.get("start"));
    assert.equal(frpOutstanding(actor, session).size, 0);
  } finally {
    m.app.unmount();
  }
});

test("unexpected FRP 400 body stays ambiguous even when it contains a known code", async () => {
  const calls: string[] = [];
  const m = mount(
    "connector",
    async (_path, init) => {
      const method = init!.method!;
      calls.push(method);
      if (method !== "POST")
        return Response.json({ state: "failed", revision: rev1 });
      const body = '{"code":"frp_visitor_credentials_invalid","extra":true}';
      return new Response(body, {
        status: 400,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(body.length),
        },
      });
    },
    "f".repeat(64),
  );
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST", "GET"]);
    assert.equal(m.get("outcome")?.props["data-action"], "start");
    assert.ok(!m.get("validation-rejected"));
    assert.ok(!m.get("start"));
  } finally {
    m.app.unmount();
  }
});

const readText = (n?: Node): string =>
  n ? (n.text ?? "") + n.children.map(readText).join(" ") : "";

test("a dedicated relay restart reviews the saved endpoint and affects only B", async () => {
  const reads: string[] = [];
  const writes: { role: string; body: unknown }[] = [];
  const fetcher: typeof fetch = async (path, init) => {
    const route = String(path);
    const role = route.slice("/api/frp-peer/".length);
    assert.ok(role === "relay" || role === "relay-secondary");
    const secondary = role === "relay-secondary";
    const relayIP = "10.42.0.6",
      relayPort = secondary ? 17452 : 17451;
    if (init?.method === "POST") {
      writes.push({ role, body: JSON.parse(String(init.body)) });
      return Response.json({
        state: "running",
        revision: rev2,
        relayIP,
        relayPort,
        bindAddresses: [relayIP],
      });
    }
    reads.push(role);
    return Response.json({
      state: secondary ? "stopped" : "running",
      revision: rev1,
      relayIP,
      relayPort,
      bindAddresses: [relayIP],
    });
  };
  const actor = "8".repeat(64);
  const a = mount("relay", fetcher, actor),
    b = mount("relay-secondary", fetcher, actor);
  try {
    await flush();
    assert.deepEqual(new Set(reads), new Set(["relay", "relay-secondary"]));
    assert.equal(a.get("state")?.props["data-state"], "running");
    assert.equal(b.get("state")?.props["data-state"], "stopped");
    assert.deepEqual(writes, []);
    await b.click("start");
    const impact = readText(b.get("action-scope"));
    assert.match(impact, /Private FRP relay B/);
    assert.match(impact, /10\.42\.0\.6:17452/);
    assert.doesNotMatch(impact, /17451/);
    assert.deepEqual(writes, []);
    await b.click("confirm");
    assert.deepEqual(writes, [
      {
        role: "relay-secondary",
        body: { action: "start", confirm: true, revision: rev1 },
      },
    ]);
    assert.equal(a.get("state")?.props["data-state"], "running");
    assert.equal(b.get("state")?.props["data-state"], "running");
  } finally {
    b.app.unmount();
    a.app.unmount();
  }
});

test("a dedicated relay restart blocks same-revision bind drift until reviewed again", async () => {
  let relayPort = 17452;
  const actions: unknown[] = [];
  const b = mount(
    "relay-secondary",
    async (path, init) => {
      assert.equal(path, "/api/frp-peer/relay-secondary");
      const relayIP = "10.42.0.6";
      if (init?.method === "POST") {
        actions.push(JSON.parse(String(init.body)));
        return Response.json({
          state: "running",
          revision: rev2,
          relayIP,
          relayPort,
          bindAddresses: [relayIP],
        });
      }
      return Response.json({
        state: "stopped",
        revision: rev1,
        relayIP,
        relayPort,
        bindAddresses: [relayIP],
      });
    },
    "9".repeat(64),
  );
  try {
    await flush();
    await b.click("start");
    relayPort = 17453;
    await b.click("confirm");
    assert.deepEqual(actions, []);
    assert.ok(!b.get("confirm"));
    assert.equal(b.get("state")?.props["data-state"], "stopped");
    await b.click("start");
    const impact = readText(b.get("action-scope"));
    assert.match(impact, /10\.42\.0\.6:17453/);
    assert.doesNotMatch(impact, /17452/);
    await b.click("confirm");
    assert.deepEqual(actions, [
      { action: "start", confirm: true, revision: rev1 },
    ]);
    assert.equal(b.get("state")?.props["data-state"], "running");
  } finally {
    b.app.unmount();
  }
});

test("a dedicated relay stop reviews the exact A endpoint before stopping only A", async () => {
  const writes: { route: string; body: unknown }[] = [];
  const fetcher: typeof fetch = async (path, init) => {
    const route = String(path);
    assert.ok(
      route === "/api/frp-peer/relay" ||
        route === "/api/frp-peer/relay-secondary",
    );
    const ip = "10.42.0.6",
      port = route.endsWith("-secondary") ? 17452 : 17451;
    if (init?.method === "POST") {
      writes.push({ route, body: JSON.parse(String(init.body)) });
      return Response.json({
        state: "stopped",
        revision: rev2,
        stoppedFromRevision: rev1,
        relayIP: ip,
        relayPort: port,
      });
    }
    return Response.json({
      state: "running",
      revision: rev1,
      relayIP: ip,
      relayPort: port,
    });
  };
  const actor = "f".repeat(64);
  const a = mount("relay", fetcher, actor),
    b = mount("relay-secondary", fetcher, actor);
  try {
    await flush();
    await a.click("stop");
    const impact = readText(a.get("action-scope"));
    assert.match(impact, /Private FRP relay A/);
    assert.match(impact, /10\.42\.0\.6:17451/);
    assert.doesNotMatch(impact, /17452/);
    assert.deepEqual(writes, []);
    await a.click("confirm");
    assert.deepEqual(writes, [
      {
        route: "/api/frp-peer/relay",
        body: { action: "stop", confirm: true, revision: rev1 },
      },
    ]);
    assert.equal(a.get("state")?.props["data-state"], "stopped");
    assert.equal(b.get("state")?.props["data-state"], "running");
  } finally {
    b.app.unmount();
    a.app.unmount();
  }
});

test("a shared relay stop reviews both named services without revoking access", async () => {
  const calls: string[] = [];
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      if (init!.method === "POST") {
        assert.deepEqual(JSON.parse(init!.body!.toString()), {
          action: "stop",
          confirm: true,
          revision: rev1,
        });
        return Response.json({
          state: "stopped",
          revision: rev2,
          stoppedFromRevision: rev1,
          relayIP: "127.0.0.1",
          relayPort: 18100,
          serviceName: "camera",
          secondServiceName: "files",
        });
      }
      return Response.json({
        state: "running",
        revision: rev1,
        relayIP: "127.0.0.1",
        relayPort: 18100,
        serviceName: "camera",
        secondServiceName: "files",
      });
    },
    "6".repeat(64),
  );
  try {
    await flush();
    await m.click("stop");
    const impact = readText(m.get("stop-impact"));
    assert.match(impact, /disconnects both services/i);
    assert.match(impact, /camera/);
    assert.match(impact, /files/);
    assert.match(impact, /does not revoke the saved credentials/i);
    assert.deepEqual(calls, ["GET"]);
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST"]);
    assert.equal(m.get("state")?.props["data-state"], "stopped");
    assert.ok(m.get("start"));
  } finally {
    m.app.unmount();
  }
});

test("a shared relay stop cannot dispatch a previously reviewed service scope", async () => {
  let second = "files";
  const calls: string[] = [];
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      assert.equal(init!.method, "GET");
      return Response.json({
        state: "running",
        revision: rev1,
        serviceName: "camera",
        secondServiceName: second,
      });
    },
    "7".repeat(64),
  );
  try {
    await flush();
    await m.click("stop");
    assert.match(readText(m.get("stop-impact")), /files/);
    second = "archive";
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET"]);
    assert.ok(!m.get("confirm"));
    await m.click("stop");
    const impact = readText(m.get("stop-impact"));
    assert.match(impact, /camera/);
    assert.match(impact, /archive/);
    assert.doesNotMatch(impact, /files/);
    assert.deepEqual(calls, ["GET", "GET"]);
  } finally {
    m.app.unmount();
  }
});

test("a shared relay explicitly reviews both named services before one relay-wide revoke", async () => {
  const calls: string[] = [];
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      if (init!.method === "POST") {
        assert.deepEqual(JSON.parse(init!.body!.toString()), {
          action: "revoke",
          confirm: true,
          revision: rev1,
        });
        return Response.json({ state: "revoked", revision: rev2 });
      }
      return Response.json({
        state: "running",
        revision: rev1,
        serviceName: "camera",
        secondServiceName: "files",
      });
    },
    "3".repeat(64),
  );
  try {
    await flush();
    assert.match(readText(m.get("revoke")), /both services/i);
    await m.click("revoke");
    const impact = readText(m.get("revoke-impact"));
    assert.match(impact, /both services/i);
    assert.match(impact, /camera/);
    assert.match(impact, /files/);
    assert.doesNotMatch(impact, /unaffected/i);
    assert.deepEqual(calls, ["GET"]);
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST"]);
    assert.equal(m.get("state")?.props["data-state"], "revoked");
  } finally {
    m.app.unmount();
  }
});

test("relay retirement requires a fresh cleared revoke receipt, not a role observation", async (t) => {
  const saved = {
    state: "running",
    revision: rev1,
    relayIP: "10.42.0.6",
    relayPort: 18443,
    serviceName: "camera",
    secondServiceName: "files",
  };
  const retired = {
    state: "revoked",
    revision: rev2,
    bindAddresses: [saved.relayIP],
  };
  const cases = [
    ["retired A", "relay", retired, 200, true],
    ["retired B", "relay-secondary", retired, 200, true],
    ["same revision", "relay", { ...retired, revision: rev1 }, 200, false],
    [
      "empty without retirement",
      "relay-secondary",
      { state: "unconfigured", revision: rev2 },
      200,
      false,
    ],
    [
      "ordinary stop",
      "relay",
      { ...saved, state: "stopped", revision: rev2, stoppedFromRevision: rev1 },
      200,
      false,
    ],
    [
      "masked old profile",
      "relay-secondary",
      { ...saved, ...retired },
      200,
      false,
    ],
    ["accepted only", "relay", retired, 202, false],
  ] as const;
  for (const [
    index,
    [name, role, receipt, status, accepted],
  ] of cases.entries()) {
    await t.test(name, async () => {
      const actor = (4700 + index).toString(16).padStart(64, "0");
      const calls: string[] = [];
      const ui = mount(
        role,
        async (path, init) => {
          assert.equal(path, "/api/frp-peer/" + role);
          calls.push(init!.method!);
          if (init?.method === "POST") {
            assert.deepEqual(JSON.parse(String(init.body)), {
              action: "revoke",
              revision: rev1,
              confirm: true,
            });
            return Response.json(receipt, { status });
          }
          return Response.json(calls.length > 2 ? retired : saved);
        },
        actor,
      );
      try {
        await flush();
        await ui.click("revoke");
        await ui.click("confirm");
        const sent = ["GET", "GET", "POST"];
        if (accepted) {
          assert.deepEqual(calls, sent);
          assert.ok(!ui.get("outcome"));
        } else {
          assert.equal(ui.get("outcome")?.props["data-action"], "revoke");
          assert.equal(frpOutstanding(actor, session).get(role), "revoke");
          assert.equal(ui.get("review-outcome")?.props.disabled, true);
          await ui.click("retry-state");
          await ui.click("review-outcome");
          assert.deepEqual(calls, [...sent, "GET", "GET"]);
        }
        assert.equal(ui.get("state")?.props["data-state"], "revoked");
        assert.equal(frpOutstanding(actor, session).size, 0);
      } finally {
        ui.app.unmount();
        frpOutstanding(actor, session).delete(role);
      }
    });
  }
});

test("a changed FRP revoke scope requires a newly reviewed confirmation", async () => {
  let shared = true;
  const calls: string[] = [];
  const m = mount(
    "relay",
    async (_path, init) => {
      calls.push(init!.method!);
      if (init!.method === "POST")
        return Response.json({ state: "revoked", revision: rev2 });
      return Response.json({
        state: "running",
        revision: rev1,
        ...(shared
          ? { serviceName: "camera", secondServiceName: "files" }
          : {}),
      });
    },
    "4".repeat(64),
  );
  try {
    await flush();
    await m.click("revoke");
    shared = false;
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET"]);
    assert.ok(!m.get("confirm"));
    await m.click("revoke");
    assert.match(
      readText(m.get("revoke-impact")),
      /other relay is unaffected/i,
    );
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "GET", "POST"]);
  } finally {
    m.app.unmount();
  }
});

test("managed FRP restart restores profile information without authorizing a new start", async () => {
  const actor = "5".repeat(64);
  type ClientRole = "connector" | "visitor";
  const requests: [ClientRole, string][] = [];
  const state: Record<ClientRole, "running" | "stopped"> = {
    connector: "running",
    visitor: "running",
  };
  let revision = rev1;
  const fetcher: typeof fetch = async (url, init) => {
    const role = String(url).split("/").at(-1) as ClientRole;
    assert.ok(role === "connector" || role === "visitor");
    const method = init!.method!;
    requests.push([role, method]);
    if (method === "POST") {
      assert.deepEqual(JSON.parse(init!.body!.toString()), {
        action: "start",
        revision: rev2,
        confirm: true,
      });
      state[role] = "running";
    }
    return Response.json({
      state: state[role],
      revision,
      relayIP: "127.0.0.1",
      relayPort: 18281,
      ...(role === "connector"
        ? { targetPort: 18282 }
        : { visitorPort: 18283 }),
    });
  };
  const beforeConnector = mount("connector", fetcher, actor);
  const beforeVisitor = mount("visitor", fetcher, actor);
  try {
    await flush();
    assert.equal(beforeConnector.get("state")?.props["data-state"], "running");
    assert.equal(beforeVisitor.get("state")?.props["data-state"], "running");
  } finally {
    beforeConnector.app.unmount();
    beforeVisitor.app.unmount();
  }

  state.connector = state.visitor = "stopped";
  revision = rev2;
  requests.length = 0;
  const afterConnector = mount("connector", fetcher, actor);
  const afterVisitor = mount("visitor", fetcher, actor);
  try {
    await flush();
    assert.deepEqual(requests, [
      ["connector", "GET"],
      ["visitor", "GET"],
    ]);
    assert.equal(afterConnector.get("state")?.props["data-state"], "stopped");
    assert.equal(afterVisitor.get("state")?.props["data-state"], "stopped");
    assert.match(readText(afterConnector.get("visitor")), /127\.0\.0\.1:18282/);
    assert.match(readText(afterVisitor.get("visitor")), /127\.0\.0\.1:18283/);
    await afterConnector.click("start");
    assert.equal(requests.length, 2);
    await afterConnector.click("confirm");
    assert.equal(afterConnector.get("state")?.props["data-state"], "running");
    assert.equal(afterVisitor.get("state")?.props["data-state"], "stopped");
    await afterVisitor.click("start");
    await afterVisitor.click("confirm");
    assert.equal(afterVisitor.get("state")?.props["data-state"], "running");
    assert.deepEqual(
      requests.filter(([, method]) => method === "POST"),
      [
        ["connector", "POST"],
        ["visitor", "POST"],
      ],
    );
  } finally {
    afterConnector.app.unmount();
    afterVisitor.app.unmount();
  }
});

test("relay configuration surfaces backend bind candidates after an explicit read-only refresh", async () => {
  const requests: string[] = [];
  const relay = mount(
    "relay",
    async (_path, init) => {
      requests.push(init!.method!);
      assert.equal(init!.method, "GET");
      return Response.json({
        state: "unconfigured",
        revision: rev1,
        ...(requests.length > 1 ? { bindAddresses: ["127.0.0.1"] } : {}),
      });
    },
    "6".repeat(64),
  );
  const connector = mount(
    "connector",
    async () => Response.json({ state: "unconfigured", revision: rev1 }),
    "6".repeat(64),
  );
  try {
    await flush();
    assert.match(readText(relay.get("bind-guidance")), /no eligible/i);
    assert.equal(
      relay.get("relay")?.props["aria-describedby"],
      "frp-relay-bind-guidance",
    );
    assert.ok(!connector.get("bind-guidance"));
    assert.ok(!connector.get("retry-state"));
    await relay.click("retry-state");
    assert.match(readText(relay.get("bind-guidance")), /127\.0\.0\.1/);
    assert.doesNotMatch(readText(relay.get("bind-guidance")), /no eligible/i);
    assert.ok(!relay.get("retry-state"));
    assert.equal(relay.get("relay")?.props.disabled, undefined);
    assert.deepEqual(requests, ["GET", "GET"]);
  } finally {
    relay.app.unmount();
    connector.app.unmount();
  }
});

test("managed visitor renders current readiness separately from process state", async () => {
  const ui = mount("visitor", (async () =>
    Response.json({
      state: "running",
      revision: rev1,
      readiness: "probe-match",
      readinessValidForMS: 2800,
    })) as typeof fetch);
  try {
    await flush();
    assert.equal(ui.get("state")?.props["data-state"], "running");
    assert.equal(ui.get("readiness")?.props["data-readiness"], "probe-match");
  } finally {
    ui.app.unmount();
  }
});

test("managed visitor removes old proof when its own freshness window expires", async () => {
  const ui = mount("visitor", (async () =>
    Response.json({
      state: "running",
      revision: rev1,
      readiness: "probe-match",
      readinessValidForMS: 250,
    })) as typeof fetch);
  try {
    await flush();
    assert.equal(ui.get("readiness")?.props["data-readiness"], "probe-match");
    await new Promise((resolve) => setTimeout(resolve, 320));
    await flush();
    assert.equal(ui.get("state")?.props["data-state"], "running");
    assert.equal(ui.get("readiness")?.props["data-readiness"], "unverified");
  } finally {
    ui.app.unmount();
  }
});

test("managed visitor does not display proof already expired in transit", async () => {
  let now = 0;
  const ui = mount(
    "visitor",
    (async () => {
      now = 180;
      return Response.json({
        state: "running",
        revision: rev1,
        readiness: "probe-match",
        readinessValidForMS: 150,
      });
    }) as typeof fetch,
    owner,
    { now: () => now },
  );
  try {
    await flush();
    assert.equal(ui.get("state")?.props["data-state"], "running");
    assert.equal(ui.get("readiness")?.props["data-readiness"], "unverified");
  } finally {
    ui.app.unmount();
  }
});

test("saved relay bind failure invalidates pending start until the operator repairs or refreshes", async () => {
  const methods: string[] = [];
  let missing = false;
  const ui = mount("relay", async (_path, init) => {
    methods.push(init!.method!);
    assert.equal(init!.method, "GET");
    return Response.json({
      state: "stopped",
      revision: rev1,
      relayIP: "192.168.8.8",
      relayPort: 17441,
      bindAddresses: missing ? ["192.168.8.9"] : ["192.168.8.8"],
      bindAddressUnavailable: missing,
    });
  });
  try {
    await flush();
    await ui.click("start");
    missing = true;
    await ui.click("confirm");
    assert.deepEqual(methods, ["GET", "GET"]);
    assert.match(
      readText(ui.get("saved-bind-warning")),
      /matching certificate/i,
    );
    assert.equal(ui.get("start")?.props.disabled, true);
    assert.ok(!ui.get("confirm"));
    assert.ok(ui.get("edit"));
    assert.ok(ui.get("revoke"));

    missing = false;
    await ui.click("retry-state");
    assert.deepEqual(methods, ["GET", "GET", "GET"]);
    assert.ok(!ui.get("saved-bind-warning"));
    assert.notEqual(ui.get("start")?.props.disabled, true);
    assert.ok(!ui.get("confirm"));
  } finally {
    ui.app.unmount();
  }
});

function exactFRPConflict(code: string) {
  const body = JSON.stringify({ code });
  return new Response(body, {
    status: 409,
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(body.length),
    },
  });
}

function installModelRoots(t: import("node:test").TestContext) {
  for (const tag of ["Document", "ShadowRoot"]) {
    if (!(tag in globalThis)) {
      Object.defineProperty(globalThis, tag, {
        value: class {},
        configurable: true,
      });
      t.after(() => {
        Reflect.deleteProperty(globalThis, tag);
      });
    }
  }
}

test("dedicated relay replacement distinguishes a retired grant and unavailable listener, then saves only newly approved inputs", async (t) => {
  installModelRoots(t);
  const calls: string[] = [];
  const writes: Array<{
    action: string;
    profile: { relayPort: number; token: string; visitorSecret: string };
  }> = [];
  const actor = "4".repeat(64);
  const ui = mount(
    "relay",
    async (_path, init) => {
      const method = init!.method!;
      calls.push(method);
      if (method === "GET")
        return Response.json({
          state: "revoked",
          revision: rev1,
          bindAddresses: ["127.0.0.1"],
        });
      writes.push(JSON.parse(init!.body!.toString()));
      if (writes.length === 1)
        return exactFRPConflict("frp_visitor_retired_key");
      if (writes.length === 2)
        return exactFRPConflict("frp_visitor_port_in_use");
      return Response.json({
        state: "stopped",
        revision: rev2,
        relayIP: "127.0.0.1",
        relayPort: 17446,
      });
    },
    actor,
  );
  async function submit(port: number, token: string, secret: string) {
    for (const [suffix, value] of Object.entries({
      relay: "127.0.0.1",
      "relay-port": port,
      ca: "owned CA",
      cert: "owned certificate",
      key: "owned private key",
      token,
      secret,
      review: true,
    })) {
      const field = ui.get(suffix);
      assert.ok(field, suffix);
      (field.props["onUpdate:modelValue"] as (value: unknown) => void)(value);
      if (suffix !== "review")
        (field.props.onInput as (() => void) | undefined)?.();
    }
    await flush();
    const button = ui.get("save");
    assert.equal(button?.props.disabled, false);
    await (button?.parent?.props.onSubmit as (event: object) => Promise<void>)({
      preventDefault() {},
    });
    await flush();
  }
  try {
    await flush();
    await ui.click("edit");
    await submit(17441, "a".repeat(64), "b".repeat(64));
    assert.match(
      readText(ui.get("validation-rejected")),
      /new relay token and service key/i,
    );
    assert.ok(!ui.get("outcome"));
    assert.equal(ui.get("save")?.props.disabled, true);
    assert.equal(frpOutstanding(actor, session).size, 0);
    await submit(17441, "c".repeat(64), "d".repeat(64));
    assert.match(
      readText(ui.get("validation-rejected")),
      /port cannot be used.*check whether it is occupied.*different port/i,
    );
    assert.ok(!ui.get("outcome"));
    assert.equal(ui.get("save")?.props.disabled, true);
    await submit(17446, "c".repeat(64), "d".repeat(64));
    assert.equal(ui.get("state")?.props["data-state"], "stopped");
    assert.deepEqual(calls, [
      "GET",
      "GET",
      "POST",
      "GET",
      "POST",
      "GET",
      "POST",
    ]);
    assert.deepEqual(
      writes.map(({ action, profile: { relayPort, token, visitorSecret } }) => [
        action,
        relayPort,
        token[0],
        visitorSecret[0],
      ]),
      [
        ["save", 17441, "a", "b"],
        ["save", 17441, "c", "d"],
        ["save", 17446, "c", "d"],
      ],
    );
  } finally {
    ui.app.unmount();
  }
});

test("retirement-code reply after a revoke stays unconfirmed instead of reclassifying the action", async () => {
  const ui = mount(
    "relay",
    async (_path, init) =>
      init!.method === "POST"
        ? exactFRPConflict("frp_visitor_retired_key")
        : Response.json({ state: "running", revision: rev1 }),
    "3".repeat(64),
  );
  try {
    await flush();
    await ui.click("revoke");
    await ui.click("confirm");
    assert.equal(ui.get("outcome")?.props["data-action"], "revoke");
    assert.ok(!ui.get("validation-rejected"));
  } finally {
    ui.app.unmount();
  }
});

test("local visitor listener evidence is not remote target readiness", async () => {
  const ui = mount("visitor", (async () =>
    Response.json({
      state: "running",
      revision: rev1,
      readiness: "listener-bound",
      readinessValidForMS: 250,
    })) as typeof fetch);
  try {
    await flush();
    assert.equal(ui.get("state")?.props["data-state"], "running");
    assert.equal(
      ui.get("readiness")?.props["data-readiness"],
      "listener-bound",
    );
    assert.match(
      readText(ui.get("readiness")),
      /local listener.*remote service not checked/i,
    );
    await new Promise((resolve) => setTimeout(resolve, 320));
    await flush();
    assert.equal(ui.get("readiness")?.props["data-readiness"], "unverified");
  } finally {
    ui.app.unmount();
  }
});

test("a dedicated A stop with an inexact receipt stays unresolved without changing B", async () => {
  for (const receipt of [
    { state: "running", revision: rev2, stoppedFromRevision: rev1 },
    { state: "stopping", revision: rev2, stoppedFromRevision: rev1 },
    { state: "stopped", revision: rev1, stoppedFromRevision: rev1 },
    { state: "stopped", revision: rev2 },
    { state: "stopped", revision: rev2, stoppedFromRevision: "5".repeat(32) },
  ]) {
    const post: string[] = [];
    let attempted = false;
    const actor = "e".repeat(64);
    const fetcher: typeof fetch = async (path, init) => {
      const route = String(path);
      const secondary = route.endsWith("-secondary");
      if (init?.method === "POST") {
        post.push(route);
        attempted = true;
      }
      return Response.json({
        state: "running",
        revision: !secondary && attempted ? rev2 : rev1,
        relayIP: "10.42.0.6",
        relayPort: secondary ? 17452 : 17451,
        ...(init?.method === "POST" ? receipt : {}),
      });
    };
    const a = mount("relay", fetcher, actor);
    const b = mount("relay-secondary", fetcher, actor);
    try {
      await flush();
      await a.click("stop");
      await a.click("confirm");
      assert.equal(a.get("outcome")?.props["data-action"], "stop");
      assert.equal(a.get("review-outcome")?.props.disabled, true);
      assert.equal(b.get("state")?.props["data-state"], "running");
      assert.ok(!b.get("outcome"));
      await a.click("retry-state");
      assert.equal(a.get("state")?.props["data-state"], "running");
      assert.equal(a.get("review-outcome")?.props.disabled, false);
      await a.click("review-outcome");
      assert.ok(!a.get("outcome"));
      assert.deepEqual(post, ["/api/frp-peer/relay"]);
    } finally {
      b.app.unmount();
      a.app.unmount();
    }
  }
});

test("managed named FRP client reviews the exact SNI even when the numeric endpoint does not change", async () => {
  let name = "a.frp.test";
  let posts = 0;
  const ui = mount(
    "connector",
    async (_url, init) => {
      if (init?.method === "POST") {
        ++posts;
        return Response.json({
          state: "starting",
          revision: rev2,
          relayIP: "127.0.0.1",
          relayPort: 17450,
          namedTLSHost: name,
        });
      }
      return Response.json({
        state: "stopped",
        revision: rev1,
        relayIP: "127.0.0.1",
        relayPort: 17450,
        namedTLSHost: name,
      });
    },
    "c".repeat(64),
  );
  try {
    await flush();
    assert.match(readText(ui.get("saved-tls-host")), /a\.frp\.test/);
    await ui.click("start");
    assert.match(
      readText(ui.get("action-scope")),
      /127\.0\.0\.1:17450.*a\.frp\.test/s,
    );
    name = "b.frp.test";
    await ui.click("confirm");
    assert.equal(posts, 0);
    assert.ok(!ui.get("confirm"));
    await ui.click("start");
    assert.match(readText(ui.get("action-scope")), /b\.frp\.test/);
    await ui.click("confirm");
    assert.equal(posts, 1);
  } finally {
    ui.app.unmount();
  }
});

test("managed relay start does not accept unrelated successful HTTP observations as its outcome", async (t) => {
  for (const [index, [label, reply, uncertain]] of (
    [
      ["unchanged stopped", { state: "stopped", revision: rev1 }, true],
      ["stopped with new revision", { state: "stopped", revision: rev2 }, true],
      [
        "starting without a new revision",
        { state: "starting", revision: rev1 },
        true,
      ],
      [
        "starting with a new revision",
        { state: "starting", revision: rev2 },
        false,
      ],
    ] as const
  ).entries()) {
    await t.test(label, async () => {
      let writes = 0;
      const fetcher: typeof fetch = async (_, init) => {
        const post = init?.method === "POST";
        if (post) writes++;
        return Response.json({
          state: "stopped",
          revision: rev1,
          relayIP: "10.42.0.6",
          relayPort: 17452,
          bindAddresses: ["10.42.0.6"],
          ...(post ? reply : {}),
        });
      };
      const relay = mount(
        "relay-secondary",
        fetcher,
        ("fb" + index.toString(16)).padEnd(64, "f"),
      );
      try {
        await flush();
        await relay.click("start");
        await relay.click("confirm");
        assert.equal(writes, 1);
        if (uncertain) {
          assert.equal(relay.get("outcome")?.props["data-action"], "start");
          assert.equal(relay.get("review-outcome")?.props.disabled, true);
        } else {
          assert.ok(!relay.get("outcome"));
          assert.equal(relay.get("state")?.props["data-state"], "starting");
        }
      } finally {
        relay.app.unmount();
      }
    });
  }
});

test("one service on a shared STCP port reviews and stops only its own local client slot", async (t) => {
  for (const role of ["visitor", "connector"] as const) {
    await t.test(role, async () => {
      const posts: string[] = [];
      const fetcher: typeof fetch = async (url, init) => {
        const slot = String(url).split("/").at(-1)!;
        const secondary = slot.endsWith("-secondary");
        const local = secondary ? 18003 : 18002;
        const stop = init?.method === "POST";
        if (stop) {
          posts.push(slot);
          assert.deepEqual(JSON.parse(String(init.body)), {
            action: "stop",
            revision: rev1,
            confirm: true,
          });
        }
        return Response.json({
          state: stop ? "stopped" : "running",
          revision: stop ? rev2 : rev1,
          ...(stop ? { stoppedFromRevision: rev1 } : {}),
          relayIP: "127.0.0.1",
          relayPort: 18001,
          serviceName: secondary ? "media" : "files",
          ...(role === "visitor"
            ? { visitorPort: local }
            : { targetPort: local }),
        });
      };
      const a = mount(role, fetcher, "d".repeat(64));
      const b = mount(`${role}-secondary`, fetcher, "d".repeat(64));
      try {
        await flush();
        await a.click("stop");
        const scope = readText(a.get("action-scope"));
        assert.match(scope, /files/);
        assert.match(scope, /127\.0\.0\.1:18001/);
        assert.match(scope, /127\.0\.0\.1:18002/);
        assert.doesNotMatch(scope, /media|18003/);
        await a.click("confirm");
        assert.deepEqual(posts, [role]);
        assert.equal(a.get("state")?.props["data-state"], "stopped");
        assert.equal(b.get("state")?.props["data-state"], "running");
        assert.equal(a.get("outcome"), undefined);
      } finally {
        a.app.unmount();
        b.app.unmount();
      }
    });
  }
});

test("shared service changes invalidate the local client decision and cannot acknowledge it", async (t) => {
  for (const [i, change] of [
    { serviceName: "replacement" },
    { targetPort: 18005 },
    { relayIP: "127.0.0.2" },
    { relayPort: 18006 },
  ].entries()) {
    for (const phase of ["read", "reply"]) {
      await t.test(phase + " " + Object.keys(change)[0], async () => {
        let reads = 0,
          posts = 0;
        const panel = mount(
          "connector-secondary",
          async (_url, init) => {
            const stop = init?.method === "POST";
            if (stop) posts++;
            else reads++;
            const replace = phase === "read" ? reads >= 2 : stop;
            return Response.json({
              state: stop ? "stopped" : "running",
              revision: stop ? rev2 : rev1,
              ...(stop ? { stoppedFromRevision: rev1 } : {}),
              relayIP: "127.0.0.1",
              relayPort: 18001,
              serviceName: "media",
              targetPort: 18002,
              ...(replace ? change : {}),
            });
          },
          (100 + i * 2 + Number(phase === "reply")).toString(16).repeat(32),
        );
        try {
          await flush();
          await panel.click("stop");
          await panel.click("confirm");
          assert.equal(posts, phase === "read" ? 0 : 1);
          assert.equal(panel.get("confirm"), undefined);
          if (phase === "reply") {
            assert.equal(panel.get("outcome")?.props["data-action"], "stop");
            assert.equal(reads, 3);
          }
        } finally {
          panel.app.unmount();
        }
      });
    }
  }
});

test("shared relay receipts must refer to both reviewed services and their listener", async (t) => {
  for (const action of ["start", "stop"] as const) {
    for (const [index, [label, change]] of (
      [
        ["exact", {}],
        ["other listener", { relayIP: "127.0.0.2" }],
        ["other port", { relayPort: 18101 }],
        ["other first", { serviceName: "archive" }],
        ["missing second", { secondServiceName: undefined }],
        ["other second", { secondServiceName: "archive" }],
        ["swapped", { serviceName: "media", secondServiceName: "files" }],
      ] as const
    ).entries()) {
      await t.test(action + " " + label, async () => {
        const methods: string[] = [];
        const scope = {
          relayIP: "127.0.0.1",
          relayPort: 18100,
          serviceName: "files",
          secondServiceName: "media",
        };
        const panel = mount(
          "relay-secondary",
          async (url, init) => {
            assert.equal(url, "/api/frp-peer/relay-secondary");
            methods.push(init!.method!);
            if (init!.method === "POST") {
              assert.deepEqual(JSON.parse(String(init!.body)), {
                action,
                revision: rev1,
                confirm: true,
              });
              return Response.json({
                ...scope,
                ...change,
                revision: rev2,
                ...(action === "stop"
                  ? { state: "stopped", stoppedFromRevision: rev1 }
                  : { state: "starting" }),
              });
            }
            return Response.json({
              ...scope,
              revision: rev1,
              state: action === "stop" ? "running" : "stopped",
            });
          },
          (150 + index + (action === "stop" ? 10 : 0)).toString(16).repeat(32),
        );
        try {
          await flush();
          await panel.click(action);
          await panel.click("confirm");
          if (label === "exact") {
            assert.equal(panel.get("outcome"), undefined);
            assert.equal(
              panel.get("state")?.props["data-state"],
              action === "stop" ? "stopped" : "starting",
            );
            assert.deepEqual(methods, ["GET", "GET", "POST"]);
          } else {
            assert.equal(panel.get("outcome")?.props["data-action"], action);
            assert.equal(panel.get("review-outcome")?.props.disabled, true);
            await panel.click("retry-state");
            await panel.click("review-outcome");
            assert.equal(panel.get("outcome"), undefined);
            assert.deepEqual(methods, ["GET", "GET", "POST", "GET", "GET"]);
          }
        } finally {
          panel.app.unmount();
        }
      });
    }
  }
});

test("shared relay polls cannot renew the operator's manual outcome review after remount", async (t) => {
  for (const action of ["start", "stop"] as const) {
    await t.test(action, async () => {
      const actor = (action === "start" ? "da" : "db").repeat(32);
      const calls: string[] = [];
      let elapsed = 0;
      const timers = captureTimers();
      const open = () =>
        mount(
          "relay",
          async (url, init) => {
            assert.equal(url, "/api/frp-peer/relay");
            calls.push(init!.method!);
            if (init?.method === "POST") throw Error("lost reply");
            return Response.json({
              relayIP: "127.0.0.1",
              relayPort: 18100,
              serviceName: "files",
              secondServiceName: "photos",
              state: action === "start" ? "stopped" : "running",
              revision: rev1,
            });
          },
          actor,
          { now: () => elapsed },
          undefined,
          timers.timers,
          () => 10000 + elapsed,
        );
      const before = open();
      try {
        await flush();
        await before.click(action);
        await before.click("confirm");
      } finally {
        before.app.unmount();
      }
      const m = open();
      try {
        await flush();
        assert.equal(m.get("outcome")?.props["data-action"], action);
        await m.click("retry-state");
        assert.equal(m.get("review-outcome")?.props.disabled, false);
        for (elapsed of [1400, 2800]) {
          timers.expire(1400);
          await flush();
        }
        // The latest automatic snapshot is current, but the explicit read is
        // too old. Simulate a delayed timer and a click before it is delivered.
        elapsed = 3001;
        await m.click("review-outcome");
        assert.equal(m.get("outcome")?.props["data-action"], action);
        assert.equal(m.get("review-outcome")?.props.disabled, true);
        assert.ok(m.get("state"), "keep the fresh auto-read for display");
        assert.ok(!m.get(action));
        await m.click("retry-state");
        await m.click("review-outcome");
        assert.ok(m.get(action));
        assert.deepEqual(calls, [
          "GET",
          "GET",
          "POST",
          "GET",
          "GET",
          "GET",
          "GET",
          "GET",
          "GET",
        ]);
      } finally {
        m.app.unmount();
      }
    });
  }
});

test("clearing a saved visitor never pre-fills its old route into a new profile", async () => {
  const writes: unknown[] = [];
  const ui = mount(
    "visitor-secondary",
    async (_, init) => {
      if (init?.method === "POST") {
        writes.push(JSON.parse(String(init.body)));
        return Response.json({ state: "unconfigured", revision: rev2 });
      }
      return Response.json({
        state: "stopped",
        revision: rev1,
        relayIP: "127.0.0.1",
        relayPort: 19321,
        visitorPort: 19000,
        serviceName: "photos",
        namedTLSHost: "photos.test",
        probeSHA256: "f".repeat(64),
      });
    },
    "ac".repeat(32),
  );
  try {
    await flush();
    await ui.click("edit");
    assert.equal(ui.get("service")?.value, "photos");
    const cancel = ui
      .get("save")
      ?.parent?.children.find(
        (n) => n.props.type === "button" && n.props.onClick,
      );
    assert.ok(cancel);
    (cancel.props.onClick as () => void)();
    await flush();
    await ui.click("clear");
    await ui.click("confirm");
    assert.deepEqual(writes, [
      { action: "clear", revision: rev1, confirm: true },
    ]);
    assert.ok(!ui.get("outcome"));
    for (const id of ["relay", "service", "named-tls-host", "probe-sha256"])
      assert.equal(ui.get(id)?.value, "", id);
    assert.equal(Number(ui.get("relay-port")?.value), 17442);
    assert.equal(Number(ui.get("local-port")?.value), 17447);
    assert.equal(ui.get("save")?.props.disabled, true);
  } finally {
    ui.app.unmount();
  }
});

test("same-role refresh keeps a new connector draft but a new account gets only its role defaults", async () => {
  const timers = captureTimers();
  const ui = mount(
    "connector-secondary",
    async (_, init) => {
      assert.equal(init?.method, "GET");
      return Response.json({ state: "unconfigured", revision: rev1 });
    },
    "bd".repeat(32),
    performance,
    undefined,
    timers.timers,
  );
  try {
    await flush();
    for (const [id, value] of Object.entries({
      relay: "127.0.0.1",
      "relay-port": 19421,
      "local-port": 19100,
      service: "files",
    })) {
      const field = ui.get(id);
      assert.ok(field);
      field.value = value;
      (field.props["onUpdate:modelValue"] as (v: unknown) => void)(value);
      (field.props.onInput as () => void)();
    }
    await flush();
    timers.expire(1400);
    await flush();
    assert.equal(ui.get("service")?.value, "files");
    assert.equal(Number(ui.get("relay-port")?.value), 19421);
    ui.currentActor.value = "ce".repeat(32);
    await flush();
    assert.equal(ui.get("relay")?.value, "");
    assert.equal(ui.get("service")?.value, "");
    assert.equal(Number(ui.get("relay-port")?.value), 17442);
    assert.equal(Number(ui.get("local-port")?.value), 17446);
    assert.equal(ui.get("save")?.props.disabled, true);
  } finally {
    ui.app.unmount();
  }
});

test("a clear reply that still carries the old profile requires manual readback and never replays", async () => {
  let writes = 0;
  const old = {
    state: "stopped",
    revision: rev1,
    relayIP: "127.0.0.1",
    relayPort: 19000,
    targetPort: 19001,
  };
  const ui = mount(
    "connector",
    async (_, init) => {
      if (init?.method === "POST") {
        writes++;
        return Response.json({ ...old, revision: rev2 });
      }
      return Response.json(old);
    },
    "de".repeat(32),
  );
  try {
    await flush();
    await ui.click("clear");
    await ui.click("confirm");
    assert.equal(ui.get("outcome")?.props["data-action"], "clear");
    await ui.click("retry-state");
    await ui.click("review-outcome");
    assert.ok(ui.get("edit"));
    await ui.click("edit");
    assert.equal(Number(ui.get("local-port")?.value), 19001);
    assert.equal(writes, 1);
  } finally {
    ui.app.unmount();
  }
});

test("clearing a replacement relay preserves a prior revoked slot only on a fresh empty receipt", async (t) => {
  const revoked = {
    state: "revoked",
    revision: rev2,
    bindAddresses: ["127.0.0.1"],
  };
  const cases = [
    ["primary", "relay", revoked, true],
    ["secondary", "relay-secondary", revoked, true],
    ["unchanged revision", "relay", { ...revoked, revision: rev1 }, false],
    ["retained address", "relay", { ...revoked, relayIP: "127.0.0.1" }, false],
    [
      "retained service",
      "relay-secondary",
      { ...revoked, serviceName: "files" },
      false,
    ],
    ["present empty endpoint", "relay", { ...revoked, relayPort: 0 }, false],
    ["stop receipt", "relay", { ...revoked, stoppedFromRevision: rev1 }, false],
    [
      "visitor is not a relay",
      "visitor",
      { state: "revoked", revision: rev2 },
      false,
    ],
  ] as const;
  for (const [index, [name, role, receipt, accepted]] of cases.entries()) {
    await t.test(name, async () => {
      let writes = 0;
      const actor = (3600 + index).toString(16).padStart(64, "0");
      const ui = mount(
        role,
        async (_, init) => {
          if (init?.method === "POST") {
            writes++;
            assert.deepEqual(JSON.parse(String(init.body)), {
              action: "clear",
              revision: rev1,
              confirm: true,
            });
            return Response.json(receipt);
          }
          return Response.json({
            state: "stopped",
            revision: rev1,
            relayIP: "127.0.0.1",
            relayPort: 19050,
            ...(role === "visitor"
              ? { visitorPort: 19051 }
              : { bindAddresses: ["127.0.0.1"] }),
          });
        },
        actor,
      );
      try {
        await flush();
        await ui.click("clear");
        await ui.click("confirm");
        assert.equal(writes, 1);
        if (accepted) {
          assert.ok(!ui.get("outcome"));
          assert.equal(ui.get("state")?.props["data-state"], "revoked");
          assert.ok(!ui.get("start"));
          assert.equal(frpOutstanding(actor, session).size, 0);
          await ui.click("edit");
          assert.equal(ui.get("relay")?.value, "");
          assert.equal(
            Number(ui.get("relay-port")?.value),
            role === "relay" ? 17441 : 17442,
          );
        } else {
          assert.equal(ui.get("outcome")?.props["data-action"], "clear");
          assert.equal(frpOutstanding(actor, session).get(role), "clear");
          assert.ok(!ui.get("start"));
        }
      } finally {
        ui.app.unmount();
        frpOutstanding(actor, session).delete(role);
      }
    });
  }
});

function clientPlan() {
  return {
    clients: [
      {
        certificateSHA256: "1".repeat(64),
        retirementTarget: false,
        roles: ["connector", "visitor"],
        serviceName: "files",
        slot: "a",
      },
      {
        certificateSHA256:
          "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81",
        retirementTarget: true,
        roles: ["connector-secondary", "visitor-secondary"],
        serviceName: "photos",
        slot: "b",
      },
    ],
    format: "happy-managed-stcp-client-plan-v1",
    namedTLSHost: "",
    relayIP: "127.0.0.1",
    relayPort: 19100,
  };
}

function pastePlan(field: Node | undefined, source: string) {
  assert.ok(field, "expected a local plan input");
  (field.props.onPaste as (event: object) => void)({
    preventDefault() {},
    clipboardData: {
      getData: (kind: string) => (kind === "text/plain" ? source : ""),
    },
  });
}

test("client plan imports only the current role and preserves its local port without any request", async (t) => {
  installModelRoots(t);
  for (const [role, local] of [
    ["connector", 17443],
    ["visitor", 17444],
    ["connector-secondary", 17446],
    ["visitor-secondary", 17447],
  ] as const) {
    const calls: string[] = [];
    const ui = mount(
      role,
      async (_, init) => {
        calls.push(init!.method!);
        return Response.json({ state: "unconfigured", revision: rev1 });
      },
      "ca".repeat(32),
    );
    try {
      await flush();
      // Python producer's canonical, sorted JSON with ordinary spaces and newline.
      pastePlan(
        ui.get("plan"),
        JSON.stringify(clientPlan()).replace(/[:,]/g, "$& ") + "\n",
      );
      await flush();
      assert.equal(
        ui.get("service")?.value,
        role.endsWith("secondary") ? "photos" : "files",
      );
      assert.equal(ui.get("relay")?.value, "127.0.0.1");
      assert.equal(Number(ui.get("relay-port")?.value), 19100);
      assert.equal(Number(ui.get("local-port")?.value), local);
      assert.equal(ui.get("named-tls-host")?.value, "");
      assert.equal(ui.get("token")?.value, "");
      assert.equal(ui.get("key")?.value, "");
      assert.equal(ui.get("review")?.props.disabled, true);
      assert.equal(ui.get("save")?.props.disabled, true);
      assert.deepEqual(calls, ["GET"]);
      await ui.click("discard-plan");
      assert.equal(ui.get("service")?.value, "");
      assert.equal(ui.get("relay")?.value, "");
    } finally {
      ui.app.unmount();
    }
  }
});

test("wrong plans, undeclared fields, duplicate keys and occupied drafts are never imported", async (t) => {
  installModelRoots(t);
  const original = JSON.stringify(clientPlan());
  const panel = mount(
    "visitor",
    async () => Response.json({ state: "unconfigured", revision: rev1 }),
    "cb".repeat(32),
  );
  try {
    await flush();
    const input = panel.get("plan");
    for (const invalid of [
      "{}",
      original + " ".repeat(2049),
      original.replace("127.0.0.1", "127.0.0.2"),
      original.replace("19100", "1023"),
      original.replace("19100", "65536"),
      original.replace("19100", '"19100"'),
      original.replace("visitor-secondary", "visitor"),
      original.replace('"b"', '"a"'),
      original.replace("files", "photos"),
      original.replace("photos", "happy-peer-stcp"),
      original.replace("false", "true"),
      original.replace("photos", "photos.test"),
      original.replace('Host":""', 'Host":"named.test"'),
      original.replace("1".repeat(64), "0".repeat(64)),
      original.replace(
        "1".repeat(64),
        clientPlan().clients[1].certificateSHA256,
      ),
      original.replace('"clients"', '"token":"redacted","clients"'),
      original.replace('"slot"', '"privateKey":"redacted","slot"'),
      original.replace('"slot"', '"slot":"b","slot"'),
    ]) {
      pastePlan(input, invalid);
      await flush();
      assert.ok(panel.get("plan-invalid"), invalid);
      assert.equal(panel.get("relay")?.value, "");
    }
    const secret = panel.get("token")!;
    (secret.props["onUpdate:modelValue"] as (v: string) => void)("old");
    pastePlan(input, original);
    await flush();
    assert.equal(panel.get("relay")?.value, "");
    assert.ok(!panel.get("plan"));
  } finally {
    panel.app.unmount();
  }
});

test("imported B binds the certificate bytes until manual save, never posts a plan or starts", async (t) => {
  installModelRoots(t);
  const writes: string[] = [];
  const ui = mount(
    "visitor-secondary",
    async (_, init) => {
      if (init?.method === "POST") {
        writes.push(String(init.body));
        return Response.json({
          state: "stopped",
          revision: rev2,
          relayIP: "127.0.0.1",
          relayPort: 19100,
          serviceName: "photos",
          visitorPort: 17447,
        });
      }
      return Response.json({ state: "unconfigured", revision: rev1 });
    },
    "cc".repeat(32),
  );
  try {
    await flush();
    pastePlan(ui.get("plan"), JSON.stringify(clientPlan()));
    await flush();
    const set = (key: string, value: string | boolean) => {
      const el = ui.get(key)!;
      (el.props["onUpdate:modelValue"] as (v: unknown) => void)(value);
      if (key !== "review") (el.props.onInput as () => void)();
    };
    const cert = (body: string) =>
      "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    set("cert", cert("BAUG"));
    await flush();
    assert.equal(ui.get("review")?.props.disabled, true);
    set("cert", cert("AQID"));
    for (const [k, v] of Object.entries({
      ca: "fixture CA",
      key: "fixture key",
      token: "b".repeat(64),
      secret: "d".repeat(64),
    }))
      set(k, v);
    for (let i = 0; i < 40 && ui.get("review")?.props.disabled; i++)
      await new Promise((resolve) => setTimeout(resolve, 5));
    assert.equal(ui.get("review")?.props.disabled, false);
    assert.deepEqual(writes, []);
    set("review", true);
    await flush();
    await (
      ui.get("save")!.parent!.props.onSubmit as (e: object) => Promise<void>
    )({ preventDefault() {} });
    await flush();
    assert.equal(writes.length, 1);
    const submitted = JSON.parse(writes[0]);
    assert.equal(submitted.action, "save");
    assert.equal(submitted.profile.serviceName, "photos");
    assert.equal(submitted.profile.visitorPort, 17447);
    assert.equal(submitted.profile.relayPort, 19100);
    assert.equal(submitted.profile.namedTLSHost, undefined);
    assert.doesNotMatch(
      writes[0],
      /certificateSHA256|retirementTarget|frp-peer|client-plan|roles/,
    );
    assert.ok(!ui.get("plan"));
    await ui.click("edit");
    assert.ok(!ui.get("plan"));
  } finally {
    ui.app.unmount();
  }
});

test("the imported relay never silently changes a conflicting local port or follows a new owner", async (t) => {
  installModelRoots(t);
  const ui = mount(
    "visitor",
    async (_, init) => {
      assert.equal(init?.method, "GET");
      return Response.json({ state: "unconfigured", revision: rev1 });
    },
    "cd".repeat(32),
  );
  try {
    await flush();
    const plan = clientPlan();
    plan.relayPort = 17444;
    pastePlan(ui.get("plan"), JSON.stringify(plan));
    await flush();
    assert.equal(ui.get("service")?.value, "files");
    assert.equal(Number(ui.get("local-port")?.value), 17444);
    assert.equal(ui.get("review")?.props.disabled, true);
    ui.currentActor.value = "ba".repeat(32);
    await flush();
    assert.ok(!ui.get("discard-plan"));
    assert.ok(ui.get("plan"));
    assert.equal(ui.get("relay")?.value, "");
    assert.equal(ui.get("service")?.value, "");
  } finally {
    ui.app.unmount();
  }
});

test("cold resume imports only the surviving connector and visitor, never the retired slot", async (t) => {
  installModelRoots(t);
  for (const slot of ["a", "b"]) {
    const source = clientPlan();
    const survivor = source.clients.find((c) => c.slot === slot)!;
    const plan = {
      ...source,
      clients: [{ ...survivor, retirementTarget: false }],
      format: "happy-managed-stcp-client-plan-v2",
    };
    const json = JSON.stringify(plan);
    for (const role of [
      "connector",
      "visitor",
      "connector-secondary",
      "visitor-secondary",
    ] as const) {
      const calls: string[] = [];
      const ui = mount(
        role,
        async (_, init) => {
          calls.push(init!.method!);
          return Response.json({ state: "unconfigured", revision: rev1 });
        },
        "ce".repeat(32),
      );
      try {
        await flush();
        const field = ui.get("plan");
        for (const invalid of [
          json.replace("false", "true"),
          json.replace("127.0.0.1", "127.0.0.2"),
          json.replace("plan-v2", "plan-v1"),
          json.replace('"slot"', '"token":"invalid","slot"'),
          json.replace(
            '"slot":"' + slot + '"',
            '"slot":"' + (slot === "a" ? "b" : "a") + '"',
          ),
          JSON.stringify({ ...plan, clients: source.clients }),
        ]) {
          pastePlan(field, invalid);
          await flush();
          assert.ok(ui.get("plan-invalid"));
          assert.equal(ui.get("relay")?.value, "");
        }
        pastePlan(field, json.replace(/[:,]/g, "$& ") + "\n");
        await flush();
        const allowed = survivor.roles.includes(role);
        assert.equal(
          ui.get("service")?.value,
          allowed ? survivor.serviceName : "",
        );
        assert.equal(ui.get("relay")?.value, allowed ? "127.0.0.1" : "");
        assert.equal(ui.get("save")?.props.disabled, true);
        assert.deepEqual(calls, ["GET"]);
      } finally {
        ui.app.unmount();
      }
    }
  }
});

test("imported service B saves acknowledge only the reviewed client endpoint", async (t) => {
  installModelRoots(t);
  const actor = "cf".repeat(32);
  const probe = "d".repeat(64);
  for (const role of ["connector-secondary", "visitor-secondary"] as const) {
    const visitor = role === "visitor-secondary";
    const exact = {
      revision: rev2,
      state: "stopped",
      relayIP: "127.0.0.1",
      relayPort: 19100,
      serviceName: "photos",
      ...(visitor
        ? { visitorPort: 17447, probeSHA256: probe, readiness: "unverified" }
        : { targetPort: 17446 }),
    };
    for (const [scenario, change] of [
      ["exact", {}],
      ["changed owner", {}],
      ["old revision", { revision: rev1 }],
      ["other service", { serviceName: "files" }],
      ["other listener", { relayPort: 19101 }],
      [
        "other local port",
        visitor ? { visitorPort: 17448 } : { targetPort: 17449 },
      ],
      ["other role", visitor ? { targetPort: 17447 } : { visitorPort: 17446 }],
      ["wrong probe", { probeSHA256: "f".repeat(64) }],
      ["not stopped", { state: "running" }],
      ["stop receipt", { stoppedFromRevision: rev1 }],
    ] as const) {
      await t.test(role + ": " + scenario, async () => {
        const methods: string[] = [];
        const held = Promise.withResolvers<void>();
        const ui = mount(
          role,
          async (url, init) => {
            assert.equal(url, "/api/frp-peer/" + role);
            methods.push(init!.method!);
            if (init?.method === "POST") {
              const command = JSON.parse(String(init.body));
              assert.equal(command.action, "save");
              assert.equal(command.revision, rev1);
              assert.equal(command.profile.serviceName, "photos");
              assert.equal(
                command.profile.probeSHA256,
                visitor ? probe : undefined,
              );
              await held.promise;
              return Response.json({ ...exact, ...change });
            }
            return Response.json(
              methods.includes("POST") && scenario !== "changed owner"
                ? exact
                : { state: "unconfigured", revision: rev1 },
            );
          },
          actor,
        );
        try {
          await flush();
          const plan = clientPlan();
          if (visitor) {
            plan.format = "happy-managed-stcp-client-plan-v2";
            plan.clients = [{ ...plan.clients[1], retirementTarget: false }];
          }
          pastePlan(ui.get("plan"), JSON.stringify(plan));
          await flush();
          const inputs = {
            cert: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            ca: "fixture CA",
            key: "fixture key",
            token: "b".repeat(64),
            secret: "c".repeat(64),
            ...(visitor ? { "probe-sha256": probe } : {}),
          };
          for (const [key, value] of Object.entries(inputs)) {
            const field = ui.get(key)!;
            (field.props["onUpdate:modelValue"] as (v: unknown) => void)(value);
            (field.props.onInput as () => void)();
          }
          for (let i = 0; i < 40 && ui.get("review")?.props.disabled; i++)
            await new Promise((resolve) => setTimeout(resolve, 5));
          assert.equal(ui.get("review")?.props.disabled, false);
          (
            ui.get("review")!.props["onUpdate:modelValue"] as (
              v: boolean,
            ) => void
          )(true);
          await flush();
          const saving = (
            ui.get("save")!.parent!.props.onSubmit as (
              e: object,
            ) => Promise<void>
          )({ preventDefault() {} });
          await flush();
          assert.deepEqual(methods, ["GET", "GET", "POST"]);
          if (scenario === "changed owner") {
            ui.currentActor.value = "e2".repeat(32);
          }
          await flush();
          held.resolve();
          await saving;
          await flush();
          if (scenario === "changed owner") {
            assert.ok(ui.get("plan"));
            assert.ok(!ui.get("outcome") && !ui.get("start"));
            assert.equal(ui.get("service")?.value, "");
            assert.deepEqual(methods, ["GET", "GET", "POST", "GET"]);
            return;
          }
          if (scenario !== "exact") {
            assert.equal(ui.get("outcome")?.props["data-action"], "save");
            assert.ok(!ui.get("start"));
            assert.equal(ui.get("review-outcome")?.props.disabled, true);
            await ui.click("retry-state");
            await ui.click("review-outcome");
          }
          assert.ok(!ui.get("outcome"));
          assert.ok(ui.get("start"));
          assert.deepEqual(
            methods,
            scenario === "exact"
              ? ["GET", "GET", "POST"]
              : ["GET", "GET", "POST", "GET", "GET"],
          );
        } finally {
          ui.app.unmount();
          frpOutstanding(actor, session).delete(role);
        }
      });
    }
  }
});

test("a confirmed empty visitor after an outage retires only the old saved route and reopens import", async (t) => {
  installModelRoots(t);
  for (const cancel of [false, true]) {
    await t.test(cancel ? "cancelled editor" : "open editor", async () => {
      const timers = captureTimers();
      const methods: string[] = [];
      const old = {
        state: "stopped",
        revision: rev1,
        relayIP: "127.0.0.1",
        relayPort: 19440,
        visitorPort: 19441,
        serviceName: "old",
        namedTLSHost: "old.test",
        probeSHA256: "c".repeat(64),
      };
      let status: "old" | "offline" | "stale" | "empty" = "old";
      const ui = mount(
        "visitor-secondary",
        async (_, init) => {
          methods.push(init!.method!);
          if (status === "offline") throw Error("offline");
          return Response.json(
            status === "old"
              ? old
              : {
                  state: "unconfigured",
                  revision: status === "empty" ? rev2 : rev1,
                },
          );
        },
        "ab".repeat(32),
        performance,
        undefined,
        timers.timers,
      );
      try {
        await flush();
        await ui.click("edit");
        assert.equal(ui.get("service")?.value, "old");
        if (cancel) {
          const button = ui
            .get("save")
            ?.parent?.children.find(
              (n) => n.props.type === "button" && n.props.onClick,
            );
          assert.ok(button);
          (button.props.onClick as () => void)();
          await flush();
        }
        status = "offline";
        timers.expire(1400);
        await flush();
        assert.ok(!ui.get("plan"));
        if (cancel) {
          status = "stale";
          await ui.click("retry-state");
          assert.ok(!ui.get("plan"));
          assert.ok(!ui.get("save"));
        }
        status = "empty";
        await ui.click("retry-state");
        pastePlan(ui.get("plan"), JSON.stringify(clientPlan()));
        await flush();
        assert.equal(ui.get("service")?.value, "photos");
        assert.equal(Number(ui.get("local-port")?.value), 17447);
        assert.equal(ui.get("named-tls-host")?.value, "");
        assert.equal(ui.get("probe-sha256")?.value, "");
        assert.equal(ui.get("save")?.props.disabled, true);
        assert.deepEqual(methods, Array(cancel ? 4 : 3).fill("GET"));
      } finally {
        ui.app.unmount();
      }
    });
  }
});

test("an outage does not discard a draft created in a truly empty visitor", async (t) => {
  installModelRoots(t);
  const timers = captureTimers();
  let offline = false;
  const ui = mount(
    "visitor",
    async (_, init) => {
      assert.equal(init?.method, "GET");
      if (offline) throw Error("offline");
      return Response.json({ state: "unconfigured", revision: rev1 });
    },
    "ba".repeat(32),
    performance,
    undefined,
    timers.timers,
  );
  try {
    await flush();
    const field = ui.get("service");
    assert.ok(field);
    (field.props["onUpdate:modelValue"] as (v: unknown) => void)("fresh");
    (field.props.onInput as () => void)();
    await flush();
    offline = true;
    timers.expire(1400);
    await flush();
    offline = false;
    await ui.click("retry-state");
    assert.equal(ui.get("service")?.value, "fresh");
    assert.equal(ui.get("save")?.props.disabled, true);
  } finally {
    ui.app.unmount();
  }
});

test("an empty visitor after an uncertain start still needs manual readback before import", async () => {
  const methods: string[] = [];
  let cleared = false;
  const ui = mount(
    "visitor-secondary",
    async (_, init) => {
      methods.push(init!.method!);
      if (init?.method === "POST") {
        cleared = true;
        throw Error("reply lost");
      }
      return Response.json(
        cleared
          ? { state: "unconfigured", revision: rev2 }
          : {
              state: "stopped",
              revision: rev1,
              relayIP: "127.0.0.1",
              relayPort: 19440,
              visitorPort: 19441,
              serviceName: "old",
            },
      );
    },
    "de".repeat(32),
  );
  try {
    await flush();
    await ui.click("edit");
    const button = ui
      .get("save")
      ?.parent?.children.find(
        (n) => n.props.type === "button" && n.props.onClick,
      );
    assert.ok(button);
    (button.props.onClick as () => void)();
    await flush();
    await ui.click("start");
    await ui.click("confirm");
    assert.equal(ui.get("outcome")?.props["data-action"], "start");
    assert.ok(!ui.get("plan"));
    assert.equal(ui.get("review-outcome")?.props.disabled, true);
    await ui.click("retry-state");
    assert.ok(!ui.get("plan"));
    await ui.click("review-outcome");
    assert.ok(ui.get("plan"));
    assert.deepEqual(methods, ["GET", "GET", "POST", "GET", "GET"]);
  } finally {
    ui.app.unmount();
  }
});

test("accepted-only stop of a single managed client remains unconfirmed even if the status read looks stopped", async () => {
  const posts: string[] = [];
  let readStatus = 200;
  const fetcher: typeof fetch = async (url, init) => {
    const slot = String(url).split("/").at(-1)!;
    const secondary = slot === "connector-secondary";
    const post = init?.method === "POST";
    if (post) posts.push(slot);
    const stopped = !secondary && posts.length > 0;
    return Response.json(
      {
        state: stopped ? "stopped" : "running",
        revision: stopped ? rev2 : rev1,
        ...(post ? { stoppedFromRevision: rev1 } : {}),
        relayIP: "127.0.0.1",
        relayPort: 18001,
        serviceName: secondary ? "media" : "files",
        targetPort: secondary ? 18003 : 18002,
      },
      { status: post ? 202 : readStatus },
    );
  };
  const actor = "f".repeat(64);
  const a = mount("connector", fetcher, actor);
  const b = mount("connector-secondary", fetcher, actor);
  try {
    await flush();
    await a.click("stop");
    await a.click("confirm");
    assert.equal(a.get("outcome")?.props["data-action"], "stop");
    assert.equal(a.get("state")?.props["data-state"], "stopped");
    assert.equal(b.get("state")?.props["data-state"], "running");
    assert.ok(!b.get("outcome"));
    readStatus = 202;
    await a.click("retry-state");
    assert.equal(a.get("review-outcome")?.props.disabled, true);
    readStatus = 200;
    await a.click("retry-state");
    await a.click("review-outcome");
    assert.deepEqual(posts, ["connector"]);
  } finally {
    a.app.unmount();
    b.app.unmount();
  }
});

test("default unnamed client reviews only B's two endpoints before stopping it", async (t) => {
  for (const role of ["visitor", "connector"] as const) {
    await t.test(role, async () => {
      const posts: string[] = [];
      let bLocal = 18004;
      const fetcher: typeof fetch = async (url, init) => {
        const path = String(url);
        const secondary = path.endsWith("-secondary");
        const local = secondary ? bLocal : 18002;
        const stop = init?.method === "POST";
        if (stop) {
          posts.push(path);
          assert.deepEqual(JSON.parse(String(init.body)), {
            action: "stop",
            revision: rev1,
            confirm: true,
          });
        }
        return Response.json({
          state: stop ? "stopped" : "running",
          revision: stop ? rev2 : rev1,
          ...(stop ? { stoppedFromRevision: rev1 } : {}),
          relayIP: "127.0.0.1",
          relayPort: secondary ? 18003 : 18001,
          ...(role === "visitor"
            ? { visitorPort: local }
            : { targetPort: local }),
        });
      };
      const a = mount(role, fetcher);
      const b = mount(`${role}-secondary`, fetcher);
      try {
        await flush();
        await b.click("stop");
        const scope = readText(b.get("action-scope"));
        assert.match(scope, / B.*127\.0\.0\.1:18003.*127\.0\.0\.1:18004/s);
        assert.doesNotMatch(scope, /18001|18002/);
        bLocal = 18005;
        await b.click("confirm");
        assert.deepEqual(posts, []);
        assert.ok(!b.get("confirm"));
        await b.click("stop");
        assert.match(readText(b.get("action-scope")), /127\.0\.0\.1:18005/);
        await b.click("confirm");
        assert.deepEqual(posts, [`/api/frp-peer/${role}-secondary`]);
        assert.equal(a.get("state")?.props["data-state"], "running");
        assert.equal(b.get("state")?.props["data-state"], "stopped");
        assert.ok(!b.get("outcome"));
        await b.click("start");
        assert.match(
          readText(b.get("action-scope")),
          / B.*127\.0\.0\.1:18003.*127\.0\.0\.1:18005/s,
        );
        assert.equal(posts.length, 1);
      } finally {
        a.app.unmount();
        b.app.unmount();
      }
    });
  }
});

test("a stop receipt cannot stand in for the lost operation's read-only recovery", async () => {
  const writes: string[] = [];
  let receiptInRead = true;
  const fetcher: typeof fetch = async (url, init) => {
    const role = String(url).split("/").at(-1)!;
    const a = role === "connector";
    if (init?.method === "POST") {
      writes.push(role);
      throw Error("reply lost");
    }
    const stopped = a && writes.length > 0;
    return Response.json({
      relayIP: "127.0.0.1",
      relayPort: 18001,
      serviceName: a ? "files" : "media",
      targetPort: a ? 18002 : 18003,
      revision: stopped ? rev2 : rev1,
      state: stopped ? "stopped" : "running",
      ...(stopped && receiptInRead ? { stoppedFromRevision: rev1 } : {}),
    });
  };
  const actor = "3e".repeat(32);
  const a = mount("connector", fetcher, actor);
  const b = mount("connector-secondary", fetcher, actor);
  try {
    await flush();
    await a.click("stop");
    await a.click("confirm");
    assert.equal(a.get("outcome")?.props["data-action"], "stop");
    const autoReadState = a.get("state");
    await a.click("retry-state");
    if (!a.get("review-outcome")?.props.disabled)
      await a.click("review-outcome");
    assert.equal(a.get("outcome")?.props["data-action"], "stop");
    assert.equal(a.get("review-outcome")?.props.disabled, true);
    assert.ok(!autoReadState);
    assert.ok(!a.get("state") && !a.get("start"));
    assert.equal(b.get("state")?.props["data-state"], "running");
    assert.ok(!b.get("outcome"));
    receiptInRead = false;
    await a.click("retry-state");
    assert.equal(a.get("state")?.props["data-state"], "stopped");
    assert.equal(a.get("review-outcome")?.props.disabled, false);
    await a.click("review-outcome");
    assert.ok(!a.get("outcome") && a.get("start"));
    assert.deepEqual(writes, ["connector"]);
  } finally {
    a.app.unmount();
    b.app.unmount();
  }
});

const noRole = '{"code":"frp_visitor_unavailable"}';
const roleHeaders = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "Content-Length": String(noRole.length),
};
function absentRole(body: BodyInit = noRole) {
  return new Response(body, { status: 404, headers: roleHeaders });
}

test("an unrelated 404 is not an FRP installation diagnosis and polling resumes", async (t) => {
  for (const [name, reply] of [
    ["gateway page", new Response("<html>not found</html>", { status: 404 })],
    ["missing body", new Response(null, { status: 404 })],
    ["wrong code", absentRole(noRole.replace("visitor", "gateway"))],
    [
      "cacheable",
      new Response(noRole, {
        status: 404,
        headers: {
          ...roleHeaders,
          "Cache-Control": "public",
        },
      }),
    ],
  ] as const) {
    await t.test(name, async () => {
      const clock = captureTimers();
      const reads: string[] = [];
      const ui = mount(
        "visitor",
        async (_, init) => {
          reads.push(init!.method!);
          if (reads.length === 1) return reply;
          return Response.json({ state: "unconfigured", revision: rev1 });
        },
        owner,
        performance,
        undefined,
        clock.timers,
      );
      try {
        await flush();
        assert.ok(ui.get("status-unavailable"));
        assert.ok(!ui.get("runtime-help"));
        clock.expire(1400);
        await flush();
        assert.equal(ui.get("state")?.props["data-state"], "unconfigured");
        assert.deepEqual(reads, ["GET", "GET"]);
      } finally {
        ui.app.unmount();
      }
    });
  }
});

test("the exact unavailable role identifies its program without assuming the deployment", async () => {
  for (const role of ["visitor", "connector-secondary", "relay"] as const) {
    const ui = mount(role, async () => absentRole());
    try {
      await flush();
      const help = readText(ui.get("runtime-help"));
      assert.match(help, role === "relay" ? /frps/ : /frpc/);
      assert.doesNotMatch(help, role === "relay" ? /frpc/ : /frps/);
      assert.match(help, /Linux/);
      assert.match(help, /Docker/);
      assert.match(help, /\.sha256/);
      assert.ok(!ui.get("start") && !ui.get("save"));
    } finally {
      ui.app.unmount();
    }
  }
});

test("a delayed unavailable-role body cannot park a different owner", async () => {
  let release!: () => void;
  const pending = new ReadableStream<Uint8Array>({
    start(c) {
      release = () => {
        c.enqueue(new TextEncoder().encode(noRole));
        c.close();
      };
    },
  });
  let reads = 0;
  const ui = mount("connector", async () =>
    ++reads === 1
      ? absentRole(pending)
      : Response.json({ state: "unconfigured", revision: rev1 }),
  );
  try {
    await flush();
    ui.currentActor.value = "c".repeat(64);
    await flush();
    release();
    await flush();
    assert.equal(ui.get("state")?.props["data-state"], "unconfigured");
    assert.ok(!ui.get("runtime-help"));
  } finally {
    ui.app.unmount();
  }
});
