import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { compileScript, parse } from "@vue/compiler-sfc";
import ts from "typescript";
import { createRenderer, h, nextTick, ref, type Component } from "vue";

const require = createRequire(import.meta.url);
const { descriptor } = parse(
  readFileSync(
    new URL("../src/FRPNamedPairPanel.vue", import.meta.url),
    "utf8",
  ),
);
const compiled = compileScript(descriptor, {
  id: "named",
  inlineTemplate: true,
});
const code = ts.transpileModule(compiled.content, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;
const token = "A".repeat(26);
const session = "b".repeat(64);
const fixture = () => ({
  port: 17450,
  version: 1,
  services: [
    {
      slot: "a",
      host: "files.frp.test",
      state: "running",
      revision: "1".repeat(32),
    },
    {
      slot: "b",
      host: "photos.frp.test",
      state: "running",
      revision: "2".repeat(32),
    },
  ],
});
const preview = {
  status: "preview",
  preview: token,
  slot: "a",
  host: "files.frp.test",
  otherHost: "photos.frp.test",
  port: 17450,
};
type Node = {
  props: Record<string, unknown>;
  text?: string;
  children: Node[];
  parent?: Node;
  focus?: () => void;
};
const node = (): Node => ({ props: {}, children: [] });
const flush = async () => {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await nextTick();
};
function mounted(fetcher: typeof fetch, locale = "en") {
  const exports: { default?: Component } = {};
  const active = ref({ owner: "a".repeat(64), session });
  let stamp = session;
  let focused: Node | undefined;
  const mono = 100;
  let wall = 1000;
  const listeners = new Set<() => void>();
  const doc = {
    visibilityState: "visible",
    addEventListener(type: string, handler: () => void) {
      if (type === "visibilitychange") listeners.add(handler);
    },
    removeEventListener(type: string, handler: () => void) {
      if (type === "visibilitychange") listeners.delete(handler);
    },
  };
  const changeVisibility = (state: string) => {
    doc.visibilityState = state;
    for (const f of listeners) f();
  };
  runInNewContext(code, {
    exports,
    require(name: string) {
      if (name === "vue") return require(name);
      if (name === "./api")
        return { managementHeaders: () => ({ "X-Happy-Session": stamp }) };
      throw Error(name);
    },
    fetch: fetcher,
    AbortController,
    AbortSignal,
    document: doc,
    setTimeout,
    clearTimeout,
    Date: { now: () => wall },
    performance: { now: () => mono },
  });
  const renderer = createRenderer<Node, Node>({
    createElement: () => {
      const n = node();
      n.focus = () => {
        if (n.parent && n.props.disabled !== true) focused = n;
      };
      return n;
    },
    createText: (text) => ({ ...node(), text }),
    createComment: node,
    setText: (n, text) => {
      n.text = text;
    },
    setElementText: (n, text) => {
      n.text = text;
    },
    parentNode: (n) => n.parent ?? null,
    nextSibling: (n) =>
      n.parent?.children[n.parent.children.indexOf(n) + 1] ?? null,
    patchProp: (n, k, _old, value) => {
      n.props[k] = value;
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
  let app: ReturnType<typeof renderer.createApp>, root: Node;
  function remount() {
    root = node();
    app = renderer.createApp({
      render: () => h(exports.default!, { ...active.value, locale }),
    });
    app.mount(root);
  }
  remount();
  const find = (n: Node, id: string): Node | undefined =>
    n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
  const get = (id: string) => find(root, "frp-named-" + id);
  const rec = (n?: Node): string =>
    n ? (n.text ?? "") + n.children.map(rec).join("") : "";
  const click = async (id: string) => {
    const n = get(id);
    assert.ok(n, id);
    assert.notEqual(n.props.disabled, true, id);
    await (n.props.onClick as () => Promise<void>)();
    await flush();
  };
  return {
    get,
    click,
    focusID: () => focused?.props.id,
    read: (id: string) => rec(get(id)),
    unmount: () => app.unmount(),
    remount,
    hidden: () => {
      changeVisibility("hidden");
      changeVisibility("visible");
    },
    advance: () => {
      wall += 61000;
    },
    newScope: () => {
      stamp = "c".repeat(64);
      active.value = { ...active.value, session: stamp };
    },
    stampOnly: () => {
      stamp = "d".repeat(64);
    },
  };
}

test("named pane is absent when backend opt-in is unavailable and never sends a POST", async () => {
  const methods: string[] = [];
  const h = mounted(async (_s, i) => {
    methods.push(i?.method ?? "");
    return new Response(null, { status: 404 });
  });
  try {
    await flush();
    assert.equal(h.get("pane"), undefined);
    assert.deepEqual(methods, ["GET"]);
  } finally {
    h.unmount();
  }
});
test("named pane reviews exact A/B, performs one scoped revoke and rejects an old preview on revision change", async () => {
  const v = fixture(),
    posts: unknown[] = [];
  const h = mounted(async (s, i) => {
    assert.equal(s, "/api/frp-peer/named-pair");
    const headers = new Headers(i?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), "a".repeat(64));
    if (i?.method !== "POST") return Response.json(v);
    const d = JSON.parse(String(i.body));
    posts.push(d);
    if (d.action === "preview-retirement") return Response.json(preview);
    v.version = 2;
    v.services[0].state = "retired";
    delete (v.services[0] as { revision?: string }).revision;
    return Response.json({
      status: "retired",
      slot: "a",
      host: preview.host,
      durable: true,
      drained: true,
      workerStopped: true,
      sameSiblingObserved: true,
    });
  });
  try {
    await flush();
    assert.match(h.read("pane"), /17450/);
    await h.click("preview-a");
    assert.match(h.read("review"), /files\.frp\.test.*photos\.frp\.test/s);
    assert.equal(h.focusID(), "frp-named-confirm");
    v.services[0].revision = "3".repeat(32);
    await h.click("confirm");
    assert.equal(h.get("confirm"), undefined);
    assert.deepEqual(posts, [
      { action: "preview-retirement", slot: "a", version: 1 },
    ]);
    await h.click("preview-a");
    await h.click("confirm");
    assert.equal(h.get("confirm"), undefined);
    assert.match(h.read("receipt"), /retired/i);
    assert.deepEqual(posts.at(-1), {
      action: "retire",
      slot: "a",
      preview: token,
      confirm: true,
    });
    assert.equal(posts.length, 3);
    assert.match(
      h.read("pane"),
      /A\s*·\s*files\.frp\.test\s*·\s*Retirement saved/,
    );
    assert.match(
      h.read("pane"),
      /B\s*·\s*photos\.frp\.test\s*·\s*Worker running/,
    );
    assert.equal(h.get("start-b"), undefined);

    // The scoped receipt is historical; it must not pin B's live row
    // after a later read, or send a second mutation.
    v.services[1].state = "stopped";
    await h.click("refresh");
    assert.match(h.read("pane"), /B\s*·\s*photos\.frp\.test\s*·\s*Stopped/);
    assert.ok(h.get("start-b"));
    assert.match(h.read("receipt"), /kept the same worker/);
    assert.equal(posts.length, 3);
  } finally {
    h.unmount();
  }
});
test("hide/show, stamp rotation, and elapsed time cannot use a stale named preview", async () => {
  for (const mode of ["hidden", "stampOnly", "newScope", "advance"] as const) {
    let retire = 0;
    const h = mounted(async (_s, i) => {
      if (i?.method !== "POST") return Response.json(fixture());
      const d = JSON.parse(String(i.body));
      if (d.action === "preview-retirement") return Response.json(preview);
      retire++;
      return Response.json({});
    });
    try {
      await flush();
      await h.click("preview-a");
      h[mode]();
      await flush();
      if (h.get("confirm")) await h.click("confirm");
      assert.equal(retire, 0, mode);
      assert.equal(h.get("confirm"), undefined, mode);
    } finally {
      h.unmount();
    }
  }
});
test("an unknown revoke stays unresolved on remount; read-only recheck and acknowledgement never re-POST", async () => {
  const posts: string[] = [];
  const v = fixture();
  const h = mounted(async (_s, i) => {
    if (i?.method !== "POST") return Response.json(v);
    const d = JSON.parse(String(i.body));
    posts.push(d.action);
    if (d.action === "preview-retirement") return Response.json(preview);
    throw Error("held unknown");
  });
  try {
    await flush();
    await h.click("preview-a");
    await h.click("confirm");
    assert.match(h.read("receipt"), /unconfirmed/i);
    assert.equal(h.get("preview-a"), undefined);
    h.unmount();
    h.remount();
    await flush();
    assert.match(h.read("receipt"), /unconfirmed/i);
    assert.equal(h.get("preview-a"), undefined);
    assert.equal(h.get("ack"), undefined);
    await h.click("refresh");
    assert.match(h.read("receipt"), /unconfirmed/i);
    await h.click("ack");
    assert.deepEqual(posts, ["preview-retirement", "retire"]);
    assert.ok(h.get("preview-a"));
  } finally {
    h.unmount();
  }
});

test("a late preview reply from before hide/show cannot reopen confirmation", async () => {
  let entered!: () => void, release!: () => void;
  const begun = new Promise<void>((r) => {
    entered = r;
  });
  const gate = new Promise<void>((r) => {
    release = r;
  });
  let count = 0;
  const h = mounted(async (_s, i) => {
    if (i?.method !== "POST") return Response.json(fixture());
    count++;
    entered();
    await gate;
    return Response.json(preview);
  });
  try {
    await flush();
    const pending = h.click("preview-a");
    await begun;
    h.hidden();
    release();
    await pending;
    assert.equal(h.get("confirm"), undefined);
    assert.equal(count, 1);
    assert.equal(h.focusID(), undefined);
  } finally {
    h.unmount();
  }
});
test("only an explicit scoped start dispatches, and an incomplete retirement signal remains unconfirmed", async () => {
  const v = fixture();
  v.services[0].state = "stopped";
  const posts: string[] = [];
  const h = mounted(async (_s, i) => {
    if (i?.method !== "POST") return Response.json(v);
    const d = JSON.parse(String(i.body));
    posts.push(d.action);
    if (d.action === "start") {
      assert.deepEqual(d, {
        action: "start",
        slot: "a",
        version: 1,
        revision: "1".repeat(32),
        confirm: true,
      });
      v.services[0].state = "running";
      return Response.json({ status: "start_requested", slot: "a" });
    }
    if (d.action === "preview-retirement") return Response.json(preview);
    return Response.json({
      status: "retired",
      slot: "a",
      host: preview.host,
      durable: true,
      drained: false,
      workerStopped: true,
      sameSiblingObserved: true,
    });
  });
  try {
    await flush();
    assert.deepEqual(posts, []);
    await h.click("start-a");
    assert.match(h.read("receipt"), /Start requested/);
    await h.click("preview-a");
    await h.click("confirm");
    assert.match(h.read("receipt"), /unconfirmed/i);
    assert.deepEqual(posts, ["start", "preview-retirement", "retire"]);
  } finally {
    h.unmount();
  }
});

test("a matching partial durable receipt remains manually unresolved after a reopened snapshot", async () => {
  const v = fixture();
  const posts: string[] = [];
  const h = mounted(async (_s, i) => {
    if (i?.method !== "POST") return Response.json(v);
    const d = JSON.parse(String(i.body));
    posts.push(d.action);
    if (d.action === "preview-retirement") return Response.json(preview);
    v.version++;
    v.services[0].state = "retired";
    v.services[0].revision = "";
    v.services[1].revision = "3".repeat(32);
    return Response.json({
      status: "unconfirmed",
      slot: "a",
      host: preview.host,
      durable: true,
      drained: false,
      workerStopped: false,
      sameSiblingObserved: false,
    });
  });
  try {
    await flush();
    await h.click("preview-a");
    await h.click("confirm");
    assert.match(h.read("receipt"), /Retirement was saved/);
    assert.match(h.read("receipt"), /not fully confirmed/i);
    assert.equal(h.get("ack"), undefined);
    h.unmount();
    h.remount();
    await flush();
    await h.click("refresh");
    assert.match(h.read("receipt"), /Retirement was saved/);
    assert.match(h.read("receipt"), /not fully confirmed/i);
    await h.click("ack");
    assert.deepEqual(posts, ["preview-retirement", "retire"]);
    assert.equal(h.get("preview-a"), undefined);
    assert.equal(h.get("start-a"), undefined);
    assert.equal(h.get("receipt"), undefined);
    assert.match(
      h.read("pane"),
      /A\s*·\s*files\.frp\.test\s*·\s*Retirement saved; old connections not verified by status/,
    );
    assert.match(
      h.read("pane"),
      /B\s*·\s*photos\.frp\.test\s*·\s*Worker running/,
    );
    assert.doesNotMatch(h.read("pane"), /Durably retired|Stop (all|relay)/i);
  } finally {
    h.unmount();
  }
});

test("named retirement explains the unavailable prerequisite without dispatching", async (t) => {
  for (const [locale, bothRunning, notSubstitute] of [
    ["zh-Hans", "A 和 B 的进程都在运行", "整体停止不是替代"],
    ["zh-Hant", "A 和 B 的程序都在執行", "整體停止不能替代"],
    ["lzh-Hant", "A、B 兩程序皆行", "盡止舊中繼，非此事之替"],
    [
      "en",
      "Both A and B workers must be running",
      "entire old relay is a different action",
    ],
    [
      "fr",
      "Les processus A et B doivent être actifs",
      "ancien relais entier est une autre action",
    ],
    [
      "eo",
      "procezoj A kaj B devas funkcii",
      "tutan malnovan relajson estas alia ago",
    ],
  ] as const) {
    await t.test(locale, async () => {
      const v = fixture();
      v.services[1].state = "stopped";
      const calls: string[] = [];
      const h = mounted(async (_s, init) => {
        calls.push(init?.method ?? "GET");
        return Response.json(v);
      }, locale);
      try {
        await flush();
        const notice = h.read("retirement-prerequisite");
        assert.ok(notice.includes(bothRunning));
        assert.ok(notice.includes(notSubstitute));
        assert.equal(h.get("preview-a"), undefined);
        assert.equal(h.get("preview-b"), undefined);
        assert.deepEqual(calls, ["GET"]);
        v.services[1].state = "running";
        await h.click("refresh");
        assert.equal(h.get("retirement-prerequisite"), undefined);
        assert.ok(h.get("preview-a"));
        assert.ok(h.get("preview-b"));
        assert.deepEqual(calls, ["GET", "GET"]);
      } finally {
        h.unmount();
      }
    });
  }
});

test("named durable retirement fences conflicting reads without pinning the sibling worker", async (t) => {
  for (const complete of [true, false]) {
    await t.test(complete ? "confirmed A" : "recorded B", async () => {
      const slot = complete ? "a" : "b";
      const index = complete ? 0 : 1;
      const sibling = 1 - index;
      let v = fixture();
      const host = v.services[index]!.host;
      const otherHost = v.services[sibling]!.host;
      const posts: string[] = [];
      const h = mounted(async (_s, i) => {
        if (i?.method !== "POST") return Response.json(v);
        const d = JSON.parse(String(i.body));
        posts.push(d.action);
        if (d.action === "preview-retirement")
          return Response.json({ ...preview, slot, host, otherHost });
        if (d.action === "start")
          return Response.json({ status: "start_requested", slot: d.slot });
        v.services[index]!.state = "stopped";
        return Response.json({
          status: complete ? "retired" : "unconfirmed",
          slot,
          host,
          durable: true,
          drained: complete,
          workerStopped: complete,
          sameSiblingObserved: complete,
        });
      });
      try {
        await flush();
        await h.click("preview-" + slot);
        await h.click("confirm");
        await h.click("refresh");
        assert.match(
          h.read("receipt"),
          complete ? /Durably retired/ : /Retirement was saved/,
        );
        assert.equal(Boolean(h.get("start-" + slot)), false);
        assert.equal(Boolean(h.get("ack")), false);
        h.unmount();
        h.remount();
        await flush();
        const consistent = () => {
          const next = fixture();
          next.version++;
          next.services[index]!.state = "retired";
          next.services[index]!.revision = "";
          next.services[sibling]!.state = "stopped";
          next.services[sibling]!.revision = "9".repeat(32);
          return next;
        };
        for (const change of [
          () => v.version--,
          () => v.port++,
          () => (v.services[index]!.host = "other.frp.test"),
          () => (v.services[sibling]!.host = "other.frp.test"),
          () => (v = fixture()),
        ]) {
          v = consistent();
          change();
          await h.click("refresh");
          assert.match(h.read("pane"), /Current status is unavailable/);
          assert.equal(Boolean(h.get("ack")), false);
          assert.equal(Boolean(h.get("preview-" + slot)), false);
        }
        v = consistent();
        await h.click("refresh");
        if (!complete) await h.click("ack");
        assert.deepEqual(posts, ["preview-retirement", "retire"]);
        await h.click(complete ? "start-b" : "start-a");
        assert.deepEqual(posts, ["preview-retirement", "retire", "start"]);
        v = fixture();
        await h.click("refresh");
        assert.equal(Boolean(h.get("preview-" + slot)), false);
        h.newScope();
        await flush();
        assert.ok(h.get("preview-" + slot));
      } finally {
        h.unmount();
      }
    });
  }
});

for (const phase of ["preview-retirement", "retire"] as const) {
  test("HTTP 202 is not a named " + phase + " receipt", async () => {
    const pair = fixture();
    const posts: string[] = [];
    let readStatus = 200;
    const h = mounted(async (_url, init) => {
      if (init?.method !== "POST")
        return Response.json(pair, { status: readStatus });
      const { action } = JSON.parse(String(init.body));
      posts.push(action);
      if (action === "preview-retirement")
        return Response.json(preview, { status: phase === action ? 202 : 200 });
      pair.version++;
      pair.services[0].state = "retired";
      pair.services[0].revision = "";
      return Response.json(
        {
          status: "retired",
          slot: "a",
          host: preview.host,
          durable: true,
          drained: true,
          workerStopped: true,
          sameSiblingObserved: true,
        },
        { status: 202 },
      );
    });
    try {
      await flush();
      await h.click("preview-a");
      if (phase === "preview-retirement") {
        assert.equal(!!h.get("confirm"), false);
        assert.deepEqual(posts, ["preview-retirement"]);
        return;
      }
      await h.click("confirm");
      assert.match(h.read("receipt"), /unconfirmed/i);
      readStatus = 202;
      await h.click("refresh");
      assert.equal(!!h.get("ack"), false);
      readStatus = 200;
      await h.click("refresh");
      assert.match(h.read("receipt"), /unconfirmed/i);
      assert.match(h.read("pane"), /photos\.frp\.test\s*·\s*Worker running/);
      await h.click("ack");
      assert.deepEqual(posts, ["preview-retirement", "retire"]);
    } finally {
      h.unmount();
    }
  });
}
