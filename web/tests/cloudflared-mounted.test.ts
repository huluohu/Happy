/* eslint-disable @typescript-eslint/no-explicit-any -- Real compiled Vue setup/render with bounded owned protocol adapters, not browser/provider qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ref } from "vue";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import {
  cloudflaredEvidence,
  decodeCloudflaredReview,
} from "../src/cloudflared-model.ts";
const golden = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflared-go-wire.json", import.meta.url),
    "utf8",
  ),
);
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 40 && !f(); i++) await flush();
  assert.ok(f(), "bounded mounted state reached");
}
function setup(t: test.TestContext, phase = "prepare") {
  t.mock.method(
    Date,
    "now",
    () => Date.parse(golden.startReview.expires) - 60000,
  );
  const root = ref({
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      identityVersion: 1,
      configVersion: 1,
    }),
    mode = ref("current"),
    allowed = ref(true),
    active = ref(true);
  const fresh = () =>
    allowed.value && active.value && mode.value === "current"
      ? { ...root.value }
      : null;
  const authority = () =>
    allowed.value && active.value && ["current", "reading"].includes(mode.value)
      ? { ...root.value }
      : null;
  const calls: any[] = [],
    events: any[][] = [],
    settled: any[] = [],
    unauthorized: any[] = [],
    mutation: any[] = [];
  let responder: any;
  const state = structuredClone(golden.ownedActive);
  if (phase === "prepare") {
    state.configVersion = golden.prepareReview.configVersion;
    state.services = [];
  }
  if (phase === "start") state.services[0].runtime = "closed";
  const base = async (
    action: string,
    body: any,
    _c: any,
    _signal: AbortSignal,
    hook?: () => void,
  ) => {
    if (action === "status") return structuredClone(state);
    if (action === "prepare/preview")
      return structuredClone(golden.prepareReview);
    if (action === "live/preview")
      return structuredClone(
        golden[
          body.operation === "cloudflared.stop" ? "stopReview" : "startReview"
        ],
      );
    if (action.endsWith("/cancel")) return { cancelled: true };
    if (action.endsWith("/execute")) {
      hook?.();
      return structuredClone(golden[phase + "Receipt"]);
    }
    if (action.endsWith("/receipt"))
      return structuredClone(golden[phase + "Receipt"]);
    throw Error(action);
  };
  const h = harness(
    async () => {
      throw Error("generic API forbidden");
    },
    undefined,
    {
      components: ["./ApprovalReview.vue"],
      randomUUID: () => "abababab-abab-abab-abab-abababababab",
    },
  );
  const source = {
    name: golden.startReview.sourceService,
    origin: golden.startReview.definition.origin,
    originHost: golden.startReview.definition.originHost,
    ready: true,
  };
  const v = h.mount("CloudflaredManagement.vue", {
    active: true,
    canManage: true,
    externallyBlocked: false,
    context: root.value,
    currentContext: fresh,
    authorityContext: authority,
    sources: [source],
    recoveries: [],
    locale: "en",
    transport: async (...args: any[]) => {
      calls.push({
        action: args[0],
        body: structuredClone(args[1]),
        context: { ...args[2] },
        signal: args[3],
      });
      return responder
        ? responder(...args)
        : base(...(args as [string, any, any, AbortSignal, () => void]));
    },
    onUnresolved: (rows: any[]) => events.push(structuredClone(rows)),
    onSettled: (e: any, j: any) =>
      settled.push({ e: structuredClone(e), j: structuredClone(j) }),
    onUnauthorized: (c: any) => unauthorized.push(c),
    onMutationState: (...values: any[]) => mutation.push(values),
  });
  let mounted = true;
  const close = () => {
    if (mounted) {
      mounted = false;
      v.app.unmount();
    }
  };
  const unexpected: unknown[] = [];
  v.app.config.errorHandler = (e: unknown) => unexpected.push(e);
  t.after(() => {
    close();
    assert.deepEqual(unexpected, [], "no unhandled component errors");
  });
  const button = (label: string) =>
    h.nodes().find((n) => n.type === "button" && text(n) === label)!;
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  return {
    h,
    v,
    close,
    unexpected,
    root,
    mode,
    allowed,
    active,
    calls,
    events,
    settled,
    unauthorized,
    mutation,
    button,
    has,
    respond: (f: any) => {
      responder = f;
    },
    base,
    state,
    async prepare() {
      await until(() => has("cloudflared-source"));
      await set(h.id("cloudflared-name"), golden.prepareReview.name);
      await set(h.id("cloudflared-source"), source.name);
      await set(
        h.id("cloudflared-tunnel"),
        source ? golden.prepareReview.definition.tunnelID : "",
      );
      await set(
        h.id("cloudflared-hostname"),
        golden.prepareReview.definition.hostname,
      );
      await h
        .id("cloudflared-prepare-form")
        .props.onSubmit({ preventDefault() {} });
      await until(() => has("cloudflared-review"));
    },
  };
}

test("save-only preparation has real review then explicit execute and separate exact receipt", async (t) => {
  const x = setup(t);
  await x.prepare();
  assert.equal(x.calls.filter((c) => c.action.endsWith("/execute")).length, 0);
  assert.match(text(x.h.id("cloudflared-review")), /No connector process/);
  await click(x.button(messages.en.execute));
  await until(() => x.settled.length === 1);
  assert.deepEqual(
    x.calls
      .filter(
        (c) => c.action.endsWith("/execute") || c.action.endsWith("/receipt"),
      )
      .map((c) => c.action),
    ["prepare/execute", "prepare/receipt"],
  );
  assert.equal(x.settled[0].e.operation, "cloudflared.prepare");
  assert.equal(x.settled[0].j.digest, golden.prepareReceipt.digest);
  assert.equal(x.events.at(-1)!.length, 0);
});

test("invalid preparation focuses first field without HTTP and cancellation restores enabled launcher", async (t) => {
  const x = setup(t);
  await until(() => x.has("cloudflared-source"));
  await x.h
    .id("cloudflared-prepare-form")
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.h.focused, "cloudflared-name");
  assert.equal(x.calls.filter((c) => c.action.endsWith("/preview")).length, 0);
  await x.prepare();
  await click(x.button(messages.en.cancel));
  await until(() => !x.has("cloudflared-review"));
  assert.equal(x.h.focused, "cloudflared-prepare");
  assert.equal(x.h.id("cloudflared-prepare").props.disabled, false);
});

test("live start and stop approvals use live namespace and stop displays original RunID", async (t) => {
  for (const phase of ["start", "stop"]) {
    const x = setup(t, phase);
    await until(() => x.has("cloudflared-live-" + phase + "-owned-tunnel"));
    await click(x.h.id("cloudflared-live-" + phase + "-owned-tunnel"));
    await until(() => x.has("cloudflared-review"));
    if (phase === "stop")
      assert.ok(
        text(x.h.id("cloudflared-review")).includes(golden.startReceipt.id),
      );
    await click(x.button(messages.en.execute));
    await until(() => x.settled.length === 1);
    assert.equal(x.settled[0].j.operation, "cloudflared." + phase);
    assert.ok(x.calls.some((c) => c.action === "live/receipt"));
    assert.equal(
      x.calls.filter((c) => c.action === "prepare/receipt").length,
      0,
    );
    assert.ok(!text(x.h.id("cloudflared-heading")).includes("Connected"));
    x.close();
  }
});

test("execute succeeded only pins; failed fresh receipt retains read-only unknown without replay", async (t) => {
  const x = setup(t);
  x.respond(async (...args: any[]) =>
    args[0] === "prepare/receipt"
      ? Promise.reject({ code: "connection_unknown" })
      : x.base(...args),
  );
  await x.prepare();
  await click(x.button(messages.en.execute));
  await until(() => x.events.some((rows) => rows.length === 1));
  await flush();
  assert.equal(x.settled.length, 0);
  assert.equal(x.events.at(-1)!.length, 1);
  const e = x.events.at(-1)![0];
  assert.ok(!Object.hasOwn(e, "key") && !Object.hasOwn(e, "review"));
  await click(x.h.id("cloudflared-receipt-" + e.planId));
  await flush();
  assert.equal(x.settled.length, 0);
  assert.equal(x.calls.filter((c) => c.action === "prepare/execute").length, 1);
});

test("queued local rejection, external lock and live root loss never publish unsent unknown", async (t) => {
  for (const boundary of ["reject", "external", "root"]) {
    const x = setup(t);
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    let sent = 0;
    x.respond(async (...args: any[]) => {
      if (args[0] === "prepare/execute") {
        await gate;
        if (boundary === "reject") throw Error("local queue refused");
        args[4]();
        sent++;
        throw Error("connection_unknown");
      }
      return x.base(...args);
    });
    await x.prepare();
    await click(x.button(messages.en.execute));
    await flush();
    assert.equal(x.events.length, 0);
    if (boundary === "external") {
      x.v.props.externallyBlocked = true;
      await flush();
    }
    if (boundary === "root") x.allowed.value = false;
    release();
    await flush();
    await flush();
    assert.equal(sent, 0);
    assert.equal(x.events.length, 0);
    x.close();
  }
});

test("multiunknown null or empty inputs cannot clear and fresh receipt settles only one exact tuple", async (t) => {
  const x = setup(t);
  let fail = true;
  x.respond(async (...args: any[]) =>
    args[0] === "prepare/receipt" && fail
      ? Promise.reject(Error("lost"))
      : x.base(...args),
  );
  await x.prepare();
  await click(x.button(messages.en.execute));
  await until(() => x.events.some((r) => r.length === 1));
  await flush();
  const original = x.events.at(-1)![0],
    other = {
      ...structuredClone(original),
      planId: "d".repeat(48),
      digest: "e".repeat(64),
      jobId: null,
      actor: null,
      at: null,
    };
  x.v.props.recoveries = [original, other];
  await flush();
  x.v.props.recoveries = [];
  await flush();
  fail = false;
  await click(x.h.id("cloudflared-receipt-" + original.planId));
  await until(() => x.settled.length === 1);
  assert.equal(x.events.at(-1)!.length, 1);
  assert.equal(x.events.at(-1)![0].planId, other.planId);
});

test("authority changes during reading clear private inventory before prop delivery without dropping unknown", async (t) => {
  const x = setup(t, "start");
  await until(() => x.has("cloudflared-live-start-owned-tunnel"));
  x.mode.value = "reading";
  await flush();
  assert.ok(x.has("cloudflared-live-start-owned-tunnel"));
  x.root.value = {
    ...x.root.value,
    ownerStamp: "9".repeat(64),
    sessionStamp: "8".repeat(64),
  };
  await flush();
  assert.equal(x.has("cloudflared-live-start-owned-tunnel"), false);
  assert.ok(!x.h.nodes().some((n) => text(n) === "owned-tunnel"));
});

test("late old-session401 does not expire the replacement or install its preview", async (t) => {
  const x = setup(t);
  let reject!: (e: any) => void;
  x.respond(async (...args: any[]) =>
    args[0] === "prepare/preview"
      ? new Promise((_r, j) => {
          reject = j;
        })
      : x.base(...args),
  );
  await until(() => x.has("cloudflared-source"));
  for (const [id, value] of [
    ["cloudflared-name", "owned-tunnel"],
    ["cloudflared-source", "live-owned-http"],
    ["cloudflared-tunnel", golden.prepareReview.definition.tunnelID],
    ["cloudflared-hostname", "fixture.example"],
  ])
    await set(x.h.id(id), value);
  const work = x.h
    .id("cloudflared-prepare-form")
    .props.onSubmit({ preventDefault() {} });
  await flush();
  x.root.value = { ...x.root.value, sessionStamp: "9".repeat(64) };
  await flush();
  reject({ code: "unauthorized" });
  await work;
  await flush();
  assert.equal(x.unauthorized.length, 0);
  assert.equal(x.has("cloudflared-review"), false);
});

test("same-owner fresh session/book reads original evidence without rebasing execution authority", async (t) => {
  const x = setup(t);
  await until(() => x.has("cloudflared-source"));
  const r = golden.prepareReview,
    review = decodeCloudflaredReview(
      r,
      {
        operation: r.operation,
        name: r.name,
        version: r.version,
        configVersion: r.configVersion,
        identityVersion: r.identityVersion,
        sourceService: r.sourceService,
        definition: r.definition,
        componentSHA256: r.component.sha256,
      },
      Date.now(),
    );
  const e = cloudflaredEvidence(review, x.root.value);
  x.v.props.recoveries = [e];
  await flush();
  x.root.value = {
    ...x.root.value,
    sessionStamp: "9".repeat(64),
    identityVersion: 2,
  };
  x.v.props.context = x.root.value;
  await flush();
  await click(x.h.id("cloudflared-receipt-" + e.planId));
  await until(() => x.settled.length === 1);
  assert.equal(x.settled[0].e.sessionStamp, e.sessionStamp);
  assert.equal(x.settled[0].e.identityVersion, 1);
  assert.equal(x.calls.filter((c) => c.action.endsWith("/execute")).length, 0);
});

test("source readiness change while live execute is queued rejects before dispatch", async (t) => {
  const x = setup(t, "start");
  await until(() => x.has("cloudflared-live-start-owned-tunnel"));
  await click(x.h.id("cloudflared-live-start-owned-tunnel"));
  await until(() => x.has("cloudflared-review"));
  let release!: () => void;
  const queue = new Promise<void>((r) => {
    release = r;
  });
  let sent = 0;
  x.respond(async (...args: any[]) => {
    if (args[0] === "live/execute") {
      await queue;
      args[4]();
      sent++;
      throw Error("connection_unknown");
    }
    return x.base(...args);
  });
  await click(x.button(messages.en.execute));
  await flush();
  x.v.props.sources = x.v.props.sources.map((s: any) => ({
    ...s,
    ready: false,
  }));
  await flush();
  release();
  await flush();
  await flush();
  assert.equal(sent, 0);
  assert.equal(x.events.length, 0);
});

test("all six locales preserve safe draft/review and do not dispatch a mutation", async (t) => {
  const { cloudflaredMessages } = await import("../src/cloudflared-locales.ts");
  const x = setup(t);
  await x.prepare();
  const count = x.calls.length;
  for (const locale of [
    "zh-Hans",
    "zh-Hant",
    "lzh-Hant",
    "en",
    "fr",
    "eo",
  ] as const) {
    x.v.props.locale = locale;
    await flush();
    assert.equal(
      text(x.h.id("cloudflared-heading")),
      cloudflaredMessages[locale].title,
    );
    assert.equal(x.h.id("cloudflared-name").value, golden.prepareReview.name);
    assert.ok(x.has("cloudflared-review"));
  }
  assert.equal(x.calls.length, count);
});

test("mutation-state is pending unknown awaiting and dispatch removes executable review", async (t) => {
  const x = setup(t);
  let lose = true;
  x.respond(async (...args: any[]) => {
    if (args[0] === "prepare/execute" && lose) {
      args[4]();
      throw Error("connection_unknown");
    }
    return x.base(...args);
  });
  await x.prepare();
  await flush();
  assert.deepEqual(x.mutation.at(-1), [false, false, true]);
  await click(x.button(messages.en.execute));
  await until(() => x.events.some((rows) => rows.length === 1));
  await flush();
  assert.deepEqual(x.mutation.at(-1), [false, true, false]);
  assert.equal(x.has("cloudflared-review"), false);
  lose = false;
  const original = x.events.at(-1)![0];
  await click(x.h.id("cloudflared-receipt-" + original.planId));
  await until(() => x.settled.length === 1);
  await flush();
  assert.deepEqual(x.mutation.at(-1), [false, false, false]);
});

test("genuine global config version and module sequence retain distinct approval labels", async (t) => {
  const x = setup(t, "start");
  assert.equal(golden.startReview.version, 1);
  assert.equal(golden.startReview.configVersion, 2);
  await until(() => x.has("cloudflared-live-start-owned-tunnel"));
  await click(x.h.id("cloudflared-live-start-owned-tunnel"));
  await until(() => x.has("cloudflared-review"));
  const approval = text(x.h.id("cloudflared-review"));
  assert.ok(approval.includes(messages.en.version + " 1"));
  assert.ok(approval.includes("Tunnel configuration version2"));
});

test("transport success without actual dispatch hook cannot invent root evidence or settle", async (t) => {
  const x = setup(t);
  x.respond(async (...args: any[]) =>
    args[0] === "prepare/execute"
      ? structuredClone(golden.prepareReceipt)
      : x.base(...args),
  );
  await x.prepare();
  await click(x.button(messages.en.execute));
  await flush();
  await flush();
  assert.equal(x.events.length, 0);
  assert.equal(x.settled.length, 0);
  assert.equal(x.calls.filter((c) => c.action === "prepare/receipt").length, 0);
});

test("independent M22 delayed preview preserves a moved user focus", async (t) => {
  const x = setup(t);
  let release!: (v: any) => void;
  const pending = new Promise((resolve) => (release = resolve));
  x.respond((...args: any[]) =>
    args[0] === "prepare/preview" ? pending : x.base(...args),
  );
  const preparing = x.prepare();
  await until(() => x.calls.some((c) => c.action === "prepare/preview"));
  x.h.id("cloudflared-hostname").focus();
  release(structuredClone(golden.prepareReview));
  await preparing;
  await flush();
  assert.equal(
    x.h.focused,
    "cloudflared-hostname",
    "late preview must not steal moved focus",
  );
});
test("independent M22 delayed cancel preserves a moved user focus", async (t) => {
  const x = setup(t);
  await x.prepare();
  let release!: (v: any) => void;
  const pending = new Promise((resolve) => (release = resolve));
  x.respond((...args: any[]) =>
    args[0] === "prepare/cancel" ? pending : x.base(...args),
  );
  const cancelling = click(x.button(messages.en.cancel));
  await until(() => x.calls.some((c) => c.action === "prepare/cancel"));
  x.h.id("cloudflared-hostname").focus();
  release({ cancelled: true });
  await cancelling;
  await flush();
  assert.equal(
    x.h.focused,
    "cloudflared-hostname",
    "late cancellation must not steal moved focus",
  );
});

test("fresh Closed status retires the prior stop approval without dispatch or cancellation", async (t) => {
  const x = setup(t, "stop");
  const stop = "cloudflared-live-stop-owned-tunnel";
  await until(() => x.has(stop));
  await click(x.h.id(stop));
  await until(() => x.has("cloudflared-review"));
  await click(x.button("Refresh status"));
  await until(() => x.calls.filter((c) => c.action === "status").length === 2);
  assert.ok(
    x.has("cloudflared-review"),
    "unchanged status keeps the reviewed run",
  );

  x.state.services[0].runtime = "closed";
  await click(x.button("Refresh status"));
  await until(() => x.h.id(stop).props.disabled);
  assert.ok(
    !x.has("cloudflared-review"),
    "Closed status removes the stale confirmation",
  );
  assert.ok(!x.calls.some((c) => /\/(execute|cancel|receipt)$/.test(c.action)));
  assert.deepEqual(x.events, []);
});

for (const phase of ["start", "stop", "prepare"]) {
  test(
    "cloudflared lost " +
      phase +
      " cancellation cannot re-enable a retired confirmation",
    async (t) => {
      const x = setup(t, phase);
      if (phase === "prepare") await x.prepare();
      else {
        const id = "cloudflared-live-" + phase + "-owned-tunnel";
        await until(() => x.has(id));
        await click(x.h.id(id));
      }
      await until(() => x.has("cloudflared-review"));
      const approve = x.button(messages.en.execute).props.onClick;
      x.respond(async (...args: any[]) => {
        if (args[0].endsWith("/cancel")) throw Error("response lost");
        return x.base(...args);
      });
      await click(x.button(messages.en.cancel));
      await flush();
      assert.ok(!x.has("cloudflared-review"));
      assert.ok(x.has("cloudflared-error"));
      await approve();
      await flush();
      assert.equal(
        x.calls.filter((c) => c.action.endsWith("/cancel")).length,
        1,
      );
      assert.ok(!x.calls.some((c) => /\/(execute|receipt)$/.test(c.action)));
      assert.deepEqual(x.events, []);
    },
  );
}

for (const reason of ["active", "source", "unavailable", "unknown"]) {
  test("cloudflared refreshed start cannot survive " + reason, async (t) => {
    const x = setup(t, "start");
    const start = "cloudflared-live-start-owned-tunnel";
    await until(() => x.has(start));
    await click(x.h.id(start));
    await until(() => x.has("cloudflared-review"));
    await click(x.button("Refresh status"));
    assert.ok(x.has("cloudflared-review"));
    const approve = x.button(messages.en.execute).props.onClick;
    const service = x.state.services[0];
    if (reason === "active") service.runtime = "not_connected";
    if (reason === "source")
      service.blockedReason = "cloudflared_source_invalid";
    if (reason === "unavailable") {
      x.state.liveAvailable = false;
      x.state.blockedReason = "cloudflared_trust_unavailable";
    }
    if (reason === "unknown") {
      service.runtime = "unknown";
      service.blockedReason = "interrupted";
    }
    await click(x.button("Refresh status"));
    await until(() => x.h.id(start).props.disabled);
    assert.ok(!x.has("cloudflared-review"));
    await approve();
    await flush();
    assert.ok(
      !x.calls.some((c) => /\/(execute|cancel|receipt)$/.test(c.action)),
    );
    assert.deepEqual(x.events, []);
  });
}

test("cloudflared status alone never resolves a lost start reply", async (t) => {
  const x = setup(t, "start");
  const start = "cloudflared-live-start-owned-tunnel";
  await until(() => x.has(start));
  await click(x.h.id(start));
  const cancel = x.button(messages.en.cancel).props.onClick;
  x.respond(async (...args: any[]) => {
    const result = await x.base(...args);
    if (args[0] === "live/execute") throw Error("response lost");
    return result;
  });
  await click(x.button(messages.en.execute));
  const evidence = x.events.at(-1)![0];
  assert.equal(evidence.planId, golden.startReview.id);
  x.state.services[0].runtime = "not_connected";
  await click(x.button("Refresh status"));
  await cancel();
  await flush();
  assert.deepEqual(x.events.at(-1), [evidence]);
  assert.equal(x.settled.length, 0);
  await click(x.h.id("cloudflared-receipt-" + evidence.planId));
  assert.equal(x.settled.length, 1);
  assert.equal(x.settled[0].j.id, golden.startReceipt.id);
  assert.deepEqual(
    x.calls
      .filter((c) => /\/(execute|cancel|receipt)$/.test(c.action))
      .map((c) => c.action),
    ["live/execute", "live/receipt"],
  );
});
