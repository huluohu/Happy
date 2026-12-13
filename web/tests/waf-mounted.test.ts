/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic Vue host observes actual component boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import {
  APIError as RealAPIError,
  wafManagementRequest,
  setExpectedSession,
} from "../src/api.ts";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";
import { wafMessages } from "../src/waf-locales.ts";
import { wafPolicyDraft, parseWAFPolicy } from "../src/waf-model.ts";
const nodeText = (n: N): string =>
  (n.text ?? "") + n.children.map(nodeText).join("");
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function setup(options: any = {}) {
  const ctx = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identity: 3,
    version: 7,
    active: true,
    current: true,
    allowed: true,
    blocked: false,
    ...options.context,
  };
  const service = {
    name: "protected-http",
    kind: "http",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
  };
  const state: any = {
    schema: 25,
    version: ctx.version,
    identityVersion: ctx.identity,
    sessionStamp: ctx.session,
    ownerStamp: ctx.owner,
    canWrite: true,
    writeBlocked: false,
    services: [service],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  let data: any = {
    service: service.name,
    version: ctx.version,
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
    ...options.data,
  };
  const calls: any[] = [],
    events: any[] = [],
    settled: any[] = [],
    recoverIntents: any[] = [];
  let policy = wafPolicyDraft(),
    review: any,
    lastJob: any;
  let uuid = 0;
  const respond = async (
    path: string,
    body?: any,
    _signal?: AbortSignal,
    onDispatch?: () => boolean | void,
  ) => {
    if (path === "http/waf/execute" && options.preflightFailure)
      throw new Error("local preflight");
    if (onDispatch?.() === false) return undefined;
    calls.push({ path, body: copy(body ?? null) });
    if (path.startsWith("http/waf?"))
      return options.read ? options.read(path) : copy(data);
    if (path === "http/waf/stage") {
      policy = parseWAFPolicy(body.policy);
      if (options.stage) return options.stage(body);
      return {
        id: "1".repeat(48),
        service: service.name,
        digest: "d".repeat(64),
        version: ctx.version,
        expires: new Date(Date.now() + 100000).toISOString(),
      };
    }
    if (path === "http/waf/preview") {
      const selected = body.enabled ? policy : data.versions.at(-1)?.policy;
      review = {
        id: "2".repeat(48),
        actor: "e".repeat(64),
        operation: "http.waf",
        identityVersion: ctx.identity,
        version: ctx.version,
        before: service,
        after: service,
        expires: new Date(Date.now() + 100000).toISOString(),
        digest: "c".repeat(64),
        cancelled: false,
        waf: {
          service: service.name,
          enabled: body.enabled,
          digest: "d".repeat(64),
          engine: "coraza-v3.8.1",
          mode: selected.mode,
          rules: selected.rules.length,
          exceptions: selected.exceptions?.length ?? 0,
          specDigest: "f".repeat(64),
          restartRestore: data.restartLocked,
          policy: selected,
          ...(body.rollbackRevision
            ? { rollbackRevision: body.rollbackRevision }
            : {}),
        },
      };
      return copy(review);
    }
    if (path === "http/waf/execute") {
      if (options.execute) return options.execute(body);
      lastJob = {
        id: "3".repeat(48),
        planId: review.id,
        actor: "actor-" + "e".repeat(24),
        operation: "http.waf",
        service: service.name,
        digest: review.digest,
        status: "succeeded",
        version: review.version + 1,
        at: "2026-11-17T10:20:30Z",
      };
      return copy(lastJob);
    }
    if (path === "http/waf/receipt")
      return options.receipt ? options.receipt(body) : copy(lastJob);
    if (path === "http/waf/cancel")
      return options.cancel ? options.cancel() : { previewCancelled: true };
    throw Error(path);
  };
  const host = harness(respond, options.transaction, {
    components: ["./ApprovalReview.vue"],
    api: options.api,
    randomUUID: () =>
      `12345678-1234-1234-1234-${String(++uuid).padStart(12, "0")}`,
  });
  const mounted = host.mount("WAFManagement.vue", {
    state,
    locale: "en",
    active: true,
    blocked: false,
    enrolled: true,
    readStatus: "current",
    recovery: options.recovery ?? null,
    currentContext: () => ctx,
    request: options.transportMissing ? undefined : respond,
    canRecoverWAF: (intent: any) => {
      recoverIntents.push(copy(intent));
      return options.recoverAllowed === true;
    },
    onRecovery: (v: any) => events.push({ recovery: copy(v) }),
    onReceipts: (v: any) => events.push({ receipts: copy(v) }),
    onSettled: (key: any, job: any) =>
      settled.push({ key: copy(key), job: copy(job) }),
    onUnauthorized: () => events.push({ unauthorized: true }),
    onRejected: (key: any, code: any) =>
      events.push({ rejected: copy(key), code }),
  });
  return {
    host,
    mounted,
    ctx,
    state,
    calls,
    events,
    settled,
    recoverIntents,
    review: () => review,
    setData: (v: any) => {
      data = v;
    },
  };
}
async function read(x: ReturnType<typeof setup>) {
  await set(x.host.id("waf-service"), "protected-http");
  await click(x.host.id("waf-read"));
}
async function prepare(x: ReturnType<typeof setup>) {
  await x.host.id("waf-form").props.onSubmit({ preventDefault() {} });
  await flush();
}
function apply(x: ReturnType<typeof setup>) {
  const button = x.host
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute);
  assert.ok(button);
  return click(button);
}
test("mounted WAF reads, stages exact policy, reviews, confirms once and proves original receipt", async () => {
  const x = setup();
  try {
    await read(x);
    assert.ok(x.host.id("waf-form"));
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
    assert.equal(
      x.host.nodes().some((n) => n.text === wafMessages.en.unknown),
      false,
      "review risk must not claim an original result already unknown before dispatch",
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    await apply(x);
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      1,
    );
    assert.equal(
      x.calls.find((c) => c.path === "http/waf/execute").body.confirm,
      true,
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/receipt").length,
      1,
    );
    assert.equal(x.settled.length, 1);
    assert.equal(x.settled[0].key.operation, "http.waf");
    const evidence = x.events.flatMap((e) => e.recovery?.receipts ?? []);
    assert.ok(evidence.some((r) => r.planId === x.review().id));
    assert.equal(JSON.stringify(evidence).includes("12345678-"), false);
    assert.equal(JSON.stringify(evidence).includes('"policy"'), false);
    assert.deepEqual(x.host.storage, []);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF stale pre-prop owner stage reply cannot publish review or auth into new owner", async () => {
  let finish: any;
  const x = setup({
    stage: () => new Promise((resolve) => (finish = resolve)),
  });
  try {
    await read(x);
    const work = prepare(x);
    await flush();
    x.ctx.session = "f".repeat(64);
    finish({
      id: "1".repeat(48),
      service: "protected-http",
      digest: "d".repeat(64),
      version: 7,
      expires: new Date(Date.now() + 60000).toISOString(),
    });
    await work;
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/preview").length,
      0,
    );
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "waf-review"),
      false,
    );
    assert.equal(
      x.events.some((e) => e.unauthorized),
      false,
    );
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF queued invalid execution has no dispatch or fabricated unknown evidence", async () => {
  let release: any,
    count = 0;
  const x = setup({
    transaction: async (action: any, current: any) => {
      count++;
      if (count === 4) {
        await new Promise((resolve) => (release = resolve));
      }
      return current && !current() ? undefined : action();
    },
  });
  try {
    await read(x);
    await prepare(x);
    const work = apply(x);
    await flush();
    x.ctx.active = false;
    x.mounted.props.active = false;
    release();
    await work;
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    assert.equal(x.events.flatMap((e) => e.recovery?.receipts ?? []).length, 0);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF fresh restart recovery retains old unknown and settles only the new tuple", async () => {
  const old = {
    module: "waf",
    planId: "4".repeat(48),
    digest: "9".repeat(64),
    operation: "http.waf",
    service: "protected-http",
    version: 7,
    ownerStamp: "b".repeat(64),
    identityVersion: 2,
    jobId: "",
    jobAt: "",
    state: "unknown",
  };
  const x = setup({
    recovery: { receipts: [old] },
    data: { status: "unknown", restartLocked: true },
    recoverAllowed: true,
  });
  try {
    await read(x);
    assert.equal(x.host.id("waf-prepare").props.disabled, true);
    await click(x.host.id("waf-begin-recovery"));
    await prepare(x);
    assert.equal(x.review().waf.restartRestore, true);
    await apply(x);
    assert.equal(x.settled.length, 1);
    assert.equal(x.settled[0].key.planId, "2".repeat(48));
    const latest = x.events.filter((e) => e.recovery).at(-1).recovery;
    assert.deepEqual(latest.receipts, [old]);
    assert.ok(x.recoverIntents.length > 0);
    assert.equal(x.recoverIntents[0].service, "protected-http");
    assert.equal(x.recoverIntents[0].originals[0].planId, old.planId);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF same-value state publication and locale switching preserve its exact review", async () => {
  const x = setup();
  try {
    await read(x);
    await prepare(x);
    x.mounted.props.state = copy(x.state);
    await flush();
    x.mounted.props.locale = "zh-Hant";
    await flush();
    assert.ok(x.host.id("waf-review"));
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/preview").length,
      1,
    );
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF never reveals previous-owner private state in the pre-prop window", async () => {
  const x = setup();
  try {
    await read(x);
    x.ctx.owner = "f".repeat(64);
    x.mounted.props.locale = "fr";
    await flush();
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "waf-service"),
      false,
    );
    assert.equal(
      x.host.nodes().some((n) => n.text?.includes("protected-http")),
      false,
    );
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF opens hidden limit details and focuses associated first invalid field", async () => {
  const x = setup();
  try {
    await read(x);
    await set(x.host.id("waf-maxConcurrent"), 0);
    await prepare(x);
    assert.equal(x.calls.filter((c) => c.path === "http/waf/stage").length, 0);
    assert.equal(x.host.focused, "waf-maxConcurrent");
    assert.equal(x.host.id("waf-maxConcurrent").props["aria-invalid"], true);
    assert.ok(
      x.host.nodes().some((n) => n.type === "details" && n.props.open === true),
    );
    assert.ok(x.host.id("waf-error").text);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF lost reply uses generic jobs only to find ID, then fresh original endpoint proof", async () => {
  let original: any;
  const x = setup({
    execute: () => {
      throw Error("connection_unknown");
    },
    receipt: () => original,
  });
  try {
    await read(x);
    await prepare(x);
    await apply(x);
    assert.equal(x.settled.length, 0);
    original = {
      id: "3".repeat(48),
      planId: x.review().id,
      actor: "actor-" + "e".repeat(24),
      operation: "http.waf",
      service: "protected-http",
      digest: x.review().digest,
      status: "succeeded",
      version: 8,
      at: "2026-11-17T10:20:30Z",
    };
    x.ctx.version = 8;
    x.mounted.props.state = { ...copy(x.state), version: 8, jobs: [original] };
    await flush();
    assert.equal(x.settled.length, 0, "generic state must not settle unknown");
    await click(x.host.id("waf-check-" + original.planId));
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      1,
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/receipt").length,
      1,
    );
    assert.equal(x.settled.length, 1);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF known precommit401 rejects only new attempt before unauthorized reset", async () => {
  class Denied extends Error {
    code = "unauthorized";
    status = 401;
  }
  const x = setup({
    api: { APIError: Denied },
    execute: () => {
      throw new Denied();
    },
  });
  try {
    await read(x);
    await prepare(x);
    await apply(x);
    const sequence = x.events.filter((e) => e.rejected || e.unauthorized);
    assert.equal(sequence.length, 2);
    assert.ok(sequence[0].rejected);
    assert.equal(sequence[1].unauthorized, true);
    assert.equal(x.settled.length, 0);
    assert.deepEqual(
      x.events.filter((e) => e.recovery).at(-1).recovery.receipts,
      [],
    );
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF cancel retains draft and does not steal intervening focus", async () => {
  let finish: any;
  const x = setup({
    cancel: () => new Promise((resolve) => (finish = resolve)),
  });
  try {
    await read(x);
    await set(x.host.id("waf-mode"), "enforce");
    await prepare(x);
    const cancel = x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel);
    assert.ok(cancel);
    x.host.id("waf-review").focus();
    const work = click(cancel);
    await flush();
    x.host.id("waf-heading").focus();
    finish({ previewCancelled: true });
    await work;
    assert.equal(x.host.focused, "waf-heading");
    assert.equal(x.host.id("waf-mode").value, "enforce");
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF receipt401 after accepted execute never becomes precommit rejection", async () => {
  class Denied extends Error {
    code = "unauthorized";
    status = 401;
  }
  const x = setup({
    api: { APIError: Denied },
    receipt: () => {
      throw new Denied();
    },
  });
  try {
    await read(x);
    await prepare(x);
    await apply(x);
    assert.equal(x.events.filter((e) => e.rejected).length, 0);
    assert.equal(x.settled.length, 0);
    const original = x.events.filter((e) => e.recovery).at(-1)
      .recovery.receipts;
    assert.equal(original.length, 1);
    assert.equal(original[0].jobId, "3".repeat(48));
    assert.equal(original[0].state, "unknown");
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF stale fresh-receipt401 cannot clear accepted evidence or newer book auth", async () => {
  class Denied extends Error {
    code = "unauthorized";
    status = 401;
  }
  let reject: any;
  const x = setup({
    api: { APIError: Denied },
    receipt: () => new Promise((_resolve, no) => (reject = no)),
  });
  try {
    await read(x);
    await prepare(x);
    const work = apply(x);
    await flush();
    x.ctx.identity = 4;
    x.mounted.props.state = { ...copy(x.state), identityVersion: 4 };
    await flush();
    reject(new Denied());
    await work;
    assert.equal(x.events.filter((e) => e.rejected).length, 0);
    assert.equal(x.events.filter((e) => e.unauthorized).length, 0);
    assert.equal(
      x.events.filter((e) => e.recovery).at(-1).recovery.receipts.length,
      1,
    );
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF all six locales keep a bounded exact review and honest lifecycle text", async () => {
  const x = setup();
  try {
    await read(x);
    await prepare(x);
    assert.equal(
      nodeText(x.host.id("waf-review-inventory-before")),
      messages.en.none,
    );
    for (const locale of locales) {
      x.mounted.props.locale = locale;
      await flush();
      assert.equal(x.host.id("waf-heading").text, wafMessages[locale].title);
      assert.ok(
        x.host.nodes().some((n) => n.text === wafMessages[locale].ledgerHelp),
      );
      assert.ok(x.host.id("waf-review"));
      assert.equal(
        x.host.id("waf-review-inventory-title").text,
        wafMessages[locale].reviewInventory,
      );
      assert.deepEqual(
        Object.keys(wafMessages[locale]).sort(),
        Object.keys(wafMessages.en).sort(),
      );
      assert.ok(
        Object.values(wafMessages[locale]).every(
          (s) => typeof s === "string" && s.length > 0,
        ),
      );
    }
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF rejects unknown read DTO and never exposes its supplied raw metadata", async () => {
  const x = setup({
    read: () => ({
      secret: "never-display-sensitive-header",
      engine: "coraza-v4",
    }),
  });
  try {
    await read(x);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "waf-form"),
      false,
    );
    assert.equal(
      x.host
        .nodes()
        .some((n) => n.text?.includes("never-display-sensitive-header")),
      false,
    );
    assert.equal(x.calls.filter((c) => c.path === "http/waf/stage").length, 0);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF only presents policy fields for an actual eligible HTTP proxy", async () => {
  const x = setup();
  try {
    x.mounted.props.state = {
      ...copy(x.state),
      services: [
        {
          ...x.state.services[0],
          kind: "grpc",
          grpc: { version: "loopback-h2-v1" },
        },
      ],
    };
    await read(x);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "waf-form"),
      false,
    );
    assert.equal(x.calls.filter((c) => c.path === "http/waf/stage").length, 0);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF disabled restart has separate explicit unprotected restore review", async () => {
  const p = wafPolicyDraft();
  const x = setup({
    data: {
      enabled: false,
      status: "restart_locked",
      restartLocked: true,
      digest: "d".repeat(64),
      revision: 7,
      versions: [
        {
          revision: 7,
          digest: "d".repeat(64),
          specDigest: "f".repeat(64),
          policy: p,
        },
      ],
    },
  });
  try {
    await read(x);
    assert.ok(
      x.host
        .id("waf-status")
        .text?.includes(wafMessages.en.status_restart_locked),
    );
    assert.equal(x.host.id("waf-disable").text, wafMessages.en.restoreDisabled);
    await click(x.host.id("waf-disable"));
    assert.equal(x.calls.filter((c) => c.path === "http/waf/stage").length, 0);
    assert.equal(x.review().waf.enabled, false);
    assert.equal(x.review().waf.restartRestore, true);
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    await apply(x);
    assert.equal(x.settled.length, 1);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF orphan does not mislabel unavailable allowance as exhausted quota", async () => {
  const x = setup({
    data: { status: "orphan_locked", restartLocked: true, ledgerRemaining: 0 },
  });
  try {
    x.mounted.props.state = { ...copy(x.state), services: [] };
    await read(x);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "waf-form"),
      false,
    );
    assert.ok(
      x.host
        .id("waf-status")
        .text?.includes(wafMessages.en.status_orphan_locked),
    );
    assert.equal(
      x.host.nodes().some((n) => n.text === wafMessages.en.capacity),
      false,
    );
    assert.equal(x.host.id("waf-remaining").text, "—");
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF has no ordinary unbounded request fallback when strict adapter is missing", async () => {
  const x = setup({ transportMissing: true });
  try {
    await read(x);
    assert.equal(x.calls.length, 0);
    assert.equal(x.host.id("waf-read").props.disabled, true);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF never treats future schema numbers as installed protocol authority", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 29 };
    await read(x);
    assert.equal(x.calls.length, 0);
    assert.equal(x.host.id("waf-read").props.disabled, true);
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted real WAF transport only execute400 storage_limit clears dispatched evidence", async () => {
  const old = globalThis.fetch;
  setExpectedSession("a".repeat(64));
  try {
    for (const [status, code, phase, clears] of [
      [400, "storage_limit", "execute", true],
      [500, "storage_limit", "execute", false],
      [400, "storage_limit", "receipt", false],
      [503, "outcome_unknown", "execute", false],
      [500, "unauthorized", "execute", false],
    ] as const) {
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ code }), {
          status,
          headers: { "Content-Type": "application/json" },
        });
      const failure = () =>
        wafManagementRequest("http/waf/" + phase, {}, "b".repeat(64));
      const x = setup({
        api: { APIError: RealAPIError },
        ...(phase === "execute" ? { execute: failure } : { receipt: failure }),
      });
      try {
        await read(x);
        await prepare(x);
        await apply(x);
        assert.equal(
          x.events.filter((e) => e.rejected).length,
          clears ? 1 : 0,
          `${phase}:${status}:${code}`,
        );
        assert.equal(
          x.events.filter((e) => e.recovery).at(-1).recovery.receipts.length,
          clears ? 0 : 1,
        );
        assert.equal(x.settled.length, 0);
      } finally {
        x.mounted.app.unmount();
      }
    }
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});

test("mounted WAF raw preflight failure creates no detached HTTP evidence", async () => {
  const x = setup({ preflightFailure: true });
  try {
    await read(x);
    await prepare(x);
    await apply(x);
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    assert.equal(
      x.events.filter((e) => e.recovery).at(-1).recovery.receipts.length,
      0,
    );
    assert.equal(x.events.filter((e) => e.rejected).length, 0);
  } finally {
    x.mounted.app.unmount();
  }
});
test("mounted WAF dispatched lost recovery consumes fresh read and cannot prepare again from cached lock", async () => {
  const old = {
    module: "waf",
    planId: "4".repeat(48),
    digest: "9".repeat(64),
    operation: "http.waf",
    service: "protected-http",
    version: 7,
    ownerStamp: "b".repeat(64),
    identityVersion: 2,
    jobId: "",
    jobAt: "",
    state: "unknown",
  };
  const x = setup({
    recovery: { receipts: [old] },
    data: { status: "unknown", restartLocked: true },
    recoverAllowed: true,
    execute: () => {
      throw Error("lost");
    },
  });
  try {
    await read(x);
    await click(x.host.id("waf-begin-recovery"));
    await prepare(x);
    await apply(x);
    assert.equal(
      x.events.filter((e) => e.recovery).at(-1).recovery.receipts.length,
      2,
    );
    assert.equal(x.host.id("waf-begin-recovery").props.disabled, true);
    assert.equal(x.host.id("waf-prepare").props.disabled, true);
    const count = x.calls.length;
    await prepare(x);
    assert.equal(x.calls.length, count);
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with installed schema26 FTP alongside original modules", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 26 };
    await read(x);
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with installed schema27 Passkey without accepting29", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 27 };
    await read(x);
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with installed schema31 terminal while29–30 stay closed", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 31 };
    await read(x);
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with installed schema32 device identity without admitting29–30", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 32 };
    await read(x);
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with installed Docker schema33 without accepting unknown29–30", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 33 };
    await read(x);
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("mounted WAF remains usable with explicit installed Cloudflared schema28", async () => {
  const x = setup();
  try {
    x.mounted.props.state = { ...copy(x.state), schema: 28 };
    await read(x);
    assert.equal(x.calls.length, 1);
  } finally {
    x.mounted.app.unmount();
  }
});

test("WAF review summarizes only configured rule IDs and exception metadata counts", async () => {
  const retained = wafPolicyDraft();
  retained.exceptions = [
    {
      method: "GET",
      path: "/synthetic-config-record",
      reason: "Fixture documentation",
      ruleIDs: [1001],
    },
  ];
  const digest = "a".repeat(64);
  const x = setup({
    data: {
      status: "disabled",
      revision: 2,
      digest,
      versions: [
        { revision: 2, digest, specDigest: "b".repeat(64), policy: retained },
      ],
    },
  });
  try {
    await read(x);
    await set(x.host.id("waf-rule-0-id"), 1002);
    await set(x.host.id("waf-exception-0-ruleIDs"), "1002");
    await prepare(x);
    const prior = nodeText(x.host.id("waf-review-inventory-before"));
    const planned = nodeText(x.host.id("waf-review-inventory-after"));
    const summary = nodeText(x.host.id("waf-review-inventory"));
    assert.match(prior, /1001.*Exact exceptions.*1/s);
    assert.match(planned, /1002.*Exact exceptions.*1/s);
    assert.match(summary, /Exception definitions differ/);
    assert.doesNotMatch(
      summary,
      /synthetic-config-record|Fixture documentation|detectSQLi/,
    );
    assert.ok(x.calls.every((c) => c.path !== "http/waf/execute"));
    x.mounted.props.state = { ...x.state, canWrite: false };
    await flush();
    assert.ok(
      !x.host.nodes().some((n) => n.props.id === "waf-review-inventory"),
    );
  } finally {
    x.mounted.app.unmount();
  }
});

function comparisonFixture() {
  const first = wafPolicyDraft();
  const current = copy(first);
  first.rules[0].id = 1001;
  current.rules[0].id = 1002;
  return setup({
    data: {
      status: "disabled",
      revision: 2,
      digest: "d".repeat(64),
      versions: [
        {
          revision: 1,
          digest: "c".repeat(64),
          specDigest: "f".repeat(64),
          policy: first,
        },
        {
          revision: 2,
          digest: "d".repeat(64),
          specDigest: "f".repeat(64),
          policy: current,
        },
      ],
    },
  });
}

test("WAF compares two authorized saved revisions without stage, preview or draft mutation", async () => {
  const x = comparisonFixture();
  try {
    await read(x);
    await set(x.host.id("waf-rule-0-id"), 1003);
    const originalCount = x.calls.length;
    const launch = x.host.id("waf-compare-1");
    launch.focus();
    await click(launch);
    assert.equal(x.host.focused, "waf-saved-comparison-heading");
    assert.match(nodeText(x.host.id("waf-saved-comparison-retained")), /1001/);
    assert.match(nodeText(x.host.id("waf-saved-comparison-current")), /1002/);
    assert.doesNotMatch(
      nodeText(x.host.id("waf-saved-comparison")),
      /1003|detectSQLi/,
    );
    assert.equal(x.host.id("waf-rule-0-id").value, 1003);
    assert.equal(x.calls.length, originalCount);
    assert.ok(x.host.id("waf-rollback-1"));
    const close = x.host.id("waf-saved-comparison-close");
    close.focus();
    await click(close);
    assert.equal(x.host.focused, "waf-compare-1");
    assert.equal(x.calls.length, originalCount);
  } finally {
    x.mounted.app.unmount();
  }
});

test("WAF historical selection clears on a fresh read epoch or owner-scope loss", async () => {
  const x = comparisonFixture();
  try {
    await read(x);
    const visible = () =>
      x.host.nodes().some((n) => n.props.id === "waf-saved-comparison");
    await click(x.host.id("waf-compare-1"));
    assert.equal(visible(), true);
    await click(x.host.id("waf-read"));
    assert.equal(visible(), false);
    const launch = x.host.id("waf-compare-1");
    await click(launch);
    assert.equal(visible(), true);
    const original = x.mounted.props.state;
    x.mounted.props.state = { ...original, canWrite: false };
    await flush();
    assert.equal(visible(), false);
    x.mounted.props.state = original;
    await flush();
    assert.equal(visible(), false);
    await click(launch);
    assert.equal(visible(), true);
    x.mounted.props.active = false;
    await flush();
    x.mounted.props.active = true;
    await flush();
    await click(launch);
    assert.equal(visible(), false);
    assert.ok(x.calls.every((c) => c.path.startsWith("http/waf?")));
  } finally {
    x.mounted.app.unmount();
  }
});

test("WAF saved comparison returns keyboard focus to history when original row is hidden", async () => {
  const x = comparisonFixture();
  try {
    await read(x);
    const launch = x.host.id("waf-compare-1");
    launch.focus();
    await click(launch);
    Object.assign(launch, { getClientRects: () => [] });
    const close = x.host.id("waf-saved-comparison-close");
    close.focus();
    await click(close);
    assert.equal(x.host.focused, "waf-history-summary");
    assert.equal(x.calls.length, 1);
  } finally {
    x.mounted.app.unmount();
  }
});

for (const loss of ["canWrite", "writeBlocked", "enrolled"] as const) {
  test(
    "WAF must review the saved draft anew after temporary loss of " + loss,
    async () => {
      const x = comparisonFixture();
      try {
        await read(x);
        await set(x.host.id("waf-rule-0-id"), 1003);
        await prepare(x);
        assert.ok(x.host.id("waf-review"));
        const calls = x.calls.length;
        if (loss === "enrolled") x.mounted.props.enrolled = false;
        else
          x.mounted.props.state = {
            ...x.state,
            [loss]: loss === "writeBlocked",
          };
        await flush();
        x.mounted.props.enrolled = true;
        x.mounted.props.state = copy(x.state);
        await flush();
        assert.ok(!x.host.nodes().some((n) => n.props.id === "waf-review"));
        assert.ok(
          !x.host
            .nodes()
            .some((n) => n.type === "button" && n.text === messages.en.execute),
        );
        assert.equal(x.host.id("waf-rule-0-id").value, 1003);
        assert.equal(x.calls.length, calls);
        await prepare(x);
        assert.ok(x.host.id("waf-review"));
        assert.deepEqual(
          x.calls.slice(calls).map((c) => c.path),
          ["http/waf/stage", "http/waf/preview"],
        );
        assert.equal(x.calls.at(-2).body.policy.rules[0].id, 1003);
      } finally {
        x.mounted.app.unmount();
      }
    },
  );
}

test("WAF ignores a stage response crossing a same-owner write hold", async () => {
  let finish: any;
  const x = setup({
    stage: () => new Promise((resolve) => (finish = resolve)),
  });
  try {
    await read(x);
    const work = prepare(x);
    await flush();
    x.mounted.props.state = { ...x.state, canWrite: false };
    await flush();
    x.mounted.props.state = copy(x.state);
    await flush();
    finish({
      id: "1".repeat(48),
      service: "protected-http",
      digest: "d".repeat(64),
      version: 7,
      expires: new Date(Date.now() + 60000).toISOString(),
    });
    await work;
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/preview").length,
      0,
    );
    assert.ok(!x.host.nodes().some((n) => n.props.id === "waf-review"));
    assert.ok(!x.host.id("waf-prepare").props.disabled);
  } finally {
    x.mounted.app.unmount();
  }
});

test("WAF queued approval cannot outlive a root hold when the same owner returns before props flush", async () => {
  let release!: () => void;
  let count = 0;
  const x = setup({
    transaction: async (action: any, current: any) => {
      if (++count === 4)
        await new Promise<void>((resolve) => (release = resolve));
      return current && !current() ? undefined : action();
    },
  });
  try {
    const { ref } = await import("vue");
    const allowed = ref(true);
    x.mounted.props.currentContext = () => ({
      ...x.ctx,
      allowed: allowed.value,
    });
    await flush();
    await read(x);
    await prepare(x);
    const work = apply(x);
    await flush();
    allowed.value = false;
    allowed.value = true;
    release();
    await work;
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      0,
    );
    assert.equal(x.events.flatMap((e) => e.recovery?.receipts ?? []).length, 0);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "waf-review"));
    await prepare(x);
    assert.ok(x.host.id("waf-review"));
  } finally {
    x.mounted.app.unmount();
  }
});

test("WAF write hold after dispatch preserves the original unknown receipt", async () => {
  let lose!: (e: Error) => void;
  const x = setup({
    execute: () => new Promise((_, reject) => (lose = reject)),
  });
  try {
    await read(x);
    await prepare(x);
    const work = apply(x);
    await flush();
    x.mounted.props.state = { ...x.state, writeBlocked: true };
    await flush();
    lose(Error("connection_unknown"));
    await work;
    x.mounted.props.state = copy(x.state);
    await flush();
    assert.ok(x.host.id("waf-check-" + x.review().id));
    assert.equal(x.settled.length, 0);
    assert.equal(
      x.calls.filter((c) => c.path === "http/waf/execute").length,
      1,
    );
    const saved = x.events.filter((e) => e.recovery).at(-1).recovery.receipts;
    assert.equal(saved.length, 1);
    assert.equal(saved[0].planId, x.review().id);
    assert.equal(saved[0].state, "unknown");
  } finally {
    x.mounted.app.unmount();
  }
});
