import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError, type State } from "../src/api.ts";
import { messages } from "../src/locales.ts";
import { webdavMessages } from "../src/webdav-locales.ts";
import type { WebDAVContext } from "../src/webdav-model.ts";
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const context: WebDAVContext = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: 4,
};
const state = {
  ...context,
  version: 0,
  services: [],
  snapshots: [],
  jobs: [],
  runtime: {},
  writeBlocked: false,
  canManageAccounts: true,
  canWrite: true,
} as unknown as State;
const resource = {
  resourceID: "dav-" + "2".repeat(32),
  service: "private-dav",
  phase: "ready",
  status: "succeeded",
  code: "",
  planID: "3".repeat(48),
  subjects: [
    {
      username: "alice",
      subjectID: "davsub-" + "1".repeat(32),
      retired: false,
    },
  ],
  limits: {
    MaxFileBytes: 67108864,
    MaxTotalBytes: 268435456,
    MaxEntries: 1024,
  },
  blocked: false,
};
const init = {
  id: "3".repeat(48),
  operation: "webdav.initialize",
  version: 0,
  identityVersion: 4,
  resourceID: resource.resourceID,
  service: resource.service,
  subjects: resource.subjects,
  limits: resource.limits,
  schemaFloor: 22,
  expiresAt: new Date(Date.now() + 60000).toISOString(),
  digest: "5".repeat(64),
};
const initJob = {
  id: "6".repeat(48),
  planId: init.id,
  operation: init.operation,
  service: init.service,
  actor: "actor-" + "7".repeat(24),
  digest: init.digest,
  status: "succeeded",
  version: 0,
  at: new Date().toISOString(),
};
function label(n: N): string {
  return (n.text ?? "") + n.children.map(label).join("");
}
function confirmation(h: ReturnType<typeof harness>) {
  const n = h
    .nodes()
    .find(
      (n) => n.type === "button" && label(n).trim() === messages.en.execute,
    );
  assert.ok(n);
  return n;
}
async function submit(h: ReturnType<typeof harness>, id: string) {
  let n: N | undefined = h.id(id);
  while (n && n.type !== "form") n = n.parent;
  assert.ok(n);
  await n.props.onSubmit({ preventDefault() {}, stopPropagation() {} });
  await flush();
}
async function setup() {
  const calls: { path: string; body: unknown }[] = [],
    recoveries: unknown[] = [];
  let queued: Promise<void> | undefined;
  let live = copy(context),
    response: ((p: string, b: unknown) => Promise<unknown>) | undefined;
  let resources: unknown[] = [];
  let plan: Record<string, unknown> | undefined;
  const request = async (path: string, body?: unknown) => {
    calls.push({ path, body: copy(body ?? null) });
    if (response) return response(path, body);
    if (path === "webdav/resources") return copy(resources);
    if (path === "webdav/initialize/preview") return copy(init);
    if (path === "webdav/initialize/execute") {
      resources = [resource];
      return copy(initJob);
    }
    if (path === "webdav/initialize/cancel") return { cancelled: true };
    if (path === "webdav/initialize/receipt") return copy(initJob);
    if (path === "preview") {
      plan = {
        id: "8".repeat(48),
        actor: "9".repeat(64),
        digest: "a".repeat(64),
        version: 0,
        identityVersion: 4,
        before: null,
        after: copy(body),
        expires: new Date(Date.now() + 60000).toISOString(),
        cancelled: false,
      };
      return copy(plan);
    }
    if (path === "execute")
      return {
        id: "b".repeat(48),
        planId: plan!.id,
        digest: plan!.digest,
        service: "private-dav",
        actor: "actor-" + "7".repeat(24),
        version: 1,
        status: "succeeded",
        at: new Date().toISOString(),
      };
    return { cancelled: true };
  };
  const host = harness(
    request,
    async (f, current) => {
      const gate = queued;
      queued = undefined;
      if (gate) await gate;
      if (current && !current()) throw new APIError("unauthorized");
      return f();
    },
    {
      api: { APIError, webdavManagementRequest: request },
      randomUUID: () => "01234567-89ab-4cde-8fab-0123456789ab",
    },
  );
  const view = host.mount("WebDAVManagement.vue", {
    locale: "en",
    state: copy(state),
    active: true,
    blocked: false,
    readStatus: "current",
    recovery: [],
    currentContext: () => live,
    onRecovery: (v: unknown) => recoveries.push(copy(v)),
  });
  await flush();
  return {
    host,
    view,
    calls,
    recoveries,
    setLive: (c: WebDAVContext) => {
      live = c;
    },
    respond: (f: typeof response) => {
      response = f;
    },
    queueNext: (gate: Promise<void>) => {
      queued = gate;
    },
    resources: (xs: unknown[]) => {
      resources = xs;
    },
  };
}
test("mounted WebDAV explicit initialize review shows subject and limits then config uses real generic preview", async () => {
  const { host, view, calls } = await setup();
  try {
    await set(host.id("webdav-init-service"), "private-dav");
    await set(host.id("webdav-init-users"), "alice");
    await submit(host, "webdav-init-preview");
    assert.ok(
      label(host.id("webdav-review")).includes(resource.subjects[0]!.subjectID),
    );
    assert.ok(label(host.id("webdav-review")).includes("67108864"));
    assert.equal(calls.filter((c) => c.path.includes("/execute")).length, 0);
    await click(confirmation(host));
    const execution = calls.find((c) => c.path === "webdav/initialize/execute");
    assert.deepEqual(execution?.body, {
      planId: init.id,
      key: "k-0123456789ab4cde8fab0123456789ab",
      confirm: true,
    });
    await click(host.id("webdav-select-" + resource.resourceID));
    await submit(host, "webdav-config-preview");
    const preview = calls.find((c) => c.path === "preview");
    assert.ok(preview);
    assert.equal((preview.body as Record<string, unknown>).kind, "webdav");
    assert.equal(
      (preview.body as Record<string, unknown>).frontendProtocol,
      "https",
    );
    assert.equal((preview.body as Record<string, unknown>).enabled, false);
    assert.ok(!JSON.stringify(preview.body).includes("password"));
    await click(confirmation(host));
    assert.equal(calls.filter((c) => c.path === "execute").length, 1);
  } finally {
    view.app.unmount();
  }
});
test("mounted WebDAV unknown keeps original full tuple, wrong digest cannot clear, no replay after navigation", async () => {
  const { host, view, calls, recoveries, respond } = await setup();
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  await submit(host, "webdav-init-preview");
  respond(async (path) => {
    if (path.endsWith("/execute")) throw new APIError("connection_unknown");
    return [];
  });
  await click(confirmation(host));
  assert.ok(host.id("webdav-check-" + init.id));
  assert.ok(JSON.stringify(recoveries).includes(init.digest));
  view.props.active = false;
  await flush();
  view.props.active = true;
  await flush();
  view.props.state = {
    ...state,
    jobs: [{ ...initJob, digest: "f".repeat(64) }],
  };
  await flush();
  assert.ok(host.id("webdav-check-" + init.id));
  const sent = calls.filter((c) => c.path.endsWith("/execute")).length;
  await submit(host, "webdav-init-preview");
  assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, sent);
  view.props.state = { ...state, jobs: [initJob] };
  await flush();
  assert.ok(
    host.id("webdav-check-" + init.id),
    "public jobs cannot replace fresh owner-bound receipt",
  );
  respond(async (path) =>
    path === "webdav/initialize/receipt" ? copy(initJob) : [],
  );
  await click(host.id("webdav-check-" + init.id));
  assert.ok(
    !host.nodes().some((n) => n.props.id === "webdav-check-" + init.id),
  );
  view.app.unmount();
});
test("mounted WebDAV root currentContext fences pre-prop stale writes and capability loss clears private subjects", async () => {
  const { host, view, calls, setLive, resources } = await setup();
  resources([resource]);
  await click(host.id("webdav-refresh"));
  assert.ok(label(host.nodes()[0]!).includes("alice"));
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  const n = calls.length;
  setLive({ ...context, ownerStamp: "f".repeat(64) });
  await submit(host, "webdav-init-preview");
  assert.equal(calls.length, n);
  view.props.state = { ...state, canManageAccounts: false };
  await flush();
  assert.ok(!label(host.nodes()[0]!).includes("davsub-"));
  assert.ok(!host.nodes().some((n) => n.props.id === "webdav-init-service"));
  view.app.unmount();
});
test("mounted WebDAV inactive pending review is retained and late preview never autoexecutes", async () => {
  const { host, view, calls, respond } = await setup();
  let resolve: ((v: unknown) => void) | undefined;
  respond(async (path) =>
    path.endsWith("/preview")
      ? new Promise((ok) => {
          resolve = ok;
        })
      : { cancelled: true },
  );
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  const pending = submit(host, "webdav-init-preview");
  await flush();
  view.props.active = false;
  await flush();
  resolve?.(copy(init));
  await pending;
  view.props.active = true;
  await flush();
  assert.ok(host.id("webdav-review"));
  assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
  const cancel = host
    .nodes()
    .find((n) => n.type === "button" && label(n).trim() === messages.en.cancel);
  assert.ok(cancel);
  await click(cancel);
  assert.equal(calls.filter((c) => c.path.endsWith("/cancel")).length, 1);
  view.app.unmount();
});

async function reviewCredentials(inventory: unknown[], username = "alice") {
  const { host, view, calls, respond, queueNext, recoveries } = await setup();
  let configPlan: Record<string, unknown> | undefined;
  respond(async (path, body) => {
    if (path === "webdav/resources") return copy(inventory);
    if (path === "http/auth/stage")
      return {
        id: "c".repeat(48),
        expires: new Date(Date.now() + 60000).toISOString(),
      };
    if (path === "http/auth/preview") {
      const v = body as { spec: unknown; stageId: string };
      assert.equal(v.stageId, "c".repeat(48));
      configPlan = {
        id: "d".repeat(48),
        actor: "9".repeat(64),
        digest: "e".repeat(64),
        version: 0,
        identityVersion: 4,
        before: null,
        after: copy(v.spec),
        expires: new Date(Date.now() + 60000).toISOString(),
        cancelled: false,
        businessAuthUserCount: 1,
      };
      return copy(configPlan);
    }
    if (path === "execute")
      return {
        id: "f".repeat(48),
        planId: configPlan!.id,
        digest: configPlan!.digest,
        service: "private-dav",
        actor: "actor-" + "7".repeat(24),
        version: 1,
        status: "succeeded",
        at: new Date().toISOString(),
      };
    return { discarded: true };
  });
  await click(host.id("webdav-refresh"));
  await click(host.id("webdav-select-" + resource.resourceID));
  const checkbox = host
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox");
  assert.ok(checkbox);
  await set(checkbox, true);
  await set(host.id("business-auth-username"), username);
  await set(
    host.id("business-auth-password"),
    "synthetic independent UI secret",
  );
  await submit(host, "webdav-config-preview");
  return { host, view, calls, queueNext, respond, recoveries };
}
test("mounted WebDAV enabling reuses actual credential editor and keeps its approved stage until explicit execute", async () => {
  const { host, view, calls } = await reviewCredentials([resource]);
  assert.ok(host.id("webdav-review"));
  assert.equal(host.id("business-auth-password").value, "");
  assert.equal(
    calls.filter((c) => c.path === "http/auth/discard").length,
    0,
    "published review must not retire its own auth stage",
  );
  assert.ok(host.id("business-auth-local-review"));
  assert.equal(label(host.id("business-auth-review-names")), "alice");
  assert.ok(
    !label(host.id("webdav-review")).includes(
      "synthetic independent UI secret",
    ),
  );
  await click(confirmation(host));
  assert.equal(calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(calls.filter((c) => c.path === "http/auth/stage").length, 1);
  view.app.unmount();
});

test("mounted WebDAV same-owner new-session recovery checks original only and locale changes preserve drafts without requests", async () => {
  const { host, view, calls, setLive } = await setup();
  await set(host.id("webdav-init-service"), "retained-draft");
  await set(host.id("webdav-init-users"), "alice");
  const before = calls.length;
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"]) {
    view.props.locale = locale;
    await flush();
    assert.equal(host.id("webdav-init-service").value, "retained-draft");
    assert.equal(calls.length, before);
  }
  view.props.locale = "en";
  const newer = { ...context, sessionStamp: "c".repeat(64) };
  setLive(newer);
  view.props.state = { ...state, ...newer };
  await flush();
  view.props.recovery = [
    {
      module: "webdav",
      planId: init.id,
      digest: init.digest,
      operation: init.operation,
      version: 0,
      ownerStamp: context.ownerStamp,
      identityVersion: 4,
      service: init.service,
    },
  ];
  await flush();
  assert.ok(host.id("webdav-check-" + init.id));
  assert.ok(!host.nodes().some((n) => n.props.id === "webdav-review"));
  await click(host.id("webdav-check-" + init.id));
  const check = calls.find((c) => c.path === "webdav/initialize/receipt");
  assert.deepEqual(check?.body, { planId: init.id });
  assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
  view.app.unmount();
});

test("mounted WebDAV queued initializer rechecks cross-module block before any API dispatch", async () => {
  let deferNext = false,
    release: (() => void) | undefined;
  const calls: string[] = [];
  const request = async (path: string) => {
    calls.push(path);
    return path === "webdav/resources" ? [] : copy(init);
  };
  const host = harness(
    request,
    async (action, current) => {
      if (deferNext) {
        deferNext = false;
        await new Promise<void>((ok) => {
          release = ok;
        });
      }
      if (current && !current()) throw new APIError("unauthorized");
      return action();
    },
    { api: { APIError, webdavManagementRequest: request } },
  );
  const view = host.mount("WebDAVManagement.vue", {
    locale: "en",
    state: copy(state),
    active: true,
    blocked: false,
    readStatus: "current",
    recovery: [],
    currentContext: () => context,
  });
  await flush();
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  deferNext = true;
  const pending = submit(host, "webdav-init-preview");
  await flush();
  view.props.blocked = true;
  await flush();
  release?.();
  await pending;
  assert.equal(calls.filter((p) => p.endsWith("/preview")).length, 0);
  view.app.unmount();
});

test("mounted WebDAV canceled queued execute never publishes submitted recovery evidence", async () => {
  let deferNext = false,
    release: (() => void) | undefined;
  const calls: string[] = [],
    evidence: unknown[] = [];
  const request = async (path: string) => {
    calls.push(path);
    return path === "webdav/resources" ? [] : copy(init);
  };
  const host = harness(
    request,
    async (action, current) => {
      if (deferNext) {
        deferNext = false;
        await new Promise<void>((ok) => {
          release = ok;
        });
      }
      if (current && !current()) throw new APIError("unauthorized");
      return action();
    },
    { api: { APIError, webdavManagementRequest: request } },
  );
  const view = host.mount("WebDAVManagement.vue", {
    locale: "en",
    state: copy(state),
    active: true,
    blocked: false,
    readStatus: "current",
    recovery: [],
    currentContext: () => context,
    onRecovery: (v: unknown) => evidence.push(copy(v)),
  });
  await flush();
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  await submit(host, "webdav-init-preview");
  deferNext = true;
  const pending = click(confirmation(host));
  await flush();
  view.props.blocked = true;
  await flush();
  release?.();
  await pending;
  assert.equal(calls.filter((p) => p.endsWith("/execute")).length, 0);
  assert.equal(evidence.flat().length, 0);
  view.app.unmount();
});

test("mounted WebDAV refuses malformed recovery props without creating a receipt request capability", async () => {
  const { host, view, calls } = await setup();
  view.props.recovery = [
    {
      module: "webdav",
      ownerStamp: context.ownerStamp,
      planId: "nothex",
      digest: "x",
      operation: "webdav.initialize",
      version: 0,
      identityVersion: 4,
      service: "private-dav",
      extra: "untrusted",
    },
  ];
  await flush();
  assert.ok(!host.nodes().some((n) => n.props.id === "webdav-check-nothex"));
  const before = calls.length;
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  await submit(host, "webdav-init-preview");
  assert.equal(
    calls.length,
    before,
    "invalid recovery cannot silently reopen writes",
  );
  view.app.unmount();
});

test("mounted WebDAV creates a read-only credential bound to the exact writer shown in the review", async () => {
  const { host, view, calls, respond } = await setup();
  try {
    const reader = {
      username: "reader",
      subjectID: "davsub-" + "9".repeat(32),
      retired: false,
      readOnlyFor: "alice",
    };
    respond(async (path) => {
      if (path.endsWith("/preview"))
        return { ...init, subjects: [...init.subjects, reader] };
      if (path.endsWith("/execute")) return initJob;
      return [];
    });
    await set(host.id("webdav-init-service"), "private-dav");
    await set(host.id("webdav-init-users"), "alice");
    assert.ok(
      host.id("webdav-init-readers"),
      "read-only account field missing",
    );
    await set(host.id("webdav-init-readers"), "reader=unknown");
    await submit(host, "webdav-init-preview");
    assert.equal(calls.filter((c) => c.path.endsWith("/preview")).length, 0);
    await set(host.id("webdav-init-readers"), "reader=alice");
    await submit(host, "webdav-init-preview");
    const request = calls.find((c) => c.path === "webdav/initialize/preview");
    assert.deepEqual(request?.body, {
      version: state.version,
      service: "private-dav",
      users: ["alice"],
      readOnly: [{ username: "reader", owner: "alice" }],
    });
    assert.ok(label(host.id("webdav-review")).includes("readOnlyFor"));
    assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
    await click(confirmation(host));
    assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 1);
  } finally {
    view.app.unmount();
  }
});

test("mounted WebDAV queued disabled configuration preview cannot dispatch after the root read becomes stale", async () => {
  const { host, view, calls, queueNext } = await setup();
  try {
    await set(host.id("webdav-init-service"), "private-dav");
    await set(host.id("webdav-init-users"), "alice");
    await submit(host, "webdav-init-preview");
    await click(confirmation(host));
    await click(host.id("webdav-select-" + resource.resourceID));
    const gate = Promise.withResolvers<void>();
    queueNext(gate.promise);
    const pending = submit(host, "webdav-config-preview");
    await flush();
    assert.equal(calls.filter((c) => c.path === "preview").length, 0);
    view.props.readStatus = "stale";
    await flush();
    gate.resolve();
    await pending;
    assert.equal(calls.filter((c) => c.path === "preview").length, 0);
  } finally {
    view.app.unmount();
  }
});

test("a lost WebDAV cleanup reply cannot leave a cancelled initialization review actionable", async (t) => {
  const x = await setup();
  t.after(() => x.view.app.unmount());
  await set(x.host.id("webdav-init-service"), "private-dav");
  await set(x.host.id("webdav-init-users"), "alice");
  await submit(x.host, "webdav-init-preview");
  const review = x.host.id("webdav-review");
  x.respond(async (path) => {
    assert.equal(path, "webdav/initialize/cancel");
    throw Error("lost cleanup reply");
  });
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        review.contains(n) &&
        n.type === "button" &&
        label(n).trim() === messages.en.cancel,
    );
  assert.ok(cancel);
  await click(cancel);
  await flush();
  const sent = (path: string) => x.calls.filter((c) => c.path === path);
  assert.equal(sent("webdav/initialize/cancel").length, 1);
  assert.equal(sent("webdav/initialize/execute").length, 0);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "webdav-review"));
  assert.equal(x.host.id("webdav-init-service").value, "private-dav");
  assert.equal(x.host.id("webdav-init-users").value, "alice");
  x.respond(undefined);
  await submit(x.host, "webdav-init-preview");
  assert.equal(sent("webdav/initialize/preview").length, 2);
  assert.equal(sent("webdav/initialize/cancel").length, 1);
  assert.equal(sent("webdav/initialize/execute").length, 0);
  assert.ok(x.host.id("webdav-review"));
});

test("WebDAV replacement explicitly reviews retained resources and dependent readers, not unrelated services", async (t) => {
  const old = {
    ...resource,
    resourceID: "dav-" + "9".repeat(32),
    subjects: [
      { ...resource.subjects[0]!, username: "publisher" },
      {
        username: "alice",
        subjectID: "davsub-" + "2".repeat(32),
        retired: false,
        readOnlyFor: "publisher",
      },
      {
        username: "retired",
        subjectID: "davsub-" + "3".repeat(32),
        retired: true,
      },
    ],
  };
  const inventory = [
    resource,
    old,
    { ...old, service: "other", resourceID: "dav-" + "7".repeat(32) },
  ];
  const { host, view, calls } = await reviewCredentials(inventory);
  t.after(() => view.app.unmount());
  const impact = () => label(host.id("webdav-retirements"));
  assert.match(impact(), /publisher/);
  assert.match(impact(), /alice/);
  assert.ok(impact().includes(old.resourceID));
  assert.ok(!impact().includes(resource.resourceID));
  assert.ok(!impact().includes(inventory[2]!.resourceID));
  assert.ok(!impact().includes("retired"));
  assert.equal(confirmation(host).props.disabled, true);
  await click(confirmation(host));
  assert.equal(calls.filter((x) => x.path === "execute").length, 0);
  await set(host.id("webdav-confirm-retirements"), true);
  assert.equal(confirmation(host).props.disabled, false);
  inventory.push({ ...old, resourceID: "dav-" + "b".repeat(32) });
  await click(host.id("webdav-refresh"));
  assert.ok(impact().includes(inventory[3]!.resourceID));
  assert.equal(confirmation(host).props.disabled, true);
  await set(host.id("webdav-confirm-retirements"), true);
  await click(confirmation(host));
  assert.equal(calls.filter((x) => x.path === "execute").length, 1);
});
test("WebDAV cannot enable a service with no remaining binding on the chosen resource", async (t) => {
  const { host, view, calls } = await reviewCredentials(
    [resource],
    "wrong-name",
  );
  t.after(() => view.app.unmount());
  assert.equal(confirmation(host).props.disabled, true);
  assert.ok(host.id("webdav-no-binding"));
  await click(confirmation(host));
  assert.equal(calls.filter((x) => x.path === "execute").length, 0);
  const cancel = host
    .nodes()
    .find(
      (n) => n.type === "button" && label(n).trim() === messages.en.cancel,
    )!;
  assert.ok(cancel && !cancel.props.disabled);
  await click(cancel);
  assert.equal(calls.filter((x) => x.path === "cancel").length, 1);
});

test("WebDAV rechecks the credential review after waiting for the account lock", async (t) => {
  const { host, view, calls, queueNext } = await reviewCredentials([resource]);
  t.after(() => view.app.unmount());
  let release!: () => void;
  queueNext(
    new Promise<void>((resolve) => {
      release = resolve;
    }),
  );
  const pending = click(confirmation(host));
  await flush();
  view.props.active = false;
  await flush();
  view.props.active = true;
  await flush();
  release();
  await pending;
  assert.equal(calls.filter((x) => x.path === "execute").length, 0);
  assert.equal(calls.filter((x) => x.path === "http/auth/stage").length, 1);
});

test("WebDAV stop cannot target another retained resource and a blocked read retires the approval until reselected", async (t) => {
  const x = await setup();
  t.after(() => x.view.app.unmount());
  const retained = { ...resource, resourceID: "dav-" + "9".repeat(32) };
  const active = {
    kind: "webdav",
    name: resource.service,
    enabled: true,
    listen: "127.0.0.1:23001",
    httpHost: "dav.test:23001",
    frontendProtocol: "https",
    httpPathPrefix: "/dav",
    target: "",
    httpAuth: { mode: "basic", version: "rebuild-v1" },
    webdav: {
      resourceID: resource.resourceID,
      version: "private-dav-v1",
      maxRequestBytes: 67108864,
      requestTimeoutSeconds: 120,
    },
  };
  let blocked = false;
  let stopReady = false;
  const planID = () => (stopReady ? "d" : "8").repeat(48);
  x.respond(async (path, body) => {
    if (path === "webdav/resources")
      return [{ ...resource, blocked }, retained];
    if (path === "preview")
      return {
        id: planID(),
        actor: "9".repeat(64),
        digest: "a".repeat(64),
        version: 1,
        identityVersion: 4,
        before: active,
        after: body,
        expires: new Date(Date.now() + 60000).toISOString(),
        cancelled: false,
      };
    if (path === "cancel") return { cancelled: true };
    if (path === "execute")
      return {
        id: (stopReady ? "e" : "b").repeat(48),
        planId: planID(),
        digest: "a".repeat(64),
        service: resource.service,
        actor: "actor-" + "7".repeat(24),
        version: 2,
        status: stopReady ? "succeeded" : "failed",
        code: stopReady ? "" : "webdav_resource_unavailable",
        at: new Date().toISOString(),
      };
    throw Error(path);
  });
  x.view.props.state = { ...state, version: 1, services: [active] };
  await flush();
  const select = (r: typeof resource) =>
    x.host.id("webdav-select-" + r.resourceID);
  await click(select(retained));
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "webdav-config-preview"),
    "retained row must not edit the active service",
  );
  assert.equal(select(retained).props.disabled, true);
  const stop = async () => {
    await click(select(resource));
    const hasField = (id: string) =>
      x.host.nodes().some((n) => n.props.id === id);
    assert.ok(!hasField("business-auth-username"));
    assert.ok(!hasField("business-auth-password"));
    assert.ok(x.host.id("webdav-config-preview").props.disabled);
    await submit(x.host, "webdav-config-preview");
    assert.ok(!hasField("webdav-error"));
    assert.ok(!x.calls.some((c) => c.path.startsWith("http/auth/")));
    await set(x.host.id("webdav-enabled"), false);
    assert.ok(!x.host.id("webdav-config-preview").props.disabled);
    await submit(x.host, "webdav-config-preview");
  };
  await stop();
  assert.deepEqual(x.calls.find((c) => c.path === "preview")?.body, {
    ...active,
    enabled: false,
  });
  const old = confirmation(x.host);
  blocked = true;
  await click(x.host.id("webdav-refresh"));
  blocked = false;
  await click(x.host.id("webdav-refresh"));
  await click(old);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        !n.props.disabled &&
        label(n).trim() === messages.en.cancel,
    );
  assert.ok(cancel);
  await click(cancel);
  await stop();
  await click(confirmation(x.host));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.ok(x.host.id("webdav-operation-failed"));
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "business-auth-password"),
  );
  stopReady = true;
  await stop();
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  await click(confirmation(x.host));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 2);
  assert.deepEqual(x.recoveries.at(-1), []);
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "business-auth-password"),
  );
  x.view.props.state = {
    ...state,
    version: 2,
    services: [{ ...active, enabled: false }],
  };
  await flush();
  await click(select(retained));
  assert.ok(label(x.host.id("webdav-resource")).includes(retained.resourceID));
  await set(x.host.id("webdav-enabled"), true);
  assert.ok(x.host.id("business-auth-username"));
  assert.ok(x.host.id("business-auth-password"));
  assert.deepEqual(
    x.host
      .id("business-auth-mode")
      .children.filter((n) => n.type === "option")
      .map((n) => n.props.value),
    ["basic"],
  );
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "business-auth-excluded"),
  );
  assert.ok(!x.calls.some((c) => c.path.startsWith("http/auth/")));
});

for (const change of [
  "blocked",
  "inactive",
  "stale",
  "version",
  "owner",
  "write hold",
] as const) {
  test(
    "WebDAV keeps an interrupted initialization unsent after " + change,
    async (t) => {
      const { host, view, calls, recoveries, queueNext } = await setup();
      t.after(() => view.app.unmount());
      await set(host.id("webdav-init-service"), "private-dav");
      await set(host.id("webdav-init-users"), "alice");
      await submit(host, "webdav-init-preview");
      const gate = Promise.withResolvers<void>();
      queueNext(gate.promise);
      const pending = click(confirmation(host));
      await flush();
      const update = (hold: boolean) => {
        if (change === "blocked") view.props.blocked = hold;
        if (change === "inactive") view.props.active = !hold;
        if (change === "stale")
          view.props.readStatus = hold ? "stale" : "current";
        if (change === "version")
          view.props.state = { ...state, version: hold ? 1 : 0 };
        if (change === "write hold")
          view.props.state = { ...state, writeBlocked: hold };
        if (change === "owner")
          view.props.state = { ...state, canManageAccounts: !hold };
      };
      update(true);
      await flush();
      update(false);
      await flush();
      gate.resolve();
      await pending;
      await flush();
      assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
      assert.equal(recoveries.flat().length, 0);
      assert.ok(!host.nodes().some((n) => n.props.id === "webdav-review"));
      await submit(host, "webdav-init-preview");
      await click(confirmation(host));
      assert.equal(calls.filter((c) => c.path.endsWith("/preview")).length, 2);
      assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 1);
      assert.equal(calls.filter((c) => c.path.endsWith("/receipt")).length, 1);
    },
  );
}

test("WebDAV retires a displayed initialization before confirmation on a brief hold", async (t) => {
  const { host, view, calls, recoveries } = await setup();
  t.after(() => view.app.unmount());
  await set(host.id("webdav-init-service"), "private-dav");
  await set(host.id("webdav-init-users"), "alice");
  await submit(host, "webdav-init-preview");
  const old = confirmation(host);
  view.props.blocked = true;
  await flush();
  view.props.blocked = false;
  await flush();
  assert.ok(!host.nodes().some((n) => n.props.id === "webdav-review"));
  await submit(host, "webdav-init-preview");
  await click(old);
  assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
  assert.equal(recoveries.flat().length, 0);
  await click(confirmation(host));
  assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 1);
});

for (const change of [
  "expiry",
  "owner",
  "write hold",
  "inactive",
  "blocked",
  "stale",
] as const) {
  test(
    "WebDAV cannot dispatch an interrupted reviewed stop: " + change,
    async (t) => {
      const x = await setup();
      t.after(() => x.view.app.unmount());
      const active = {
        kind: "webdav",
        name: resource.service,
        enabled: true,
        listen: "127.0.0.1:23001",
        httpHost: "dav.test:23001",
        frontendProtocol: "https",
        httpPathPrefix: "/dav",
        target: "",
        httpAuth: { mode: "basic", version: "rebuild-v1" },
        webdav: {
          resourceID: resource.resourceID,
          version: "private-dav-v1",
          maxRequestBytes: 67108864,
          requestTimeoutSeconds: 120,
        },
      };
      let expires = Date.now() + 60000;
      let plan = "8".repeat(48);
      let unauthorized = 0;
      x.view.props.onUnauthorized = () => unauthorized++;
      x.respond(async (path, body) => {
        if (path === "webdav/resources") return [resource];
        if (path === "preview")
          return {
            id: plan,
            actor: "9".repeat(64),
            digest: "a".repeat(64),
            version: 1,
            identityVersion: 4,
            before: active,
            after: body,
            expires: new Date(expires).toISOString(),
            cancelled: false,
          };
        throw Error(path);
      });
      const live = { ...state, version: 1, services: [active] };
      x.view.props.state = live;
      await flush();
      const review = async () => {
        await click(x.host.id("webdav-select-" + resource.resourceID));
        await set(x.host.id("webdav-enabled"), false);
        await submit(x.host, "webdav-config-preview");
      };
      await review();
      const gate = Promise.withResolvers<void>();
      x.queueNext(gate.promise);
      const pending = click(confirmation(x.host));
      await flush();
      if (change === "expiry") t.mock.method(Date, "now", () => expires);
      else
        for (const held of [true, false]) {
          if (change === "write hold")
            x.view.props.state = { ...live, writeBlocked: held };
          if (change === "owner")
            x.view.props.state = { ...live, canManageAccounts: !held };
          if (change === "inactive") x.view.props.active = !held;
          if (change === "blocked") x.view.props.blocked = held;
          if (change === "stale")
            x.view.props.readStatus = held ? "stale" : "current";
          await flush();
        }
      gate.resolve();
      await pending;
      await flush();
      assert.equal(x.calls.filter((call) => call.path === "execute").length, 0);
      assert.equal(x.recoveries.flat().length, 0);
      assert.ok(!x.host.nodes().some((n) => n.props.id === "webdav-review"));
      assert.equal(unauthorized, 0);
      t.mock.restoreAll();
      plan = "7".repeat(48);
      expires = Date.now() + 60000;
      await review();
      await click(confirmation(x.host));
      await flush();
      assert.equal(x.calls.filter((call) => call.path === "execute").length, 1);
      assert.ok(x.host.id("webdav-check-" + plan));
      x.view.props.blocked = true;
      await flush();
      x.view.props.blocked = false;
      await flush();
      await click(x.host.id("webdav-check-" + plan));
      assert.ok(x.host.id("webdav-check-" + plan));
      assert.equal(x.calls.filter((call) => call.path === "execute").length, 1);
    },
  );
}

async function reviewDisabledDraft() {
  const x = await setup();
  x.resources([resource]);
  await click(x.host.id("webdav-refresh"));
  await click(x.host.id("webdav-select-" + resource.resourceID));
  await submit(x.host, "webdav-config-preview");
  return x;
}

for (const enabled of [false, true]) {
  const mode = enabled ? "enable" : "save disabled";
  const review = () =>
    enabled ? reviewCredentials([resource]) : reviewDisabledDraft();

  test(`WebDAV ${mode} cannot dispatch after approval expires in the queue`, async (t) => {
    const now = Date.now();
    let clock = now;
    t.mock.method(Date, "now", () => clock);
    const x = await review();
    t.after(() => x.view.app.unmount());
    const gate = Promise.withResolvers<void>();
    x.queueNext(gate.promise);
    const pending = click(confirmation(x.host));
    await flush();
    clock += 60000;
    gate.resolve();
    await pending;
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
    assert.equal(x.recoveries.flat().length, 0);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "webdav-review"));
    assert.ok(
      !x.host.nodes().some((n) => n.props.id === "business-auth-local-review"),
    );
    assert.equal(
      x.calls.filter((c) => c.path === "http/auth/discard").length,
      0,
    );
    assert.ok(x.host.id("webdav-config-preview"));
    if (enabled) assert.equal(x.host.id("business-auth-password").value, "");
  });

  test(`WebDAV ${mode} retains the submitted receipt past approval expiry`, async (t) => {
    let clock = Date.now();
    t.mock.method(Date, "now", () => clock);
    const x = await review();
    t.after(() => x.view.app.unmount());
    const reply = Promise.withResolvers<void>();
    x.respond(async (path) => {
      if (path === "webdav/resources") return [resource];
      if (path === "execute") await reply.promise;
      throw Error("lost");
    });
    const gate = Promise.withResolvers<void>();
    x.queueNext(gate.promise);
    const pending = click(confirmation(x.host));
    await flush();
    clock += 59999;
    gate.resolve();
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    clock += 1000;
    reply.resolve();
    await pending;
    await flush();
    const id = "webdav-check-" + (enabled ? "d" : "8").repeat(48);
    await click(x.host.id(id));
    assert.ok(x.host.id(id));
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  });
}

test("closing and reopening WebDAV rechecks unavailable resources without stale account controls or a write", async (t) => {
  const x = await setup();
  t.after(() => x.view.app.unmount());
  const reads = () =>
    x.calls.filter((c) => c.path === "webdav/resources").length;
  const id = "webdav-select-" + resource.resourceID;
  const select = () => x.host.nodes().find((n) => n.props.id === id);
  const canConfigure = () => {
    let n = x.host.nodes().find((n) => n.props.id === "webdav-config-preview");
    if (!n || n.props.disabled) return false;
    while (n && n.type !== "fieldset") n = n.parent;
    return !!n && !n.props.disabled;
  };
  const readonly = {
    ...resource,
    subjects: [
      ...resource.subjects,
      {
        username: "reader",
        readOnlyFor: "alice",
        retired: false,
        subjectID: "davsub-" + "8".repeat(32),
      },
    ],
  };
  x.resources([readonly]);
  await click(x.host.id("webdav-refresh"));
  assert.ok(select() && !select()!.props.disabled);
  await click(select()!);
  assert.ok(canConfigure());
  const initial = reads();
  let incoming = Promise.withResolvers<unknown>();
  x.respond(async (p) => {
    assert.equal(p, "webdav/resources", "storage read is never a write");
    return incoming.promise;
  });
  x.view.props.active = false;
  await flush();
  x.view.props.active = true;
  await flush();
  assert.equal(reads(), initial + 1);
  assert.equal(
    select(),
    undefined,
    "no previously read workspace while rechecking",
  );
  incoming.resolve([{ ...readonly, blocked: true }]);
  await flush();
  assert.equal(select()!.props.disabled, true);
  assert.equal(canConfigure(), false);
  const blocked = x.host
    .nodes()
    .find(
      (n) => n.type === "summary" && label(n).includes(resource.resourceID),
    );
  assert.ok(label(blocked!).includes(webdavMessages.en.blocked));
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          n.type === "dt" && label(n).includes(webdavMessages.en.readerFor),
      ),
  );
  x.view.props.active = false;
  await flush();
  incoming = Promise.withResolvers<unknown>();
  x.view.props.active = true;
  await flush();
  incoming.resolve([readonly]);
  await flush();
  assert.equal(reads(), initial + 2);
  assert.ok(select() && !select()!.props.disabled);
  assert.ok(
    !canConfigure(),
    "fresh availability does not restore an old selection",
  );
  await click(select()!);
  assert.ok(canConfigure());
  x.view.props.active = false;
  await flush();
  incoming = Promise.withResolvers<unknown>();
  x.view.props.active = true;
  await flush();
  incoming.reject(new APIError("connection_unknown"));
  await flush();
  assert.equal(reads(), initial + 3);
  assert.equal(select(), undefined);
  assert.ok(x.host.id("webdav-error"));
  assert.ok(!x.host.nodes().some((n) => n.text === webdavMessages.en.empty));
  assert.equal(canConfigure(), false);
  assert.ok(x.calls.every((c) => c.path === "webdav/resources"));
});

test("mounted WebDAV reviews a new reader only on the selected stopped resource", async () => {
  const { host, view, calls, respond, resources, recoveries } = await setup();
  const grant = {
    ...init,
    operation: "webdav.grant_reader",
    id: "c".repeat(48),
    digest: "d".repeat(64),
    subjects: [
      ...resource.subjects,
      {
        username: "new-reader",
        subjectID: "davsub-" + "f".repeat(32),
        retired: false,
        readOnlyFor: "alice",
      },
    ],
  };
  const receipt = {
    ...initJob,
    id: "e".repeat(48),
    planId: grant.id,
    digest: grant.digest,
    operation: grant.operation,
  };
  const spec = {
    name: resource.service,
    kind: "webdav",
    webdav: { resourceID: resource.resourceID },
    enabled: true,
  };
  const button = "webdav-grant-reader-" + resource.resourceID;
  try {
    resources([resource]);
    await click(host.id("webdav-refresh"));
    view.props.state = { ...state, services: [spec] };
    await flush();
    assert.ok(!host.nodes().some((n) => n.props.id === button));
    view.props.state = { ...state, services: [{ ...spec, enabled: false }] };
    await flush();
    await click(host.id(button));
    await set(host.id("webdav-reader-grant-writer"), "alice");
    await set(host.id("webdav-reader-grant-user"), "new-reader");
    let busy = true;
    let granted = false;
    respond(async (path) => {
      if (path === "webdav/reader/preview") {
        if (busy) throw new APIError("webdav_busy");
        return grant;
      }
      if (path === "webdav/reader/execute") {
        granted = true;
        return receipt;
      }
      if (path === "webdav/initialize/receipt") return receipt;
      if (path === "webdav/resources")
        return granted
          ? [{ ...resource, subjects: grant.subjects }]
          : [resource];
      throw Error(path);
    });
    await submit(host, "webdav-reader-grant-user");
    assert.match(label(host.id("webdav-error")), /capacity is unavailable/);
    assert.ok(!host.nodes().some((n) => n.props.id === "webdav-review"));
    assert.equal(calls.filter((c) => c.path.endsWith("/execute")).length, 0);
    busy = false;
    await submit(host, "webdav-reader-grant-user");
    assert.match(label(host.id("webdav-review")), /The service stays stopped/);
    assert.deepEqual(
      calls.filter((c) => c.path === "webdav/reader/preview").at(-1)?.body,
      {
        version: 0,
        service: resource.service,
        resourceId: resource.resourceID,
        reader: { username: "new-reader", owner: "alice" },
      },
    );
    await click(confirmation(host));
    assert.deepEqual(
      calls.find((c) => c.path === "webdav/reader/execute")?.body,
      {
        planId: grant.id,
        digest: grant.digest,
        key: "k-0123456789ab4cde8fab0123456789ab",
        confirm: true,
      },
    );
    assert.ok(calls.some((c) => c.path === "webdav/initialize/receipt"));
    assert.deepEqual(recoveries.at(-1), []);
    assert.ok(
      !calls.some(
        (c) => c.path === "execute" || c.path.includes("/auth/stage"),
      ),
    );
  } finally {
    view.app.unmount();
  }
});
