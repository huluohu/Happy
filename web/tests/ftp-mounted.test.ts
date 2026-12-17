/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled Vue host and synthetic owned management transport. */
import test from "node:test";
import { reactive } from "vue";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import {
  ftpForm,
  ftpPayload,
  ftpReceipt,
  decodeFTPStatus,
} from "../src/ftp-model.ts";
import { messages } from "../src/locales.ts";
import { APIError } from "../src/api.ts";
import { ftpMessages } from "../src/ftp-locales.ts";
import { locales, themes } from "../src/preferences.ts";
function setup(options: any = {}) {
  const state: any = {
    version: 7,
    identityVersion: 3,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: true,
    writeBlocked: false,
    services: [
      {
        name: "fixture-cert",
        kind: "certificate",
        enabled: true,
        certificateSHA256: "3".repeat(64),
      },
    ],
    jobs: [],
  };
  const context: any = reactive({
    session: state.sessionStamp,
    owner: state.ownerStamp,
    identity: 3,
    version: 7,
    active: true,
    current: true,
    allowed: true,
    blocked: false,
  });
  let module: any = {
    version: 0,
    services: [],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  };
  let review: any;
  const calls: any[] = [],
    events: any[] = [];
  const request = async (path: string, body?: any) => {
    calls.push({
      path,
      body: body === undefined ? undefined : JSON.parse(JSON.stringify(body)),
    });
    if (options.request) {
      const custom = await options.request(path, body);
      if (custom !== undefined) return custom;
    }
    if (path === "ftp/status") return structuredClone(module);
    if (path === "ftp/stage-credentials")
      return {
        id: "c".repeat(48),
        expires: new Date(Date.now() + 60000).toISOString(),
      };
    if (path === "ftp/stage-tls")
      return {
        id: "d".repeat(48),
        expires: new Date(Date.now() + 60000).toISOString(),
        fingerprint: "4".repeat(64),
        spki: "5".repeat(64),
      };
    if (path === "ftp/preview") {
      review = {
        id: "6".repeat(48),
        name: body.name,
        operation: "ftp.start",
        version: module.version,
        configVersion: 7,
        identityVersion: 3,
        digest: "7".repeat(64),
        expires: new Date(Date.now() + 60000).toISOString(),
        record: {
          name: body.name,
          revision: 0,
          enabled: false,
          phase: "initializing",
          ownerId: "e".repeat(64),
          identityEpoch: "f".repeat(64),
          resourceId: "ftp-" + "1".repeat(32),
          subjects: [
            { username: "alice", subjectId: "ftpsub-" + "2".repeat(32) },
          ],
          limits: {
            MaxFileBytes: 67108864,
            MaxTotalBytes: 268435456,
            MaxEntries: 1024,
          },
          config: { ...body.config, ServiceID: "ftp-" + "1".repeat(32) },
          certificate: body.certificate,
          certificateSHA256: "3".repeat(64),
          materialId: body.materialId,
          materialRevision: 8,
          leafSHA256: "4".repeat(64),
          digest: "5".repeat(64),
        },
      };
      const existing = module.services.find((s: any) => s.name === body.name);
      if (existing)
        for (const field of [
          "revision",
          "enabled",
          "phase",
          "ownerId",
          "identityEpoch",
          "resourceId",
          "subjects",
        ])
          review.record[field] = structuredClone(existing[field]);
      if (options.reviewTransform)
        return options.reviewTransform(structuredClone(review));
      return structuredClone(review);
    }
    if (path === "ftp/stop-preview") {
      const original = { ...module.services[0] };
      delete original.runtime;
      delete original.address;
      delete original.occupancy;
      review = {
        ...review,
        id: "9".repeat(48),
        operation: "ftp.stop",
        version: module.version,
        digest: "a".repeat(64),
        record: original,
      };
      return structuredClone(review);
    }
    if (path === "ftp/execute") {
      if (options.lost) throw Error("connection_unknown");
      module = {
        ...module,
        version: module.version + 1,
        services: [
          {
            ...review.record,
            revision: module.version + 1,
            phase: "ready",
            enabled: review.operation === "ftp.start",
            runtime: review.operation === "ftp.start" ? "listening" : "stopped",
            ...(review.operation === "ftp.start"
              ? { address: review.record.config.ControlListen }
              : {}),
          },
        ],
      };
      return job();
    }
    if (path === "ftp/receipt") return options.receipt?.(body) ?? job();
    if (path === "ftp/cancel" && options.loseCancel)
      throw Error("lost cleanup acknowledgement");
    if (path === "ftp/cancel") return { cancelled: true };
    throw Error(path);
  };
  function job() {
    return {
      operation: review.operation,
      service: review.name,
      planId: review.id,
      id: "8".repeat(48),
      actor: review.record.ownerId,
      digest: review.digest,
      status: "succeeded",
      version: 7,
      at: "2026-11-17T12:00:00Z",
    };
  }
  const host = harness(
    async () => {
      throw Error("direct api forbidden");
    },
    options.transaction,
    {
      components: ["./ApprovalReview.vue"],
      api: { APIError },
      globals: options.timers,
    },
  );
  const view = host.mount("FTPManagement.vue", {
    state,
    locale: "en",
    active: true,
    blocked: false,
    enrolled: true,
    readStatus: "current",
    recovery: options.recovery ?? null,
    request,
    currentContext: () => {
      options.contextTick?.();
      return context;
    },
    onRecovery: (r: any) => events.push({ recovery: r }),
    onDirty: (dirty: any) => events.push({ dirty }),
    onUnauthorized: () => events.push({ unauthorized: true }),
    onSettled: (key: any, j: any) => events.push({ settled: key, job: j }),
  });
  return {
    host,
    view,
    calls,
    events,
    context,
    state,
    setModule: (s: any) => (module = s),
    review: () => review,
    job,
  };
}
async function stageFixtureKey(x: ReturnType<typeof setup>) {
  const input = x.host.id("ftp-key");
  await input.props.onChange({
    target: {
      files: [
        {
          size: new TextEncoder().encode("synthetic fixture private key bytes")
            .length,
          arrayBuffer: async () =>
            new TextEncoder().encode("synthetic fixture private key bytes")
              .buffer,
        },
      ],
      value: "fixture.pem",
    },
  });
  await flush();
  await click(x.host.id("ftp-tls-stage"));
}
async function fill(x: ReturnType<typeof setup>, preview = true) {
  await flush();
  await set(x.host.id("ftp-name"), "owned-ftps");
  await set(x.host.id("ftp-certificate"), "fixture-cert");
  await set(x.host.id("ftp-user-0"), "alice");
  await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
  assert.equal(
    x.host.id("ftp-password-0").value,
    "synthetic-only FTPS password 93!",
  );
  assert.equal(x.host.id("ftp-user-0").value, "alice");
  assert.equal(
    x.host.nodes().filter((n) => n.type === "fieldset")[1].props.disabled,
    false,
  );
  await click(x.host.id("ftp-credentials"));
  assert.ok(
    x.calls.some((c) => c.path === "ftp/stage-credentials"),
    JSON.stringify(
      x.host
        .nodes()
        .map((n) => ({ t: n.text, p: n.props }))
        .filter((n) => n.p["aria-invalid"] || n.p.role === "alert"),
    ),
  );
  await stageFixtureKey(x);
  if (!preview) return;
  await x.host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
}
test("FTP actual component stages separate business identity and TLS, reviews once, then stops exact share", async () => {
  const x = setup();
  try {
    await fill(x);
    assert.equal(
      x.calls.filter((c) => c.path === "ftp/preview").length,
      1,
      "expected real preview dispatch",
    );
    assert.equal(x.host.id("ftp-password-0").value, "");
    assert.ok(x.host.id("ftp-review"));
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      )!;
    await click(apply);
    await flush();
    assert.equal(
      x.calls.find((c) => c.path === "ftp/execute").body.confirm,
      true,
    );
    assert.equal(x.events.filter((e) => e.settled).length, 1);
    assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 1);
    await click(x.host.id("ftp-stop-owned-ftps"));
    await flush();
    await click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 2);
    assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 2);
  } finally {
    x.view.app.unmount();
  }
});
test("FTP lost execute retains detached evidence without passwords/key/stages/plan and never replays", async () => {
  const x = setup({ lost: true });
  try {
    await fill(x);
    await click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    const r = x.events
      .filter((e) => e.recovery?.receipts.length)
      .at(-1).recovery;
    const raw = JSON.stringify(r);
    for (const forbidden of [
      "synthetic-only",
      "keyPEM",
      "authStageId",
      "materialId",
      '"key"',
      '"record"',
      '"review"',
    ])
      assert.equal(raw.includes(forbidden), false, forbidden);
    assert.equal(r.receipts.length, 1);
    assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "ftp-review"),
      false,
    );
    await click(x.host.id("ftp-check-" + r.receipts[0].planId));
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 1);
    assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("FTP queued execute cancellation before dispatch creates no unknown", async () => {
  let release: () => void = () => {};
  let queued = false;
  const wait = new Promise<void>((r) => (release = r));
  let hold = false;
  const x = setup({
    transaction: async (action: any, current: any) => {
      if (hold) {
        queued = true;
        await wait;
      }
      if (current && !current()) throw Error("auth_context_changed");
      return action();
    },
  });
  try {
    await fill(x);
    hold = true;
    const apply = x.host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
      )!;
    const pending = click(apply);
    await flush();
    assert.ok(queued);
    x.context.active = false;
    x.view.props.active = false;
    release();
    await pending;
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 0);
    assert.equal(
      x.events.some((e) => e.recovery?.receipts.length),
      false,
    );
  } finally {
    release();
    x.view.app.unmount();
  }
});
test("FTP restored full arrays only query original receipts, isolate actors and clear exactly one", async () => {
  const f = ftpForm();
  f.name = "owned-ftps";
  f.certificate = "fixture-cert";
  const q = ftpPayload(f, 0, "c".repeat(48), "d".repeat(48));
  const x0 = setup();
  await fill(x0);
  const first = ftpReceipt(x0.review(), x0.context);
  x0.view.app.unmount();
  const second = {
    ...first,
    planId: "9".repeat(48),
    digest: "a".repeat(64),
    state: "unknown" as const,
  };
  let foreign = true;
  const x = setup({
    recovery: { receipts: [first, second] },
    receipt: (body: any) => ({
      ...x0.job(),
      planId: body.planId,
      digest: body.digest,
      actor: foreign ? "f".repeat(64) : first.actor,
    }),
  });
  try {
    await flush();
    await click(x.host.id("ftp-check-" + first.planId));
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 0);
    foreign = false;
    await click(x.host.id("ftp-check-" + first.planId));
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 1);
    assert.deepEqual(
      x.events
        .filter((e) => e.recovery)
        .at(-1)
        .recovery.receipts.map((r: any) => r.planId),
      [second.planId],
    );
    assert.equal(
      x.calls.some((c) => ["ftp/execute", "ftp/preview"].includes(c.path)),
      false,
    );
    assert.equal(q.name, first.name);
  } finally {
    x.view.app.unmount();
  }
});

test("FTP invalid native policy focuses first field and does not dispatch stages or approval", async () => {
  const x = setup();
  try {
    await flush();
    await set(x.host.id("ftp-name"), "owned-ftps");
    await set(x.host.id("ftp-listen"), "0.0.0.0:23230");
    await x.host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.host.focused, "ftp-listen");
    assert.equal(x.host.id("ftp-listen").props["aria-invalid"], true);
    assert.deepEqual(
      x.calls.map((c) => c.path),
      ["ftp/status"],
    );
  } finally {
    x.view.app.unmount();
  }
});
test("FTP cancelling queued credential staging drops secret ingress and cannot dispatch later", async () => {
  let release: () => void = () => {};
  const wait = new Promise<void>((r) => (release = r));
  let hold = false;
  const x = setup({
    transaction: async (action: any, current: any) => {
      if (hold) await wait;
      if (current && !current()) throw Error("auth_context_changed");
      return action();
    },
  });
  try {
    await flush();
    await set(x.host.id("ftp-name"), "owned-ftps");
    await set(x.host.id("ftp-user-0"), "alice");
    await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
    hold = true;
    const p = click(x.host.id("ftp-credentials"));
    await flush();
    await click(x.host.id("ftp-stage-cancel"));
    assert.equal(x.host.id("ftp-password-0").value, "");
    release();
    await p;
    await flush();
    assert.equal(
      x.calls.some((c) => c.path === "ftp/stage-credentials"),
      false,
    );
    assert.equal(
      x.events.some((e) => e.recovery?.receipts.length),
      false,
    );
  } finally {
    release();
    x.view.app.unmount();
  }
});
test("FTP strict running response stays pending and receipt reads never execute again", async () => {
  let terminal = false;
  const x = setup({
    receipt: () => ({ ...x.job(), status: terminal ? "succeeded" : "running" }),
    request: async (path: string) =>
      path === "ftp/execute" ? { ...x.job(), status: "running" } : undefined,
  });
  try {
    await fill(x);
    await click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    const r = x.events.filter((e) => e.recovery?.receipts.length).at(-1)
      .recovery.receipts[0];
    assert.equal(r.state, "pending");
    assert.equal(r.jobId, "8".repeat(48));
    terminal = true;
    await click(x.host.id("ftp-check-" + r.planId));
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 1);
    assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("FTP invalid recovery cannot erase owner evidence or expose execute", async () => {
  const x = setup({
    recovery: { receipts: [{ module: "ftp", key: "forbidden" }] },
  });
  try {
    await flush();
    assert.equal(
      x.events.some((e) => e.recovery),
      false,
    );
    assert.equal(x.host.id("ftp-prepare").props.disabled, true);
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "ftp-review"),
      false,
    );
    assert.equal(
      x.calls.some((c) => c.path === "ftp/receipt" || c.path === "ftp/execute"),
      false,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("FTP refresh failure retains historical runtime but disables new writes", async () => {
  let fail = false;
  const x = setup({
    request: async (path: string) => {
      if (path === "ftp/status" && fail) throw Error("connection_unknown");
    },
  });
  try {
    await fill(x);
    await click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    fail = true;
    await click(x.host.id("ftp-refresh"));
    assert.ok(x.host.nodes().some((n) => n.text?.trim() === "listening"));
    assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, true);
    assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  } finally {
    x.view.app.unmount();
  }
});

test("FTP restart_locked keeps saved policy and subject identity immutable, then requires fresh exact approval", async () => {
  const original = setup();
  await fill(original);
  const record = structuredClone(original.review().record);
  original.view.app.unmount();
  const x = setup();
  try {
    await flush();
    x.setModule({
      version: 1,
      services: [
        {
          ...record,
          revision: 1,
          phase: "ready",
          enabled: true,
          runtime: "restart_locked",
        },
      ],
      credentialMode: "transient-business-verifiers",
      tlsMode: "short-term-sealed-memory",
    });
    await click(x.host.id("ftp-refresh"));
    await click(x.host.id("ftp-load-owned-ftps"));
    assert.equal(x.host.id("ftp-user-0").props.readonly, true);
    assert.equal(
      x.host.nodes().filter((n) => n.type === "fieldset")[0].props.disabled,
      true,
    );
    assert.equal(x.host.id("ftp-prepare").props.disabled, true);
    assert.equal(
      x.calls.some((c) => c.path === "ftp/execute" || c.path === "ftp/preview"),
      false,
    );
    await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
    await click(x.host.id("ftp-credentials"));
    const bytes = new TextEncoder().encode(
      "synthetic fixture private key bytes",
    );
    await x.host.id("ftp-key").props.onChange({
      target: {
        files: [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }],
        value: "fixture.pem",
      },
    });
    await flush();
    await click(x.host.id("ftp-tls-stage"));
    await x.host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(x.host.id("ftp-review"));
    assert.equal(x.review().record.resourceId, record.resourceId);
    assert.deepEqual(x.review().record.subjects, record.subjects);
    assert.equal(x.review().record.phase, "ready");
    assert.equal(
      x.calls.some((c) => c.path === "ftp/execute"),
      false,
    );
    await click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 1);
    assert.equal(x.events.filter((e) => e.settled).length, 1);
  } finally {
    x.view.app.unmount();
  }
});
test("FTP six locales and four existing themes preserve draft without issuing writes", async () => {
  for (const locale of locales) {
    const x = setup();
    try {
      await flush();
      await set(x.host.id("ftp-name"), "kept-draft");
      const count = x.calls.length;
      for (const theme of themes) {
        x.view.props.locale = locale;
        x.view.props.theme = theme;
        await flush();
        assert.equal(x.host.id("ftp-title").text, ftpMessages[locale].title);
        assert.equal(x.host.id("ftp-name").value, "kept-draft");
        assert.equal(x.calls.length, count);
      }
      assert.equal(x.host.storage.length, 0);
    } finally {
      x.view.app.unmount();
    }
  }
});

test("FTP dispatched credential object stays cleanable on local cancellation and final settlement", async () => {
  let submitted: any;
  let release: () => void = () => {};
  const wait = new Promise<void>((r) => (release = r));
  const x = setup({
    request: async (path: string, body: any) => {
      if (path === "ftp/stage-credentials") {
        submitted = body;
        await wait;
        return {
          id: "c".repeat(48),
          expires: new Date(Date.now() + 60000).toISOString(),
        };
      }
    },
  });
  try {
    await flush();
    await set(x.host.id("ftp-name"), "owned-ftps");
    await set(x.host.id("ftp-user-0"), "alice");
    await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
    const pending = click(x.host.id("ftp-credentials"));
    await flush();
    assert.equal(
      submitted.users[0].password,
      "synthetic-only FTPS password 93!",
    );
    await click(x.host.id("ftp-stage-cancel"));
    assert.equal(submitted.users[0].password, "");
    release();
    await pending;
    await flush();
    assert.equal(submitted.users[0].password, "");
    assert.equal(x.host.id("ftp-password-0").value, "");
    assert.equal(
      x.events.some((e) => e.recovery?.receipts.length),
      false,
    );
  } finally {
    release();
    x.view.app.unmount();
  }
});

test("FTP existing-resource start rejects a substituted exact-stop review without execute controls", async () => {
  const original = setup();
  await fill(original);
  const record = structuredClone(original.review().record);
  original.view.app.unmount();
  const x = setup({
    reviewTransform: (v: any) => ({ ...v, operation: "ftp.stop" }),
  });
  try {
    await flush();
    x.setModule({
      version: 1,
      services: [
        {
          ...record,
          revision: 1,
          phase: "ready",
          enabled: true,
          runtime: "restart_locked",
        },
      ],
      credentialMode: "transient-business-verifiers",
      tlsMode: "short-term-sealed-memory",
    });
    await click(x.host.id("ftp-refresh"));
    await click(x.host.id("ftp-load-owned-ftps"));
    await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
    await click(x.host.id("ftp-credentials"));
    const bytes = new TextEncoder().encode(
      "synthetic fixture private key bytes",
    );
    await x.host.id("ftp-key").props.onChange({
      target: {
        files: [{ size: bytes.length, arrayBuffer: async () => bytes.buffer }],
        value: "fixture.pem",
      },
    });
    await flush();
    await click(x.host.id("ftp-tls-stage"));
    await x.host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(
      x.host.nodes().some((n) => n.props.id === "ftp-review"),
      false,
    );
    assert.equal(
      x.calls.some((c) => c.path === "ftp/execute"),
      false,
    );
    assert.ok(x.host.id("ftp-error"));
  } finally {
    x.view.app.unmount();
  }
});

test("FTP unrelated reactive root registry revision with identical context scalars preserves exact review", async () => {
  const registry = reactive({ revision: 0 });
  const x = setup({ contextTick: () => registry.revision });
  try {
    await fill(x);
    assert.ok(x.host.id("ftp-review"));
    const calls = x.calls.length;
    registry.revision++;
    await flush();
    assert.ok(x.host.id("ftp-review"));
    assert.equal(x.calls.length, calls);
    assert.equal(
      x.calls.some((c) => c.path === "ftp/execute"),
      false,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("FTP terminal Execute response only pins metadata; fresh owner receipt alone can settle", async () => {
  let release: () => void = () => {};
  const wait = new Promise<void>((r) => (release = r));
  const x = setup({
    request: async (path: string) => {
      if (path === "ftp/receipt") {
        await wait;
        return x.job();
      }
    },
  });
  try {
    await fill(x);
    const execution = click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 1);
    assert.equal(x.events.filter((e) => e.settled).length, 0);
    const capsule = x.events.filter((e) => e.recovery?.receipts.length).at(-1)
      .recovery.receipts[0];
    assert.equal(capsule.jobId, "8".repeat(48));
    assert.equal(capsule.jobAt, "2026-11-17T12:00:00Z");
    release();
    await execution;
    await flush();
    assert.equal(x.events.filter((e) => e.settled).length, 1);
  } finally {
    release();
    x.view.app.unmount();
  }
});
test("FTP fresh original receipt 401, malformed and unknown retain original pinned capsule without replay", async () => {
  for (const mode of ["401", "malformed", "unknown"]) {
    const x = setup({
      request: async (path: string) => {
        if (path === "ftp/receipt") {
          if (mode === "401") throw new APIError("unauthorized");
          if (mode === "malformed") return { ...x.job(), extra: true };
          return { ...x.job(), status: "unknown", code: "interrupted" };
        }
      },
    });
    try {
      await fill(x);
      await click(
        x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          )!,
      );
      await flush();
      assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 1);
      assert.equal(x.events.filter((e) => e.settled).length, 0);
      const capsule = x.events.filter((e) => e.recovery?.receipts.length).at(-1)
        .recovery.receipts[0];
      assert.equal(capsule.jobId, "8".repeat(48));
      assert.equal(capsule.state, "unknown");
      assert.equal(capsule.identityVersion, 3);
      assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
      if (mode === "401")
        assert.equal(x.events.filter((e) => e.unauthorized).length, 1);
    } finally {
      x.view.app.unmount();
    }
  }
});

test("FTPS displays only bounded fresh occupancy and leaves old or stopped snapshots unreported", async () => {
  const initialized = setup();
  await fill(initialized);
  const record = structuredClone(initialized.review().record);
  initialized.view.app.unmount();
  let fail = false;
  const x = setup({
    request: async (path: string) => {
      if (path === "ftp/status" && fail) throw Error("connection_unknown");
    },
  });
  const row = {
    ...record,
    revision: 1,
    phase: "ready",
    enabled: true,
    runtime: "listening",
    address: record.config.ControlListen,
  };
  const status = (s: any) => ({
    version: 1,
    services: [s],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  });
  const numbers = () =>
    x.host
      .nodes()
      .filter((n) => n.type === "dd")
      .map((n) => n.text);
  try {
    await flush();
    assert.ok(decodeFTPStatus(status(row)), "old status stays decodable");
    x.setModule(
      status({
        ...row,
        occupancy: { controlConnections: 2, passivePortsReserved: 1 },
      }),
    );
    await click(x.host.id("ftp-refresh"));
    assert.ok(numbers().includes("2 / " + row.config.MaxSessions));
    assert.ok(
      numbers().includes(
        "1 / " + (row.config.PassiveLast - row.config.PassiveFirst + 1),
      ),
    );
    assert.ok(
      x.host
        .nodes()
        .some((n) => n.text?.trim() === ftpMessages.en.occupancyScope),
    );
    assert.ok(
      !x.host
        .nodes()
        .some(
          (n) => n.type === "pre" && n.text?.includes("passivePortsReserved"),
        ),
    );
    assert.equal(
      decodeFTPStatus(
        status({
          ...row,
          occupancy: {
            controlConnections: row.config.MaxSessions + 1,
            passivePortsReserved: 0,
          },
        }),
      ),
      null,
    );
    const stopped = { ...row, runtime: "stopped", enabled: false };
    delete stopped.address;
    assert.equal(
      decodeFTPStatus(
        status({
          ...stopped,
          occupancy: { controlConnections: 0, passivePortsReserved: 0 },
        }),
      ),
      null,
    );
    fail = true;
    await click(x.host.id("ftp-refresh"));
    assert.ok(x.host.nodes().some((n) => n.text?.trim() === "listening"));
    assert.deepEqual(numbers(), []);
    fail = false;
    x.setModule(status(stopped));
    await click(x.host.id("ftp-refresh"));
    assert.deepEqual(numbers(), []);
  } finally {
    x.view.app.unmount();
  }
});

test("selecting a replacement FTPS key never reports it as staged before explicit staging", async () => {
  const x = setup();
  const bytes = new TextEncoder().encode("synthetic fixture private key bytes");
  const selectKey = async () => {
    const input = x.host.id("ftp-key");
    await input.props.onChange({
      target: {
        files: [
          { size: bytes.length, arrayBuffer: async () => bytes.slice().buffer },
        ],
        value: "fixture.pem",
      },
    });
    await flush();
  };
  const has = (value: string) =>
    x.host.nodes().some((n) => n.text?.trim() === value);
  const calls = () => x.calls.filter((c) => c.path === "ftp/stage-tls").length;
  try {
    await flush();
    await set(x.host.id("ftp-name"), "owned-ftps");
    await set(x.host.id("ftp-certificate"), "fixture-cert");
    await selectKey();
    assert.ok(has(ftpMessages.en.keySelected));
    assert.equal(calls(), 0);
    await click(x.host.id("ftp-tls-stage"));
    assert.ok(has(ftpMessages.en.staged));
    assert.equal(calls(), 1);
    await selectKey();
    assert.ok(has(ftpMessages.en.keySelected));
    assert.ok(
      !has(ftpMessages.en.staged),
      "superseded TLS staging must not describe a newly picked file",
    );
    assert.equal(calls(), 1, "selecting a local file is not transmission");
    assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  } finally {
    x.view.app.unmount();
  }
});

test("FTPS read-only refresh keeps unsent password input only for the unchanged saved service", async () => {
  const initialized = setup();
  let record: any;
  try {
    await fill(initialized);
    record = structuredClone(initialized.review().record);
  } finally {
    initialized.view.app.unmount();
  }
  const x = setup();
  const status = (runtime: string) => ({
    version: 1,
    services: [
      { ...record, revision: 1, phase: "ready", enabled: true, runtime },
    ],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  });
  try {
    await flush();
    x.setModule(status("restart_locked"));
    await click(x.host.id("ftp-refresh"));
    await click(x.host.id("ftp-load-owned-ftps"));
    const field = () => x.host.id("ftp-password-0");
    const input = "synthetic unsent FTPS fixture password 27!";
    await set(field(), input);
    const before = x.calls.length;
    await click(x.host.id("ftp-refresh"));
    assert.equal(
      field().value,
      input,
      "refresh of the same record must not erase a local draft",
    );
    assert.equal(x.host.id("ftp-user-0").props.readonly, true);
    x.setModule(status("failed"));
    await click(x.host.id("ftp-refresh"));
    assert.equal(
      field().value,
      "",
      "different runtime must not inherit old unsent credentials",
    );
    assert.deepEqual(
      x.calls.slice(before).map((call) => call.path),
      ["ftp/status", "ftp/status"],
    );
  } finally {
    x.view.app.unmount();
  }
});

test("FTPS Refresh updates an untouched loaded policy without replacing local edits", async (t) => {
  const initial = setup();
  const record = await (async () => {
    try {
      await fill(initial);
      return structuredClone(initial.review().record);
    } finally {
      initial.view.app.unmount();
    }
  })();
  const x = setup();
  t.after(() => x.view.app.unmount());
  const status = (revision: number, max: number) => ({
    version: revision,
    services: [
      {
        ...record,
        revision,
        enabled: false,
        phase: "ready",
        runtime: "stopped",
        config: { ...record.config, MaxSessions: max },
      },
    ],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  });
  x.setModule(status(1, 8));
  await flush();
  await click(x.host.id("ftp-refresh"));
  await click(x.host.id("ftp-load-owned-ftps"));
  const max = () => x.host.id("ftp-maxSessions");
  assert.equal(max().value, "8");
  const start = x.calls.length;

  x.setModule(status(2, 12));
  await click(x.host.id("ftp-refresh"));
  assert.equal(max().value, "12");
  assert.equal(x.events.filter((e) => "dirty" in e).at(-1)?.dirty, false);
  await set(max(), "14");

  x.setModule(status(3, 16));
  await click(x.host.id("ftp-refresh"));
  assert.equal(max().value, "14");
  assert.equal(x.events.filter((e) => "dirty" in e).at(-1)?.dirty, true);
  assert.deepEqual(
    x.calls.slice(start).map((call) => call.path),
    ["ftp/status", "ftp/status"],
  );
});

async function savedFixture() {
  const initial = setup();
  try {
    await fill(initial);
    const record = structuredClone(initial.review().record);
    return {
      ...record,
      revision: 1,
      enabled: false,
      phase: "ready",
      runtime: "stopped",
    };
  } finally {
    initial.view.app.unmount();
  }
}

const savedStatus = (record: any) => ({
  version: record.revision,
  services: [record],
  credentialMode: "transient-business-verifiers",
  tlsMode: "short-term-sealed-memory",
});

for (const replaced of [false, true]) {
  test(
    "FTPS restart uses the exact retained nanoseconds, replaced=" + replaced,
    async (t) => {
      const saved = await savedFixture();
      const row = {
        ...saved,
        enabled: true,
        runtime: "restart_locked",
        config: {
          ...saved.config,
          IdleTimeout: 1_000_000_001,
          TransferTimeout: 2_000_000_003,
          SessionTimeout: 2_000_000_004,
        },
      };
      const x = setup();
      t.after(() => x.view.app.unmount());
      await flush();
      x.setModule(savedStatus(row));
      await click(x.host.id("ftp-refresh"));
      await click(x.host.id("ftp-load-owned-ftps"));
      assert.equal(x.host.id("ftp-idleSeconds").value, "1.000000001");
      assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      assert.equal(
        x.host.nodes().filter((n) => n.type === "fieldset")[0].props.disabled,
        true,
      );
      await set(
        x.host.id("ftp-password-0"),
        "synthetic-only FTPS password 93!",
      );
      await click(x.host.id("ftp-credentials"));
      await stageFixtureKey(x);
      assert.equal(x.host.id("ftp-prepare").props.disabled, false);
      if (replaced) {
        const resourceId = "ftp-" + "7".repeat(32);
        x.setModule(
          savedStatus({
            ...row,
            resourceId,
            revision: 2,
            digest: "8".repeat(64),
            config: { ...row.config, ServiceID: resourceId },
          }),
        );
        await click(x.host.id("ftp-refresh"));
        assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      }
      await x.host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      const previews = x.calls.filter((c) => c.path === "ftp/preview");
      assert.equal(previews.length, replaced ? 0 : 1);
      assert.ok(!x.calls.some((c) => c.path === "ftp/execute"));
      if (replaced) return;
      assert.deepEqual(previews[0].body.config, {
        ...row.config,
        ServiceID: "",
      });
      assert.deepEqual(x.review().record.config, row.config);
      assert.deepEqual(x.review().record.subjects, row.subjects);
      assert.ok(x.host.id("ftp-review"));
      const confirm = x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        );
      assert.ok(confirm);
      await click(confirm);
      await flush();
      assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
    },
  );
}

test("two reads of a same-name FTPS replacement do not rebind the previous selection or its credentials", async (t) => {
  const r1 = await savedFixture();
  const resourceId = "ftp-" + "8".repeat(32);
  const r2 = {
    ...r1,
    revision: 2,
    resourceId,
    config: { ...r1.config, ServiceID: resourceId, MaxSessions: 16 },
    subjects: [{ username: "bob", subjectId: "ftpsub-" + "9".repeat(32) }],
  };
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule(savedStatus(r1));
  const refresh = () => click(x.host.id("ftp-refresh"));
  const load = () => click(x.host.id("ftp-load-owned-ftps"));
  const reg = () => x.host.id("ftp-maxSessions").value;
  await refresh();
  await load();
  await set(x.host.id("ftp-password-0"), "synthetic retired FTPS input");
  const begin = x.calls.length;

  x.setModule(savedStatus(r2));
  await refresh();
  await refresh();
  assert.equal(
    reg(),
    "8",
    "the old form cannot become the new resource on a second read",
  );
  assert.equal(x.host.id("ftp-user-0").value, "alice");
  assert.equal(x.host.id("ftp-password-0").value, "");
  assert.equal(
    x.host.id("ftp-reselect-saved").text,
    ftpMessages.en.reselectSaved,
  );
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  await click(x.host.id("ftp-credentials"));
  assert.deepEqual(
    x.calls.slice(begin).map((call) => call.path),
    ["ftp/status", "ftp/status"],
  );

  await load();
  assert.equal(reg(), "16");
  assert.equal(x.host.id("ftp-user-0").value, "bob");
  assert.equal(x.host.id("ftp-password-0").value, "");
  assert.ok(
    !x.host.nodes().some((node) => node.props.id === "ftp-reselect-saved"),
  );
});

test("same FTPS resource refresh preserves typed and staged credentials and an exact current review", async (t) => {
  const r1 = await savedFixture();
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  const refresh = () => click(x.host.id("ftp-refresh"));
  x.setModule(savedStatus(r1));
  await refresh();
  await click(x.host.id("ftp-load-owned-ftps"));
  const text = "synthetic unsent FTPS input only";
  await set(x.host.id("ftp-password-0"), text);
  const start = x.calls.length;
  const r2 = { ...r1, revision: 2, config: { ...r1.config, MaxSessions: 12 } };
  x.setModule(savedStatus(r2));
  await refresh();
  assert.equal(x.host.id("ftp-password-0").value, text);
  assert.deepEqual(
    x.calls.slice(start).map((call) => call.path),
    ["ftp/status"],
  );

  await fill(x); // synthetic local credential/key stage and an explicit review; no execution
  const review = x.review();
  assert.ok(x.host.id("ftp-review"));
  const before = x.calls.length;
  await refresh();
  assert.ok(
    x.host.id("ftp-review"),
    "same resource, subjects and revision keep exact current review",
  );
  assert.equal(x.review().id, review.id);
  assert.deepEqual(
    x.calls.slice(before).map((call) => call.path),
    ["ftp/status"],
  );
  const reviewed = x.calls.find((call) => call.path === "ftp/preview")!.body;
  assert.equal(reviewed.version, 2);
  assert.equal(reviewed.config.MaxSessions, 12);
  const after = x.calls.length;
  x.setModule(savedStatus({ ...r2, revision: 3 }));
  await refresh();
  assert.ok(!x.host.nodes().some((node) => node.props.id === "ftp-review"));
  assert.equal(x.host.id("ftp-prepare").props.disabled, false);
  await x.host
    .nodes()
    .find((node) => node.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(x.host.id("ftp-review"));
  const next = x.calls.at(-1)?.body;
  assert.equal(next.version, 3);
  assert.equal(next.authStageId, reviewed.authStageId);
  assert.equal(next.materialId, reviewed.materialId);
  assert.deepEqual(
    x.calls.slice(after).map((call) => call.path),
    ["ftp/status", "ftp/preview"],
  );
  assert.ok(!x.calls.some((call) => call.path === "ftp/execute"));
});

test("an old FTPS Stop action cannot preview a replacement or already stopped share", async (t) => {
  for (const change of ["replaced", "stopped"] as const) {
    await t.test(change, async (t) => {
      const original = {
        ...(await savedFixture()),
        enabled: true,
        runtime: "restart_locked",
      };
      const x = setup();
      t.after(() => x.view.app.unmount());
      await flush();
      x.setModule(savedStatus(original));
      await click(x.host.id("ftp-refresh"));
      const oldStop = x.host.id("ftp-stop-owned-ftps").props.onClick;
      assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, false);

      const resourceId = "ftp-" + "8".repeat(32);
      x.setModule(
        savedStatus(
          change === "stopped"
            ? { ...original, enabled: false, runtime: "stopped" }
            : {
                ...original,
                revision: 2,
                resourceId,
                config: { ...original.config, ServiceID: resourceId },
              },
        ),
      );
      await click(x.host.id("ftp-refresh"));
      const sinceRefresh = x.calls.length;
      await oldStop();
      await flush();
      assert.deepEqual(x.calls.slice(sinceRefresh), []);
      assert.equal(
        x.host.nodes().some((node) => node.props.id === "ftp-review"),
        false,
      );

      if (change === "replaced") {
        await click(x.host.id("ftp-stop-owned-ftps"));
        assert.equal(x.calls.at(-1)?.path, "ftp/stop-preview");
        assert.equal(x.calls.at(-1)?.body.version, 2);
      } else {
        assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, true);
      }
      assert.equal(
        x.calls.some((entry) => entry.path === "ftp/execute"),
        false,
      );
    });
  }
});

test("a lost FTPS cleanup reply cannot leave a saved service review actionable", async (t) => {
  const saved = await savedFixture();
  const x = setup({ loseCancel: true });
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule(savedStatus(saved));
  await click(x.host.id("ftp-refresh"));
  await click(x.host.id("ftp-load-owned-ftps"));
  await fill(x);
  const review = x.host.id("ftp-review");
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        review.contains(n) &&
        n.type === "button" &&
        n.text?.trim() === messages.en.cancel,
    );
  assert.ok(cancel);
  await click(cancel);
  await flush();
  assert.deepEqual(
    x.calls.filter((c) => c.path === "ftp/cancel").map((c) => c.body),
    [{ planId: x.review().id }],
  );
  assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 0);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
  assert.equal(x.host.id("ftp-user-0").value, "alice");
  assert.equal(x.host.id("ftp-password-0").value, "");
});

test("FTPS highlights a passive port conflict before staging and accepts the operator's correction", async () => {
  const x = setup();
  try {
    await flush();
    await set(x.host.id("ftp-name"), "owned-ftps");
    await set(x.host.id("ftp-user-0"), "alice");
    await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
    await set(x.host.id("ftp-listen"), "127.0.0.1:23234");
    assert.equal(x.host.id("ftp-listen").props["aria-invalid"], true);
    assert.equal(
      x.host.id("ftp-policy-help").text,
      ftpMessages.en.portConflict,
    );
    assert.equal(x.host.id("ftp-credentials").props.disabled, true);
    await set(x.host.id("ftp-certificate"), "fixture-cert");
    let reads = 0;
    const file = {
      size: 1,
      arrayBuffer: async () => {
        reads++;
        return new ArrayBuffer(1);
      },
    };
    await x.host.id("ftp-key").props.onChange({ target: { files: [file] } });
    await flush();
    assert.equal(x.host.id("ftp-tls-stage").props.disabled, true);
    await x.host.id("ftp-tls-stage").props.onClick();
    assert.equal(reads, 0);
    await x.host.id("ftp-credentials").props.onClick();
    await x.host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({
        preventDefault() {},
      });
    await flush();
    assert.equal(x.host.id("ftp-listen").value, "127.0.0.1:23234");
    assert.equal(x.host.focused, "ftp-listen");
    assert.ok(x.calls.every((c) => c.path === "ftp/status"));
    await set(x.host.id("ftp-listen"), "127.0.0.1:23230");
    assert.equal(x.host.id("ftp-policy-help").text, ftpMessages.en.budgetHelp);
    await fill(x);
    assert.equal(x.review().record.config.ControlListen, "127.0.0.1:23230");
  } finally {
    x.view.app.unmount();
  }
});

async function guardedStop(t: test.TestContext, options: any = {}) {
  const x = setup(options);
  t.after(() => x.view.app.unmount());
  const apply = () =>
    click(
      x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!,
    );
  await fill(x);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-stop-if-idle"));
  await apply();
  const record = x.review().record;
  const row = {
    ...record,
    revision: 1,
    phase: "ready",
    enabled: true,
    runtime: "listening",
    address: record.config.ControlListen,
    occupancy: { controlConnections: 0, passivePortsReserved: 0 },
  };
  x.setModule(savedStatus(row));
  await click(x.host.id("ftp-refresh"));
  await click(x.host.id("ftp-stop-owned-ftps"));
  assert.ok(x.host.id("ftp-review"));
  await set(x.host.id("ftp-stop-if-idle"), true);
  return { x, apply, row };
}

test("FTPS idle guard samples again for each explicit Apply and never queues a delayed stop", async (t) => {
  const { x, apply, row } = await guardedStop(t);
  const after = x.calls.length;
  for (const occupancy of [
    { controlConnections: 1, passivePortsReserved: 0 },
    { controlConnections: 0, passivePortsReserved: 1 },
    null,
  ]) {
    const snapshot = { ...row, occupancy };
    if (!occupancy) delete snapshot.occupancy;
    x.setModule(savedStatus(snapshot));
    await apply();
    assert.ok(x.host.id("ftp-stop-idle-refused"));
    assert.equal(x.events.filter((e) => e.settled).length, 1);
    assert.ok(x.calls.slice(after).every((c) => c.path === "ftp/status"));
  }
  x.setModule(savedStatus(row));
  await click(x.host.id("ftp-refresh"));
  assert.ok(x.calls.slice(after).every((c) => c.path === "ftp/status"));
  const next = x.calls.length;
  await apply();
  assert.deepEqual(
    x.calls.slice(next, next + 3).map((c) => c.path),
    ["ftp/status", "ftp/execute", "ftp/receipt"],
  );
  assert.equal(x.events.filter((e) => e.settled).length, 2);
});

test("FTPS idle guard refuses a quiet same-name replacement", async (t) => {
  const { x, apply, row } = await guardedStop(t);
  const after = x.calls.length;
  const resourceId = "ftp-" + "8".repeat(32);
  x.setModule(
    savedStatus({
      ...row,
      resourceId,
      config: { ...row.config, ServiceID: resourceId },
    }),
  );
  await apply();
  assert.ok(x.host.id("ftp-reselect-saved"));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
  assert.ok(x.calls.slice(after).every((c) => c.path === "ftp/status"));
});

test("FTPS idle guard refuses late replies after a hold", async (t) => {
  let pause = false;
  let unavailable = false;
  let resolve!: (snapshot: any) => void;
  const { x, apply, row } = await guardedStop(t, {
    request: (path: string) => {
      if (unavailable && path === "ftp/status") {
        unavailable = false;
        throw Error("read_failed");
      }
      if (pause && path === "ftp/status")
        return new Promise((r) => {
          resolve = r;
        });
    },
  });
  unavailable = true;
  await apply();
  assert.ok(x.host.id("ftp-stop-idle-refused"));
  x.setModule(savedStatus(row));
  pause = true;
  const action = apply();
  await flush();
  assert.ok(resolve);
  pause = false;
  x.view.props.blocked = true;
  await flush();
  x.view.props.blocked = false;
  await flush();
  resolve(savedStatus(row));
  await action;
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
  assert.equal(x.events.filter((e) => e.settled).length, 1);
});

test("FTPS exact-name scope includes other inventory pages without merging subjects or changing the draft", async (t) => {
  const record = await savedFixture();
  const services = Array.from({ length: 11 }, (_, i) => {
    const n = i.toString(16).repeat(32);
    const resourceId = "ftp-" + n;
    return {
      ...record,
      name: "owned-" + i,
      resourceId,
      config: { ...record.config, ServiceID: resourceId },
      subjects: [
        {
          username: i === 0 || i === 10 ? "alice" : "Alice",
          subjectId: "ftpsub-" + n,
        },
      ],
      ...(i === 10 ? { enabled: true, runtime: "restart_locked" } : {}),
    };
  });
  services[0].subjects.push({
    username: "other",
    subjectId: "ftpsub-" + "f".repeat(32),
  });
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule({ ...savedStatus(record), services });
  await click(x.host.id("ftp-refresh"));
  await set(x.host.id("ftp-name"), "unsubmitted");
  const calls = x.calls.length;
  const rows = () =>
    x.host
      .nodes()
      .filter((n) => n.props.class === "technical-wrap ftp-scope-row");
  await set(x.host.id("ftp-subject-scope"), "alice");
  assert.equal(rows().length, 2);
  const text = (node: import("./auth-static-harness.ts").N): string =>
    [node.text, ...node.children.map(text)].join(" ");
  assert.match(text(rows()[0]), /owned-0 .*stopped .*ftpsub-0{32} .*other/);
  assert.match(text(rows()[1]), /owned-10 .*restart_locked .*ftpsub-a{32}/);
  assert.equal(x.host.id("ftp-name").value, "unsubmitted");
  await set(x.host.id("ftp-subject-scope"), "Alice");
  assert.equal(rows().length, 9);
  assert.equal(x.calls.length, calls);
  await click(x.host.id("ftp-refresh"));
  assert.equal(rows().length, 0);
  await set(x.host.id("ftp-subject-scope"), "alice");
  x.context.allowed = false;
  await flush();
  assert.equal(rows().length, 0);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-subject-scope"));
});

for (const change of [
  "resource",
  "actor",
  "revision",
  "policy",
  "missing",
  "exact",
] as const) {
  test(
    "FTPS lost Start receipt binds only its saved record: " + change,
    async (t) => {
      const x = setup({ lost: true });
      t.after(() => x.view.app.unmount());
      await fill(x);
      const apply = x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        );
      assert.ok(apply);
      await click(apply);
      const { record, id } = x.review();
      const resourceId =
        change === "resource" ? "ftp-" + "8".repeat(32) : record.resourceId;
      const row = {
        ...record,
        resourceId,
        ownerId: change === "actor" ? "9".repeat(64) : record.ownerId,
        enabled: true,
        phase: "ready",
        runtime: "restart_locked",
        revision: change === "revision" ? 3 : 1,
        digest: change === "policy" ? "8".repeat(64) : record.digest,
        config: {
          ...record.config,
          ServiceID: resourceId,
          MaxSessions: change === "policy" ? 16 : record.config.MaxSessions,
        },
      };
      // Other services can advance the registry independently of this row.
      const status = { ...savedStatus(row), version: 3 };
      x.setModule(change === "missing" ? { ...status, services: [] } : status);
      const start = x.calls.length;
      await click(x.host.id("ftp-check-" + id));
      await flush();
      assert.equal(x.events.filter((e) => e.settled).length, 1);
      assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
      const has = (id: string) => x.host.nodes().some((n) => n.props.id === id);
      const success = () =>
        x.host.nodes().some((n) => n.text === ftpMessages.en.success);
      assert.equal(has("ftp-reselect-saved"), change !== "exact");
      assert.equal(success(), change === "exact");
      assert.ok(!has("ftp-review") && !has("ftp-check-" + id));
      if (change === "exact") {
        assert.equal(x.host.id("ftp-name").props.readonly, true);
        return;
      }
      x.setModule(status);
      await click(x.host.id("ftp-refresh"));
      assert.ok(has("ftp-reselect-saved"));
      assert.equal(x.host.id("ftp-maxSessions").value, "8");
      assert.equal(x.host.id("ftp-password-0").value, "");
      assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      await click(x.host.id("ftp-load-owned-ftps"));
      const replace = x.host
        .nodes()
        .find(
          (n) =>
            n.type === "button" && n.text?.trim() === ftpMessages.en.replace,
        );
      assert.ok(replace);
      await click(replace);
      assert.ok(!has("ftp-reselect-saved"));
      assert.equal(
        x.host.id("ftp-maxSessions").value,
        String(row.config.MaxSessions),
      );
      assert.deepEqual(
        x.calls.slice(start).map((c) => c.path),
        ["ftp/receipt", "ftp/status", "ftp/status"],
      );
    },
  );
}

test("FTPS keeps a legacy Start recovery without a record digest unverified", async (t) => {
  const source = setup();
  t.after(() => source.view.app.unmount());
  await fill(source);
  const receipt: Partial<ReturnType<typeof ftpReceipt>> = ftpReceipt(
    source.review(),
    source.context,
  );
  delete receipt.recordDigest;
  const x = setup({ recovery: { receipts: [receipt] } });
  t.after(() => x.view.app.unmount());
  await flush();
  assert.ok(x.host.nodes().some((n) => n.text === ftpMessages.en.unknown));
  assert.ok(!x.host.nodes().some((n) => n.text === ftpMessages.en.success));
  assert.ok(!x.events.some((e) => e.settled || e.recovery));
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  assert.ok(x.calls.every((c) => c.path === "ftp/status"));
});

test("FTPS expires only the earlier stage, then accepts its replacement", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let first = true;
  const x = setup({
    request(path: string) {
      if (path === "ftp/stage-credentials" && first) {
        first = false;
        return {
          id: "a".repeat(48),
          expires: new Date(now + 50).toISOString(),
        };
      }
    },
  });
  t.after(() => x.view.app.unmount());
  await fill(x, false);
  assert.equal(x.host.id("ftp-prepare").props.disabled, false);
  now += 50;
  await new Promise((resolve) => setTimeout(resolve, 90));
  await flush();
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  assert.equal(x.calls.filter((c) => c.path === "ftp/preview").length, 0);
  await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 94!");
  await click(x.host.id("ftp-credentials"));
  assert.equal(x.host.id("ftp-prepare").props.disabled, false);
  assert.equal(x.calls.filter((c) => c.path === "ftp/stage-tls").length, 1);
});

for (const step of ["preview", "execute", "sent"]) {
  test("FTPS lock expiry boundary: " + step, async (t) => {
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    let delayed = false;
    const x = setup({
      lost: true,
      transaction: async (action: any, current: any) => {
        if (delayed) {
          delayed = false;
          now += step === "sent" ? 59999 : 60000;
        }
        if (current && !current()) throw Error("auth_context_changed");
        return action();
      },
      request(path: string) {
        if (step === "sent" && path === "ftp/execute") now += 1;
      },
    });
    t.after(() => x.view.app.unmount());
    await fill(x, step !== "preview");
    delayed = true;
    if (step === "preview") {
      await x.host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({
          preventDefault() {},
        });
      assert.equal(x.calls.filter((c) => c.path === "ftp/preview").length, 0);
    } else {
      await click(
        x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          )!,
      );
    }
    await flush();
    assert.equal(
      x.calls.filter((c) => c.path === "ftp/execute").length,
      step === "sent" ? 1 : 0,
    );
    assert.equal(
      x.events.some((e) => e.recovery?.receipts.length),
      step === "sent",
    );
    assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
    if (step === "sent") assert.ok(x.host.id("ftp-check-" + x.review().id));
  });
}

test("FTPS expired key leaves the separately staged password set valid", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let first = true;
  const x = setup({
    request(path: string) {
      if (path === "ftp/stage-tls" && first) {
        first = false;
        return {
          id: "b".repeat(48),
          expires: new Date(now + 1000).toISOString(),
          fingerprint: "4".repeat(64),
          spki: "5".repeat(64),
        };
      }
    },
  });
  t.after(() => x.view.app.unmount());
  await fill(x, false);
  now += 1000;
  await x.host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({
      preventDefault() {},
    });
  await flush();
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  assert.equal(x.calls.filter((c) => c.path === "ftp/preview").length, 0);
  assert.ok(x.host.nodes().some((n) => n.text === ftpMessages.en.expired));
  await stageFixtureKey(x);
  assert.equal(x.host.id("ftp-prepare").props.disabled, false);
  assert.equal(
    x.calls.filter((c) => c.path === "ftp/stage-credentials").length,
    1,
  );
});

test("FTPS exact Stop also expires inside the owner queue without creating evidence", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let boundary = false;
  const { x, apply } = await guardedStop(t, {
    transaction: async (action: any, current: any) => {
      if (boundary) {
        boundary = false;
        now += 60000;
      }
      if (current && !current()) throw Error("auth_context_changed");
      return action();
    },
  });
  await set(x.host.id("ftp-stop-if-idle"), false);
  const before = x.calls.length;
  const events = x.events.length;
  boundary = true;
  await apply();
  await flush();
  assert.ok(!x.calls.slice(before).some((c) => c.path === "ftp/execute"));
  assert.ok(!x.events.slice(events).some((e) => e.recovery?.receipts.length));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
  assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, false);
});

test("FTPS reads siblings while first resource initialization is starting; only a later read unlocks the ready row", async (t) => {
  const saved = await savedFixture();
  const live = {
    ...saved,
    enabled: true,
    runtime: "listening",
    address: saved.config.ControlListen,
  };
  const id = "ftp-" + "9".repeat(32);
  const first = {
    ...saved,
    name: "new-share",
    enabled: true,
    revision: 2,
    phase: "initializing",
    runtime: "starting",
    resourceId: id,
    subjects: [{ username: "other", subjectId: "ftpsub-" + "8".repeat(32) }],
    config: {
      ...saved.config,
      ServiceID: id,
      ControlListen: "127.0.0.1:23237",
    },
  };
  const status = (row: any) => ({
    ...savedStatus(first),
    services: [live, row],
  });
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule(status(first));
  await click(x.host.id("ftp-refresh"));
  const hasText = (value: string) =>
    x.host.nodes().some((n) => n.text === value);
  assert.ok(
    !hasText(ftpMessages.en.error),
    "server starting row must not invalidate its sibling",
  );
  assert.ok(hasText(ftpMessages.en.pending));
  assert.ok(!hasText(ftpMessages.en.initializationUnknown));
  assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, false);
  assert.equal(x.host.id("ftp-load-owned-ftps").props.disabled, false);
  const load = x.host.id("ftp-load-new-share");
  const stop = x.host.id("ftp-stop-new-share");
  assert.equal(load.props.disabled, true);
  assert.equal(stop.props.disabled, true);
  await click(load);
  await click(stop);
  assert.equal(x.host.id("ftp-name").value, "");
  await set(x.host.id("ftp-name"), first.name);
  assert.equal(
    x.host.nodes().filter((n) => n.type === "fieldset")[1].props.disabled,
    true,
  );
  await click(x.host.id("ftp-credentials"));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
  for (const change of [
    { enabled: false },
    { address: first.config.ControlListen },
    { occupancy: { controlConnections: 0, passivePortsReserved: 0 } },
    { runtime: "stopped" },
    { runtime: "listening", address: first.config.ControlListen },
  ]) {
    assert.equal(decodeFTPStatus(status({ ...first, ...change })), null);
  }
  const unresolved = setup();
  t.after(() => unresolved.view.app.unmount());
  await flush();
  unresolved.setModule(status({ ...first, runtime: "initialization_unknown" }));
  await click(unresolved.host.id("ftp-refresh"));
  assert.ok(
    unresolved.host
      .nodes()
      .some((n) => n.text === ftpMessages.en.initializationUnknown),
  );
  assert.equal(unresolved.host.id("ftp-stop-new-share").props.disabled, true);
  assert.equal(unresolved.host.id("ftp-load-new-share").props.disabled, true);
  assert.ok(unresolved.calls.every((c) => c.path === "ftp/status"));
  x.setModule(
    status({
      ...first,
      phase: "ready",
      runtime: "listening",
      address: first.config.ControlListen,
    }),
  );
  await click(x.host.id("ftp-refresh"));
  assert.ok(!hasText(ftpMessages.en.initializationUnknown));
  assert.ok(!hasText(ftpMessages.en.pending));
  assert.equal(x.host.id("ftp-load-new-share").props.disabled, false);
  assert.equal(x.host.id("ftp-stop-new-share").props.disabled, false);
  assert.ok(x.calls.every((c) => c.path === "ftp/status"));
  assert.ok(!x.events.some((e) => e.settled));
});

test("FTPS duplicate name requires explicit discard and load before staging for the saved resource", async (t) => {
  const saved = await savedFixture();
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule(savedStatus(saved));
  await click(x.host.id("ftp-refresh"));
  await set(x.host.id("ftp-name"), "other-draft");
  await set(x.host.id("ftp-certificate"), "fixture-cert");
  await set(x.host.id("ftp-user-0"), "local");
  await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
  await set(x.host.id("ftp-name"), saved.name);
  const held = () =>
    x.host.nodes().filter((n) => n.type === "fieldset")[1].props.disabled;
  const collision = () =>
    x.host.nodes().find((n) => n.props.id === "ftp-load-existing");
  await click(x.host.id("ftp-credentials"));
  await stageFixtureKey(x);
  assert.deepEqual(
    x.calls.map((c) => c.path),
    ["ftp/status", "ftp/status"],
  );
  assert.equal(held(), true);
  await click(x.host.id("ftp-load-existing"));
  await click(x.host.id("ftp-keep"));
  assert.equal(x.host.id("ftp-user-0").value, "local");
  await set(x.host.id("ftp-name"), "new-unique");
  assert.equal(collision(), undefined);
  assert.equal(held(), false);
  await set(x.host.id("ftp-name"), saved.name);
  await click(x.host.id("ftp-load-existing"));
  const discard = x.host
    .nodes()
    .find(
      (n) => n.type === "button" && n.text?.trim() === ftpMessages.en.replace,
    );
  assert.ok(discard);
  await click(discard);
  assert.equal(collision(), undefined);
  assert.equal(x.host.id("ftp-user-0").value, "alice");
  assert.equal(x.host.id("ftp-password-0").value, "");
  assert.ok(x.calls.every((c) => c.path === "ftp/status"));
  await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 94!");
  await click(x.host.id("ftp-credentials"));
  await stageFixtureKey(x);
  await x.host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(x.host.id("ftp-review"));
  assert.equal(x.review().record.resourceId, saved.resourceId);
  assert.deepEqual(x.review().record.subjects, saved.subjects);
  assert.deepEqual(
    x.calls.filter((c) => c.path !== "ftp/status").map((c) => c.path),
    ["ftp/stage-credentials", "ftp/stage-tls", "ftp/preview"],
  );
});

test("FTPS a refresh finding the draft name retires both stages and a stale load question", async (t) => {
  const x = setup();
  t.after(() => x.view.app.unmount());
  await fill(x, false);
  const saved = await savedFixture();
  const before = x.calls.length;
  x.setModule(savedStatus(saved));
  await click(x.host.id("ftp-refresh"));
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  await click(x.host.id("ftp-load-existing"));
  const discard = x.host
    .nodes()
    .find(
      (n) => n.type === "button" && n.text?.trim() === ftpMessages.en.replace,
    );
  assert.ok(discard);
  x.setModule({ ...savedStatus(saved), version: 2, services: [] });
  await click(x.host.id("ftp-refresh"));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-keep"));
  await click(discard);
  assert.ok(!x.host.id("ftp-name").props.readonly);
  assert.equal(x.host.id("ftp-prepare").props.disabled, true);
  assert.ok(!x.host.nodes().some((n) => n.text === ftpMessages.en.staged));
  await set(x.host.id("ftp-password-0"), "synthetic-only FTPS password 93!");
  x.context.session = "3".repeat(64);
  await flush();
  assert.equal(x.host.id("ftp-password-0").value, "");
  assert.ok(x.calls.slice(before).every((c) => c.path === "ftp/status"));
});

for (const change of [
  "TLS",
  "resource",
  "subjects",
  "stopped",
  "occupancy",
] as const) {
  test(
    "FTPS refresh checks an open Stop against the exact saved record: " +
      change,
    async (t) => {
      const { x, row } = await guardedStop(t);
      await set(x.host.id("ftp-stop-if-idle"), false);
      const apply = x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        );
      assert.ok(apply);
      const snapshot = structuredClone(row);
      if (change === "TLS") {
        snapshot.leafSHA256 = "9".repeat(64);
      } else if (change === "resource") {
        snapshot.resourceId = "ftp-" + "8".repeat(32);
        snapshot.config.ServiceID = snapshot.resourceId;
      } else if (change === "subjects") {
        snapshot.subjects[0].subjectId = "ftpsub-" + "f".repeat(32);
      } else if (change === "stopped") {
        delete snapshot.address;
        delete snapshot.occupancy;
        snapshot.enabled = false;
        snapshot.runtime = "stopped";
      } else snapshot.occupancy.controlConnections = 1;
      const after = x.calls.length;
      x.setModule(savedStatus(snapshot));
      await click(x.host.id("ftp-refresh"));
      assert.equal(
        x.host.nodes().some((n) => n.props.id === "ftp-review"),
        change === "occupancy",
      );
      if (change !== "occupancy") {
        assert.ok(
          x.host.nodes().some((n) => n.text === ftpMessages.en.stopChanged),
        );
        await apply.props.onClick();
        await flush();
        assert.deepEqual(
          x.calls.slice(after).map((c) => c.path),
          ["ftp/status"],
        );
        assert.equal(
          x.host.id("ftp-stop-owned-ftps").props.disabled,
          change === "stopped",
        );
      } else {
        await click(apply);
        assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 2);
      }
    },
  );
}
test("FTPS lost Stop masks its old listener and occupancy until the original receipt is checked", async (t) => {
  let unavailable = false;
  const options = {
    lost: false,
    request: (path: string) => {
      if (path === "ftp/status" && unavailable)
        throw Error("status unavailable");
    },
  };
  const { x, row, apply } = await guardedStop(t, options);
  const visible = (s: string) =>
    x.host.nodes().some((n) => n.text?.trim() === s);
  assert.ok(visible("listening"));
  assert.ok(visible(ftpMessages.en.controlOccupancy));
  options.lost = true;
  const after = x.calls.length;
  await apply();
  await flush();
  assert.ok(!visible("listening"));
  assert.ok(!visible(ftpMessages.en.controlOccupancy));
  assert.ok(!visible("stopped"));
  assert.ok(visible(ftpMessages.en.unknown));
  assert.ok(visible(ftpMessages.en.stopUnconfirmed));
  assert.ok(!x.host.nodes().some((n) => n.text?.includes('"address":')));
  assert.equal(x.host.id("ftp-stop-owned-ftps").props.disabled, true);
  const stopped = { ...row, enabled: false, runtime: "stopped", revision: 2 };
  delete stopped.address;
  delete stopped.occupancy;
  x.setModule(savedStatus(stopped));
  unavailable = true;
  await click(x.host.id("ftp-check-" + x.review().id));
  await flush();
  assert.ok(!visible("listening"));
  assert.ok(!visible("stopped"));
  assert.ok(!visible(ftpMessages.en.stopUnconfirmed));
  unavailable = false;
  await click(x.host.id("ftp-refresh"));
  assert.ok(visible("stopped"));
  assert.ok(!visible(ftpMessages.en.unknown));
  assert.deepEqual(
    x.calls.slice(after).map((c) => c.path),
    ["ftp/status", "ftp/execute", "ftp/receipt", "ftp/status", "ftp/status"],
  );
});

test("FTPS refresh distinguishes local policy edits from staged material", async (t) => {
  for (const edited of [false, true]) {
    await t.test(edited ? "concurrent edits" : "only staged", async (t) => {
      const saved = await savedFixture();
      const x = setup();
      t.after(() => x.view.app.unmount());
      await flush();
      x.setModule(savedStatus(saved));
      const refresh = () => click(x.host.id("ftp-refresh"));
      const load = () => click(x.host.id("ftp-load-owned-ftps"));
      await refresh();
      await load();
      if (edited) await set(x.host.id("ftp-maxSessions"), "14");
      await fill(x, false);
      assert.equal(x.host.id("ftp-prepare").props.disabled, false);
      const before = x.calls.length;
      x.setModule(
        savedStatus({
          ...saved,
          revision: 2,
          config: { ...saved.config, MaxSessions: 12 },
        }),
      );
      await refresh();
      await refresh();
      assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      assert.equal(x.host.id("ftp-maxSessions").value, edited ? "14" : "12");
      await x.host
        .nodes()
        .find((node) => node.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      if (edited) {
        assert.ok(x.host.id("ftp-reselect-saved"));
        await load();
        await click(x.host.id("ftp-keep"));
        assert.ok(x.host.id("ftp-reselect-saved"));
        await load();
        const discard = x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === ftpMessages.en.replace,
          );
        assert.ok(discard);
        await click(discard);
      }
      assert.equal(x.host.id("ftp-maxSessions").value, "12");
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.path),
        ["ftp/status", "ftp/status"],
      );
      await fill(x);
      const preview = x.calls.at(-1)!;
      assert.equal(preview.path, "ftp/preview");
      assert.equal(preview.body.version, 2);
      assert.equal(preview.body.config.MaxSessions, 12);
      assert.ok(x.host.id("ftp-review"));
      assert.ok(!x.calls.some((c) => c.path === "ftp/execute"));
    });
  }
});

for (const runtime of ["listening", "restart_locked", "starting"] as const) {
  test(
    "FTPS cannot carry a staged start through another " + runtime + " window",
    async (t) => {
      const saved = await savedFixture();
      const x = setup();
      t.after(() => x.view.app.unmount());
      await flush();
      const refresh = () => click(x.host.id("ftp-refresh"));
      x.setModule(savedStatus(saved));
      await refresh();
      await click(x.host.id("ftp-load-owned-ftps"));
      await fill(x);
      const oldApply = x.host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        );
      assert.ok(oldApply);
      const before = x.calls.length;
      x.setModule(
        savedStatus({
          ...saved,
          enabled: true,
          revision: 2,
          runtime,
          ...(runtime === "listening"
            ? { address: saved.config.ControlListen }
            : {}),
        }),
      );
      await refresh();
      await oldApply.props.onClick();
      assert.ok(!x.host.nodes().some((n) => n.props.id === "ftp-review"));
      x.setModule(savedStatus({ ...saved, revision: 3 }));
      await refresh();
      assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      assert.ok(!x.host.nodes().some((n) => n.text === ftpMessages.en.staged));
      await x.host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.path),
        ["ftp/status", "ftp/status"],
      );
      await stageFixtureKey(x);
      assert.equal(x.host.id("ftp-prepare").props.disabled, true);
      await set(x.host.id("ftp-password-0"), "new fixture input");
      await click(x.host.id("ftp-credentials"));
      await x.host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      assert.equal(x.calls.at(-1)?.path, "ftp/preview");
      assert.equal(x.review().version, 3);
      assert.ok(!x.calls.some((c) => c.path === "ftp/execute"));
    },
  );
}

test("FTPS reload retires even an unsubmitted selected key on relock", async (t) => {
  const saved = await savedFixture();
  const x = setup();
  t.after(() => x.view.app.unmount());
  await flush();
  x.setModule(savedStatus(saved));
  await click(x.host.id("ftp-refresh"));
  await click(x.host.id("ftp-load-owned-ftps"));
  let reads = 0;
  await x.host.id("ftp-key").props.onChange({
    target: {
      files: [
        {
          size: 3,
          arrayBuffer: async () => {
            reads++;
            return new Uint8Array(3).buffer;
          },
        },
      ],
      value: "fixture.pem",
    },
  });
  await flush();
  assert.equal(x.host.id("ftp-tls-stage").props.disabled, false);
  x.setModule(
    savedStatus({
      ...saved,
      enabled: true,
      revision: 2,
      runtime: "restart_locked",
    }),
  );
  await click(x.host.id("ftp-refresh"));
  assert.equal(x.host.id("ftp-tls-stage").props.disabled, true);
  await x.host.id("ftp-tls-stage").props.onClick();
  assert.equal(reads, 0);
  assert.ok(x.calls.every((c) => c.path === "ftp/status"));
});

async function subjectFixture(
  t: import("node:test").TestContext,
  sibling = false,
  lifetime = 120000,
  suspension?: Promise<void>,
  timers?: {
    setTimeout: (callback: () => void, delay: number) => number;
    clearTimeout: (timer: number) => void;
  },
) {
  const record = await savedFixture();
  const target = {
    name: record.name,
    revision: record.revision,
    resourceId: record.resourceId,
    recordDigest: record.digest,
    ...record.subjects[0],
  };
  const runId = "1".repeat(48),
    reviewId = "2".repeat(48);
  let status: any = { ...target, runId, state: "available" };
  let lost = false,
    before: (() => void) | undefined;
  const suspensionEntered = Promise.withResolvers<void>();
  const x = setup({
    timers,
    transaction: async (action: any, current: any) => {
      const once = before;
      before = undefined;
      once?.();
      if (current && !current()) throw Error("stale");
      return action();
    },
    request: async (path: string, body: any) => {
      if (path === "ftp/account-state") {
        if (body.username === "bob")
          return { ...body, runId, state: "available" };
        if (sibling && body.name === "second")
          return { ...body, runId: "3".repeat(48), state: "available" };
        const snapshot = { ...status };
        if (snapshot.state === "pending" || snapshot.state === "available")
          delete snapshot.reviewId;
        return snapshot;
      }
      if (path === "ftp/account-preview")
        return {
          ...target,
          runId,
          reviewId,
          state: "review",
          expires: Date.now() + lifetime,
        };
      if (path === "ftp/account-cancel")
        return { ...target, runId, state: "available" };
      if (path === "ftp/account-suspend") {
        suspensionEntered.resolve();
        status = { ...target, runId, reviewId, state: "draining" };
        if (suspension) await suspension;
        if (lost) throw Error("unknown");
        return { ...status };
      }
    },
  });
  t.after(() => x.view.app.unmount());
  await flush();
  const inventory = savedStatus({
    ...record,
    enabled: true,
    runtime: "listening",
    address: record.config.ControlListen,
    subjects: [
      ...record.subjects,
      { username: "bob", subjectId: "ftpsub-" + "7".repeat(32) },
    ],
  });
  if (sibling) {
    const resourceId = "ftp-" + "8".repeat(32);
    const address = "127.0.0.1:24100";
    inventory.services.push({
      ...inventory.services[0],
      name: "second",
      resourceId,
      digest: "8".repeat(64),
      address,
      config: {
        ...record.config,
        ServiceID: resourceId,
        ControlListen: address,
        PassiveFirst: 24101,
        PassiveLast: 24108,
      },
      subjects: [{ username: "alice", subjectId: "ftpsub-" + "8".repeat(32) }],
    });
  }
  x.setModule(inventory);
  await click(x.host.id("ftp-refresh"));
  await set(x.host.id("ftp-subject-scope"), "alice");
  const step = (action: string) =>
    click(x.host.id("ftp-account-" + action + "-" + record.name));
  const present = (action: string) =>
    x.host
      .nodes()
      .some((n) => n.props.id === "ftp-account-" + action + "-" + record.name);
  const calls = () => x.calls.filter((c) => c.path.startsWith("ftp/account-"));
  assert.equal(calls().length, 0);
  await step("state");
  await step("preview");
  return {
    x,
    target,
    runId,
    reviewId,
    step,
    calls,
    present,
    suspensionEntered: suspensionEntered.promise,
    lose: () => {
      lost = true;
    },
    update: (patch: any) => Object.assign(status, patch),
    queue: (f: () => void) => {
      before = f;
    },
  };
}

test("FTPS account approval binds one exact listener, drains, then confirms closure without replay", async (t) => {
  const { x, target, runId, reviewId, step, calls, present, update } =
    await subjectFixture(t);
  const old = x.host.id("ftp-account-suspend-" + target.name).props.onClick;
  assert.equal(x.host.id("ftp-subject-scope").props.disabled, true);
  await step("suspend");
  await old();
  await flush();
  assert.deepEqual(calls(), [
    { path: "ftp/account-state", body: target },
    { path: "ftp/account-preview", body: { ...target, runId } },
    {
      path: "ftp/account-suspend",
      body: { ...target, runId, reviewId, confirm: true },
    },
  ]);
  assert.ok(present("draining") && !present("suspended"));
  update({ state: "suspended" });
  await step("state");
  assert.ok(present("suspended") && !present("preview"));
  await set(x.host.id("ftp-subject-scope"), "bob");
  assert.ok(!present("suspended"));
  assert.equal(calls().length, 4);
});
test("FTPS account approval lost response needs explicit same-run, same-review read", async (t) => {
  const { runId, reviewId, step, calls, present, lose, update } =
    await subjectFixture(t);
  lose();
  await step("suspend");
  assert.ok(present("unknown") && !present("suspend"));
  update({ state: "pending", reviewId: null });
  await step("state");
  assert.ok(present("pending") && !present("suspend"));
  for (const patch of [
    { runId: "4".repeat(48) },
    { runId, reviewId: "8".repeat(48) },
    { reviewId, username: "bob" },
  ]) {
    update({ ...patch, state: "suspended" });
    await step("state");
    assert.ok(present("unknown") && !present("suspended"));
  }
  update({ username: "alice" });
  await step("state");
  assert.ok(present("suspended"));
  assert.equal(calls().filter((c) => c.path !== "ftp/account-state").length, 2);
});
test("FTPS account approval cancelled or superseded in owner queue cannot suspend", async (t) => {
  const { x, target, runId, reviewId, step, calls, present, queue } =
    await subjectFixture(t);
  const old = x.host.id("ftp-account-suspend-" + target.name).props.onClick;
  await step("cancel");
  assert.deepEqual(calls().at(-1), {
    path: "ftp/account-cancel",
    body: { ...target, runId, reviewId },
  });
  await step("preview");
  await old();
  await flush();
  assert.equal(calls().length, 4);
  queue(() => {
    x.context.owner = "9".repeat(64);
  });
  await step("suspend");
  assert.equal(calls().length, 4);
  assert.ok(!present("suspend"));
});
test("FTPS account approval expiration is checked at dispatch", async (t) => {
  let clock = Date.now();
  t.mock.method(Date, "now", () => clock);
  const { step, queue, calls, present } = await subjectFixture(t);
  queue(() => {
    clock += 120001;
  });
  await step("suspend");
  assert.equal(calls().length, 2);
  assert.ok(!present("suspend"));
});

for (const first of ["lost", "draining", "suspended"]) {
  test(
    "FTPS user reselection keeps only exact suspension evidence: " + first,
    async (t) => {
      const { x, step, calls, present, update, lose, runId, reviewId } =
        await subjectFixture(t);
      const select = (name: string) =>
        set(x.host.id("ftp-subject-scope"), name);
      if (first === "lost") lose();
      await step("suspend");
      if (first === "suspended") {
        update({ state: "suspended" });
        await step("state");
      }
      assert.ok(present(first === "lost" ? "unknown" : first));
      for (const result of [
        { runId: "4".repeat(48), reviewId },
        { runId, reviewId: "5".repeat(48) },
        { runId, reviewId },
      ]) {
        const count = calls().length;
        await select("bob");
        assert.ok(!present("unknown") && !present("suspended"));
        await step("state");
        assert.ok(present("preview") && !present("suspend"));
        await select("alice");
        assert.equal(calls().length, count + 1);
        assert.ok(
          !present("preview") && !present("suspend") && !present("suspended"),
        );
        update({ ...result, state: "suspended" });
        await step("state");
        const matches = result.runId === runId && result.reviewId === reviewId;
        assert.equal(present("suspended"), matches);
        assert.equal(present("unknown"), !matches);
      }
      assert.equal(
        calls().filter((c) => c.path !== "ftp/account-state").length,
        2,
      );
      if (first === "lost") {
        x.context.allowed = false;
        await flush();
        assert.ok(!present("state") && !present("suspended"));
        x.context.allowed = true;
        await flush();
      } else await click(x.host.id("ftp-refresh"));
      await select("alice");
      update({ state: "available", runId: "4".repeat(48) });
      await step("state");
      assert.ok(present("preview") && !present("suspend"));
    },
  );
}

for (const first of ["lost", "draining", "suspended"]) {
  test(
    "FTPS sibling read retains only original suspension evidence: " + first,
    async (t) => {
      const { x, step, calls, present, update, lose, runId, reviewId, target } =
        await subjectFixture(t, true);
      const confirm = x.host.id("ftp-account-suspend-" + target.name).props
        .onClick;
      if (first === "lost") lose();
      await step("suspend");
      if (first === "suspended") {
        update({ state: "suspended" });
        await step("state");
      }
      assert.ok(present(first === "lost" ? "unknown" : first));
      const other = async () => {
        await click(x.host.id("ftp-account-state-second"));
        assert.equal(
          x.host.id("ftp-account-preview-second").props.disabled,
          false,
        );
        assert.ok(!present("suspend") && !present("suspended"));
      };
      await other();
      update({ state: "suspended", runId: "4".repeat(48) });
      await step("state");
      assert.ok(present("unknown") && !present("suspended"));
      await other();
      update({ runId, reviewId: "5".repeat(48) });
      await step("state");
      assert.ok(present("unknown") && !present("suspended"));
      await other();
      update({ reviewId });
      await step("state");
      assert.ok(present("suspended") && !present("preview"));
      await confirm();
      await flush();
      assert.equal(
        calls().filter((c) => c.path !== "ftp/account-state").length,
        2,
      );
      // An explicit inventory refresh starts a new observation, never a replay.
      await click(x.host.id("ftp-refresh"));
      await set(x.host.id("ftp-subject-scope"), "alice");
      update({ state: "available", runId: "4".repeat(48) });
      await step("state");
      assert.ok(present("preview") && !present("suspend"));
    },
  );
}
for (const change of [
  "policy",
  "subjects",
  "unchanged",
  "unchanged-collision",
] as const) {
  test(
    "FTPS replace draft uses the selected saved policy: " + change,
    async (t) => {
      const saved = await savedFixture();
      const x = setup();
      t.after(() => x.view.app.unmount());
      await flush();
      const refresh = () => click(x.host.id("ftp-refresh"));
      const load = () => click(x.host.id("ftp-load-owned-ftps"));
      const replaceButton = () =>
        x.host
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === ftpMessages.en.replace,
          );
      x.setModule(savedStatus(saved));
      await refresh();
      await set(
        x.host.id("ftp-name"),
        change === "unchanged-collision" ? saved.name : "my-current-draft",
      );
      await set(x.host.id("ftp-maxSessions"), "6");
      await load();
      assert.ok(replaceButton());
      const next =
        change === "policy"
          ? {
              ...saved,
              revision: 2,
              config: { ...saved.config, MaxSessions: 12 },
            }
          : change === "subjects"
            ? {
                ...saved,
                revision: 2,
                subjects: [
                  { username: "bob", subjectId: "ftpsub-" + "9".repeat(32) },
                ],
              }
            : structuredClone(saved);
      x.setModule({ ...savedStatus(next), version: 2 });
      await refresh();
      if (change === "subjects" || change === "policy") {
        if (replaceButton()) await click(replaceButton()!);
        assert.equal(x.host.id("ftp-name").value, "my-current-draft");
        assert.equal(x.host.id("ftp-maxSessions").value, "6");
        assert.equal(replaceButton(), undefined);
        await load();
      }
      const confirmed = replaceButton();
      assert.ok(confirmed);
      await click(confirmed);
      assert.equal(x.host.id("ftp-name").value, saved.name);
      assert.equal(
        x.host.id("ftp-maxSessions").value,
        String(next.config.MaxSessions),
      );
      assert.equal(x.host.id("ftp-user-0").value, next.subjects[0].username);
      assert.deepEqual(
        x.calls.map((c) => c.path),
        ["ftp/status", "ftp/status", "ftp/status"],
      );
    },
  );
}

for (const mode of ["idle", "queue", "sent", "lost"]) {
  test(
    "FTPS account review expiry releases only unsent choices: " + mode,
    async (t) => {
      let now = Date.now();
      t.mock.method(Date, "now", () => now);
      const reply = Promise.withResolvers<void>();
      const timers = new Map<number, { at: number; callback: () => void }>();
      let nextTimer = 0;
      const {
        x,
        target,
        step,
        calls,
        present,
        queue,
        lose,
        update,
        runId,
        reviewId,
        suspensionEntered,
      } = await subjectFixture(t, false, 40, reply.promise, {
        setTimeout(callback, delay) {
          const id = ++nextTimer;
          timers.set(id, { at: now + delay, callback });
          return id;
        },
        clearTimeout: (id) => {
          timers.delete(id);
        },
      });
      const expire = () => {
        // Drive the production expiry callback, not a real timer or a UI flush.
        const scheduled = [...timers.entries()];
        assert.equal(scheduled.length, 1);
        const [id, { at, callback }] = scheduled[0];
        assert.equal(at - now, 40);
        now = at + 1;
        timers.delete(id);
        callback();
      };
      const controls = () => [
        x.host.id("ftp-subject-scope"),
        x.host.id("ftp-refresh"),
        x.host.id("ftp-stop-" + target.name),
      ];
      const old = x.host.id("ftp-account-suspend-" + target.name).props.onClick;
      assert.ok(controls().every((n) => n.props.disabled));
      if (mode === "sent" || mode === "lost") {
        if (mode === "lost") lose();
        const pending = step("suspend");
        // Vue settling does not await the WebCrypto digest before dispatch.
        assert.equal(
          await Promise.race([
            suspensionEntered.then(() => true),
            pending.then(() => false),
          ]),
          true,
        );
        assert.equal(calls().length, 3);
        assert.deepEqual(calls().at(-1), {
          path: "ftp/account-suspend",
          body: { ...target, runId, reviewId, confirm: true },
        });
        expire();
        await flush();
        assert.ok(controls().every((n) => n.props.disabled));
        reply.resolve();
        await pending;
        assert.ok(present(mode === "lost" ? "unknown" : "draining"));
        update({ state: "suspended", reviewId: "9".repeat(48) });
        await step("state");
        assert.ok(present("unknown") && !present("suspended"));
        update({ reviewId });
        await step("state");
        assert.ok(present("suspended"));
        await old();
        assert.equal(
          calls().filter((c) => c.path === "ftp/account-suspend").length,
          1,
        );
        return;
      }
      if (mode === "queue") {
        queue(() => {
          now += 41;
        });
        await step("suspend");
      } else expire();
      await flush();
      assert.ok(controls().every((n) => !n.props.disabled));
      assert.ok(
        !present("unknown") && !present("suspend") && !present("preview"),
      );
      await old();
      assert.equal(calls().length, 2);
      await set(x.host.id("ftp-subject-scope"), "bob");
      await step("state");
      assert.equal(calls().at(-1)?.body.username, "bob");
      assert.ok(present("preview"));
      await set(x.host.id("ftp-subject-scope"), "alice");
      await step("state");
      assert.ok(present("preview") && !present("suspend"));
      await step("preview");
      await old();
      assert.ok(present("suspend"));
      assert.deepEqual(
        calls().map((c) => c.path),
        [
          "ftp/account-state",
          "ftp/account-preview",
          "ftp/account-state",
          "ftp/account-state",
          "ftp/account-preview",
        ],
      );
    },
  );
}

test("FTPS keeps the dispatched account identity across navigation and cannot accept another listener receipt", async (t) => {
  const waiting = Promise.withResolvers<void>();
  const { x, step, calls, present, update, runId, reviewId } =
    await subjectFixture(t, false, 120000, waiting.promise);
  const stale = x.host.id("ftp-account-suspend-owned-ftps").props.onClick;
  const attempt = step("suspend");
  // Wait for the owned fixture to observe the native mutation dispatch,
  // not just a browser click waiting for the authentication queue.
  for (let tries = 0; tries < 15 && calls().length !== 3; tries++)
    await new Promise((resolve) => setTimeout(resolve, 5));
  assert.deepEqual(
    calls().map((c) => c.path),
    ["ftp/account-state", "ftp/account-preview", "ftp/account-suspend"],
  );
  x.view.props.active = false;
  await flush();
  x.view.props.active = true;
  await flush();
  waiting.resolve();
  await attempt;
  await set(x.host.id("ftp-subject-scope"), "bob");
  await step("state");
  assert.ok(
    present("preview") && !present("suspend"),
    "an independent account remains available",
  );
  await set(x.host.id("ftp-subject-scope"), "alice");
  for (const wrong of [
    { state: "suspended", runId: "4".repeat(48), reviewId },
    { state: "suspended", runId, reviewId: "7".repeat(48) },
  ]) {
    update(wrong);
    await step("state");
    assert.ok(
      present("unknown") && !present("suspended") && !present("suspend"),
    );
  }
  update({ state: "draining", runId, reviewId });
  await step("state");
  assert.ok(present("draining") && !present("suspended"));
  x.view.props.active = false;
  await flush();
  x.view.props.active = true;
  await flush();
  await set(x.host.id("ftp-subject-scope"), "alice");
  update({ state: "available", runId, reviewId });
  await step("state");
  assert.ok(present("unknown") && !present("preview"));
  update({ state: "suspended", runId, reviewId });
  await step("state");
  assert.ok(present("suspended") && !present("suspend"));
  await stale();
  await flush();
  assert.equal(
    calls().filter((c) => c.path === "ftp/account-suspend").length,
    1,
  );
  assert.equal(
    calls().filter((c) => c.path === "ftp/account-preview").length,
    1,
  );
  assert.ok(
    calls()
      .filter((c) => c.path === "ftp/account-state")
      .every((c) => !Object.hasOwn(c.body, "reviewId")),
  );
});

test("FTPS drops a detached account receipt when the live identity version changes", async (t) => {
  const waiting = Promise.withResolvers<void>();
  const { x, step, calls, present, update } = await subjectFixture(
    t,
    false,
    120000,
    waiting.promise,
  );
  const attempt = step("suspend");
  for (let tries = 0; tries < 15 && calls().length !== 3; tries++)
    await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(calls().at(-1)?.path, "ftp/account-suspend");
  x.view.props.active = false;
  await flush();
  x.context.identity++;
  x.view.props.state = {
    ...x.view.props.state,
    identityVersion: x.context.identity,
  };
  x.view.props.active = true;
  await flush();
  waiting.resolve();
  await attempt;
  await set(x.host.id("ftp-subject-scope"), "alice");
  update({ state: "available", runId: "4".repeat(48) });
  await step("state");
  assert.ok(present("preview") && !present("unknown") && !present("suspend"));
  assert.equal(
    calls().filter((c) => c.path === "ftp/account-suspend").length,
    1,
  );
});
