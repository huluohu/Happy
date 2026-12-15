/* eslint-disable @typescript-eslint/no-explicit-any -- Mounted actual App and owned synthetic FTP authority boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import {
  APIError,
  ftpManagementRequest,
  setExpectedSession,
} from "../src/api.ts";
import { ftpMessages } from "../src/ftp-locales.ts";
import { messages } from "../src/locales.ts";
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function setup(t: test.TestContext, options: any = {}) {
  const state: any = {
    schema: 26,
    version: 7,
    appliedVersion: 7,
    identityVersion: 3,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canWrite: true,
    canManageAccounts: !options.scoped,
    writeBlocked: false,
    services: options.first
      ? []
      : [
          {
            name: "fixture-cert",
            kind: "certificate",
            enabled: true,
            certificateSHA256: "3".repeat(64),
          },
        ],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  let module: any = {
    version: 0,
    services: [],
    credentialMode: "transient-business-verifiers",
    tlsMode: "short-term-sealed-memory",
  };
  let review: any;
  const calls: any[] = [];
  const request = async (path: string, body?: any) => {
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return copy(state);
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
              ? {
                  address: review.record.config.ControlListen,
                  ...options.listener,
                }
              : {}),
          },
        ],
      };
      return job();
    }
    if (path === "ftp/receipt") return options.receipt?.(body) ?? job();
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

  const h = harness(request, options.transaction, {
    components: options.first
      ? ["./FTPManagement.vue", "./CertificateView.vue"]
      : ["./FTPManagement.vue"],
    routes: ["ftp", "waf"],
    api: {
      APIError,
      ftpManagementRequest: options.realTransport
        ? ftpManagementRequest
        : request,
      setExpectedSession: options.realTransport ? setExpectedSession : () => {},
    },
    expose: [
      "state",
      "prefs",
      "tab",
      "navigate",
      "mutations",
      "publishState",
      "workspace",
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
    request,
    root: () => v.exposed.value.testState,
  };
}
async function fill(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-ftp"));
  await click(x.h.id("ftp-refresh"));
  await set(x.h.id("ftp-name"), "owned-ftps");
  await set(x.h.id("ftp-certificate"), "fixture-cert");
  await set(x.h.id("ftp-user-0"), "alice");
  await set(x.h.id("ftp-password-0"), "synthetic-only FTPS password 93!");
  await click(x.h.id("ftp-credentials"));
  await x.h.id("ftp-key").props.onChange({
    target: {
      files: [
        {
          size: 12,
          arrayBuffer: async () =>
            new TextEncoder().encode("fixture-only").buffer,
        },
      ],
      value: "fixture.pem",
    },
  });
  await flush();
  await click(x.h.id("ftp-tls-stage"));
  const form = x.h
    .nodes()
    .find((n) => n.type === "form" && n.contains(x.h.id("ftp-prepare")));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
async function apply(x: ReturnType<typeof setup>) {
  const button = x.h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute);
  assert.ok(button);
  await click(button);
}
test("actual App mounts private FTP management, stages only dedicated purposes and proves original raw actor receipt", async (t) => {
  const x = setup(t);
  await fill(x);
  assert.ok(x.h.id("ftp-review"));
  await apply(x);
  assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "ftp/receipt").length, 1);
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(
    x.calls.some((c) => c.path.startsWith("http/")),
    false,
  );
});
test("actual App refuses FTP to service-scoped owner", async (t) => {
  const x = setup(t, { scoped: true });
  await flush();
  await click(x.h.id("nav-ftp"));
  assert.notEqual(x.root().tab.value, "ftp");
  assert.equal(x.calls.filter((c) => c.path.startsWith("ftp/")).length, 0);
});
test("actual App retains original FTP lost response across lists and same-owner session/book; only original raw receipt clears", async (t) => {
  const x = setup(t, { lost: true, expose: ["ftpEvents", "ftpRecovery"] });
  await fill(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.ftpRecovery.value.receipts[0]);
  assert.equal(r.mutations.unknown, true);
  r.ftpEvents().recovery({ receipts: [] });
  r.ftpEvents().receipts([]);
  r.ftpEvents()["mutation-state"](false, false, false);
  assert.equal(r.ftpRecovery.value.receipts.length, 1);
  x.state.identityVersion = 4;
  x.state.sessionStamp = "f".repeat(64);
  x.state.jobs = [{ ...x.job(), actor: "actor-" + "e".repeat(24) }];
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.mutations.unknown, true);
  const key = {
    module: original.module,
    planId: original.planId,
    digest: original.digest,
    operation: original.operation,
    version: original.version,
    moduleVersion: original.moduleVersion,
    ownerStamp: original.ownerStamp,
    identityVersion: original.identityVersion,
  };
  r.ftpEvents().settled(key, x.state.jobs[0]);
  assert.equal(r.mutations.unknown, true);
  r.ftpEvents().settled(key, x.job());
  assert.equal(r.mutations.unknown, false);
  assert.equal(r.ftpRecovery.value.receipts.length, 0);
});
test("actual App FTP raw canonical strict response adapter shares original tracked session", async (t) => {
  const old = globalThis.fetch;
  const x = setup(t, { realTransport: true });
  globalThis.fetch = async (url, options) => {
    assert.match(String(url), /^\/api\/ftp\//);
    assert.equal(
      (options?.headers as Record<string, string>)["X-Happy-Session"],
      x.state.sessionStamp,
    );
    const body = options?.body ? JSON.parse(String(options.body)) : undefined;
    return new Response(
      JSON.stringify(await x.request(String(url).slice(5), body)),
      { headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    await fill(x);
    await apply(x);
    assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
    assert.equal(x.root().mutations.unknown, false);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
test("actual App FTP review survives unrelated module false-state publication", async (t) => {
  const x = setup(t, { expose: ["moduleEvents"] });
  await fill(x);
  assert.ok(x.h.id("ftp-review"));
  x.root().moduleEvents("dlna")["mutation-state"](false, false, false);
  await flush();
  assert.ok(
    x.h.nodes().some((n) => n.props.id === "ftp-review"),
    "same-valued live context must not destroy approved review",
  );
});

test("actual installed FTP root refuses unknown schema29 without opening protocol methods", async (t) => {
  const x = setup(t);
  await flush();
  x.state.schema = 29;
  x.root().publishState(copy(x.state));
  await click(x.h.id("nav-ftp"));
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "ftp/status").length, 0);
});

test("actual installed ftp remains usable under explicit Cloudflared schema28", async (t) => {
  const x = setup(t);
  await flush();
  x.state.schema = 28;
  x.root().publishState(copy(x.state));
  await click(x.h.id("nav-ftp"));
  await flush();
  assert.ok(x.calls.some((c) => c.path === "ftp/status"));
});

test("actual App only submits a guarded FTPS stop after a fresh idle snapshot", async (t) => {
  const occupancy = { controlConnections: 1, passivePortsReserved: 0 };
  const x = setup(t, { listener: { occupancy } });
  await fill(x);
  await apply(x);
  await click(x.h.id("ftp-refresh"));
  await click(x.h.id("ftp-stop-owned-ftps"));
  await set(x.h.id("ftp-stop-if-idle"), true);
  await apply(x);
  assert.ok(x.h.id("ftp-stop-idle-refused"));
  assert.equal(x.calls.filter((c) => c.path === "ftp/execute").length, 1);
  assert.equal(x.root().mutations.unknown, false);
  occupancy.controlConnections = 0;
  const start = x.calls.length;
  await apply(x);
  assert.deepEqual(
    x.calls.slice(start, start + 3).map((c) => c.path),
    ["ftp/status", "ftp/execute", "ftp/receipt"],
  );
  assert.equal(x.root().mutations.unknown, false);
});

for (const dirty of [false, true]) {
  test("FTPS first certificate handoff, unsaved=" + dirty, async (t) => {
    const x = setup(t, { first: true, expose: ["ftpDirty"] });
    await flush();
    x.root().prefs.locale = "en";
    await click(x.h.id("nav-ftp"));
    await click(x.h.id("ftp-refresh"));
    const open = () =>
      x.h
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            n.text?.trim() === ftpMessages.en.openCertificates,
        )!;
    const inspect = () =>
      x.h
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            n.text?.trim() === messages.en.certificateInspectFile,
        )!;
    assert.equal(inspect().props.disabled, true);
    assert.equal(
      x.h.id("ftp-first-certificate").text?.trim(),
      ftpMessages.en.firstCertificate,
    );
    if (dirty) {
      await set(x.h.id("ftp-name"), "first-ftps");
      await set(x.h.id("ftp-user-0"), "reader");
      await set(x.h.id("ftp-password-0"), "synthetic-only FTPS password 93!");
      assert.equal(x.root().ftpDirty.value, true);
      await click(open());
      assert.equal(x.root().tab.value, "ftp");
      const old = x.h.id("ftp-discard-for-certificates");
      await click(x.h.id("ftp-keep"));
      await click(old);
      assert.equal(x.root().tab.value, "ftp");
      assert.equal(x.h.id("ftp-name").value, "first-ftps");
      assert.equal(
        x.h.id("ftp-password-0").value,
        "synthetic-only FTPS password 93!",
      );
      await click(open());
      assert.equal(x.root().tab.value, "ftp");
      const stale = x.h.id("ftp-discard-for-certificates");
      await set(x.h.id("ftp-name"), "second-ftps");
      await click(stale);
      assert.equal(x.root().tab.value, "ftp");
      assert.equal(x.h.id("ftp-name").value, "second-ftps");
      await click(x.h.id("ftp-credentials"));
      await x.h.id("ftp-key").props.onChange({
        target: {
          files: [
            { size: 12, arrayBuffer: () => assert.fail("unexpected key read") },
          ],
          value: "test.pem",
        },
      });
      await flush();
      assert.ok(
        x.h.nodes().some((n) => n.text?.trim() === ftpMessages.en.staged),
      );
      assert.ok(
        x.h.nodes().some((n) => n.text?.trim() === ftpMessages.en.keySelected),
      );
      await click(open());
      await click(x.h.id("ftp-discard-for-certificates"));
    } else {
      await click(open());
    }
    assert.equal(x.root().tab.value, "certificates");
    assert.equal(x.root().ftpDirty.value, false);
    assert.equal(inspect().props.disabled, false);
    assert.equal(x.h.id("ftp-name").value, "");
    assert.equal(x.h.id("ftp-prepare").props.disabled, true);
    assert.ok(
      !x.h.nodes().some((n) => n.text?.trim() === ftpMessages.en.staged),
    );
    assert.ok(
      !x.h.nodes().some((n) => n.text?.trim() === ftpMessages.en.keySelected),
    );
    assert.deepEqual(
      x.calls
        .filter((r) => r.path.startsWith("ftp/") && r.path !== "ftp/status")
        .map((r) => r.path),
      dirty ? ["ftp/stage-credentials"] : [],
    );
  });
}

test("FTPS certificate handoff cannot retire a review or an unresolved receipt", async (t) => {
  const x = setup(t, { lost: true });
  await fill(x);
  const open = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.text?.trim() === ftpMessages.en.openCertificates,
    )!;
  assert.equal(open.props.disabled, true);
  await click(open);
  assert.equal(x.root().tab.value, "ftp");
  assert.ok(x.h.id("ftp-review"));
  await apply(x);
  assert.equal(open.props.disabled, true);
  await click(open);
  assert.equal(x.root().tab.value, "ftp");
  assert.equal(x.root().mutations.unknown, true);
  assert.equal(x.calls.filter((r) => r.path === "ftp/execute").length, 1);
  assert.equal(x.calls.filter((r) => r.path === "ftp/cancel").length, 0);
});
