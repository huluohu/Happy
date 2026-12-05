/* eslint-disable @typescript-eslint/no-explicit-any -- Actual mounted App context and module transport boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import {
  capability as rcloneCapability,
  fixture as rcloneFixture,
  receipt as rcloneReceipt,
  file as ownedFile,
} from "./rclone-fixture.ts";
import { recoveryFromReview } from "../src/rclone-model.ts";
import { rcloneReviewDigest } from "../src/rclone-model.ts";
import { messages } from "../src/locales.ts";
import { FILE_LIMITS } from "../src/file-browser-model.ts";
function text(n: N): string {
  return (n.text ?? "") + n.children.map(text).join("");
}
function setup(t: test.TestContext) {
  const state: any = {
    schema: 24,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 4,
    version: 7,
    appliedVersion: 7,
    canWrite: true,
    canManageAccounts: true,
    canEditProfile: true,
    writeBlocked: false,
    canConfigurePrivateNetwork: false,
    fileBrowser: { available: true, initialized: true, blocked: false },
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: any[] = [];
  const receiptReplies: Record<string, unknown> = {};
  let approvedRclone: Awaited<ReturnType<typeof rcloneFixture>> | undefined;
  let davResources: unknown[] = [];
  const davResource = {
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
  const davPlan = () => ({
    id: davResource.planID,
    operation: "webdav.initialize",
    version: state.version,
    identityVersion: state.identityVersion,
    resourceID: davResource.resourceID,
    service: davResource.service,
    subjects: davResource.subjects,
    limits: davResource.limits,
    schemaFloor: 22,
    expiresAt: new Date(Date.now() + 60000).toISOString(),
    digest: "5".repeat(64),
  });
  const davJob = () => ({
    id: "6".repeat(48),
    planId: davResource.planID,
    operation: "webdav.initialize",
    service: davResource.service,
    actor: "actor-" + "7".repeat(24),
    digest: "5".repeat(64),
    version: state.version,
    status: "succeeded",
    at: new Date().toISOString(),
  });
  const request = async (path: string, body?: any) => {
    calls.push({ path, body });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return structuredClone(state);
    if (path === "dlna/status") return { version: 0, services: [] };
    if (path === "webdav/resources") return structuredClone(davResources);
    if (path === "webdav/initialize/preview") return davPlan();
    if (path === "webdav/initialize/execute") {
      davResources = [davResource];
      return davJob();
    }
    if (path === "webdav/initialize/receipt") return davJob();
    if (path === "rclone/preview") {
      const review = await rcloneFixture();
      review.version = state.version;
      review.identityVersion = state.identityVersion;
      review.digest = await rcloneReviewDigest(review);
      approvedRclone = review;
      return structuredClone(review);
    }
    if (path === "rclone/receipt" && receiptReplies[body.jobId])
      return receiptReplies[body.jobId];
    if (path === "rclone/execute" || path === "rclone/receipt") {
      assert.ok(approvedRclone);
      return {
        ...rcloneReceipt(approvedRclone),
        version: approvedRclone.version,
      };
    }
    if (path === "rclone/capability") return structuredClone(rcloneCapability);
    if (path === "dlna/receipt") return receiptReplies[(body as any).planId];
    if (path === "files")
      return {
        schema: 2,
        storeId: "fs-" + "1".repeat(32),
        version: 1,
        blocked: false,
        observation: "current",
        items: [structuredClone(ownedFile)],
        stages: [],
        receipts: [],
        limits: FILE_LIMITS,
      };
    throw new APIError("not_found");
  };
  const h = harness(request, undefined, {
    components: [
      "./DLNAManagement.vue",
      "./WebDAVManagement.vue",
      "./RcloneManagement.vue",
    ],
    routes: ["dlna", "files", "webdav", "rclone"],
    api: { APIError, webdavManagementRequest: request },
    imports: {
      "./rclone-api": {
        rcloneRequest: async (
          action: string,
          body?: unknown,
          _signal?: AbortSignal,
          onDispatch?: () => void,
        ) => {
          onDispatch?.();
          return request("rclone/" + action, body);
        },
        loadRcloneFiles: (signal?: AbortSignal) => request("files", signal),
      },
    },
    expose: [
      "state",
      "authenticated",
      "navigate",
      "tab",
      "mutations",
      "publishState",
      "moduleEvents",
      "workspace",
      "dlnaContext",
      "dlnaEvents",
      "oidcEvents",
      "webdavEvents",
      "rcloneEvents",
      "rcloneRecoveries",
      "webdavRecovery",
      "prefs",
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    state,
    calls,
    receiptReplies,
    root: () => v.exposed.value.testState,
  };
}
test("actual App mounts owned-media component through owner route and retains Files navigation", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-dlna"));
  await flush();
  assert.equal(x.root().tab.value, "dlna");
  assert.ok(x.calls.some((c) => c.path === "dlna/status"));
  assert.ok(
    x.h.nodes().some((n) => n.type === "h2" && /DLNA|media|媒/i.test(text(n))),
  );
  assert.equal(x.root().dlnaContext().allowed, true);
  await click(x.h.id("dlna-open-files"));
  assert.equal(x.root().tab.value, "files");
  x.state.canManageAccounts = false;
  x.state.canWrite = false;
  await x.root().publishState(structuredClone(x.state));
  await flush();
  assert.equal(x.root().navigate("dlna"), false);
  assert.notEqual(x.root().tab.value, "dlna");
});
test("actual App separately seals multiple module receipts; same-owner new session cannot restore execution", async (t) => {
  const x = setup(t);
  await flush();
  x.root().navigate("dlna");
  await flush();
  const events = x.root().dlnaEvents(),
    key = {
      module: "dlna",
      planId: "d".repeat(48),
      digest: "e".repeat(64),
      operation: "dlna.start",
      version: 7,
      moduleVersion: 0,
      ownerStamp: x.state.ownerStamp,
      identityVersion: 4,
    };
  const detached = {
    ...key,
    name: "media",
    resources: [
      {
        ID: "f-" + "a".repeat(32),
        Version: "b".repeat(64),
        Title: "owned.wav",
        MIME: "audio/wav",
        Size: 1024,
        ETag: "b".repeat(64),
        Modified: "0001-01-01T00:00:00Z",
      },
    ],
    jobId: "",
    jobAt: "",
    state: "unknown",
  };
  events.recovery({
    receipts: [detached, { ...detached, planId: "c".repeat(48) }],
  });
  events.receipts([key, { ...key, planId: "c".repeat(48) }]);
  events["mutation-state"](false, true, false);
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 2);
  const j = {
    id: "f".repeat(48),
    planId: key.planId,
    service: "media",
    digest: key.digest,
    operation: key.operation,
    actor: "a".repeat(64),
    status: "succeeded",
    version: 7,
    at: "2026-11-17T00:00:00Z",
  };
  x.state.jobs = [{ ...j, digest: "0".repeat(64) }];
  await x.root().publishState(structuredClone(x.state));
  await flush();
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 2);
  x.state.sessionStamp = "f".repeat(64);
  x.state.identityVersion = 5;
  x.state.jobs = [j];
  await x.root().publishState(structuredClone(x.state));
  await flush();
  // A public state row is not the original authority-bound receipt endpoint.
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 2);
  x.receiptReplies[key.planId] = j;
  await click(x.h.id("dlna-evidence-" + key.planId));
  await click(x.h.id("dlna-check"));
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 1);
  assert.equal(x.root().mutations.unknown, true);
  events.receipts([]);
  events["mutation-state"](false, false, false); // old session closures have no authority
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 1);
  assert.equal(text(x.h.id("dlna-review")).includes("Confirm & apply"), false);
  assert.ok(
    x.calls
      .filter((c) => c.path === "dlna/receipt")
      .every((c) => !Object.hasOwn(c.body, "key")),
  );
});

test("actual App ledger settles OIDC independently without erasing a DLNA unknown", async (t) => {
  const x = setup(t);
  await flush();
  x.root().navigate("dlna");
  await flush();
  const dlna = {
    module: "dlna",
    planId: "d".repeat(48),
    digest: "e".repeat(64),
    operation: "dlna.start",
    version: 7,
    moduleVersion: 0,
    ownerStamp: x.state.ownerStamp,
    identityVersion: 4,
  };
  x.root().dlnaEvents().receipts([dlna]);
  x.root().navigate("auth");
  await flush();
  const oidc = {
    module: "oidc",
    planId: "c".repeat(48),
    digest: "a".repeat(64),
    operation: "identity.oidc.mapping",
    version: 7,
    ownerStamp: x.state.ownerStamp,
    identityVersion: 4,
  };
  x.root().oidcEvents().evidence(oidc);
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 1);
  assert.equal(x.root().mutations.modules.oidc.evidence.length, 1);
  x.state.jobs = [
    {
      id: "f".repeat(48),
      planId: oidc.planId,
      digest: oidc.digest,
      operation: oidc.operation,
      actor: "actor-" + "a".repeat(24),
      version: 7,
      at: "2026-11-17T00:00:00Z",
      status: "succeeded",
    },
  ];
  await x.root().publishState(structuredClone(x.state));
  await flush();
  assert.equal(x.root().mutations.modules.oidc.evidence.length, 0);
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 1);
  assert.equal(x.root().mutations.unknown, true);
});

test("actual App mounts real WebDAV and Rclone owner workspaces without losing existing file or local-auth routes", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-webdav"));
  await flush();
  assert.equal(x.root().tab.value, "webdav");
  assert.ok(x.h.id("webdav-heading"));
  assert.ok(x.calls.some((c) => c.path === "webdav/resources"));
  await click(x.h.id("nav-rclone"));
  await flush();
  assert.equal(x.root().tab.value, "rclone");
  assert.ok(x.h.id("rclone-heading"));
  assert.ok(x.calls.some((c) => c.path === "rclone/capability"));
  await click(x.h.id("rclone-open-files"));
  assert.equal(x.root().tab.value, "files");
  x.state.canManageAccounts = false;
  x.state.canWrite = false;
  await x.root().publishState(structuredClone(x.state));
  await flush();
  assert.equal(x.root().navigate("webdav"), false);
  assert.equal(x.root().navigate("rclone"), false);
});

async function waitFor(check: () => boolean) {
  for (let i = 0; i < 60; i++) {
    await flush();
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  assert.ok(check(), "bounded mounted async state");
}
async function submitAt(x: ReturnType<typeof setup>, id: string) {
  const button = x.h.id(id),
    form = x.h.nodes().find((n) => n.type === "form" && n.contains(button));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
function reviewApply(x: ReturnType<typeof setup>, id: string) {
  const frame = x.h.id(id),
    walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
  const b = walk(frame).find(
    (n) => n.type === "button" && text(n).trim() === messages.en.execute,
  );
  assert.ok(b);
  return b;
}
test("actual App forwards Rclone actual-dispatch hook and clears only fresh owner-qualified terminal proof", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().navigate("rclone");
  await waitFor(
    () =>
      !!x.h
        .id("rclone-source")
        .options?.some((n) => n.props.value === ownedFile.id),
  );
  await set(x.h.id("rclone-source"), ownedFile.id);
  await submitAt(x, "rclone-preview");
  await waitFor(() => x.h.nodes().some((n) => n.props.id === "rclone-review"));
  await click(reviewApply(x, "rclone-review"));
  await waitFor(() => x.calls.some((c) => c.path === "rclone/receipt"));
  assert.equal(x.calls.filter((c) => c.path === "rclone/execute").length, 1);
  assert.equal(
    x.calls.find((c) => c.path === "rclone/execute").body.confirm,
    true,
  );
  assert.equal(x.root().rcloneRecoveries.value.length, 0);
  assert.equal(x.root().mutations.modules.rclone.evidence.length, 0);
  assert.equal(x.root().mutations.unknown, false);
});
test("actual App WebDAV initialize uses explicit review and fresh owner receipt before settlement", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().navigate("webdav");
  await flush();
  await set(x.h.id("webdav-init-service"), "private-dav");
  await set(x.h.id("webdav-init-users"), "alice");
  await submitAt(x, "webdav-init-preview");
  assert.ok(x.h.id("webdav-review"));
  await click(reviewApply(x, "webdav-review"));
  await waitFor(() =>
    x.calls.some((c) => c.path === "webdav/initialize/receipt"),
  );
  assert.equal(
    x.calls.filter((c) => c.path === "webdav/initialize/execute").length,
    1,
  );
  assert.equal(x.root().webdavRecovery.value.length, 0);
  assert.equal(x.root().mutations.modules.webdav.evidence.length, 0);
  assert.equal(x.root().mutations.unknown, false);
  await waitFor(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "webdav-select-dav-" + "2".repeat(32)),
  );
  x.root().webdavEvents()["open-tls"]();
  await flush();
  assert.equal(x.root().tab.value, "web");
});

test("actual App preserves four-module unknown arrays across new session and independently checks only original endpoints", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  const a = await rcloneFixture(),
    b = await rcloneFixture("b");
  for (const p of [a, b]) {
    p.version = 7;
    p.identityVersion = 4;
    p.digest = await rcloneReviewDigest(p);
  }
  const aj = { ...rcloneReceipt(a), version: 7 },
    bj = { ...rcloneReceipt(b, "unknown"), version: 7 };
  const ra = { ...recoveryFromReview(a, x.state.ownerStamp), jobId: aj.id },
    rb = { ...recoveryFromReview(b, x.state.ownerStamp), jobId: bj.id };
  x.root().navigate("rclone");
  await flush();
  x.root().rcloneEvents().unresolved([ra, rb]);
  x.root().navigate("webdav");
  await flush();
  const dav = {
    module: "webdav",
    planId: "3".repeat(48),
    digest: "5".repeat(64),
    operation: "webdav.initialize",
    version: 7,
    ownerStamp: x.state.ownerStamp,
    identityVersion: 4,
    service: "private-dav",
  };
  x.root()
    .webdavEvents()
    .recovery([
      dav,
      {
        ...dav,
        planId: "9".repeat(48),
        digest: "8".repeat(64),
        service: "other-dav",
      },
    ]);
  x.root().navigate("dlna");
  await flush();
  x.root()
    .dlnaEvents()
    .receipts([
      {
        module: "dlna",
        planId: "d".repeat(48),
        digest: "e".repeat(64),
        operation: "dlna.start",
        version: 7,
        moduleVersion: 0,
        ownerStamp: x.state.ownerStamp,
        identityVersion: 4,
      },
    ]);
  x.root().navigate("auth");
  await flush();
  x.root()
    .oidcEvents()
    .evidence({
      module: "oidc",
      planId: "c".repeat(48),
      digest: "a".repeat(64),
      operation: "identity.oidc.mapping",
      version: 7,
      ownerStamp: x.state.ownerStamp,
      identityVersion: 4,
    });
  x.state.sessionStamp = "f".repeat(64);
  x.state.identityVersion = 5;
  await x.root().publishState(structuredClone(x.state));
  await flush();
  assert.deepEqual(
    Object.fromEntries(
      ["oidc", "dlna", "rclone", "webdav"].map((k) => [
        k,
        x.root().mutations.modules[k].evidence.length,
      ]),
    ),
    { oidc: 1, dlna: 1, rclone: 2, webdav: 2 },
  );
  x.root().navigate("rclone");
  await flush();
  x.receiptReplies[aj.id] = aj;
  await waitFor(() =>
    x.h
      .nodes()
      .some((n) => n.props.id === "rclone-result" && !n.props.disabled),
  );
  await click(x.h.id("rclone-result"));
  await waitFor(() => x.root().rcloneRecoveries.value.length === 1);
  assert.equal(x.root().mutations.modules.rclone.evidence.length, 1);
  assert.equal(x.root().rcloneRecoveries.value[0].identityVersion, 4);
  x.root().navigate("webdav");
  await flush();
  await click(x.h.id("webdav-check-" + dav.planId));
  await waitFor(() => x.root().webdavRecovery.value.length === 1);
  assert.equal(x.root().mutations.modules.webdav.evidence.length, 1);
  assert.equal(x.root().mutations.modules.dlna.evidence.length, 1);
  assert.equal(x.root().mutations.modules.oidc.evidence.length, 1);
  assert.equal(x.root().mutations.unknown, true);
  assert.equal(x.calls.filter((c) => /\/execute$/.test(c.path)).length, 0);
});
test("a typed family public Job cannot settle a legacy module by a reused plan ID alone", async (t) => {
  const x = setup(t);
  await flush();
  const p = await rcloneFixture();
  const events = x.root().moduleEvents("certificate");
  events.receipt(p.id);
  events["mutation-state"](false, true, false);
  x.state.jobs = [rcloneReceipt(p)];
  await events.refresh();
  await flush();
  assert.equal(x.root().mutations.modules.certificate.unknown, true);
  assert.equal(x.root().mutations.modules.certificate.receipt, p.id);
});
