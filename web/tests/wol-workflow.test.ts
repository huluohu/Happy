/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic contract responses and mounted Vue host. */
import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, readFileSync } from "node:fs";
import { harness, flush } from "./auth-static-harness.ts";
const id = "a".repeat(48),
  jobId = "b".repeat(48),
  digest = "d".repeat(64);
const config = {
  mac: "02:11:22:33:44:55",
  interfaceName: "synthetic0",
  sourceIPv4: "192.168.12.2",
  subnetCIDR: "192.168.12.0/24",
  mode: "unicast",
  destinationIPv4: "192.168.12.3",
  port: 9,
} as const;
const plan = () => ({
  id,
  actor: "synthetic-owner",
  identityVersion: 2,
  version: 3,
  operation: "wol.send",
  before: { kind: "wol", name: "synthetic", enabled: true, wol: { ...config } },
  after: { kind: "wol", name: "synthetic", enabled: true, wol: { ...config } },
  expires: "2099-01-01T00:00:00Z",
  digest,
  cancelled: false,
  wol: {
    target: {
      config: { ...config },
      interfaceIndex: 2,
      payloadBytes: 102,
      datagrams: 1,
    },
    frontier: {
      ordinal: 0,
      unknownCount: 0,
      unknownDigest: digest,
      latestUnknownJobId: "",
    },
    unknownAcknowledged: false,
  },
});
const job = (status = "running", code = "") => ({
  id: jobId,
  planId: id,
  operation: "wol.send",
  service: "synthetic",
  actor: "synthetic-owner",
  digest,
  version: 3,
  at: "2026-11-09T00:00:00Z",
  status,
  ...(code ? { code } : {}),
  wol: { review: plan().wol, ordinal: 1 },
});

import { messages, localeKeys } from "../src/locales.ts";
import themes from "../src/themes.json" with { type: "json" };
const cleanups: (() => void)[] = [];
test.afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});
const exists = existsSync(new URL("../src/WOLView.vue", import.meta.url));
test("management renderer must exist", () => assert.ok(exists));
function setup(override?: (path: string, body: any) => any) {
  const calls: { path: string; body: any }[] = [];
  const props: any = {
    state: {
      schema: 18,
      version: 3,
      appliedVersion: 3,
      identityVersion: 2,
      sessionStamp: "1".repeat(64),
      ownerStamp: "2".repeat(64),
      canManageAccounts: true,
      canEditProfile: true,
      canManageIcons: true,
      canManageSchedules: true,
      canManageAccessLog: true,
      canConfigurePrivateNetwork: true,
      canConfigureBackendDNS: true,
      privateNetworkBlocked: false,
      audit: [],
      canWrite: true,
      writeBlocked: false,
      services: [plan().after],
      jobs: [],
      snapshots: [],
      runtime: {},
    },
    locale: "en",
    active: true,
    blocked: false,
    owner: true,
    recovery: null,
  };
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    const r = override?.(path, body);
    if (r !== undefined) return r;
    if (path === "wol/send-preview") return plan();
    if (path === "wol/send-execute") return job();
    if (path === "wol/send-result")
      return {
        job: job("unknown", "interrupted"),
        deviceState: "unverified",
        unknownReview: { id: "c".repeat(48), expires: "2099-01-01T00:00:00Z" },
      };
    if (path === "wol/unknown-acknowledge")
      return { id: "e".repeat(48), expires: "2099-01-01T00:00:00Z" };
    if (path === "state") return props.state;
    return {};
  });
  const v = h.mount("WOLView.vue", props);
  cleanups.push(() => v.app.unmount());
  return { h, v, calls, props };
}
if (exists) {
  test("interfaces are explicit; double Execute and preference/navigation changes never replay", async () => {
    const { h, v, calls } = setup();
    await flush();
    assert.equal(calls.length, 0);
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    assert.ok(h.id("wol-review"));
    const execute = h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!;
    assert.ok(execute);
    const request = execute.props.onClick();
    execute.props.onClick();
    await request;
    await flush();
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
    v.props.locale = "fr";
    v.props.active = false;
    await flush();
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
  });
  test("lost response discovery requires typed read and cannot use state alone", async () => {
    const { h, v, calls } = setup((path) =>
      path === "wol/send-execute"
        ? Promise.reject(new Error("lost"))
        : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!
      .props.onClick();
    await flush();
    v.props.state.jobs = [job("succeeded", "wol_socket_accepted")];
    await flush();
    assert.ok(h.id("wol-check-original"));
    await h.id("wol-check-original").props.onClick();
    await flush();
    assert.equal(calls.filter((c) => c.path === "wol/send-result").length, 1);
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
  });
  test("fresh unknown read, separate acknowledgement, new preview, explicit execute", async () => {
    const { h, v, calls } = setup();
    v.props.state.jobs = [job("unknown", "interrupted")];
    await flush();
    await h.id("wol-read-" + job().id).props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/send-result");
    await h.id("wol-acknowledge").props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/unknown-acknowledge");
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/send-preview");
    assert.equal(calls.at(-1)?.body.acknowledgmentId, "e".repeat(48));
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
  });
  test("cancel restores launching focus and retains local draft", async () => {
    const { h, calls } = setup();
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    const cancel = h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel)!;
    await cancel.props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "cancel");
    assert.equal(h.focused, "wol-send-synthetic");
  });
  test("six locales/four themes render boundary without claiming a device woke", async () => {
    assert.ok(themes);
    for (const locale of localeKeys) {
      for (const theme of Object.keys(themes.themes)) {
        const { h, v, calls } = setup();
        v.props.locale = locale;
        v.props.owner = false;
        v.props["data-theme"] = theme;
        await flush();
        assert.ok(
          h.nodes().some((n) => n.text === messages[locale].wolReadonly),
        );
        assert.equal(calls.length, 0);
        assert.equal(h.storage.length, 0);
      }
    }
  });
  test("generic reconciliation explicitly excludes wol.send", () => {
    const source = readFileSync(
      new URL("../src/App.vue", import.meta.url),
      "utf8",
    );
    assert.match(source, /j\.operation !== "wol\.send"/);
  });
  test("passive save has no interface request and uses generic preview", async () => {
    const { h, calls } = setup((path, body) =>
      path === "preview"
        ? { ...plan(), operation: "wol.configure", wol: undefined, after: body }
        : undefined,
    );
    await h.id("wol-edit-synthetic").props.onClick();
    await flush();
    const form = h.nodes().find((n) => n.type === "form")!;
    await form.props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(
      calls.map((c) => c.path),
      ["preview"],
    );
    assert.deepEqual(calls[0]!.body.wol, config);
  });
}
if (exists) {
  test("history inspection remains read-only without abandoning the original receipt", async () => {
    const { h, v, calls } = setup((path) =>
      path === "wol/send-execute"
        ? Promise.reject(new Error("lost"))
        : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!
      .props.onClick();
    await flush();
    const other = {
      ...job("unknown", "interrupted"),
      planId: "f".repeat(48),
      id: "e".repeat(48),
    };
    v.props.state.jobs = [other];
    await flush();
    assert.equal(h.id("wol-read-" + other.id).props.disabled, false);
    await h.id("wol-read-" + other.id).props.onClick();
    await flush();
    assert.equal(calls.filter((c) => c.path === "wol/send-result").length, 1);
    assert.ok(h.nodes().some((n) => n.text?.includes(plan().id)));
  });
  test("read-only restoration only reads its bound original and cannot send or acknowledge", async () => {
    const { h, v, calls } = setup();
    v.app.unmount();
    cleanups.pop();
    const recovery = {
      send: {
        planId: plan().id,
        service: "synthetic",
        version: 3,
        digest: plan().digest,
        review: plan().wol,
        jobId: job().id,
        at: job().at,
      },
      configuration: null,
    };
    const mounted = h.mount("WOLView.vue", {
      ...v.props,
      owner: false,
      recovery,
    });
    cleanups.push(() => mounted.app.unmount());
    await flush();
    assert.equal(h.id("wol-send-synthetic").props.disabled, true);
    await h.id("wol-check-original").props.onClick();
    await flush();
    assert.deepEqual(
      calls.map((c) => c.path),
      ["wol/send-result"],
    );
    assert.equal(
      h.nodes().some((n) => n.props.id === "wol-acknowledge"),
      false,
    );
  });
  test("requested cancellation never relabels running or accepted as not sent", async () => {
    const { h, calls } = setup((path) =>
      path === "wol/send-cancel"
        ? { jobId: job().id, cancelRequested: true }
        : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!
      .props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.wolCancelSend)!
      .props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/send-cancel");
    assert.ok(h.nodes().some((n) => n.text === messages.en.wolCancelRequested));
    assert.equal(
      h.nodes().some((n) => n.text === messages.en.wolNotSent),
      false,
    );
  });
  test("cancellation cannot steal newer focus or restore a navigated review", async () => {
    let resolve: any;
    const { h, v } = setup((path) =>
      path === "cancel" ? new Promise((r) => (resolve = r)) : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    const p = h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel)!
      .props.onClick();
    await flush();
    h.id("wol-mac").focus();
    resolve({});
    await p;
    await flush();
    assert.equal(h.focused, "wol-mac");
    v.props.active = false;
    await flush();
    assert.equal(
      h.nodes().some((n) => n.props.id === "wol-review"),
      false,
    );
  });
  test("known persistence fence has no relogin promise and blocks reads and mutation", async () => {
    const { h, v, calls } = setup();
    v.props.state.writeBlocked = true;
    await flush();
    assert.ok(h.nodes().some((n) => n.text === messages.en.wolPersistence));
    assert.equal(h.id("wol-send-synthetic").props.disabled, true);
    assert.equal(h.id("wol-interface-refresh").props.disabled, true);
    await h.id("wol-send-synthetic").props.onClick();
    assert.equal(calls.length, 0);
  });
  test("preference changes preserve invalid drafts; first invalid field receives focus", async () => {
    const { h, v, calls } = setup();
    h.id("wol-mac").props["onUpdate:modelValue"](" bad value ");
    await flush();
    v.props.locale = "fr";
    v.props["data-theme"] = "yaolu";
    await flush();
    assert.equal(h.id("wol-mac").value, " bad value ");
    const form = h.nodes().find((n) => n.type === "form")!;
    await form.props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(h.focused, "wol-name");
    assert.equal(h.id("wol-name").props["aria-invalid"], true);
    assert.equal(calls.length, 0);
  });
}
if (exists) {
  test("expired unsubmitted review releases only local approval and preserves the draft", async () => {
    const { h, calls } = setup((path) =>
      path === "wol/send-preview"
        ? { ...plan(), expires: new Date(Date.now() + 1000).toISOString() }
        : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    assert.ok(h.id("wol-review"));
    await new Promise((r) => setTimeout(r, 1100));
    await flush();
    assert.equal(
      h.nodes().some((n) => n.props.id === "wol-review"),
      false,
    );
    assert.equal(h.id("wol-send-synthetic").props.disabled, false);
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
  });
}
if (exists) {
  test("cancel restores after browser removal returns focus to body", async () => {
    let resolve: any;
    const { h } = setup((path) =>
      path === "cancel" ? new Promise((r) => (resolve = r)) : undefined,
    );
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    const request = h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel)!
      .props.onClick();
    await flush();
    const doc = h.id("wol-name").getRootNode();
    doc.activeElement = doc.body;
    resolve({});
    await request;
    await flush();
    assert.equal(h.focused, "wol-send-synthetic");
  });
}
if (exists) {
  const tamperedHistory: {
    name: string;
    known: boolean;
    alter: (j: any) => any;
  }[] = [
    {
      name: "digest",
      known: false,
      alter: (j) => ({ ...j, digest: "f".repeat(64) }),
    },
    {
      name: "review",
      known: false,
      alter: (j) => ({
        ...j,
        wol: {
          ...j.wol,
          review: {
            ...j.wol.review,
            target: { ...j.wol.review.target, interfaceIndex: 3 },
          },
        },
      }),
    },
    {
      name: "service",
      known: false,
      alter: (j) => ({ ...j, service: "foreign" }),
    },
    { name: "version", known: false, alter: (j) => ({ ...j, version: 4 }) },
    {
      name: "known job ID",
      known: true,
      alter: (j) => ({ ...j, id: "f".repeat(48) }),
    },
    {
      name: "known job time",
      known: true,
      alter: (j) => ({ ...j, at: "2026-11-10T00:00:00Z" }),
    },
  ];
  for (const { name, known, alter } of tamperedHistory) {
    test(
      "review I1: same-plan history cannot replace sealed " + name,
      async () => {
        const changed = alter(job("succeeded", "wol_socket_accepted"));
        const { h, v, calls } = setup((path) =>
          path === "wol/send-execute" && !known
            ? Promise.reject(new Error("lost response"))
            : path === "wol/send-result"
              ? { job: changed, deviceState: "unverified" }
              : undefined,
        );
        let recovery: any;
        const receipts: string[] = [];
        v.props.onRecovery = (r: any) => {
          recovery = r ? JSON.parse(JSON.stringify(r)) : null;
        };
        v.props.onReceipt = (r: string) => receipts.push(r);
        await h.id("wol-send-synthetic").props.onClick();
        await flush();
        await h
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.execute)!
          .props.onClick();
        await flush();
        const original = JSON.parse(JSON.stringify(recovery.send));
        v.props.state.jobs = [changed];
        await flush();
        await h.id("wol-read-" + changed.id).props.onClick();
        await flush();
        assert.deepEqual(
          recovery.send,
          original,
          "original authority bindings cannot be replaced by history",
        );
        assert.equal(
          receipts.at(-1),
          plan().id,
          "the original mutation receipt remains held",
        );
        assert.equal(h.id("wol-send-synthetic").props.disabled, true);
        assert.equal(
          calls.filter((c) => c.path === "wol/send-execute").length,
          1,
        );
      },
    );
  }
  test("review I1: same-plan duplicate history rows cannot bypass unique-job discovery", async () => {
    const { h, v } = setup((path) =>
      path === "wol/send-result"
        ? {
            job: job("succeeded", "wol_socket_accepted"),
            deviceState: "unverified",
          }
        : undefined,
    );
    let recovery: any;
    const receipts: string[] = [];
    v.props.onRecovery = (r: any) =>
      (recovery = r ? JSON.parse(JSON.stringify(r)) : null);
    v.props.onReceipt = (r: string) => receipts.push(r);
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!
      .props.onClick();
    await flush();
    const original = JSON.parse(JSON.stringify(recovery.send));
    v.props.state.jobs = [job(), job()];
    await flush();
    await h.id("wol-read-" + job().id).props.onClick();
    await flush();
    assert.deepEqual(recovery.send, original);
    assert.equal(receipts.at(-1), plan().id);
    assert.equal(h.id("wol-send-synthetic").props.disabled, true);
  });
  test("review I2: paged older unknown remains explicitly readable after reload without executing", async () => {
    const { h, v, calls } = setup();
    const later = Array.from({ length: 20 }, (_, i) => ({
      ...job("succeeded", "wol_socket_accepted"),
      id: (i + 1).toString(16).padStart(48, "0"),
      planId: (i + 101).toString(16).padStart(48, "0"),
      service: "other" + i,
    }));
    v.props.state.jobs = [job("unknown", "interrupted"), ...later];
    await flush();
    assert.equal(calls.length, 0);
    assert.equal(
      h
        .nodes()
        .filter(
          (n) =>
            n.type === "button" &&
            String(n.props.id ?? "").startsWith("wol-read-"),
        ).length,
      20,
    );
    await h.id("wol-history-next").props.onClick();
    await flush();
    assert.equal(
      calls.length,
      0,
      "paging is local, not an automatic read or send",
    );
    assert.equal(
      h
        .nodes()
        .filter(
          (n) =>
            n.type === "button" &&
            String(n.props.id ?? "").startsWith("wol-read-"),
        ).length,
      1,
    );
    await h.id("wol-read-" + job().id).props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/send-result");
    await h.id("wol-acknowledge").props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/unknown-acknowledge");
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    assert.equal(calls.at(-1)?.path, "wol/send-preview");
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
  });
  for (const initialName of ["", "new-device"]) {
    test(
      "review minor: list toggle leaves unrelated draft name editable: " +
        (initialName || "blank"),
      async () => {
        const { h, calls } = setup((path, body) =>
          path === "preview"
            ? {
                ...plan(),
                operation: "wol.configure",
                wol: undefined,
                after: body,
              }
            : path === "execute"
              ? {
                  ...job("succeeded"),
                  operation: "wol.configure",
                  version: 4,
                  wol: undefined,
                }
              : undefined,
        );
        h.id("wol-name").props["onUpdate:modelValue"](initialName);
        await flush();
        await h
          .nodes()
          .find(
            (n) => n.type === "button" && n.text === messages.en.wolDisable,
          )!
          .props.onClick();
        await flush();
        await h
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.execute)!
          .props.onClick();
        await flush();
        assert.equal(h.id("wol-name").value, initialName);
        assert.equal(h.id("wol-name").props.readonly, false);
        assert.deepEqual(
          calls.map((c) => c.path),
          ["preview", "execute"],
        );
      },
    );
  }
}

async function uncertainSend(override?: (path: string, body: any) => any) {
  const x = setup((path, body) => {
    if (path === "wol/send-execute") return Promise.reject(new Error("lost"));
    if (path === "cancel")
      return override?.(path, body) ?? { status: "cancelled" };
    return override?.(path, body);
  });
  x.h.id("wol-name").props["onUpdate:modelValue"]("preserved-draft");
  await flush();
  await x.h.id("wol-send-synthetic").props.onClick();
  await flush();
  await x.h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute)!
    .props.onClick();
  await flush();
  return x;
}

test("explicit non-admission proof cancels original plan before full state and requires fresh approval", async () => {
  const { h, v, calls } = await uncertainSend();
  const before = calls.length;
  v.props.locale = "fr";
  await flush();
  v.props.active = false;
  await flush();
  v.props.active = true;
  await flush();
  assert.equal(calls.length, before, "no automatic cancellation or read");
  const button = h.id("wol-cancel-check");
  assert.ok(
    button,
    "uncertain unbound send has explicit cancel-and-check action",
  );
  const pending = button.props.onClick();
  button.props.onClick();
  await pending;
  await flush();
  assert.deepEqual(
    calls.slice(before).map((c) => c.path),
    ["cancel", "state"],
  );
  assert.equal(calls[before]!.body.planId, id);
  assert.equal(
    h.nodes().some((n) => n.props.id === "wol-check-original"),
    false,
  );
  assert.ok(h.nodes().some((n) => n.text === messages.fr.wolNotAdmitted));
  assert.equal(h.id("wol-name").value, "preserved-draft");
  assert.equal(h.id("wol-send-synthetic").props.disabled, false);
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
  assert.equal(calls.filter((c) => c.path === "wol/send-preview").length, 1);
  await h.id("wol-send-synthetic").props.onClick();
  await flush();
  assert.ok(h.id("wol-review"));
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
});

test("admitted-first cancellation retains original context until sealed typed read", async () => {
  const { h, v, calls } = await uncertainSend();
  v.props.state.jobs = [job("unknown", "interrupted")];
  await flush();
  await h.id("wol-cancel-check").props.onClick();
  await flush();
  assert.deepEqual(
    calls.slice(-3).map((c) => c.path),
    ["cancel", "state", "wol/send-result"],
  );
  assert.equal(calls.at(-1)!.body.jobId, jobId);
  assert.ok(h.id("wol-check-original"));
  assert.ok(h.id("wol-acknowledge"));
  assert.equal(
    h.nodes().some((n) => n.text === messages.en.wolNotAdmitted),
    false,
  );
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
});

for (const failure of [
  "cancel-error",
  "cancel-timeout",
  "malformed-cancel",
  "missing-jobs",
  "partial-state",
  "fenced-state",
  "other-session",
  "other-owner",
  "other-identity",
  "scoped-state",
  "malformed-job",
  "same-plan-tampering",
  "missing-retained-job",
]) {
  test("cancel-and-check retains uncertainty on " + failure, async () => {
    const context: { props?: any } = {};
    const { h, v, calls } = await uncertainSend((path) => {
      if (path === "cancel") {
        if (failure === "cancel-error" || failure === "cancel-timeout")
          return Promise.reject(new Error(failure));
        if (failure === "malformed-cancel")
          return { status: "cancelled", extra: true };
      }
      if (path === "state") {
        const state = structuredClone(context.props.state);
        if (failure === "missing-jobs") delete state.jobs;
        if (failure === "partial-state") return { jobs: [] };
        if (failure === "fenced-state") state.writeBlocked = true;
        if (failure === "other-session") state.sessionStamp = "3".repeat(64);
        if (failure === "other-owner") state.ownerStamp = "4".repeat(64);
        if (failure === "other-identity") state.identityVersion++;
        if (failure === "scoped-state") state.canManageAccounts = false;
        if (failure === "malformed-job") state.jobs = [{}];
        if (failure === "same-plan-tampering")
          state.jobs = [{ ...job(), digest: "f".repeat(64) }];
        if (failure === "missing-retained-job") state.jobs = [];
        return state;
      }
    });
    context.props = v.props;
    if (failure === "missing-retained-job") {
      context.props.state.jobs = [job()];
      await flush();
    }
    await h.id("wol-cancel-check").props.onClick();
    await flush();
    assert.ok(h.id("wol-check-original"));
    assert.equal(h.id("wol-send-synthetic").props.disabled, true);
    assert.equal(
      h.nodes().some((n) => n.text === messages.en.wolNotAdmitted),
      false,
    );
    assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
    assert.equal(calls.filter((c) => c.path === "wol/send-result").length, 0);
    if (failure.startsWith("cancel-") || failure === "malformed-cancel")
      assert.equal(calls.filter((c) => c.path === "state").length, 0);
  });
}

for (const change of ["session", "owner", "identity", "route", "unmount"]) {
  test(
    "late cancel-and-check cannot publish or continue after " + change,
    async () => {
      let resolve!: (value: any) => void;
      const waiting = new Promise((r) => (resolve = r));
      const { h, v, calls } = await uncertainSend((path) =>
        path === "cancel" ? waiting : undefined,
      );
      const pending = h.id("wol-cancel-check").props.onClick();
      await flush();
      if (change === "session") v.props.state.sessionStamp = "3".repeat(64);
      if (change === "owner") v.props.owner = false;
      if (change === "identity") v.props.state.identityVersion++;
      if (change === "route") v.props.active = false;
      if (change === "unmount") v.app.unmount();
      await flush();
      resolve({ status: "cancelled" });
      await pending;
      await flush();
      assert.equal(calls.filter((c) => c.path === "state").length, 0);
      assert.equal(
        calls.filter((c) => c.path === "wol/send-execute").length,
        1,
      );
      if (change !== "unmount") assert.ok(h.id("wol-check-original"));
    },
  );
}

test("old-profile unknown can be read and acknowledged before new-profile preview with same MAC", async () => {
  const { h, v, calls } = setup((path) =>
    path === "wol/send-preview"
      ? {
          ...plan(),
          before: { ...plan().before, name: "current" },
          after: { ...plan().after, name: "current" },
          wol: {
            ...plan().wol,
            frontier: {
              ordinal: 1,
              unknownCount: 1,
              unknownDigest: digest,
              latestUnknownJobId: jobId,
            },
            unknownAcknowledged: true,
          },
        }
      : undefined,
  );
  v.props.state.services = [{ ...plan().after, name: "current" }];
  v.props.state.jobs = [job("unknown", "interrupted")];
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "wol-send-synthetic"),
    false,
  );
  await h.id("wol-read-" + jobId).props.onClick();
  await flush();
  await h.id("wol-acknowledge").props.onClick();
  await flush();
  await h.id("wol-send-current").props.onClick();
  await flush();
  assert.ok(h.id("wol-review"));
  assert.equal(calls.at(-1)!.body.name, "current");
  assert.equal(calls.at(-1)!.body.acknowledgmentId, "e".repeat(48));
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
  assert.equal(v.props.state.jobs[0].status, "unknown");
});

test("full state schema must be an integer, not a numeric string", async () => {
  const context: { state?: any } = {};
  const { h, v } = await uncertainSend((path) =>
    path === "state" ? { ...context.state, schema: "18" } : undefined,
  );
  context.state = v.props.state;
  await h.id("wol-cancel-check").props.onClick();
  await flush();
  assert.ok(
    h.id("wol-check-original"),
    "malformed schema cannot release original uncertainty",
  );
});

for (const step of ["state", "wol/send-result"]) {
  test(
    "late " +
      step +
      " cannot release original uncertainty after session changes",
    async () => {
      let resolve!: (v: any) => void;
      const wait = new Promise((r) => (resolve = r));
      const { h, v, calls } = await uncertainSend((path) =>
        path === step ? wait : undefined,
      );
      if (step === "wol/send-result")
        v.props.state.jobs = [job("unknown", "interrupted")];
      await flush();
      const pending = h.id("wol-cancel-check").props.onClick();
      await flush();
      v.props.state.sessionStamp = "3".repeat(64);
      await flush();
      resolve(
        step === "state"
          ? { ...v.props.state, sessionStamp: "1".repeat(64) }
          : {
              job: job("succeeded", "wol_socket_accepted"),
              deviceState: "unverified",
            },
      );
      await pending;
      await flush();
      assert.ok(h.id("wol-check-original"));
      assert.equal(
        calls.filter((c) => c.path === "wol/send-execute").length,
        1,
      );
      assert.equal(
        h.nodes().some((n) => n.text === messages.en.wolNotAdmitted),
        false,
      );
    },
  );
}

for (const field of ["canManageAccounts", "canWrite", "writeBlocked"]) {
  test(
    "transient authority loss cannot restore a pending cancellation proof: " +
      field,
    async () => {
      let resolve!: (v: unknown) => void;
      const wait = new Promise((r) => (resolve = r));
      const { h, v, calls } = await uncertainSend((path) =>
        path === "cancel" ? wait : undefined,
      );
      const pending = h.id("wol-cancel-check").props.onClick();
      await flush();
      const before = v.props.state[field];
      v.props.state[field] = !before;
      await flush();
      v.props.state[field] = before;
      await flush();
      resolve({ status: "cancelled" });
      await pending;
      await flush();
      assert.equal(calls.filter((c) => c.path === "state").length, 0);
      assert.ok(h.id("wol-check-original"));
    },
  );
}

for (const invalidKind of [false, true]) {
  test(
    "fix1 mounted mixed legacy TCP/WoL recovery " +
      (invalidKind
        ? "rejects null kind"
        : "releases only cancelled original context"),
    async () => {
      const fixture = JSON.parse(
        readFileSync(
          new URL(
            "./fixtures/wol-cancel-mixed-legacy-state.json",
            import.meta.url,
          ),
          "utf8",
        ),
      );
      // The response bytes stay unchanged; only the synthetic preview clock is
      // moved forward so a mounted test never relies on the capture's expiry.
      const preview = { ...fixture.plan, expires: "2099-01-01T00:00:00Z" };
      const response = structuredClone(fixture.state);
      if (invalidKind)
        response.services.find((s: any) => s.name === "legacy-tcp").kind = null;
      const { h, v, calls } = setup((path) => {
        if (path === "wol/send-preview") return preview;
        if (path === "wol/send-execute")
          return Promise.reject(new Error("lost"));
        if (path === "cancel") return { status: "cancelled" };
        if (path === "state") return response;
      });
      v.props.state = structuredClone(fixture.state);
      await flush();
      h.id("wol-name").props["onUpdate:modelValue"]("preserved-mixed-draft");
      await h.id("wol-send-sleeping-device").props.onClick();
      await flush();
      await h
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!
        .props.onClick();
      await flush();
      const before = calls.length;
      await h.id("wol-cancel-check").props.onClick();
      await flush();
      assert.deepEqual(
        calls.slice(before).map((c) => c.path),
        ["cancel", "state"],
      );
      assert.equal(calls[before]!.body.planId, fixture.plan.id);
      assert.equal(
        h.nodes().some((n) => n.props.id === "wol-check-original"),
        invalidKind,
      );
      assert.equal(
        h.nodes().some((n) => n.text === messages.en.wolNotAdmitted),
        !invalidKind,
      );
      assert.equal(h.id("wol-name").value, "preserved-mixed-draft");
      assert.equal(
        h.id("wol-send-sleeping-device").props.disabled,
        invalidKind,
      );
      assert.equal(
        calls.filter((c) => c.path === "wol/send-preview").length,
        1,
      );
      assert.equal(
        calls.filter((c) => c.path === "wol/send-execute").length,
        1,
      );
      assert.equal(calls.filter((c) => c.path === "wol/send-result").length, 0);
    },
  );
}

test("authorized history renders recorded pending, unknown and socket acceptance distinctly without claiming device state", async () => {
  const { h, v, calls } = setup();
  const running = job();
  const unknown = {
    ...job("unknown", "interrupted"),
    id: "c".repeat(48),
    planId: "e".repeat(48),
  };
  const accepted = {
    ...job("succeeded", "wol_socket_accepted"),
    id: "f".repeat(48),
    planId: "7".repeat(48),
  };
  v.props.state.jobs = [running, unknown, accepted];
  await flush();
  const text = (n: any): string =>
    (n.text ?? "") + n.children.map(text).join("");
  const row = (id: string) => text(h.id("wol-read-" + id).parent);
  assert.ok(row(running.id).includes(messages.en.wolSending));
  assert.ok(!row(running.id).includes(messages.en.wolUnknown));
  assert.ok(row(unknown.id).includes(messages.en.wolUnknown));
  assert.ok(row(accepted.id).includes(messages.en.wol_socket_accepted));
  assert.ok(
    h
      .nodes()
      .some((n) =>
        n.text?.includes("Device state is unverified for every history entry."),
      ),
  );
  assert.deepEqual(calls, []);
});

test("separate history inspection keeps pending distinct without altering the unresolved original", async () => {
  const other = { ...job(), planId: "f".repeat(48), id: "e".repeat(48) };
  const { h, v, calls } = setup((path, body) =>
    path === "wol/send-result" && body.jobId === other.id
      ? { job: other, deviceState: "unverified" }
      : undefined,
  );
  v.app.unmount();
  cleanups.pop();
  const original = job();
  const mounted = h.mount("WOLView.vue", {
    ...v.props,
    recovery: {
      send: {
        planId: original.planId,
        jobId: original.id,
        version: original.version,
        service: original.service,
        digest: original.digest,
        at: original.at,
        review: original.wol.review,
      },
      configuration: null,
    },
    state: { ...v.props.state, jobs: [other] },
  });
  cleanups.push(() => mounted.app.unmount());
  await flush();
  await h.id("wol-read-" + other.id).props.onClick();
  await flush();
  const section = h
    .nodes()
    .find(
      (n) =>
        n.type === "section" &&
        n.children.some((c) => c.text?.includes(other.id)),
    );
  assert.ok(section);
  assert.ok(section.children.some((n) => n.text === messages.en.wolSending));
  assert.ok(section.children.some((n) => n.text === messages.en.wolUnverified));
  assert.ok(h.id("wol-check-original"));
  assert.deepEqual(
    calls.map((entry) => entry.path),
    ["wol/send-result"],
  );
  assert.equal(calls[0]?.body.jobId, other.id);
});

test("WoL view filters devices and edits or clears a persistent group without sending a packet", async () => {
  const { h, v, calls } = setup((path, body) =>
    path === "preview"
      ? {
          ...plan(),
          operation: "wol.configure",
          wol: undefined,
          before: plain,
          after: body,
        }
      : undefined,
  );
  const grouped = { ...plan().after, wol: { ...config, group: "家庭实验室" } };
  const plain = { ...plan().after, name: "plain-device" };
  v.props.state.services = [grouped, plain];
  await flush();
  const filter = h.id("wol-group-filter");
  filter.props["onUpdate:modelValue"]("家庭实验室");
  await flush();
  assert.ok(h.id("wol-edit-synthetic"));
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-edit-plain-device"));
  await h.id("wol-edit-synthetic").props.onClick();
  await flush();
  assert.equal(h.id("wol-group").value, "家庭实验室");
  filter.props["onUpdate:modelValue"]("");
  await flush();
  await h.id("wol-edit-plain-device").props.onClick();
  await flush();
  assert.equal(h.id("wol-group").value, "");
  h.id("wol-group").props["onUpdate:modelValue"]("书房");
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    calls.map((c) => c.path),
    ["preview"],
  );
  assert.equal(calls[0]!.body.wol.group, "书房");
  assert.ok(h.id("wol-review"));
});

test("failed history receipt read cannot create a new unresolved send", async () => {
  const past = job("succeeded", "wol_socket_accepted");
  const { h, v, calls } = setup((path) =>
    path === "wol/send-result"
      ? Promise.reject(new Error("unavailable"))
      : undefined,
  );
  v.props.state.jobs = [past];
  await flush();
  await h.id("wol-read-" + past.id).props.onClick();
  await flush();
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-check-original"));
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-acknowledge"));
  assert.equal(h.id("wol-send-synthetic").props.disabled, false);
  assert.deepEqual(
    calls.map((c) => c.path),
    ["wol/send-result"],
  );
});

for (const status of ["succeeded", "running", "unknown"] as const) {
  test(
    "historical " +
      status +
      " without a fresh acknowledgement stage stays read-only",
    async () => {
      const old =
        status === "succeeded"
          ? job(status, "wol_socket_accepted")
          : status === "unknown"
            ? job(status, "interrupted")
            : job(status);
      const { h, v, calls } = setup((path) =>
        path === "wol/send-result"
          ? { job: old, deviceState: "unverified" }
          : undefined,
      );
      v.props.state.jobs = [old];
      await flush();
      await h.id("wol-read-" + old.id).props.onClick();
      await flush();
      assert.ok(!h.nodes().some((n) => n.props.id === "wol-check-original"));
      assert.ok(!h.nodes().some((n) => n.props.id === "wol-acknowledge"));
      const observation = h
        .nodes()
        .find(
          (n) =>
            n.type === "section" &&
            n.children.some((c) => c.text?.includes(old.id)),
        );
      assert.ok(observation);
      assert.ok(
        observation.children.some((n) => n.text === messages.en.wolUnverified),
      );
      assert.deepEqual(
        calls.map((c) => c.path),
        ["wol/send-result"],
      );
    },
  );
}

test("historical unknown with a different receipt actor cannot restore acknowledgement", async () => {
  const original = job("unknown", "interrupted");
  const { h, v, calls } = setup((path) =>
    path === "wol/send-result"
      ? {
          job: { ...original, actor: "different-public-actor" },
          deviceState: "unverified",
          unknownReview: {
            id: "c".repeat(48),
            expires: "2099-01-01T00:00:00Z",
          },
        }
      : undefined,
  );
  v.props.state.jobs = [original];
  await flush();
  await h.id("wol-read-" + original.id).props.onClick();
  await flush();
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-acknowledge"));
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-check-original"));
  assert.deepEqual(
    calls.map((c) => c.path),
    ["wol/send-result"],
  );
});

test("late historical unknown from another owner session cannot restore acknowledgement", async () => {
  const original = job("unknown", "interrupted");
  let resolve!: (value: unknown) => void;
  const pending = new Promise((r) => (resolve = r));
  const { h, v, calls } = setup((path) =>
    path === "wol/send-result" ? pending : undefined,
  );
  v.props.state.jobs = [original];
  await flush();
  const checking = h.id("wol-read-" + original.id).props.onClick();
  await flush();
  v.props.state.ownerStamp = "5".repeat(64);
  v.props.state.sessionStamp = "6".repeat(64);
  await flush();
  resolve({
    job: original,
    deviceState: "unverified",
    unknownReview: { id: "c".repeat(48), expires: "2099-01-01T00:00:00Z" },
  });
  await checking;
  await flush();
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-acknowledge"));
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-check-original"));
  assert.deepEqual(
    calls.map((c) => c.path),
    ["wol/send-result"],
  );
});

test("submitted WoL receipt names the originally reviewed device group after a saved group change", async () => {
  const base = plan();
  const originalGroup = "Owner Lab";
  const newGroup = "Renamed Group";
  const enrolled = { ...config, group: originalGroup };
  const reviewed = {
    ...base,
    before: { ...base.before, wol: enrolled },
    after: { ...base.after, wol: enrolled },
    wol: { ...base.wol, target: { ...base.wol.target, config: enrolled } },
  };
  const { h, v, calls } = setup((path) => {
    if (path === "wol/send-preview") return reviewed;
    if (path === "wol/send-execute")
      return { ...job(), wol: { review: reviewed.wol, ordinal: 1 } };
  });
  v.props.state.services = [reviewed.after];
  await flush();
  await h.id("wol-send-synthetic").props.onClick();
  await flush();
  assert.ok(h.id("wol-review"));
  const confirm = h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute)!;
  await confirm.props.onClick();
  await flush();
  v.props.state.services = [
    { ...reviewed.after, wol: { ...config, group: newGroup } },
  ];
  v.props.state.version += 1;
  await flush();
  const receiptTarget = h.id("wol-original-device");
  assert.ok(
    receiptTarget,
    "original send receipt identifies the approved device and group",
  );
  const evidence = [receiptTarget, ...receiptTarget.children]
    .map((n) => n.text ?? "")
    .join(" ");
  assert.match(evidence, /synthetic/);
  assert.match(evidence, /Owner Lab/);
  assert.doesNotMatch(evidence, /Renamed Group/);
  assert.deepEqual(
    calls.map((c) => c.path),
    ["wol/send-preview", "wol/send-execute"],
  );
});

test("new WoL device cannot silently edit a name hidden by the group filter", async () => {
  const { h, v, calls } = setup((path, body) =>
    path === "preview"
      ? {
          ...plan(),
          operation: "wol.configure",
          wol: undefined,
          before: null,
          after: body,
        }
      : undefined,
  );
  v.props.state.services = [
    { ...plan().after, wol: { ...config, group: "office" } },
    { ...plan().after, name: "other", wol: { ...config, group: "home" } },
  ];
  await flush();
  h.id("wol-group-filter").props["onUpdate:modelValue"]("home");
  await flush();
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-edit-synthetic"));
  const submit = async () => {
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  for (const [k, value] of Object.entries({
    ...config,
    name: "synthetic",
    mac: "02:11:22:33:44:66",
  }))
    h.id("wol-" + k).props["onUpdate:modelValue"](value);
  await submit();
  assert.equal(calls.length, 0);
  assert.equal(h.id("wol-field-error").text, messages.en.wolNameTaken);
  h.id("wol-name").props["onUpdate:modelValue"]("fresh");
  await submit();
  assert.deepEqual(
    calls.map((c) => c.path),
    ["preview"],
  );
  assert.equal(calls[0]!.body.name, "fresh");
  assert.equal(calls[0]!.body.wol.mac, "02:11:22:33:44:66");
  assert.ok(h.id("wol-review"));
});

test("WoL edit refuses a review that became a new configuration", async () => {
  const { h, calls } = setup((path, body) =>
    path === "preview"
      ? {
          ...plan(),
          operation: "wol.configure",
          wol: undefined,
          before: null,
          after: body,
        }
      : undefined,
  );
  await h.id("wol-edit-synthetic").props.onClick();
  await flush();
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    calls.map((c) => c.path),
    ["preview"],
  );
  assert.ok(!h.nodes().some((n) => n.props.id === "wol-review"));
  assert.ok(h.nodes().some((n) => n.text === messages.en.config_conflict));
});

test("WoL save only accepts the requested configuration for this owner revision", async () => {
  for (const change of [
    { operation: "wol.send" },
    { identityVersion: 3 },
    { after: { ...plan().after, wol: { ...config, group: "other" } } },
  ]) {
    const { h, calls } = setup((path, body) =>
      path === "preview"
        ? {
            ...plan(),
            operation: "wol.configure",
            wol: undefined,
            after: body,
            ...change,
          }
        : undefined,
    );
    await h.id("wol-edit-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.deepEqual(
      calls.map((c) => c.path),
      ["preview"],
    );
    assert.ok(!h.nodes().some((n) => n.props.id === "wol-review"));
    assert.ok(
      h.nodes().some((n) => n.text === messages.en.wol_receipt_invalid),
    );
  }
});

for (const drift of [
  "group",
  "same name",
  "removed and recreated",
  "unrelated",
  "after review",
]) {
  test("WoL group edit keeps its original device: " + drift, async () => {
    const { h, v, calls } = setup((path, body) =>
      path === "preview"
        ? {
            ...plan(),
            operation: "wol.configure",
            wol: undefined,
            version: v.props.state.version,
            before: v.props.state.services[0],
            after: body,
          }
        : undefined,
    );
    const edit = async () => {
      await h.id("wol-edit-synthetic").props.onClick();
      await flush();
      h.id("wol-group").props["onUpdate:modelValue"]("Workshop");
      await flush();
    };
    const submit = async () => {
      await h
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
    };
    const reviewed = () => h.nodes().some((n) => n.props.id === "wol-review");
    await edit();
    if (drift === "after review") {
      await submit();
      assert.ok(reviewed());
    }
    if (drift === "removed and recreated") {
      v.props.state.services = [];
      v.props.state.version++;
      await flush();
      v.props.state.services = [plan().after];
    } else if (drift === "group") {
      v.props.state.services[0].wol.group = "New Group";
    } else if (drift === "unrelated") {
      v.props.state.services.push({ ...plan().after, name: "other" });
    } else {
      v.props.state.services = [
        { ...plan().after, wol: { ...config, mac: "02:11:22:33:44:66" } },
      ];
    }
    if (drift !== "after review") v.props.state.version++;
    await flush();
    if (drift !== "after review") await submit();
    if (drift !== "unrelated") {
      assert.equal(
        reviewed(),
        false,
        "a stale edit must not become a new review",
      );
      assert.ok(h.nodes().some((n) => n.text === messages.en.config_conflict));
      assert.equal(calls.length, drift === "after review" ? 1 : 0);
      await edit();
      await submit();
    }
    assert.ok(reviewed());
    assert.ok(calls.every((c) => c.path === "preview"));
    assert.equal(calls.at(-1)?.body.wol.mac, v.props.state.services[0].wol.mac);
    assert.equal(calls.at(-1)?.body.wol.group, "Workshop");
  });
}

test("a confirmed WoL group save becomes the baseline for the next draft edit", async () => {
  let saved = plan().after;
  const { h, v, calls } = setup((path, body) => {
    if (path === "preview")
      return {
        ...plan(),
        operation: "wol.configure",
        wol: undefined,
        version: v.props.state.version,
        before: saved,
        after: body,
      };
    if (path === "execute")
      return {
        ...job("succeeded"),
        operation: "wol.configure",
        version: 4,
        wol: undefined,
      };
  });
  await h.id("wol-edit-synthetic").props.onClick();
  await flush();
  const submit = async (group: string) => {
    h.id("wol-group").props["onUpdate:modelValue"](group);
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(h.id("wol-review"));
  };
  await submit("Office");
  await h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute)!
    .props.onClick();
  await flush();
  saved = calls[0]!.body;
  v.props.state.services = [saved];
  v.props.state.version++;
  await flush();
  await submit("Workshop");
  assert.deepEqual(
    calls.map((c) => c.path),
    ["preview", "execute", "preview"],
  );
  assert.equal(calls.at(-1)?.body.wol.group, "Workshop");
});

for (const name of ["other", "synthetic"]) {
  test(
    "WoL unknown acknowledgement stays with its MAC when previewing " + name,
    async () => {
      const base = plan();
      const other = { ...config, mac: "02:11:22:33:44:66" };
      const device = { ...base.after, name, wol: other };
      const otherPlan = {
        ...base,
        id: "f".repeat(48),
        before: device,
        after: device,
        wol: { ...base.wol, target: { ...base.wol.target, config: other } },
      };
      const { h, v, calls } = setup((path, body) => {
        if (path !== "wol/send-preview") return;
        // No unknown result belongs to this MAC. The gateway rejects a foreign ack.
        if (body.acknowledgmentId) throw new Error("wol_ack_stale");
        return otherPlan;
      });
      v.props.state.services = [device];
      v.props.state.jobs = [job("unknown", "interrupted")];
      await flush();
      await h.id("wol-read-" + jobId).props.onClick();
      await flush();
      await h.id("wol-acknowledge").props.onClick();
      await flush();
      await h.id("wol-send-" + name).props.onClick();
      await flush();
      assert.equal(calls.at(-1)?.path, "wol/send-preview");
      assert.deepEqual({ ...calls.at(-1)?.body }, { name });
      assert.ok(h.id("wol-review"));
      await h
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.cancel)!
        .props.onClick();
      await flush();
      assert.deepEqual({ ...calls.at(-1)?.body }, { planId: otherPlan.id });
      assert.deepEqual(
        calls.map((c) => c.path),
        [
          "wol/send-result",
          "wol/unknown-acknowledge",
          "wol/send-preview",
          "cancel",
        ],
      );
      assert.equal(v.props.state.jobs[0].status, "unknown");
    },
  );
}

test("WoL rejected unrelated preview leaves the acknowledged MAC available for explicit review", async () => {
  const { h, v, calls } = setup((path, body) => {
    if (path === "wol/send-preview" && body.name === "other")
      throw new Error("wol_ack_required");
  });
  v.props.state.services.push({
    ...plan().after,
    name: "other",
    wol: { ...config, mac: "02:11:22:33:44:66" },
  });
  v.props.state.jobs = [job("unknown", "interrupted")];
  await flush();
  await h.id("wol-read-" + jobId).props.onClick();
  await flush();
  await h.id("wol-acknowledge").props.onClick();
  await flush();
  await h.id("wol-send-other").props.onClick();
  await flush();
  assert.deepEqual({ ...calls.at(-1)?.body }, { name: "other" });
  assert.equal(
    h.nodes().some((n) => n.props.id === "wol-review"),
    false,
  );
  await h.id("wol-send-synthetic").props.onClick();
  await flush();
  assert.deepEqual(
    { ...calls.at(-1)?.body },
    { name: "synthetic", acknowledgmentId: "e".repeat(48) },
  );
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 0);
});

for (const stage of [
  "review",
  "acknowledged",
  "delayed click",
  "delayed review",
] as const) {
  test(
    "WoL unknown expiry retains the original receipt and requires a fresh check: " +
      stage,
    async (t) => {
      let expires = "";
      let reads = 0;
      const { h, v, calls } = setup((path) => {
        if (path === "wol/send-result") {
          reads++;
          expires = new Date(
            Date.now() +
              (reads > 1 || stage.startsWith("delayed") ? 60000 : 400),
          ).toISOString();
          return {
            job: job("unknown", "interrupted"),
            deviceState: "unverified",
            unknownReview: { id: "c".repeat(48), expires },
          };
        }
        if (path === "wol/unknown-acknowledge")
          return { id: "e".repeat(48), expires };
      });
      v.props.state.jobs = [job("unknown", "interrupted")];
      await flush();
      await h.id("wol-read-" + jobId).props.onClick();
      await flush();
      if (stage === "acknowledged" || stage === "delayed click") {
        await h.id("wol-acknowledge").props.onClick();
        await flush();
        assert.equal(h.id("wol-send-synthetic").props.disabled, false);
      }
      const before = calls.map((c) => c.path);
      if (stage.startsWith("delayed")) {
        const clock = t.mock.method(Date, "now", () => Date.parse(expires));
        try {
          await h
            .id(
              stage === "delayed click"
                ? "wol-send-synthetic"
                : "wol-acknowledge",
            )
            .props.onClick();
        } finally {
          clock.mock.restore();
        }
      } else await new Promise((resolve) => setTimeout(resolve, 500));
      await flush();
      assert.deepEqual(
        calls.map((c) => c.path),
        before,
      );
      assert.ok(h.id("wol-original-device"));
      assert.equal(h.id("wol-send-synthetic").props.disabled, true);
      assert.ok(!h.nodes().some((n) => n.props.id === "wol-acknowledge"));
      assert.ok(!h.nodes().some((n) => n.text === messages.en.wolAcknowledged));
      assert.ok(h.nodes().some((n) => n.text === messages.en.wol_ack_expired));
      await h.id("wol-check-original").props.onClick();
      await flush();
      assert.ok(h.id("wol-acknowledge"));
      assert.equal(calls.at(-1)?.body.jobId, jobId);
      assert.equal(v.props.state.jobs[0].status, "unknown");
    },
  );
}

for (const mismatch of [
  "offline",
  "id",
  "time",
  "actor",
  "session",
  "owner",
  "identity",
  "write-blocked",
  "authority",
  "late",
] as const) {
  test(
    "lost WoL reply: temporary discovery cannot seal a job on " + mismatch,
    async () => {
      let retry = false;
      const late = Promise.withResolvers<any>();
      const candidate = { ...job(), id: "7".repeat(48), actor: "public-actor" };
      const original = { ...job(), actor: "public-actor" };
      const typed = {
        ...candidate,
        status: "succeeded",
        code: "wol_socket_accepted",
      };
      const x = await uncertainSend((path) => {
        if (path === "state") {
          const state = {
            ...x.v.props.state,
            jobs: [retry ? original : candidate],
          };
          if (!retry) {
            if (mismatch === "session") state.sessionStamp = "4".repeat(64);
            if (mismatch === "owner") state.ownerStamp = "5".repeat(64);
            if (mismatch === "identity") state.identityVersion++;
            if (mismatch === "write-blocked") state.writeBlocked = true;
            if (mismatch === "authority") state.canManageAccounts = false;
          }
          return state;
        }
        if (path === "wol/send-result") {
          if (retry)
            return {
              job: {
                ...original,
                status: "succeeded",
                code: "wol_socket_accepted",
              },
              deviceState: "unverified",
            };
          if (mismatch === "offline")
            return Promise.reject(Error("interrupted"));
          if (mismatch === "late") return late.promise;
          if (mismatch === "id") typed.id = original.id;
          if (mismatch === "time") typed.at = "2026-11-10T00:00:00Z";
          if (mismatch === "actor") typed.actor = "other-public-actor";
          return { job: typed, deviceState: "unverified" };
        }
      });
      const { h, v, calls } = x;
      const recoveries: any[] = [];
      v.props.onRecovery = (r: any) => recoveries.push(r);
      await flush();
      const check = h.id("wol-check-original").props.onClick();
      if (mismatch === "late") {
        await flush();
        v.props.active = false;
        await flush();
        late.resolve({ job: typed, deviceState: "unverified" });
      }
      await check;
      v.props.active = true;
      await flush();
      assert.ok(
        recoveries.every((r) => r?.send?.jobId === "" && r.send.at === ""),
      );
      assert.ok(h.id("wol-cancel-check"));
      assert.equal(h.id("wol-send-synthetic").props.disabled, true);
      if (
        ["session", "owner", "identity", "write-blocked", "authority"].includes(
          mismatch,
        )
      )
        assert.equal(
          calls.some((c) => c.path === "wol/send-result"),
          false,
        );
      retry = true;
      await h.id("wol-check-original").props.onClick();
      await flush();
      assert.equal(calls.at(-1)?.body.jobId, original.id);
      assert.equal(h.id("wol-send-synthetic").props.disabled, false);
      assert.equal(
        calls.filter((c) => c.path === "wol/send-execute").length,
        1,
      );
      assert.ok(
        !calls.some((c) => c.path === "cancel" || c.path === "wol/send-cancel"),
      );
    },
  );
}

test("an observed WoL job cannot later become absence proof when the typed lookup failed", async () => {
  let seen = false;
  const x = await uncertainSend((path) => {
    if (path === "state") {
      const jobs = seen ? [] : [job()];
      seen = true;
      return { ...x.v.props.state, jobs };
    }
    if (path === "wol/send-result") return Promise.reject(Error("offline"));
  });
  await x.h.id("wol-check-original").props.onClick();
  await flush();
  await x.h.id("wol-cancel-check").props.onClick();
  await flush();
  assert.ok(x.h.id("wol-check-original"));
  assert.equal(x.h.id("wol-send-synthetic").props.disabled, true);
  assert.ok(!x.h.nodes().some((n) => n.text === messages.en.wolNotAdmitted));
});

test("WoL cancellation cannot seal a typed result with a different public actor", async () => {
  const { h, v, calls } = await uncertainSend((path) =>
    path === "wol/send-result"
      ? {
          job: {
            ...job("succeeded", "wol_socket_accepted"),
            actor: "different",
          },
          deviceState: "unverified",
        }
      : undefined,
  );
  v.props.state.jobs = [job()];
  await flush();
  await h.id("wol-cancel-check").props.onClick();
  await flush();
  assert.ok(h.id("wol-cancel-check"));
  assert.equal(h.id("wol-send-synthetic").props.disabled, true);
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
});

test("WoL: a running typed result cannot move to a different public actor", async () => {
  const { h, calls } = setup((path) =>
    path === "wol/send-result"
      ? {
          job: { ...job("succeeded", "wol_socket_accepted"), actor: "other" },
          deviceState: "unverified",
        }
      : undefined,
  );
  await h.id("wol-send-synthetic").props.onClick();
  await flush();
  await h
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute)!
    .props.onClick();
  await flush();
  await h.id("wol-check-original").props.onClick();
  await flush();
  assert.equal(h.id("wol-send-synthetic").props.disabled, true);
  assert.ok(h.nodes().some((n) => n.text === messages.en.wolSending));
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 1);
});

test("an old WoL cancel control cannot cancel a finished send or its replacement", async () => {
  const nextPlan = { ...plan(), id: "6".repeat(48) };
  const nextJob = { ...job(), id: "7".repeat(48), planId: nextPlan.id };
  let second = false;
  const { h, calls } = setup((path, body) => {
    if (path === "wol/send-preview") return second ? nextPlan : plan();
    if (path === "wol/send-execute") return second ? nextJob : job();
    if (path === "wol/send-result")
      return {
        job: job("succeeded", "wol_socket_accepted"),
        deviceState: "unverified",
      };
    if (path === "wol/send-cancel")
      return { jobId: body.jobId, cancelRequested: true };
  });
  const cancelButton = () =>
    h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.wolCancelSend);
  const start = async () => {
    await h.id("wol-send-synthetic").props.onClick();
    await flush();
    await h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.execute)!
      .props.onClick();
    await flush();
  };
  const cancelled = () =>
    calls.filter((c) => c.path === "wol/send-cancel").map((c) => c.body.jobId);
  await start();
  const staleCancel = cancelButton()!.props.onClick;
  await h.id("wol-check-original").props.onClick();
  await flush();
  assert.equal(cancelButton(), undefined);
  assert.ok(h.nodes().some((n) => n.text === messages.en.wol_socket_accepted));

  const afterRead = cancelled();
  await staleCancel();
  await flush();
  const afterSettledClick = cancelled();
  second = true;
  await start();
  const liveCancel = cancelButton()!.props.onClick;
  await staleCancel();
  await flush();
  assert.deepEqual(afterRead, [], "a status read cannot issue a cancel");
  assert.deepEqual(
    afterSettledClick,
    [],
    "A's old control cannot replay settled A",
  );
  assert.deepEqual(cancelled(), [], "A's control cannot cancel B");
  await liveCancel();
  await flush();
  assert.deepEqual(cancelled(), [nextJob.id]);
  assert.ok(h.nodes().some((n) => n.text === messages.en.wolSending));
  assert.ok(h.nodes().some((n) => n.text === messages.en.wolCancelRequested));
  assert.equal(calls.filter((c) => c.path === "wol/send-execute").length, 2);
});
