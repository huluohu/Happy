/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App/Vue renderer synthetic public management boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { grpcMessages } from "../src/grpc-locales.ts";
import { locales, themes } from "../src/preferences.ts";
import { grpcDraft, grpcPayload } from "../src/grpc-model.ts";
import { messages } from "../src/locales.ts";
import { harness, flush, click, set } from "./auth-static-harness.ts";
function setup(options: any = {}) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 2,
    appliedVersion: 2,
    identityVersion: 3,
    canWrite: true,
    canManageAccounts: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: any[] = [];
  let plan: any;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "audit/query")
        return {
          cursor: "audit",
          snapshotAt: "2026-11-16T12:00:00Z",
          entries: [],
        };
      if (path === "state") return structuredClone(current);
      if (path === "preview")
        return (plan = {
          id: "c".repeat(48),
          digest: "d".repeat(64),
          actor: "owner",
          version: current.version,
          identityVersion: current.identityVersion,
          before:
            current.services.find((s: any) => s.name === body.name) ?? null,
          after: structuredClone(body),
          expires: new Date(Date.now() + 60000).toISOString(),
          cancelled: false,
        });
      if (path === "execute") {
        if (options.lost) throw Error("connection_unknown");
        const job = {
          id: "job",
          planId: plan.id,
          service: plan.after.name,
          digest: plan.digest,
          actor: "owner",
          version: plan.version + 1,
          at: "2026-11-16T12:00:00Z",
          status: "succeeded",
        };
        current.jobs = [job];
        current.services = [structuredClone(plan.after)];
        current.version++;
        return options.execute ? options.execute(job) : job;
      }
      if (path === "cancel" && options.cancel) return options.cancel();
      return {};
    },
    options.transaction,
    {
      api: options.api,
      components: ["./GrpcView.vue"],
      routes: ["grpc", "history"],
      expose: [
        "loadSnapshot",
        "load",
        "requestServiceEditor",
        "refresh",
        "mutations",
        "state",
        "tab",
        "plan",
        "prefs",
        "stateReadStatus",
        "publishState",
        "workspace",
        "authMode",
        "authenticated",
        "resetSessionViews",
        "form",
        "newService",
      ],
    },
  );
  const v = h.mount("App.vue");
  return {
    h,
    v,
    current,
    calls,
    root: () => v.exposed.value.testState,
    plan: () => plan,
  };
}
test("real App M20 create uses real shared review and one original execute receipt", async () => {
  const x = setup();
  try {
    await flush();
    await click(x.h.id("nav-grpc"));
    assert.ok(
      x.h.nodes().some((n) => n.props.id === "grpc-editor-form"),
      "dedicated M20 form mounted",
    );
    assert.equal(x.h.id("grpc-rootPEM").props.class, "resize-none");
    await set(x.h.id("grpc-name"), "local");
    await set(x.h.id("grpc-serverName"), "localhost");
    await x.h.id("grpc-editor-form").props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
    assert.equal(x.calls.find((c) => c.path === "preview").body.enabled, false);
    assert.ok(x.h.nodes().some((n) => n.props.id === "grpc-review"));
    const apply = x.h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.onClick &&
          n.text?.trim() === messages["zh-Hans"].execute,
      );
    assert.ok(apply, "shared approval execute");
    await click(apply);
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    assert.equal(x.current.services[0].kind, "grpc");
    assert.ok(
      !x.calls.some((c) => /health|reflection|probe|bulk/.test(c.path)),
    );
  } finally {
    x.v.app.unmount();
  }
});

const spec = () =>
  grpcPayload({ ...grpcDraft(), name: "saved", serverName: "localhost" });
const submit = async (x: any) => {
  await x.h.id("grpc-editor-form").props.onSubmit({ preventDefault() {} });
  await flush();
};
const executeButton = (x: any) =>
  x.h
    .nodes()
    .find(
      (n: any) =>
        n.type === "button" && n.text?.trim() === messages["zh-Hans"].execute,
    );
const enter = async (x: any) => {
  await flush();
  await click(x.h.id("nav-grpc"));
};
const fill = async (x: any) => {
  await set(x.h.id("grpc-name"), "local");
  await set(x.h.id("grpc-serverName"), "localhost");
};
test("M20 saved disabled enable, exact stop, then edit and explicitly enable again", async () => {
  const x = setup();
  try {
    await enter(x);
    x.current.services = [spec()];
    await x.root().refresh();
    await flush();
    const edit = () =>
      x.h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === grpcMessages["zh-Hans"].edit,
        );
    await click(edit());
    await set(x.h.id("grpc-enabled"), true);
    await submit(x);
    await click(executeButton(x));
    await flush();
    assert.equal(x.current.services[0].enabled, true);
    const frozen = structuredClone(x.current.services[0]);
    await click(edit());
    assert.equal(x.h.id("grpc-name").value, "saved");
    await click(x.h.id("grpc-stop-saved"));
    const stop = x.calls.filter((c: any) => c.path === "preview").at(-1).body;
    assert.deepEqual(stop, { ...frozen, enabled: false });
    await click(executeButton(x));
    await flush();
    await click(edit());
    await set(x.h.id("grpc-target"), "127.0.0.1:23003");
    await set(x.h.id("grpc-maxRPCSeconds"), 90);
    await set(x.h.id("grpc-enabled"), true);
    await submit(x);
    await click(executeButton(x));
    await flush();
    assert.equal(x.current.services[0].grpc.maxRPCSeconds, 90);
    assert.equal(x.current.services[0].target, "127.0.0.1:23003");
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 3);
  } finally {
    x.v.app.unmount();
  }
});
test("lost execution remains exact original unknown despite forged terminal jobs and generic reconcile; ordinary jobs still reconcile", async () => {
  const x = setup({ lost: true });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    const stale = executeButton(x).props.onClick;
    await click(executeButton(x));
    await stale();
    await flush();
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 1);
    const p = x.plan();
    const correct = {
      id: "bound-job",
      planId: p.id,
      service: p.after.name,
      digest: p.digest,
      actor: "owner",
      version: p.version + 1,
      at: "2026-11-16T12:00:00Z",
      status: "succeeded",
    };
    for (const bad of [
      { ...correct, digest: "f".repeat(64) },
      { ...correct, service: "foreign" },
      { ...correct, version: 99 },
      { ...correct, operation: "grpc.configure" },
      null,
    ]) {
      x.current.jobs = bad ? [bad] : [];
      await x.root().refresh();
      await flush();
      assert.equal(x.root().mutations.modules.grpc.receipt, p.id);
      assert.equal(x.h.id("grpc-preview").props.disabled, true);
    }
    x.current.jobs = [correct, correct];
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, p.id);
    x.root().mutations.receipt("ddns", "ordinary");
    x.current.jobs = [{ planId: "ordinary", status: "succeeded" }];
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.ddns.receipt, "");
    assert.equal(x.root().mutations.modules.grpc.receipt, p.id);
    x.current.jobs = [{ ...correct, status: "running" }];
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, p.id);
    for (const bad of [
      { ...correct, id: "changed" },
      { ...correct, at: "2026-11-17T12:00:00Z" },
    ]) {
      x.current.jobs = [bad];
      await x.root().refresh();
      await flush();
      assert.equal(x.root().mutations.modules.grpc.receipt, p.id);
    }
    x.current.jobs = [correct];
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, "");
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 1);
  } finally {
    x.v.app.unmount();
  }
});
test("M20 honors sibling owners, root dirty drafts and read freshness without destroying their evidence", async () => {
  const x = setup();
  try {
    await enter(x);
    await fill(x);
    for (const id of [
      "files",
      "bulkStop",
      "wol",
      "stun",
      "schedule",
      "frontend-tls",
      "ddns",
      "ipdb",
      "certificates",
    ]) {
      x.root().mutations.state(id, false, false, true);
      await flush();
      await submit(x);
      assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
      assert.equal(x.root().mutations.modules[id].awaiting, true);
      x.root().mutations.state(id, false, false, false);
    }
    x.root().form.name = "ordinary-dirty";
    await flush();
    await submit(x);
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
    assert.equal(x.root().form.name, "ordinary-dirty");
    x.root().form.name = "";
    await flush();
    x.root().stateReadStatus.value = "stale";
    await submit(x);
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
    x.root().stateReadStatus.value = "current";
    await flush();
    await submit(x);
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 1);
    assert.equal(x.root().mutations.modules.grpc.awaiting, true);
    await click(x.h.id("nav-forwarding"));
    await flush();
    assert.ok(!x.h.nodes().some((n: any) => n.props.id === "grpc-review"));
  } finally {
    x.v.app.unmount();
  }
});
test("mixed current/history publication rejects malformed gRPC atomically before owner adoption and refuses history handlers", async () => {
  const x = setup();
  try {
    await enter(x);
    const s = spec();
    x.current.services = [
      s,
      {
        name: "tcp",
        listen: "127.0.0.1:18080",
        target: "127.0.0.1:19090",
        enabled: false,
      },
    ];
    x.current.snapshots = [{ version: 1, services: [s] }];
    await x.root().refresh();
    await flush();
    await click(x.h.id("nav-history"));
    assert.equal(x.h.id("snapshot-load-1-saved").props.disabled, true);
    const old = x.h.id("snapshot-load-1-saved").props.onClick;
    await x.root().loadSnapshot(1, s);
    await old();
    await flush();
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
    const version = x.root().state.value.version,
      owner = x.root().workspace.owner;
    x.current.ownerStamp = "e".repeat(64);
    x.current.version++;
    x.current.services = [{ ...s, grpc: null }];
    await x.root().refresh();
    await flush();
    assert.equal(x.root().state.value.version, version);
    assert.equal(x.root().workspace.owner, owner);
    assert.equal(x.root().stateReadStatus.value, "failed");
    assert.equal(x.root().authenticated.value, true);
  } finally {
    x.v.app.unmount();
  }
});
test("six locales and four themes relabel one real shared approval without mutation or input loss; IME rejects prepare", async () => {
  const x = setup();
  try {
    await enter(x);
    await fill(x);
    x.h.id("grpc-editor-form").props.onCompositionstart();
    await submit(x);
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
    x.h.id("grpc-editor-form").props.onCompositionend();
    await submit(x);
    const digest = x.plan().digest,
      count = x.calls.length;
    for (const locale of locales)
      for (const theme of themes) {
        x.root().prefs.locale = typeof locale === "string" ? locale : locale.id;
        x.root().prefs.theme = typeof theme === "string" ? theme : theme.id;
        await flush();
        assert.equal(x.h.id("grpc-name").value, "local");
        assert.ok(x.h.id("grpc-review"));
        assert.equal(x.plan().digest, digest);
        assert.equal(x.calls.length, count);
      }
  } finally {
    x.v.app.unmount();
  }
});
test("live root denies old mounted prepare before props flush and queue dispatch rechecks owner, route and read status", async () => {
  const x = setup();
  try {
    await enter(x);
    await fill(x);
    const handler = x.h.id("grpc-editor-form").props.onSubmit;
    for (const change of [
      () => {
        x.root().state.value = { ...x.root().state.value, version: 50 };
      },
      () => {
        x.root().state.value = { ...x.root().state.value, identityVersion: 50 };
      },
      () => {
        x.root().tab.value = "history";
      },
      () => {
        x.root().stateReadStatus.value = "failed";
      },
    ]) {
      const saved = x.root().state.value;
      change();
      await handler({ preventDefault() {} });
      await flush();
      assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
      x.root().state.value = saved;
      x.root().tab.value = "grpc";
      x.root().stateReadStatus.value = "current";
      await flush();
    }
  } finally {
    x.v.app.unmount();
  }
  let release: (() => Promise<any>) | undefined;
  let queued = false;
  const y = setup({
    transaction: async (action: any, current: any) => {
      if (!queued) return current && !current() ? undefined : action();
      return new Promise((resolve) => {
        release = async () =>
          resolve(current && !current() ? undefined : await action());
      });
    },
  });
  try {
    await enter(y);
    await fill(y);
    queued = true;
    const p = submit(y);
    await flush();
    y.root().tab.value = "history";
    await release!();
    await p;
    await flush();
    assert.equal(y.calls.filter((c: any) => c.path === "preview").length, 0);
  } finally {
    y.v.app.unmount();
  }
});
test("same-owner session recovery is receipt-only; cross-owner has no receipt, draft, PEM or execute authority", async () => {
  const x = setup({ lost: true });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    await click(executeButton(x));
    await flush();
    const id = x.plan().id;
    x.current.sessionStamp = "f".repeat(64);
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, id);
    assert.equal(x.h.id("grpc-name").value, "");
    assert.equal(x.h.id("grpc-rootPEM").value, "");
    assert.ok(x.h.id("grpc-check"));
    assert.ok(!x.h.nodes().some((n: any) => n.props.id === "grpc-review"));
    x.current.sessionStamp = "9".repeat(64);
    x.current.ownerStamp = "8".repeat(64);
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, "");
    assert.ok(!x.h.nodes().some((n: any) => n.props.id === "grpc-check"));
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 1);
  } finally {
    x.v.app.unmount();
  }
});
test("direct ordinary copy cannot reinterpret a supplied gRPC object as a same-name ordinary service", async () => {
  const x = setup();
  try {
    await enter(x);
    x.current.services = [
      {
        name: "saved",
        kind: "tcp",
        listen: "127.0.0.1:18080",
        target: "127.0.0.1:19090",
        enabled: false,
      },
    ];
    await x.root().refresh();
    await flush();
    const tab = x.root().tab.value;
    await x.root().newService(spec());
    await flush();
    assert.equal(x.root().tab.value, tab);
    assert.equal(x.root().form.name, "");
  } finally {
    x.v.app.unmount();
  }
});

const cancelButton = (x: any) =>
  x.h
    .nodes()
    .find(
      (n: any) =>
        n.type === "button" && n.text?.trim() === messages["zh-Hans"].cancel,
    );
function deferred() {
  let resolve!: (value?: any) => void;
  const promise = new Promise<any>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}
test("focus lease restores shared-review execute after exact terminal readback", async () => {
  const x = setup();
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    executeButton(x).focus();
    await click(executeButton(x));
    await flush();
    assert.equal(x.h.focused, "grpc-preview");
    assert.equal(x.h.id("grpc-preview").props.disabled, false);
  } finally {
    x.v.app.unmount();
  }
});
test("focus lease cancel never steals foreign focus that later blurs to body", async () => {
  const pending = deferred();
  const x = setup({ cancel: () => pending.promise });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    const foreign = x.h.id("nav-history");
    foreign.focus();
    const done = click(cancelButton(x));
    await flush();
    foreign.getRootNode().activeElement = foreign.getRootNode().body;
    pending.resolve();
    await done;
    await flush();
    assert.equal(x.h.focused, "nav-history");
  } finally {
    x.v.app.unmount();
  }
});
test("focus lease cancel returns only its review-owned launcher", async () => {
  const x = setup();
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    cancelButton(x).focus();
    await click(cancelButton(x));
    assert.equal(x.h.focused, "grpc-preview");
  } finally {
    x.v.app.unmount();
  }
});
for (const mode of [
  "foreign-then-blur",
  "navigation-return",
  "identity",
  "session",
  "unmount",
  "hidden",
])
  test(`focus lease is revoked by ${mode} during cancel`, async () => {
    const pending = deferred();
    const x = setup({ cancel: () => pending.promise });
    try {
      await enter(x);
      await fill(x);
      await submit(x);
      cancelButton(x).focus();
      const done = click(cancelButton(x));
      await flush();
      const foreign = x.h.id("nav-history");
      const doc = foreign.getRootNode();
      if (mode === "foreign-then-blur") {
        foreign.focus();
        doc.activeElement = doc.body;
      }
      if (mode === "navigation-return") {
        x.root().tab.value = "history";
        await flush();
        x.root().tab.value = "grpc";
        await flush();
      }
      if (mode === "identity") {
        x.root().state.value = { ...x.root().state.value, identityVersion: 4 };
        await flush();
      }
      if (mode === "session") {
        x.current.sessionStamp = "f".repeat(64);
        await x.root().refresh();
        await flush();
      }
      if (mode === "unmount") x.v.app.unmount();
      if (mode === "hidden") x.h.setVisibility("hidden");
      const previous = x.h.focused;
      pending.resolve();
      await done;
      await flush();
      assert.equal(x.h.focused, previous);
    } finally {
      if (mode !== "unmount") x.v.app.unmount();
    }
  });
test("focus lease survives equivalent state replacement and temporary reading; terminal before execute reply retries after busy clears", async () => {
  const pending = deferred();
  const x = setup({ execute: () => pending.promise });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    executeButton(x).focus();
    const done = click(executeButton(x));
    await flush();
    x.root().stateReadStatus.value = "reading";
    await flush();
    x.root().state.value = { ...x.root().state.value };
    await flush();
    await x.root().refresh();
    await flush();
    assert.equal(x.root().mutations.modules.grpc.receipt, "");
    assert.notEqual(
      x.h.focused,
      "grpc-preview",
      "busy launcher cannot receive focus yet",
    );
    pending.resolve(x.current.jobs[0]);
    await done;
    await flush();
    assert.equal(x.h.focused, "grpc-preview");
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 1);
  } finally {
    x.v.app.unmount();
  }
});
test("focus lease exact stop falls back from disabled original launcher", async () => {
  const x = setup();
  try {
    await enter(x);
    x.current.services = [{ ...spec(), enabled: true }];
    await x.root().refresh();
    await flush();
    await click(x.h.id("grpc-stop-saved"));
    executeButton(x).focus();
    await click(executeButton(x));
    await flush();
    assert.equal(x.h.id("grpc-stop-saved").props.disabled, true);
    assert.ok(["grpc-new", "grpc-preview"].includes(x.h.focused));
  } finally {
    x.v.app.unmount();
  }
});

test("focus lease late cancel 401 cannot sign out or refocus replacement owner", async () => {
  class Unauthorized extends Error {
    code = "unauthorized";
  }
  const pending = deferred();
  const x = setup({
    api: { APIError: Unauthorized },
    cancel: async () => {
      await pending.promise;
      throw new Unauthorized();
    },
  });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    cancelButton(x).focus();
    const done = click(cancelButton(x));
    await flush();
    x.current.ownerStamp = "e".repeat(64);
    x.current.sessionStamp = "f".repeat(64);
    await x.root().refresh();
    await flush();
    const previous = x.h.focused;
    pending.resolve();
    await done;
    await flush();
    assert.equal(x.root().authenticated.value, true);
    assert.equal(x.root().workspace.owner, x.current.ownerStamp);
    assert.equal(x.h.focused, previous);
  } finally {
    x.v.app.unmount();
  }
});
test("focus lease queued execute rejected after navigation neither dispatches nor restores", async () => {
  let queued = false;
  const pending = deferred();
  const x = setup({
    transaction: async (action: any, current: any) => {
      if (queued) await pending.promise;
      return current && !current() ? undefined : action();
    },
  });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    executeButton(x).focus();
    queued = true;
    const done = click(executeButton(x));
    await flush();
    x.root().tab.value = "history";
    await flush();
    const previous = x.h.focused;
    pending.resolve();
    await done;
    await flush();
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 0);
    assert.equal(x.h.focused, previous);
    assert.equal(x.root().mutations.modules.grpc.receipt, x.plan().id);
  } finally {
    x.v.app.unmount();
  }
});

for (const phase of ["preview", "execute"])
  test(`whole-feature late ${phase} 401 cannot affect replacement owner`, async () => {
    class Unauthorized extends Error {
      code = "unauthorized";
    }
    const pending = deferred();
    const x = setup({
      api: { APIError: Unauthorized },
      transaction: async (action: any, current: any) => {
        if (current && !current()) return undefined;
        const value = await action();
        if (
          (phase === "preview" && value?.after) ||
          (phase === "execute" && value?.planId)
        ) {
          await pending.promise;
          throw new Unauthorized();
        }
        return value;
      },
    });
    try {
      await enter(x);
      await fill(x);
      let done;
      if (phase === "preview") done = submit(x);
      else {
        await submit(x);
        done = click(executeButton(x));
      }
      await flush();
      x.current.ownerStamp = "e".repeat(64);
      x.current.sessionStamp = "f".repeat(64);
      await x.root().refresh();
      await flush();
      pending.resolve();
      await done;
      await flush();
      assert.equal(x.root().authenticated.value, true);
      assert.equal(x.root().workspace.owner, x.current.ownerStamp);
      assert.equal(x.root().mutations.modules.grpc.receipt, "");
      assert.equal(x.h.id("grpc-name").value, "");
      assert.ok(!x.h.nodes().some((n: any) => n.props.id === "grpc-review"));
      assert.equal(
        x.calls.filter((c: any) => c.path === "execute").length,
        phase === "execute" ? 1 : 0,
      );
    } finally {
      x.v.app.unmount();
    }
  });
test("whole-feature queued execute publishes receipt before dispatch and dispatches once", async () => {
  let queued = false;
  const pending = deferred();
  const x = setup({
    transaction: async (action: any, current: any) => {
      if (queued) await pending.promise;
      return current && !current() ? undefined : action();
    },
  });
  try {
    await enter(x);
    await fill(x);
    await submit(x);
    queued = true;
    const button = executeButton(x);
    const done = click(button);
    await flush();
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 0);
    assert.equal(x.root().mutations.modules.grpc.receipt, x.plan().id);
    assert.equal(x.root().mutations.modules.grpc.pending, true);
    await click(button);
    await flush();
    pending.resolve();
    await done;
    await flush();
    assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 1);
    assert.equal(x.root().mutations.modules.grpc.receipt, "");
  } finally {
    x.v.app.unmount();
  }
});
test("whole-feature mounted malformed plans never create approval or execute", async () => {
  const mutations = [
    (p: any) => ({ ...p, operation: null }),
    (p: any) => ({ ...p, restoreVersion: null }),
    (p: any) => ({
      ...p,
      after: {
        ...p.after,
        grpc: { ...p.after.grpc, serverName: "other.local" },
      },
    }),
    (p: any) => ({ ...p, before: p.after }),
    (p: any) => ({ ...p, version: p.version + 1 }),
    (p: any) => ({ ...p, identityVersion: p.identityVersion + 1 }),
  ];
  for (const mutate of mutations) {
    const x = setup({
      transaction: async (action: any, current: any) => {
        if (current && !current()) return undefined;
        const value = await action();
        return value?.after ? mutate(value) : value;
      },
    });
    try {
      await enter(x);
      await fill(x);
      await submit(x);
      assert.ok(!x.h.nodes().some((n: any) => n.props.id === "grpc-review"));
      assert.equal(x.calls.filter((c: any) => c.path === "execute").length, 0);
      assert.equal(x.root().mutations.modules.grpc.awaiting, false);
    } finally {
      x.v.app.unmount();
    }
  }
});
test("whole-feature first-invalid focuses locally and stale hidden submit never focuses", async () => {
  const x = setup();
  try {
    await enter(x);
    await submit(x);
    assert.equal(x.h.focused, "grpc-name");
    const handler = x.h.id("grpc-editor-form").props.onSubmit;
    x.root().tab.value = "history";
    const previous = x.h.focused;
    await handler({ preventDefault() {} });
    await flush();
    assert.equal(x.h.focused, previous);
    assert.equal(x.calls.filter((c: any) => c.path === "preview").length, 0);
  } finally {
    x.v.app.unmount();
  }
});

test("M20 existing editor preserves readonly TLS pair and exact stop, never silently downgrades", async () => {
  const x = setup();
  try {
    await enter(x);
    const saved = {
      ...spec(),
      frontendProtocol: "https",
      httpHost: "front.test:23001",
    };
    x.current.services = [saved];
    await x.root().refresh();
    await flush();
    const edit = () =>
      x.h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === grpcMessages["zh-Hans"].edit,
        );
    await click(edit());
    await set(x.h.id("grpc-enabled"), true);
    await submit(x);
    assert.deepEqual(
      x.calls.filter((c: any) => c.path === "preview").at(-1).body,
      { ...saved, enabled: true },
    );
    await click(executeButton(x));
    await flush();
    await click(x.h.id("grpc-stop-saved"));
    assert.deepEqual(
      x.calls.filter((c: any) => c.path === "preview").at(-1).body,
      saved,
    );
    await click(executeButton(x));
    await flush();
    await click(edit());
    const before = x.calls.filter((c: any) => c.path === "preview").length;
    await set(x.h.id("grpc-listen"), "127.0.0.1:23004");
    await submit(x);
    assert.equal(
      x.calls.filter((c: any) => c.path === "preview").length,
      before,
      "readonly approved TLS port cannot be silently changed",
    );
    await click(x.h.id("grpc-new"));
    await fill(x);
    await submit(x);
    const plain = x.calls.filter((c: any) => c.path === "preview").at(-1).body;
    assert.equal(plain.frontendProtocol, undefined);
    assert.equal(plain.httpHost, undefined);
  } finally {
    x.v.app.unmount();
  }
});

test("exact saved-row enable changes only desired state and waits for shared approval", async () => {
  const x = setup();
  try {
    await enter(x);
    const before = {
      ...spec(),
      grpc: {
        ...spec().grpc,
        maxRPCSeconds: 27,
        maxConcurrentRPCs: 3,
      },
    };
    x.current.services = [before];
    await x.root().refresh();
    await flush();
    await click(x.h.id("grpc-enable-saved"));
    assert.deepEqual(
      x.calls.filter((c) => c.path === "preview"),
      [{ path: "preview", body: { ...before, enabled: true } }],
    );
    assert.equal(
      x.calls.some((c) => c.path === "execute"),
      false,
    );
    assert.equal(x.current.services[0].enabled, false);
    assert.equal(x.h.id("grpc-name").value, "");
    await click(executeButton(x));
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    assert.deepEqual(x.current.services[0], { ...before, enabled: true });
    assert.ok(
      !x.calls.some((c) => /health|reflection|probe|bulk/.test(c.path)),
    );
  } finally {
    x.v.app.unmount();
  }
});

test("saved-row enable cannot replace a dirty draft or dispatch after authority loss", async () => {
  const x = setup();
  try {
    await enter(x);
    x.current.services = [spec()];
    await x.root().refresh();
    await flush();
    const enable = x.h.id("grpc-enable-saved");
    await set(x.h.id("grpc-name"), "keep-unsaved");
    assert.equal(enable.props.disabled, true);
    await click(enable);
    assert.equal(x.h.id("grpc-name").value, "keep-unsaved");
    assert.equal(
      x.calls.some((c) => c.path === "preview"),
      false,
    );
    await set(x.h.id("grpc-name"), "");
    await click(enable);
    const confirm = executeButton(x);
    assert.ok(confirm);
    await click(x.h.id("nav-overview"));
    await click(confirm);
    assert.equal(
      x.calls.some((c) => c.path === "execute"),
      false,
    );
  } finally {
    x.v.app.unmount();
  }
});

for (const mode of [
  "loopback",
  "https",
  "owner",
  "revision",
  "session",
  "other route",
  "invalid replacement",
]) {
  test(
    "gRPC displayed health endpoint is the explicit saved upstream: " + mode,
    async (t) => {
      const { setExpectedSession } = await import("../src/api.ts");
      const x = setup({ api: { setExpectedSession } });
      t.after(() => {
        x.v.app.unmount();
        setExpectedSession("");
      });
      const requests: unknown[] = [];
      let finish!: () => void;
      const late = new Promise<void>((done) => (finish = done));
      let delay = false;
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          assert.equal(url, "/api/grpc/upstream-health");
          assert.equal(init.method, "POST");
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Owner"), x.current.ownerStamp);
          assert.equal(headers.get("X-Happy-Session"), x.current.sessionStamp);
          requests.push(JSON.parse(String(init.body)));
          if (delay) await late;
          return Response.json({ status: "serving" });
        },
      );
      await enter(x);
      const primary = "127.0.0.1:24402",
        secondary = "127.0.0.1:24403";
      const rule = grpcPayload({
        ...grpcDraft(),
        name: "saved",
        enabled: true,
        listen: "127.0.0.1:24401",
        target: primary,
        serverName: "first.test",
        primaryService: "corp.First",
        serviceRoutes: [
          {
            service: "corp.Other",
            target: secondary,
            serverName: "second.test",
            rootPEM:
              "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----",
          },
        ],
        ...(mode === "https"
          ? { frontendProtocol: "https" as const, httpHost: "front.test:24401" }
          : {}),
      });
      x.current.services = [rule];
      x.current.runtime = { saved: "listening" };
      x.current.canProbeGRPCUpstream = true;
      await x.root().refresh();
      await flush();
      const select = async (value: string) => {
        x.h
          .id("grpc-health-service-saved")
          .props.onChange({ target: { value } });
        await flush();
      };
      const probe = () => click(x.h.id("grpc-health-saved"));
      const result = () =>
        x.h.nodes().find((n) => n.props.id === "grpc-health-result-saved")
          ?.text ?? "";
      const line = () =>
        x.h
          .nodes()
          .find(
            (n) =>
              n.type === "p" &&
              n.text?.includes("→") &&
              n.text.includes(rule.listen),
          )?.text;
      await select("corp.Other");
      assert.equal(requests.length, 0);
      delay = !["loopback", "https", "invalid replacement"].includes(mode);
      const running = probe();
      await flush();
      assert.deepEqual(requests, [
        { name: "saved", version: 2, service: "corp.Other" },
      ]);
      if (delay) {
        if (mode === "other route") await select("corp.First");
        else {
          if (mode === "owner") x.current.ownerStamp = "e".repeat(64);
          if (mode === "revision") {
            x.current.appliedVersion = ++x.current.version;
            rule.grpc.serviceRoutes![0]!.target = "127.0.0.1:24404";
          }
          if (mode === "session") x.current.sessionStamp = "d".repeat(64);
          await x.root().refresh();
          await flush();
        }
        finish();
        await running;
        await flush();
        assert.equal(result(), "");
        assert.equal(requests.length, 1);
        delay = false;
      } else {
        await running;
        await flush();
        assert.ok(
          line()?.includes(secondary),
          "the visible listener arrow must not identify the primary",
        );
        assert.ok(
          result().includes("corp.Other") &&
            result().includes(secondary) &&
            result().includes("second.test"),
        );
        assert.ok(
          !result().includes(primary) && !result().includes("CERTIFICATE"),
        );
        assert.match(result(), /上游报告正常服务/);
        if (mode === "invalid replacement") {
          rule.grpc.serviceRoutes![0]!.target = "";
          await x.root().refresh();
          await flush();
          assert.equal(result(), "");
          assert.equal(line(), undefined);
          assert.ok(
            !x.h.nodes().some((n) => n.props.id === "grpc-health-saved"),
          );
          assert.equal(requests.length, 1);
          return;
        }
        await select("corp.First");
        assert.equal(result(), "");
      }
      await probe();
      await flush();
      assert.deepEqual(requests[1], {
        name: "saved",
        version: x.current.version,
        service: "corp.First",
      });
      assert.ok(line()?.includes(primary));
      assert.ok(result().includes(primary) && result().includes("first.test"));
      assert.ok(!result().includes(secondary));
      if (mode === "revision") {
        await select("corp.Other");
        await probe();
        await flush();
        assert.ok(
          result().includes("127.0.0.1:24404") && !result().includes(secondary),
        );
      }
    },
  );
}
