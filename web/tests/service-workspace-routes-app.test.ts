/* eslint-disable @typescript-eslint/no-explicit-any -- Actual Vue renderer with a synthetic API boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
const m = messages["zh-Hans"];
const svc = (name: string, kind: string, extra: Record<string, any> = {}) => ({
  name,
  kind,
  listen: "127.0.0.1:18080",
  target: kind === "static" ? "" : "127.0.0.1:19090",
  enabled: false,
  ...extra,
});
function setup(canWrite = true, execution?: () => Promise<void>) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 3,
    appliedVersion: 3,
    identityVersion: 2,
    canWrite,
    canManageAccounts: true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [
      svc("tcp", "tcp"),
      svc("udp", "udp"),
      svc("web", "http"),
      svc("site", "static", { site: "site" }),
    ],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {
      tcp: "stopped",
      udp: "stopped",
      web: "stopped",
      site: "stopped",
    },
  };
  const calls: { path: string; body: any }[] = [];
  let plan: any;
  let outcome = "succeeded";
  let rejected = false;
  let previewEvidence: ((spec: any) => Record<string, unknown>) | undefined;
  class TestAPIError extends Error {
    code: string;
    constructor(code: string) {
      super(code);
      this.code = code;
    }
  }
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      if (path === "audit/query")
        return {
          cursor: "route-audit",
          snapshotAt: "2026-11-16T12:00:00Z",
          entries: [],
        };
      if (path === "http/auth/stage")
        return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
      if (path === "preview" || path === "http/auth/preview") {
        const spec = path === "preview" ? body : body.spec;
        const evidence = previewEvidence?.(spec) ?? {};
        return (plan = {
          id: "route-plan",
          actor: "owner",
          version: current.version,
          before:
            current.services.find((s: any) => s.name === spec.name) ?? null,
          after: structuredClone(spec),
          digest: "d".repeat(64),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
          businessAuthUserCount: 1,
          ...evidence,
        });
      }
      if (path === "execute") {
        if (rejected) throw new TestAPIError("config_conflict");
        await execution?.();
        const job = {
          id: "route-job",
          planId: plan.id,
          service: plan.after.name,
          digest: plan.digest,
          version: plan.version + 1,
          actor: "owner",
          status: outcome,
          at: "2026-11-16T12:00:00Z",
          ...(outcome === "failed"
            ? { code: "invalid_spec" }
            : outcome === "unknown"
              ? { code: "persistence_uncertain" }
              : {}),
        };
        current.jobs = [job];
        if (outcome === "succeeded") {
          current.services = [
            ...current.services.filter((s: any) => s.name !== plan.after.name),
            structuredClone(plan.after),
          ];
          current.version = current.appliedVersion = job.version;
          current.runtime[plan.after.name] = plan.after.enabled
            ? "listening"
            : "stopped";
        }
        return job;
      }
      return {};
    },
    undefined,
    {
      routes: ["web", "forwarding", "history"],
      expose: ["refresh"],
      api: { APIError: TestAPIError },
    },
  );
  const v = h.mount("App.vue");
  const button = (text: string) => {
    const n = h
      .nodes()
      .find((n) => n.type === "button" && n.text?.trim() === text);
    assert.ok(n, text);
    return n;
  };
  const submit = async () => {
    const form = h.id("service-editor-form");
    await form.props.onSubmit({ preventDefault() {} });
    await flush();
  };
  const names = () =>
    h
      .nodes()
      .filter((n) => n.props["data-service-name"])
      .map((n) => n.props["data-service-name"]);
  return {
    h,
    v,
    current,
    calls,
    button,
    submit,
    names,
    setOutcome(value: string) {
      outcome = value;
    },
    rejectExecution() {
      rejected = true;
    },
    reviewWith(handler: typeof previewEvidence) {
      previewEvidence = handler;
    },
    TestAPIError,
  };
}
test("real sidebar routes scope inventories/defaults and share one editor, while Overview is summary only", async () => {
  const x = setup();
  await flush();
  x.h.id("services-overview");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "name"));
  await click(x.h.id("nav-web"));
  assert.deepEqual(x.names(), ["web", "site"]);
  assert.equal(x.h.id("protocol").value, "http");
  const editor = x.h.id("name");
  assert.equal((x.h.id("service-enabled") as any).checked, false);
  await click(x.h.id("nav-forwarding"));
  assert.deepEqual(x.names(), ["tcp", "udp"]);
  assert.equal(x.h.id("protocol").value, "tcp");
  assert.equal(x.h.id("name"), editor);
  assert.equal(
    x.h.nodes().filter((n) => n.props.id === "service-editor-form").length,
    1,
  );
  assert.ok(
    !x.h
      .nodes()
      .some((n) => n.props.class === "surface navigation-placeholder"),
  );
  x.v.app.unmount();
});
test("saved detail selection never edits or requests, then the complete editor and cancel/apply give exact receipt results", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-inspect-site"));
  assert.equal(JSON.parse(x.h.id("service-config-site").text!).name, "site");
  assert.equal(x.h.id("name").value, "");
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  await click(x.h.id("service-edit-site"));
  assert.equal(x.h.id("name").value, "site");
  x.h.id("http-host");
  x.h.id("static-policy-enabled");
  await x.submit();
  await click(x.button(m.cancel));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.h.id("service-result").props["data-outcome"], "succeeded");
  assert.equal(x.h.id("service-result-service").text, "site");
  assert.ok(x.h.id("service-result-evidence").text?.includes("route-job"));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  await click(x.h.id("service-result-history"));
  assert.equal(x.h.id("job-history-service").value, "site");
  x.v.app.unmount();
});
test("internal workspace switching keeps dirty credential draft and review ownership instead of replacing or clearing it", async () => {
  const x = setup();
  x.current.services[2].enabled = true;
  x.current.services[2].httpAuth = { version: "rebuild-v1", mode: "basic" };
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "private-route-draft");
  const editor = x.h.id("name");
  await click(x.h.id("nav-forwarding"));
  x.h.id("service-retained-draft");
  assert.equal(x.h.id("name"), editor);
  assert.equal(x.h.id("business-auth-password").value, "private-route-draft");
  await x.submit();
  assert.equal(
    x.calls.filter(
      (c) => c.path === "preview" || c.path === "http/auth/preview",
    ).length,
    0,
  );
  await click(x.h.id("service-new"));
  x.h.id("service-draft-keep");
  await click(x.h.id("service-draft-keep"));
  await click(x.h.id("service-continue-draft"));
  assert.equal(x.h.id("business-auth-password").value, "private-route-draft");
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-new"));
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("protocol").value, "tcp");
  assert.equal(x.h.id("name").value, "");
  assert.ok(!x.h.nodes().some((n) => n.value === "private-route-draft"));
  assert.ok(!x.h.storage.some((s) => s.includes("private-route-draft")));
  x.v.app.unmount();
});
test("unknown original execution survives route inspection and cannot replay or be cleared by an unrelated job", async () => {
  const x = setup();
  x.setOutcome("unknown");
  await flush();
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-toggle-tcp"));
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.h.id("service-result").props["data-outcome"], "unknown");
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-inspect-site"));
  assert.equal(x.h.id("service-new").props.disabled, true);
  await click(x.h.id("service-new"));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  const original = x.current.jobs[0];
  x.current.jobs = [
    {
      ...original,
      id: "wrong",
      service: "web",
      status: "succeeded",
      code: undefined,
    },
  ];
  await click(x.button(m.refresh));
  assert.equal(x.h.id("service-result").props["data-outcome"], "unknown");
  x.current.version = 4;
  x.current.jobs = [{ ...original, status: "succeeded", code: undefined }];
  await click(x.button(m.refresh));
  assert.equal(x.h.id("service-result").props["data-outcome"], "succeeded");
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.v.app.unmount();
});
test("failed configuration receipt is separate from current runtime and clears on owner/session reset", async () => {
  const x = setup();
  x.setOutcome("failed");
  await flush();
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-toggle-tcp"));
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.h.id("service-result").props["data-outcome"], "failed");
  assert.equal(x.h.id("service-result-code").text, "invalid_spec");
  assert.equal(x.current.runtime.tcp, "stopped");
  x.current.sessionStamp = "c".repeat(64);
  x.current.ownerStamp = "e".repeat(64);
  await click(x.button(m.refresh));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-result"));
  x.v.app.unmount();
});
test("readonly routes inspect current saved data without mutation and all locale/theme choices keep the routed draft", async () => {
  const x = setup(false);
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-inspect-site"));
  x.h.id("service-config-site");
  assert.equal(x.h.id("service-edit-site").props.disabled, true);
  await click(x.h.id("nav-forwarding"));
  assert.deepEqual(x.names(), ["tcp", "udp"]);
  assert.ok(!x.calls.some((c) => c.path === "preview" || c.path === "execute"));
  x.v.app.unmount();
  const y = setup();
  await flush();
  await click(y.h.id("nav-web"));
  await click(y.h.id("service-edit-web"));
  await set(y.h.id("target"), "127.0.0.1:19191");
  for (const locale of locales)
    for (const theme of themes) {
      await set(y.h.id("top-locale"), locale);
      await set(y.h.id("top-theme"), theme);
      await click(y.h.id("nav-forwarding"));
      await click(y.h.id("service-continue-draft"));
      assert.equal(y.h.id("target").value, "127.0.0.1:19191");
    }
  assert.ok(!y.calls.some((c) => c.path === "preview" || c.path === "execute"));
  y.v.app.unmount();
});

test("a review stays with its pinned editor across internal routes and hidden apply cannot execute", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  const submitting = x.submit();
  await click(x.h.id("nav-forwarding"));
  await submitting;
  const review = x.h.id("review");
  const apply = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        n.props.class === "primary",
    )!;
  assert.ok(apply);
  assert.equal(apply.props.disabled, true);
  await click(apply);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  await click(x.h.id("service-continue-draft"));
  assert.equal(x.h.id("name").value, "web");
  assert.equal(apply.props.disabled, false);
  await click(apply);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.v.app.unmount();
});
test("editor handoff does not move focus after a newer workspace destination is chosen", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("nav-web"));
  x.h.id("services-query").focus();
  x.h.id("service-edit-web").props.onClick({ preventDefault() {} });
  x.h.id("nav-forwarding").props.onClick({ preventDefault() {} });
  await flush();
  assert.equal(x.h.focused, "services-query");
  assert.equal(x.h.id("protocol").value, "tcp");
  x.v.app.unmount();
});
test("changing workspace invalidates an unsubmitted replacement choice without losing the retained draft", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-new"));
  x.h.id("service-draft-discard");
  await click(x.h.id("nav-web"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-draft-discard"));
  assert.equal(x.h.id("target").value, "127.0.0.1:19191");
  assert.equal(
    x.calls.filter((c) => c.path === "preview" || c.path === "execute").length,
    0,
  );
  x.v.app.unmount();
});

test("Keep does not restore a reused launcher after a different workspace is chosen", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-new"));
  const keep = x.h.id("service-draft-keep");
  keep.focus();
  const keeping = keep.props.onClick({ preventDefault() {} });
  x.h.id("nav-web").props.onClick({ preventDefault() {} });
  await keeping;
  await flush();
  assert.notEqual(x.h.focused, "service-new");
  assert.equal(x.h.id("target").value, "127.0.0.1:19191");
  x.v.app.unmount();
});

test("a pending original apply is labeled pending, not an unknown outcome, while routes remain inspectable", async () => {
  let resolve!: () => void;
  const completion = new Promise<void>((done) => {
    resolve = done;
  });
  const x = setup(true, () => completion);
  await flush();
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-toggle-tcp"));
  await x.submit();
  const executing = click(x.button(m.execute));
  await flush();
  assert.equal(x.h.id("service-result").props["data-outcome"], "pending");
  await click(x.h.id("nav-web"));
  assert.equal(x.h.id("service-result").props["data-outcome"], "pending");
  assert.equal(x.h.id("service-new").props.disabled, true);
  resolve();
  await executing;
  await flush();
  assert.equal(x.h.id("service-result").props["data-outcome"], "succeeded");
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.v.app.unmount();
});

test("a known apply rejection is not a failed job or an applied configuration version", async () => {
  const x = setup();
  x.rejectExecution();
  await flush();
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-toggle-tcp"));
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.h.id("service-result").props["data-outcome"], "rejected");
  assert.equal(x.h.id("service-result-code").text, "config_conflict");
  assert.ok(
    x.h.id("service-result-evidence").text?.includes(m.servicesReceiptVersion),
  );
  assert.equal(x.current.version, 3);
  assert.equal(x.current.jobs.length, 0);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-receipt-check"));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.v.app.unmount();
});

test("an authorized historical configuration opens only a labeled draft in the same real editor", async () => {
  const x = setup();
  x.current.snapshots = [
    {
      version: 2,
      services: [svc("historic", "http", { target: "127.0.0.1:19998" })],
    },
  ];
  await flush();
  await click(x.h.id("nav-history"));
  const load = x.h
    .nodes()
    .find((n) => n.type === "button" && n.text?.includes("historic"));
  assert.ok(load);
  await click(load);
  assert.equal(x.h.id("name").value, "historic");
  assert.equal(x.h.id("target").value, "127.0.0.1:19998");
  x.h.id("service-historical-draft");
  assert.equal(
    x.calls.filter((c) => c.path === "preview" || c.path === "execute").length,
    0,
  );
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(
    x.calls.find((c) => c.path === "preview")!.body.target,
    "127.0.0.1:19998",
  );
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("historical enabled authentication is only public draft intent and never recovers passwords or auto-stages", async () => {
  const x = setup();
  x.current.snapshots = [
    {
      version: 2,
      services: [
        svc("historic-auth", "http", {
          enabled: true,
          httpAuth: { version: "rebuild-v1", mode: "basic" },
        }),
      ],
    },
  ];
  await flush();
  await click(x.h.id("nav-history"));
  await click(x.h.id("snapshot-load-2-historic-auth"));
  assert.equal((x.h.id("service-enabled") as any).checked, true);
  assert.equal(x.h.id("business-auth-password").value, "");
  assert.equal(
    x.calls.filter(
      (c) =>
        c.path === "http/auth/stage" ||
        c.path === "preview" ||
        c.path === "execute",
    ).length,
    0,
  );
  await x.submit();
  assert.equal(
    x.calls.filter(
      (c) =>
        c.path === "http/auth/stage" ||
        c.path === "preview" ||
        c.path === "execute",
    ).length,
    0,
  );
  assert.equal(x.h.focused, "business-auth-username");
  assert.equal(x.current.snapshots[0].services[0].enabled, true);
  x.v.app.unmount();
});

test("a historical draft choice rechecks the authorized version/name and rejects stale config context", async () => {
  const x = setup();
  x.current.snapshots = [
    {
      version: 2,
      services: [svc("historical", "http", { target: "127.0.0.1:19998" })],
    },
  ];
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await click(x.h.id("nav-history"));
  const oldLoad = x.h.id("snapshot-load-2-historical");
  await click(oldLoad);
  const oldDiscard = x.h.id("service-draft-discard");
  x.current.version++;
  x.current.snapshots = [];
  await click(x.button(m.refresh));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-draft-discard"));
  await click(oldDiscard);
  await click(oldLoad);
  assert.equal(x.h.id("name").value, "web");
  assert.equal(x.h.id("target").value, "127.0.0.1:19191");
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "service-historical-draft"),
  );
  assert.equal(
    x.calls.filter((c) => c.path === "preview" || c.path === "execute").length,
    0,
  );
  x.v.app.unmount();
});

test("historical Keep restores a live retained-editor heading unless a newer focus was chosen", async () => {
  for (const chooseSearch of [false, true]) {
    const x = setup();
    x.current.snapshots = [
      {
        version: 2,
        services: [svc("web", "http", { target: "127.0.0.1:19998" })],
      },
    ];
    await flush();
    await click(x.h.id("nav-web"));
    await click(x.h.id("service-edit-web"));
    await set(x.h.id("target"), "127.0.0.1:19191");
    await click(x.h.id("nav-history"));
    const launcher = x.h.id("snapshot-load-2-web");
    launcher.focus();
    await click(launcher);
    const keep = x.h.id("service-draft-keep");
    keep.focus();
    const keeping = keep.props.onClick({ preventDefault() {} });
    if (chooseSearch) x.h.id("services-query").focus();
    await keeping;
    await flush();
    assert.equal(
      x.h.focused,
      chooseSearch ? "services-query" : "service-editor-title",
    );
    assert.ok(
      x.h.nodes().some((n) => n.props.id === x.h.focused),
      "focus must belong to a live current-route element",
    );
    assert.notEqual(x.h.id("service-editor").style.display, "none");
    assert.equal(x.h.id("name").value, "web");
    assert.equal(x.h.id("target").value, "127.0.0.1:19191");
    assert.ok(
      !x.h.nodes().some((n) => n.props.id === "service-historical-draft"),
    );
    assert.equal(
      x.calls.filter((c) => c.path === "preview" || c.path === "execute")
        .length,
      0,
    );
    x.v.app.unmount();
  }
});

test("historical service comparison uses the exact visible same-name saved settings without opening a draft or requesting", async (t) => {
  const x = setup();
  t.after(() => x.v.app.unmount());
  x.current.snapshots = [
    {
      version: 2,
      services: [
        svc("web", "http", {
          target: "127.0.0.1:19998",
          enabled: true,
          httpText: { body: "never show raw response body" },
        }),
        svc("removed", "tcp"),
      ],
    },
  ];
  await flush();
  await click(x.h.id("nav-history"));
  const before = x.calls.length;
  await click(x.h.id("snapshot-compare-2-web"));
  assert.equal(
    x.h.id("history-comparison-current-target").text,
    "127.0.0.1:19090",
  );
  assert.equal(x.h.id("history-comparison-old-target").text, "127.0.0.1:19998");
  assert.equal(
    x.h.nodes().some((n) => n.text?.includes("never show raw response body")),
    false,
  );
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "service-historical-draft"),
    false,
  );
  await click(x.h.id("snapshot-compare-2-removed"));
  assert.ok(x.h.id("history-comparison-absent"));
  assert.equal(x.calls.length, before);
  const stale = x.h.id("snapshot-compare-2-web");
  x.current.version++;
  x.current.snapshots = [];
  await x.v.exposed.value.testState.refresh();
  await flush();
  await click(stale);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "history-comparison"),
    false,
  );
});

test("owned UDP configuration starts, stops and starts again only through explicit reviews", async (t) => {
  const x = setup();
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("nav-forwarding"));
  await set(x.h.id("protocol"), "udp");
  await set(x.h.id("name"), "owned-udp-lifecycle");
  await set(x.h.id("listen"), "127.0.0.1:28481");
  await set(x.h.id("target"), "127.0.0.1:28482");
  await set(x.h.id("udp-idle"), 15);
  await set(x.h.id("udp-sessions"), 3);
  await set(x.h.id("service-enabled"), true);
  await x.submit();
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 0);
  const approved = x.calls.findLast(({ path }) => path === "preview")!.body;
  assert.deepEqual(
    {
      kind: approved.kind,
      listen: approved.listen,
      target: approved.target,
      idle: approved.udpIdleSeconds,
      sessions: approved.udpMaxSessions,
      enabled: approved.enabled,
    },
    {
      kind: "udp",
      listen: "127.0.0.1:28481",
      target: "127.0.0.1:28482",
      idle: 15,
      sessions: 3,
      enabled: true,
    },
  );
  await click(x.button(m.execute));
  assert.equal(x.current.runtime["owned-udp-lifecycle"], "listening");
  await click(x.h.id("service-edit-owned-udp-lifecycle"));
  await set(x.h.id("service-enabled"), false);
  await x.submit();
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 1);
  assert.equal(x.current.runtime["owned-udp-lifecycle"], "listening");
  await click(x.button(m.execute));
  assert.equal(x.current.runtime["owned-udp-lifecycle"], "stopped");
  await click(x.h.id("service-edit-owned-udp-lifecycle"));
  await set(x.h.id("service-enabled"), true);
  await x.submit();
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 2);
  assert.equal(x.current.runtime["owned-udp-lifecycle"], "stopped");
  await click(x.button(m.execute));
  assert.equal(x.current.runtime["owned-udp-lifecycle"], "listening");
  assert.deepEqual(
    x.calls
      .filter(({ path }) => path === "preview")
      .map(({ body }) => body.enabled),
    [true, false, true],
  );
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 3);
});

test("DNS proxy recovery requires approved stop then a newly reviewed activation", async (t) => {
  const x = setup();
  t.after(() => x.v.app.unmount());
  const hostname = "upstream.owned.test:28482";
  const resolver = "127.0.0.1:28453";
  const ip = "127.0.0.1";
  Object.assign(x.current.services[2], {
    target: hostname,
    enabled: true,
    backendDNS: { resolver, addresses: [ip], family: "ipv4" },
  });
  x.current.runtime.web = "failed";
  const checks: boolean[] = [];
  x.reviewWith((draft) => {
    assert.equal(draft.target, hostname);
    assert.equal(draft.backendDNS.resolver, resolver);
    assert.deepEqual(draft.backendDNS.addresses, []);
    checks.push(draft.enabled);
    if (!draft.enabled) return { id: "approved-stop" };
    const before = x.current.services.find((s: any) => s.name === "web");
    if (before.enabled) throw new x.TestAPIError("backend_dns_requires_stop");
    return {
      id: "fresh-dns-reenable",
      after: { ...draft, backendDNS: { ...draft.backendDNS, addresses: [ip] } },
      backendDNS: {
        addresses: [ip],
        selectedAddress: ip,
        checkedAt: "2026-12-09T10:00:00Z",
        expiresAt: "2026-12-09T10:00:02Z",
        ttlSeconds: 2,
      },
    };
  });
  await flush();
  await click(x.h.id("nav-web"));
  await click(x.h.id("service-edit-web"));
  await x.submit();
  assert.ok(!x.h.nodes().some((n) => n.props.id === "review"));
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 0);
  await set(x.h.id("service-enabled"), false);
  await x.submit();
  x.h.id("review-backend-dns-impact");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "review-backend-dns-pins"));
  await click(x.button(m.execute));
  assert.equal(x.current.runtime.web, "stopped");
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("service-enabled"), true);
  await x.submit();
  assert.equal(x.h.id("review-backend-dns-selected").text, ip);
  assert.equal(x.calls.filter(({ path }) => path === "execute").length, 1);
  assert.equal(x.current.runtime.web, "stopped");
  await click(x.button(m.execute));
  assert.equal(x.current.runtime.web, "listening");
  assert.deepEqual(checks, [true, false, true]);
  assert.deepEqual(
    x.calls
      .filter(({ path }) => path === "execute")
      .map(({ body }) => body.planId),
    ["approved-stop", "fresh-dns-reenable"],
  );
});
