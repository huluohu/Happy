/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic API boundary and actual Vue host renderer. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
const m = messages["zh-Hans"];
const service = (name: string, extra: Record<string, any> = {}) => ({
  name,
  kind: "tcp",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
  ...extra,
});
function setup(
  services = [service("one"), service("two", { enabled: false })],
  canWrite = true,
  cancel?: () => Promise<unknown>,
  previewResponse?: (plan: any) => Promise<unknown>,
) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 3,
    appliedVersion: 3,
    identityVersion: 2,
    canWrite,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    canManageAccounts: true,
    writeBlocked: false,
    services,
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: { one: "running", two: "stopped" },
  };
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  let unknown = false;
  let cancelUnauthorized = false;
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
          cursor: "policy-history",
          snapshotAt: "2026-11-16T12:00:00Z",
          entries: [],
        };
      if (path === "preview" || path === "http/auth/preview") {
        reviewed = {
          id: "service-plan",
          actor: "owner",
          version: current.version,
          identityVersion: current.identityVersion,
          before:
            current.services.find((s: any) => s.name === body.name) ?? null,
          after: structuredClone(body),
          expires: "2099-01-01T00:00:00Z",
          digest: "d".repeat(64),
          cancelled: false,
        };
        return previewResponse ? previewResponse(reviewed) : reviewed;
      }
      if (path === "execute") {
        const job = {
          id: "service-job",
          planId: reviewed.id,
          service: reviewed.after.name,
          digest: reviewed.digest,
          version: reviewed.version + 1,
          status: unknown ? "unknown" : "succeeded",
          at: "2026-11-16T12:00:00Z",
          ...(unknown ? { code: "persistence_uncertain" } : {}),
        };
        if (!unknown) {
          current.services = [
            ...current.services.filter(
              (s: any) => s.name !== reviewed.after.name,
            ),
            structuredClone(reviewed.after),
          ];
          current.version = current.appliedVersion = job.version;
        }
        current.jobs = [job];
        return job;
      }
      if (path === "cancel") {
        if (cancelUnauthorized) throw new TestAPIError("unauthorized");
        return cancel?.() ?? {};
      }
      return {};
    },
    undefined,
    { api: { APIError: TestAPIError }, routes: ["history"] },
  );
  const v = h.mount("App.vue");
  const route = ["http", "static"].includes(current.services[0]?.kind)
    ? "web"
    : "forwarding";
  h.id(`nav-${route}`).props.onClick({ preventDefault() {} });
  const button = (text: string) => {
    const n = h
      .nodes()
      .find((n) => n.type === "button" && n.text?.trim() === text);
    assert.ok(n, text);
    return n;
  };
  const submit = async () => {
    const f = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
    assert.ok(f);
    await f.props.onSubmit({ preventDefault() {} });
    await flush();
  };
  return {
    h,
    v,
    calls,
    current,
    button,
    submit,
    setUnknown() {
      unknown = true;
    },
    rejectCancelAsUnauthorized() {
      cancelUnauthorized = true;
    },
  };
}
test("mounted inventory bounds rows, composes filters, clears locally and exposes complete published configuration", async () => {
  const x = setup(
    Array.from({ length: 23 }, (_, i) =>
      service(`svc-${i}`, {
        enabled: i % 2 === 0,
        kind: "tcp",
        target: i === 22 ? "127.0.0.1:19999" : "127.0.0.1:19090",
      }),
    ),
  );
  await flush();
  const names = () =>
    x.h
      .nodes()
      .filter((n) => n.props["data-service-name"])
      .map((n) => n.props["data-service-name"]);
  assert.equal(names().length, 10);
  await click(x.h.id("services-next"));
  await click(x.h.id("services-next"));
  assert.deepEqual(names(), ["svc-20", "svc-21", "svc-22"]);
  await set(x.h.id("services-query"), "19999");
  assert.deepEqual(names(), ["svc-22"]);
  assert.equal(x.h.id("services-previous").props.disabled, true);
  const published = JSON.parse(x.h.id("service-config-svc-22").text!);
  assert.equal(published.target, "127.0.0.1:19999");
  await set(x.h.id("services-enabled"), "disabled");
  assert.deepEqual(names(), []);
  await click(x.h.id("services-query-clear"));
  assert.equal(x.h.focused, "services-query");
  assert.equal(names().length, 10);
  assert.ok(!x.calls.some((c) => c.path !== "state" && c.path !== "auth/mode"));
  x.v.app.unmount();
});
test("lifecycle preparation loads the same editor without requests, then review cancel and apply retain one execution owner", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("service-toggle-one"));
  assert.equal(x.h.id("name").value, "one");
  assert.equal(x.h.id("name").props.readonly, true);
  assert.equal((x.h.id("service-enabled") as any).checked, false);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await x.submit();
  assert.equal(x.calls.find((c) => c.path === "preview")!.body.enabled, false);
  await click(x.button(m.cancel));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(
    x.current.services.find((s: any) => s.name === "one").enabled,
    false,
  );
  x.v.app.unmount();
});
test("dirty replacement requires a choice, keeps drafts and refuses stale configuration intent", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await click(x.h.id("service-edit-two"));
  x.h.id("service-discard-title");
  assert.equal(x.h.focused, "service-draft-keep");
  await click(x.h.id("service-draft-keep"));
  assert.equal(x.h.id("name").value, "one");
  assert.equal(x.h.id("target").value, "127.0.0.1:19191");
  await click(x.h.id("service-edit-two"));
  x.current.version++;
  x.current.services[1].target = "127.0.0.1:19999";
  await click(x.button(m.refresh));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-draft-discard"));
  assert.equal(x.h.id("name").value, "one");
  assert.equal(x.h.id("target").value, "127.0.0.1:19191");
  await click(x.h.id("service-edit-two"));
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("name").value, "two");
  assert.equal(x.h.id("target").value, "127.0.0.1:19999");
  x.v.app.unmount();
});
test("business credentials count as dirty without entering persistence or published details", async () => {
  const x = setup([
    service("web", {
      kind: "http",
      httpAuth: { version: "rebuild-v1", mode: "basic" },
    }),
    service("two"),
  ]);
  await flush();
  await click(x.h.id("service-edit-web"));
  await set(x.h.id("business-auth-username"), "alice");
  await set(x.h.id("business-auth-password"), "private-draft-password");
  assert.ok(
    !x.h.id("service-config-web").text?.includes("private-draft-password"),
  );
  await click(x.h.id("nav-forwarding"));
  await click(x.h.id("service-edit-two"));
  x.h.id("service-draft-keep");
  assert.ok(!x.h.storage.some((s) => s.includes("private-draft-password")));
  await click(x.h.id("service-draft-keep"));
  await click(x.h.id("service-continue-draft"));
  assert.equal(
    x.h.id("business-auth-password").value,
    "private-draft-password",
  );
  x.v.app.unmount();
});
test("unknown execution locks new, copy and preparation without replay; read-only inventory remains inspectable", async () => {
  const x = setup();
  x.setUnknown();
  await flush();
  await click(x.h.id("service-toggle-one"));
  await x.submit();
  await click(x.button(m.execute));
  for (const id of [
    "service-new",
    "service-copy-one",
    "service-toggle-two",
    "service-edit-two",
  ]) {
    assert.equal(x.h.id(id).props.disabled, true);
    await click(x.h.id(id));
  }
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.v.app.unmount();
  const read = setup(undefined, false);
  await flush();
  read.h.id("service-config-one");
  assert.equal(read.h.id("service-edit-one").props.disabled, true);
  await set(read.h.id("services-query"), "two");
  read.h.id("service-config-two");
  assert.ok(
    !read.calls.some((c) => c.path === "preview" || c.path === "execute"),
  );
  read.v.app.unmount();
});
test("service workspace labels and draft state survive all six locales and four themes", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.equal(
        x.h.id("services-query").props["aria-label"],
        messages[locale].servicesSearch,
      );
      assert.equal(x.h.id("target").value, "127.0.0.1:19191");
    }
  assert.equal(
    x.calls.filter((c) => c.path === "preview" || c.path === "execute").length,
    0,
  );
  x.v.app.unmount();
});

test("new and copied services stay disabled through explicit preview and receipt-confirmed create", async () => {
  const x = setup([]);
  await flush();
  assert.equal((x.h.id("service-enabled") as any).checked, false);
  await set(x.h.id("name"), "created");
  await x.submit();
  assert.equal(x.calls.find((c) => c.path === "preview")!.body.enabled, false);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  await click(x.button(m.execute));
  assert.equal(x.current.services[0].name, "created");
  assert.equal(x.current.services[0].enabled, false);
  assert.equal(x.h.id("name").props.readonly, true);
  await click(x.h.id("service-copy-created"));
  assert.equal(x.h.id("name").value, "");
  assert.equal((x.h.id("service-enabled") as any).checked, false);
  await set(x.h.id("name"), "copied");
  await x.submit();
  assert.equal(
    x.calls.filter((c) => c.path === "preview").at(-1)!.body.enabled,
    false,
  );
  assert.equal(x.current.services.length, 1);
  await click(x.button(m.execute));
  assert.equal(x.current.services.length, 2);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 2);
  x.v.app.unmount();
});

test("prepare enable preserves the current UDP policy and requires separate preview and approval", async () => {
  const udp = service("datagrams", {
    kind: "udp",
    enabled: false,
    udpIdleSeconds: 11,
    udpMaxSessions: 7,
  });
  const x = setup([udp]);
  await flush();
  await click(x.h.id("service-toggle-datagrams"));
  assert.equal((x.h.id("service-enabled") as any).checked, true);
  assert.equal(x.current.services[0].enabled, false);
  assert.ok(!x.calls.some((c) => c.path === "preview" || c.path === "execute"));
  await x.submit();
  const after = x.calls.find((c) => c.path === "preview")!.body;
  for (const key of [
    "name",
    "kind",
    "listen",
    "target",
    "udpIdleSeconds",
    "udpMaxSessions",
  ])
    assert.equal(after[key], udp[key]);
  assert.equal(after.enabled, true);
  await click(x.button(m.execute));
  assert.equal(x.current.services[0].enabled, true);
  assert.ok(
    !x.calls.some(
      (c) => c.path.includes("services/") || c.path.includes("operator"),
    ),
  );
  x.v.app.unmount();
});

test("service replacement focus leases never steal a newer chosen focus destination", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  const opening = x.h
    .id("service-edit-two")
    .props.onClick({ preventDefault() {} });
  x.h.id("services-query").focus();
  await opening;
  await flush();
  assert.equal(x.h.focused, "services-query");
  const keep = x.h.id("service-draft-keep");
  keep.focus();
  const keeping = keep.props.onClick({ preventDefault() {} });
  x.h.id("services-query").focus();
  await keeping;
  await flush();
  assert.equal(x.h.focused, "services-query");
  x.v.app.unmount();
});

test("new and copy reject existing names and never turn an authoritative create race into an update", async () => {
  const x = setup();
  await flush();
  await set(x.h.id("name"), "one");
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  assert.equal(x.h.focused, "name");
  x.h.id("service-name-existing");
  await set(x.h.id("name"), "raced");
  // Another current configuration became visible to the server after this list read.
  x.current.services.push(service("raced"));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "cancel").length, 1);
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  assert.equal(x.h.id("name").value, "raced");
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  await click(x.h.id("service-copy-one"));
  await click(x.h.id("service-draft-discard"));
  await set(x.h.id("name"), "two");
  await x.submit();
  x.h.id("service-name-existing");
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.v.app.unmount();
});

test("create-race preview retirement respects a current unauthorized response", async () => {
  const x = setup();
  await flush();
  await set(x.h.id("name"), "raced");
  x.current.services.push(service("raced"));
  x.rejectCancelAsUnauthorized();
  await x.submit();
  x.h.id("login-username");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "services-query"));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("a rejected replacement create preview cannot leave an older executable review", async () => {
  const x = setup([]);
  await flush();
  await set(x.h.id("name"), "raced");
  await x.submit();
  x.button(m.execute);
  x.current.services.push(service("raced"));
  await x.submit();
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("create-race retirement focuses the invalid name only while its launch focus lease remains owned", async () => {
  for (const chooseSearch of [false, true]) {
    let resolveCancel!: (value: unknown) => void;
    const cancellation = new Promise((resolve) => {
      resolveCancel = resolve;
    });
    const x = setup([], true, () => cancellation);
    await flush();
    await set(x.h.id("name"), "raced");
    x.h.id("root-preview").focus();
    const nameInput = x.h.id("name");
    const focus = nameInput.focus;
    let restoreCalls = 0;
    let restoredWhileHeld = false;
    nameInput.focus = () => {
      restoreCalls++;
      let ancestor = nameInput.parent;
      while (ancestor) {
        restoredWhileHeld ||=
          ancestor.type === "fieldset" && !!ancestor.props.disabled;
        ancestor = ancestor.parent;
      }
      focus();
    };
    x.current.services.push(service("raced"));
    const submitting = x.submit();
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "cancel").length, 1);
    if (chooseSearch) x.h.id("services-query").focus();
    resolveCancel({});
    await submitting;
    await flush();
    assert.equal(x.h.focused, chooseSearch ? "services-query" : "name");
    assert.equal(restoreCalls, chooseSearch ? 0 : 1);
    assert.equal(
      restoredWhileHeld,
      false,
      "Restore only after controls unlock, as a real browser requires",
    );
    assert.ok(
      !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
    );
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
    x.v.app.unmount();
  }
});

test("mounted local TCP and UDP preserve four family combinations through approval, receipt, reload and copy", async () => {
  for (const kind of ["tcp", "udp"])
    for (const listen of ["127.0.0.1:18080", "[::1]:18080"])
      for (const target of ["127.0.0.1:19090", "[::1]:19090"]) {
        const x = setup([]);
        await flush();
        await set(x.h.id("name"), "families");
        await set(x.h.id("protocol"), kind);
        await set(x.h.id("listen"), listen);
        await set(x.h.id("target"), target);
        await x.submit();
        const preview = x.calls.find((c) => c.path === "preview");
        assert.ok(preview, `${kind} ${listen} ${target}`);
        assert.equal(preview.body.listen, listen);
        assert.equal(preview.body.target, target);
        assert.equal(preview.body.network, undefined);
        assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
        await click(x.button(m.execute));
        const saved = JSON.parse(x.h.id("service-config-families").text!);
        assert.equal(saved.listen, listen);
        assert.equal(saved.target, target);
        await click(x.button(m.refresh));
        assert.equal(x.h.id("listen").value, listen);
        assert.equal(x.h.id("target").value, target);
        await click(x.h.id("service-copy-families"));
        assert.equal(x.h.id("name").value, "");
        assert.equal(x.h.id("listen").value, listen);
        assert.equal(x.h.id("target").value, target);
        assert.equal((x.h.id("service-enabled") as any).checked, false);
        x.v.app.unmount();
      }
});
test("mounted IPv6 draft blocks HTTP listener widening and survives stale configuration", async () => {
  const x = setup();
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("listen"), "[::1]:18080");
  await set(x.h.id("target"), "[::1]:19090");
  await set(x.h.id("protocol"), "http");
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await set(x.h.id("protocol"), "tcp");
  await set(x.h.id("network-mode"), true);
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await set(x.h.id("network-mode"), false);
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.ok(
        x.h
          .nodes()
          .some((n) => n.text?.includes(messages[locale].tcpLocalHelp)),
      );
      assert.equal(x.h.id("listen").value, "[::1]:18080");
    }
  await set(x.h.id("top-locale"), "zh-Hans");
  await click(x.h.id("service-edit-two"));
  x.current.version++;
  await click(x.button(m.refresh));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-draft-discard"));
  assert.equal(x.h.id("listen").value, "[::1]:18080");
  assert.equal(x.h.id("target").value, "[::1]:19090");
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.v.app.unmount();
});

test("late IPv6 preview cannot overwrite a newer draft or authorize execution", async () => {
  let finish!: (value: any) => void;
  let captured: any;
  const response = new Promise((resolve) => {
    finish = resolve;
  });
  const x = setup([], true, undefined, (plan) => {
    captured = plan;
    return response;
  });
  await flush();
  await set(x.h.id("name"), "late-v6");
  await set(x.h.id("listen"), "[::1]:18080");
  await set(x.h.id("target"), "[::1]:19090");
  const pending = x.submit();
  await flush();
  assert.ok(captured);
  await set(x.h.id("target"), "[::1]:19999");
  finish(captured);
  await pending;
  assert.equal(x.h.id("target").value, "[::1]:19999");
  assert.ok(
    !x.h
      .nodes()
      .some((n) => n.type === "button" && n.text?.trim() === m.execute),
  );
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("TCP resource controls validate and preserve disabled create, protocol drafts and exact reviewed values", async () => {
  const x = setup([]);
  await flush();
  assert.equal(x.h.id("tcp-max-connections").value, 64);
  assert.equal(x.h.id("tcp-idle-seconds").value, 60);
  await set(x.h.id("name"), "policy");
  for (const bad of [0, 65, 1.5, "", NaN, Infinity]) {
    await set(x.h.id("tcp-max-connections"), bad);
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
    assert.equal(x.h.focused, "tcp-max-connections");
    assert.equal(x.h.id("tcp-max-connections").props["aria-invalid"], true);
  }
  await set(x.h.id("tcp-max-connections"), 2);
  await set(x.h.id("tcp-idle-seconds"), 3);
  await set(x.h.id("protocol"), "udp");
  await x.submit();
  assert.equal(x.calls.at(-1)?.body.tcpMaxConnections, undefined);
  await set(x.h.id("protocol"), "tcp");
  assert.equal(x.h.id("tcp-max-connections").value, 2);
  await x.submit();
  const p = x.calls.filter((c) => c.path === "preview").at(-1)!;
  assert.equal(p.body.tcpMaxConnections, 2);
  assert.equal(p.body.tcpIdleSeconds, 3);
  assert.equal(p.body.enabled, false);
  await click(x.button(m.execute));
  assert.equal(
    JSON.parse(x.h.id("service-config-policy").text!).tcpMaxConnections,
    2,
  );
  await click(x.h.id("service-copy-policy"));
  assert.equal(x.h.id("tcp-idle-seconds").value, 3);
  x.v.app.unmount();
});
test("active TCP effective policy changes require a separate stop and never auto-execute", async () => {
  const x = setup([
    service("one", { tcpMaxConnections: 2, tcpIdleSeconds: 3 }),
  ]);
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("tcp-max-connections"), 3);
  await set(x.h.id("service-enabled"), false);
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  assert.ok(
    x.h
      .nodes()
      .some((n) => n.text?.includes(m.tcp_policy_change_requires_stop)),
  );
  await set(x.h.id("tcp-max-connections"), 2);
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.current.services[0].enabled, false);
  await set(x.h.id("tcp-max-connections"), 3);
  await set(x.h.id("service-enabled"), true);
  await x.submit();
  assert.equal(
    x.calls.filter((c) => c.path === "preview").at(-1)?.body.tcpMaxConnections,
    3,
  );
  await click(x.button(m.execute));
  assert.equal(x.current.services[0].enabled, true);
  assert.equal(x.current.services[0].tcpMaxConnections, 3);
  x.v.app.unmount();
});

test("TCP policy effective review and raw approval remain distinct across six locales and four themes", async () => {
  const x = setup([
    service("one", {
      enabled: false,
      tcpMaxConnections: 0,
      tcpIdleSeconds: 60,
    }),
  ]);
  await flush();
  await click(x.h.id("service-edit-one"));
  assert.equal(x.h.id("tcp-max-connections").value, 64);
  assert.equal(x.h.id("tcp-idle-seconds").value, 60);
  await set(x.h.id("tcp-idle-seconds"), 2);
  await x.submit();
  assert.equal(
    x.calls.filter((c) => c.path === "preview").at(-1)?.body.tcpMaxConnections,
    undefined,
  );
  const text = (n: any): string =>
    (n.text ?? "") + n.children.map(text).join("");
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.ok(text(x.h.id("review-tcp-before")).includes("64"));
      assert.ok(text(x.h.id("review-tcp-before")).includes("60"));
      assert.ok(
        text(x.h.id("review-tcp-after")).includes(
          messages[locale].tcpResourceEffective,
        ),
      );
      assert.equal(x.h.id("tcp-idle-seconds").value, 2);
    }
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  const raw = x.h
    .nodes()
    .filter((n) => n.type === "pre")
    .map(text);
  assert.ok(
    raw.some(
      (s) =>
        s.includes('"tcpMaxConnections": 0') &&
        s.includes('"tcpIdleSeconds": 60'),
    ),
  );
  assert.ok(
    raw.some(
      (s) =>
        s.includes('"tcpIdleSeconds": 2') && !s.includes('"tcpMaxConnections"'),
    ),
  );
  await set(x.h.id("tcp-idle-seconds"), 3);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "review-tcp-after"));
  x.v.app.unmount();
});
test("late TCP policy approval cannot overwrite a newer draft or restored read-only scope", async () => {
  let finish!: (v: any) => void, captured: any;
  const response = new Promise((r) => (finish = r));
  const x = setup([], true, undefined, (p) => {
    captured = p;
    return response;
  });
  await flush();
  await set(x.h.id("name"), "policy-late");
  await set(x.h.id("tcp-max-connections"), 2);
  const pending = x.submit();
  await flush();
  assert.ok(captured);
  await set(x.h.id("tcp-max-connections"), 3);
  x.current.identityVersion++;
  x.current.canWrite = false;
  await click(x.button(m.refresh));
  finish(captured);
  await pending;
  assert.ok(!x.h.nodes().some((n) => n.props.id === "review-tcp-after"));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("historical TCP policy restores as a draft and valid private TCP keeps its network boundary", async () => {
  const network = {
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.4/32"],
    targetCIDR: "10.77.0.3/32",
  };
  const x = setup([
    service("private", {
      enabled: false,
      listen: "10.77.0.2:18080",
      target: "10.77.0.3:19090",
      network,
      tcpMaxConnections: 2,
      tcpIdleSeconds: 5,
    }),
  ]);
  await flush();
  await click(x.h.id("service-edit-private"));
  await set(x.h.id("tcp-max-connections"), 3);
  await x.submit();
  const body = x.calls.filter((c) => c.path === "preview").at(-1)!.body;
  assert.deepEqual(JSON.parse(JSON.stringify(body.network)), network);
  assert.equal(body.tcpMaxConnections, 3);
  await click(x.button(m.execute));
  x.current.snapshots = [
    {
      version: 2,
      services: [
        service("private", {
          enabled: false,
          listen: "10.77.0.2:18080",
          target: "10.77.0.3:19090",
          network,
          tcpMaxConnections: 4,
          tcpIdleSeconds: 7,
        }),
      ],
    },
  ];
  await click(x.button(m.refresh));
  await click(x.h.id("nav-history"));
  await click(x.h.id("snapshot-load-2-private"));
  assert.equal(x.h.id("tcp-max-connections").value, 4);
  assert.equal(x.h.id("tcp-idle-seconds").value, 7);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  await x.submit();
  assert.equal(
    x.calls.filter((c) => c.path === "preview").at(-1)?.body.tcpIdleSeconds,
    7,
  );
  x.v.app.unmount();
});

test("running explicit TCP defaults remain equivalent to omitted wire defaults", async () => {
  const x = setup([
    service("one", { tcpMaxConnections: 64, tcpIdleSeconds: 60 }),
  ]);
  await flush();
  await click(x.h.id("service-edit-one"));
  await x.submit();
  const preview = x.calls.find((c) => c.path === "preview");
  assert.ok(preview);
  assert.equal(preview.body.tcpMaxConnections, undefined);
  assert.equal(preview.body.tcpIdleSeconds, undefined);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  x.v.app.unmount();
});

test("forwarding names the exact conflicting listener and can keep a copy disabled for review", async (t) => {
  for (const listen of ["127.0.0.1:18080", "[::1]:18080"]) {
    await t.test(listen, async (t) => {
      const x = setup([service("before", { listen })]);
      t.after(() => x.v.app.unmount());
      await flush();
      await click(x.h.id("service-copy-before"));
      await set(x.h.id("name"), "copy");
      await set(x.h.id("protocol"), "udp");
      await set(x.h.id("service-enabled"), true);
      await x.submit();
      const mutations = () =>
        x.calls.filter((c) => c.path === "preview" || c.path === "execute");
      assert.deepEqual(mutations(), []);
      assert.equal(x.h.focused, "listen");
      assert.equal(
        x.h.id("listen").props["aria-describedby"],
        "forward-listen-conflict",
      );
      assert.equal(x.h.id("forward-listen-owner").text, "before");
      await click(x.h.id("forward-keep-disabled"));
      assert.deepEqual(mutations(), []);
      assert.equal(x.h.id("listen").value, listen);
      assert.equal((x.h.id("service-enabled") as any).checked, false);
      assert.equal(x.current.services[0].enabled, true);
      await x.submit();
      assert.deepEqual(
        mutations().map((c) => c.path),
        ["preview"],
      );
      assert.equal(mutations()[0].body.enabled, false);
      assert.equal(mutations()[0].body.name, "copy");
      assert.equal(mutations()[0].body.kind, "udp");
    });
  }
});

test("an active forwarding edit cannot be stopped by conflict help; separate families may reuse a number", async (t) => {
  const x = setup([
    service("one"),
    service("two", { listen: "[::1]:18080" }),
    service("idle", { listen: "127.0.0.1:18080", enabled: false }),
  ]);
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("service-edit-two"));
  await set(x.h.id("listen"), "127.0.0.1:18080");
  await x.submit();
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "forward-keep-disabled"));
  await set(x.h.id("listen"), "[::1]:18080");
  await set(x.h.id("target"), "[::1]:19191");
  await x.submit();
  assert.equal(x.calls.find((c) => c.path === "preview")?.body.enabled, true);
  assert.ok(!x.calls.some((c) => c.path === "execute"));
});

test("a disabled listener does not reserve the address, and only a verified stopped edit offers draft-only help", async (t) => {
  for (const mode of ["inactive owner", "stopped", "unconfirmed"] as const) {
    await t.test(mode, async (t) => {
      const x = setup([
        service("one", { enabled: mode !== "inactive owner" }),
        service("two", { enabled: false }),
      ]);
      if (mode === "unconfirmed") x.current.runtime.two = "running";
      t.after(() => x.v.app.unmount());
      await flush();
      await click(x.h.id("service-toggle-two"));
      const helper = x.h
        .nodes()
        .find((n) => n.props.id === "forward-keep-disabled");
      assert.equal(!!helper, mode === "stopped");
      await x.submit();
      assert.equal(
        x.calls.some((c) => c.path === "preview"),
        mode === "inactive owner",
      );
      assert.ok(!x.calls.some((c) => c.path === "execute"));
    });
  }
});

test("private DNS proxy can stop and re-enable on the same port when only the CIDR base matches the listener", async (t) => {
  const network = {
    mode: "private-v1",
    sourceCIDRs: ["10.0.1.0/24"],
    targetCIDR: "10.0.0.4/30",
  };
  const backendDNS = { resolver: "127.0.0.1:53", addresses: ["10.0.0.6"] };
  const proxy = service("one", {
    kind: "http",
    listen: "10.0.0.4:18080",
    target: "origin.test:18080",
    network,
    backendDNS,
  });
  const x = setup([proxy], true, undefined, async (plan) => {
    // Only the server supplies the reviewed endpoint, never the editor.
    plan.after.backendDNS = structuredClone(backendDNS);
    return plan;
  });
  t.after(() => x.v.app.unmount());
  await flush();
  const writes = () =>
    x.calls.filter((c) => ["preview", "execute"].includes(c.path));
  for (const enabled of [false, true]) {
    x.calls.length = 0;
    await click(x.h.id("service-toggle-one"));
    assert.deepEqual(writes(), []);
    await x.submit();
    assert.deepEqual(
      writes().map((c) => c.path),
      ["preview"],
    );
    const draft = writes()[0]!.body;
    assert.equal(draft.enabled, enabled);
    assert.equal(draft.listen, proxy.listen);
    assert.equal(draft.target, proxy.target);
    assert.deepEqual(JSON.parse(JSON.stringify(draft.network)), network);
    assert.deepEqual(draft.backendDNS, {
      resolver: backendDNS.resolver,
      addresses: [],
    });
    assert.equal(x.current.services[0].enabled, !enabled);
    await click(x.button(m.execute));
    assert.deepEqual(
      writes().map((c) => c.path),
      ["preview", "execute"],
    );
    assert.equal(x.current.services[0].enabled, enabled);
    assert.deepEqual(x.current.services[0].backendDNS, backendDNS);
  }
});

test("private DNS proxy cannot select the listener alone or use it as a literal upstream", async () => {
  for (const dns of [true, false]) {
    const x = setup([
      service("one", {
        kind: "http",
        listen: "10.0.0.2:18080",
        target: "origin.test:18080",
        backendDNS: { resolver: "127.0.0.1:53", addresses: ["10.0.0.3"] },
        network: {
          mode: "private-v1",
          sourceCIDRs: ["10.0.1.0/24"],
          targetCIDR: "10.0.0.2/31",
        },
      }),
    ]);

    await flush();
    await click(x.h.id("service-edit-one"));
    if (dns) await set(x.h.id("network-target"), "10.0.0.2/32");
    else {
      await set(x.h.id("backend-dns-enabled"), false);
      await set(x.h.id("target"), "10.0.0.2:18080");
    }
    await x.submit();
    assert.ok(!x.calls.some((c) => ["preview", "execute"].includes(c.path)));
    x.v.app.unmount();
  }
});

for (const privateRule of [false, true]) {
  test(`same-port dual DNS can stop and restart an IPv6-only upstream without submitting a placeholder (private=${privateRule})`, async (t) => {
    const network = privateRule
      ? {
          mode: "private-v1",
          sourceCIDRs: ["10.0.1.0/24"],
          targetCIDR: "10.0.0.4/32",
          targetIPv6CIDR: "fd12::/64",
        }
      : undefined;
    const backendDNS = {
      resolver: "127.0.0.1:53",
      family: "dual",
      preferIPv6: false,
      addresses: [privateRule ? "fd12::9" : "::1"],
    };
    const proxy = service("one", {
      kind: "http",
      listen: privateRule ? "10.0.0.4:18080" : "127.0.0.1:18080",
      target: "origin.test:18080",
      network,
      backendDNS,
    });
    const x = setup([proxy], true, undefined, async (plan) => {
      plan.after.backendDNS = structuredClone(backendDNS);
      return plan;
    });
    t.after(() => x.v.app.unmount());
    await flush();
    for (const enabled of [false, true]) {
      x.calls.length = 0;
      await click(x.h.id("service-toggle-one"));
      await x.submit();
      const writes = () =>
        x.calls.filter((c) => ["preview", "execute"].includes(c.path));
      assert.deepEqual(
        writes().map((c) => c.path),
        ["preview"],
      );
      const draft = JSON.parse(JSON.stringify(writes()[0]!.body));
      assert.equal(draft.enabled, enabled);
      assert.equal(draft.target, proxy.target);
      assert.deepEqual(draft.network, network);
      assert.deepEqual(draft.backendDNS, { ...backendDNS, addresses: [] });
      await click(x.button(m.execute));
      assert.deepEqual(
        writes().map((c) => c.path),
        ["preview", "execute"],
      );
      assert.equal(x.current.services[0].enabled, enabled);
      assert.deepEqual(x.current.services[0].backendDNS, backendDNS);
    }
  });
}

test("dual DNS cannot substitute an invalid private IPv6 range for a colliding listener", async (t) => {
  const x = setup([
    service("one", {
      kind: "http",
      listen: "10.0.0.4:18080",
      target: "origin.test:18080",
      backendDNS: {
        resolver: "127.0.0.1:53",
        family: "dual",
        addresses: ["fd12::9"],
      },
      network: {
        mode: "private-v1",
        sourceCIDRs: ["10.0.1.0/24"],
        targetCIDR: "10.0.0.4/32",
        targetIPv6CIDR: "fd12::/64",
      },
    }),
  ]);
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("network-target6"), "2001:db8::/64");
  await x.submit();
  assert.ok(!x.calls.some((c) => ["preview", "execute"].includes(c.path)));
});

test("same-port dual DNS cannot bypass a denied server review or reuse the fallback in IPv4 mode", async (t) => {
  const x = setup(
    [
      service("one", {
        kind: "http",
        target: "origin.test:18080",
        backendDNS: {
          resolver: "127.0.0.1:53",
          family: "dual",
          addresses: ["::1"],
        },
      }),
    ],
    true,
    undefined,
    async () => {
      throw new Error("backend_dns_address_denied");
    },
  );
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("service-edit-one"));
  await x.submit();
  const writes = () =>
    x.calls.filter((c) => ["preview", "execute"].includes(c.path));
  assert.deepEqual(
    writes().map((c) => c.path),
    ["preview"],
  );
  assert.ok(
    !x.h
      .nodes()
      .some((n) => n.type === "button" && n.text?.trim() === m.execute),
  );
  await set(x.h.id("backend-dns-family"), "ipv4");
  await x.submit();
  assert.deepEqual(
    writes().map((c) => c.path),
    ["preview"],
  );
});

for (const change of [
  "edit",
  "stop",
  "enable",
  "pool",
  "dns",
  "unrelated",
] as const) {
  test(
    "reverse proxy draft cannot overwrite a newly published upstream: " +
      change,
    async (t) => {
      const rule = service("one", {
        kind: "http",
        enabled: change !== "enable" && change !== "edit",
        ...(change === "pool"
          ? {
              backendPool: {
                mode: "priority",
                healthPath: "/health",
                timeoutMillis: 300,
                intervalSeconds: 2,
                targets: [{ target: "127.0.0.1:18082" }],
              },
            }
          : {}),
        ...(change === "dns"
          ? {
              target: "origin.test:19090",
              backendDNS: {
                resolver: "127.0.0.1:53",
                addresses: ["127.0.0.1"],
              },
            }
          : {}),
      });
      const x = setup([rule, service("two", { enabled: false })]);
      t.after(() => x.v.app.unmount());
      await flush();
      const mode = change === "edit" ? "edit" : "toggle";
      await click(x.h.id("service-" + mode + "-one"));
      if (change === "edit") await set(x.h.id("target"), "127.0.0.1:19191");
      const drafted = x.h.id("target").value;
      const active = x.current.services[0];
      if (change === "unrelated")
        x.current.services[1].target = "127.0.0.1:19999";
      else if (change === "pool")
        active.backendPool.targets[0].target = "127.0.0.1:18083";
      else if (change === "dns") active.backendDNS.resolver = "127.0.0.1:5353";
      else active.target = "127.0.0.1:19999";
      x.current.version = x.current.appliedVersion = 4;
      await click(x.button(m.refresh));
      await x.submit();
      const writes = () =>
        x.calls.filter((c) => ["preview", "execute"].includes(c.path));
      if (change !== "unrelated") {
        assert.deepEqual(writes(), []);
        assert.equal(x.h.id("target").value, drafted);
        await click(x.h.id("service-" + mode + "-one"));
        await click(x.h.id("service-draft-keep"));
        await x.submit();
        assert.deepEqual(writes(), []);
        await click(x.h.id("service-" + mode + "-one"));
        await click(x.h.id("service-draft-discard"));
        await x.submit();
      }
      assert.deepEqual(
        writes().map((c) => c.path),
        ["preview"],
      );
      const after = writes()[0]!.body;
      assert.equal(after.target, active.target);
      if (change === "pool")
        assert.equal(after.backendPool.targets[0].target, "127.0.0.1:18083");
      if (change === "dns")
        assert.equal(after.backendDNS.resolver, "127.0.0.1:5353");
    },
  );
}

for (const mode of ["enable", "stop", "edit"] as const) {
  test(
    "a refreshed private proxy allowlist cannot be undone by a stale " + mode,
    async (t) => {
      const x = setup([
        service("one", {
          kind: "http",
          enabled: mode !== "enable",
          listen: "10.77.0.2:18080",
          network: {
            mode: "private-v1",
            sourceCIDRs: ["10.77.0.0/24"],
            targetCIDR: "127.0.0.1/32",
            httpAuthority: "10.77.0.2:18080",
          },
        }),
      ]);
      t.after(() => x.v.app.unmount());
      await flush();
      const load = () =>
        click(
          x.h.id(mode === "edit" ? "service-edit-one" : "service-toggle-one"),
        );
      await load();
      if (mode === "edit") await set(x.h.id("target"), "127.0.0.1:19191");
      const current = x.current.services[0];
      current.network.sourceCIDRs = ["10.77.0.4/32"];
      x.current.version = x.current.appliedVersion = 4;
      await click(x.button(m.refresh));
      const writes = () =>
        x.calls.filter((c) => c.path === "preview" || c.path === "execute");
      await x.submit();
      assert.deepEqual(writes(), []);
      await load();
      await click(x.h.id("service-draft-keep"));
      await x.submit();
      assert.deepEqual(writes(), []);
      await load();
      await click(x.h.id("service-draft-discard"));
      await x.submit();
      assert.deepEqual(
        writes().map((c) => c.path),
        ["preview"],
      );
      assert.deepEqual(writes()[0]!.body.network.sourceCIDRs, ["10.77.0.4/32"]);
    },
  );
}

test("own confirmed proxy target becomes the next draft baseline", async (t) => {
  const x = setup([service("one", { kind: "http", enabled: false })]);
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await x.submit();
  await click(x.button(m.execute));
  assert.equal(x.current.services[0].target, "127.0.0.1:19191");
  await set(x.h.id("target"), "127.0.0.1:19192");
  await x.submit();
  assert.deepEqual(
    x.calls
      .filter((c) => ["preview", "execute"].includes(c.path))
      .map((c) => c.path),
    ["preview", "execute", "preview"],
  );
});

test("a proxy change reconciled by its own later receipt does not lock the next edit", async (t) => {
  const x = setup([service("one", { kind: "http", enabled: false })]);
  t.after(() => x.v.app.unmount());
  await flush();
  await click(x.h.id("service-edit-one"));
  await set(x.h.id("target"), "127.0.0.1:19191");
  await x.submit();
  x.setUnknown();
  await click(x.button(m.execute));
  x.current.services[0].target = "127.0.0.1:19191";
  x.current.version = x.current.appliedVersion = 4;
  const job = x.current.jobs[0];
  job.status = "succeeded";
  delete job.code;
  await click(x.button(m.refresh));
  await set(x.h.id("target"), "127.0.0.1:19192");
  await x.submit();
  assert.deepEqual(
    x.calls
      .filter((c) => ["preview", "execute"].includes(c.path))
      .map((c) => c.path),
    ["preview", "execute", "preview"],
  );
});
