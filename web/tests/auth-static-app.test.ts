/* eslint-disable @typescript-eslint/no-explicit-any -- The Vue compiler VM and host-renderer event boundary are intentionally untyped test adapters. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";
const m = messages["zh-Hans"];
const service = () => ({
  name: "docs",
  kind: "static",
  listen: "127.0.0.1:8443",
  target: "",
  site: "docs",
  enabled: false,
  httpHost: "docs.test:8443",
  httpPathPrefix: "/docs",
  httpStripPrefix: true,
  frontendProtocol: "https",
  httpAuth: { version: "rebuild-v1", mode: "basic" },
  staticPolicy: {
    version: "rebuild-v1",
    cacheMode: "revalidate",
    indexFiles: ["index.html"],
  },
});
const state = () => ({
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  version: 3,
  appliedVersion: 3,
  identityVersion: 2,
  canWrite: true,
  canManageAccounts: true,
  canConfigurePrivateNetwork: true,
  canConfigureBackendDNS: true,
  writeBlocked: false,
  services: [service()],
  snapshots: [],
  jobs: [],
  audit: [],
  runtime: {},
});
function setup(
  execute?: (body: any, current: any) => Promise<any>,
  override?: (
    path: string,
    body: any,
    signal?: AbortSignal,
  ) => Promise<any> | undefined,
) {
  const current: any = state();
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  const h = harness(async (path, body, signal) => {
    calls.push({ path, body: structuredClone(body) });
    const custom = override?.(path, body, signal);
    if (custom !== undefined) return custom;
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return structuredClone(current);
    if (path === "preview" || path === "http/auth/preview")
      return (reviewed = {
        id: "original",
        actor: "owner",
        businessAuthUserCount: 1,
        version: current.version,
        after: structuredClone(path === "preview" ? body : body.spec),
        before: service(),
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      });
    if (path === "http/auth/stage")
      return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
    if (path === "execute")
      return execute
        ? execute(body, current)
        : {
            id: "original-job",
            planId: reviewed.id,
            service: reviewed.after.name,
            digest: reviewed.digest,
            version: reviewed.version + 1,
            status: "succeeded",
            at: "2026-11-07T12:00:00Z",
          };
    return {};
  });
  const v = h.mount("App.vue");
  // Enter the actual task route through App's navigation event, not hidden Overview fields.
  h.id("nav-web").props.onClick({ preventDefault() {} });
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
  return { h, v, calls, current, button, submit };
}
test("mounted root static form keeps frontend controls and hides all upstream controls", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  for (const id of [
    "http-host",
    "http-path",
    "http-plaintext-mode",
    "http-frontend-transport",
    "network-mode",
    "business-auth-mode",
    "static-policy-enabled",
  ])
    x.h.id(id);
  for (const id of [
    "target",
    "upstream-scheme",
    "http-action",
    "http-preserve-host",
    "http-forward-headers",
    "backend-dns-enabled",
    "network-target",
    "ws",
    "cors-enabled",
  ])
    assert.ok(!x.h.nodes().some((n) => n.props.id === id), id);
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.ok(!x.calls.some((c) => c.path === "http/auth/stage"));
  assert.ok(x.h.nodes().some((n) => n.text?.includes(m.businessAuthCache)));
  x.v.app.unmount();
});
test("mounted root unknown execute blocks replay and only matching original receipt clears fence", async () => {
  const x = setup(async () => ({
    id: "original-job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 4,
    status: "unknown",
    at: "2026-11-07T12:00:00Z",
    code: "persistence_uncertain",
  }));
  await flush();
  await click(x.button(m.edit));
  await x.submit();
  await click(x.button(m.execute));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes(m.unknown)));
  x.current.jobs = [
    {
      id: "wrong-job",
      planId: "original",
      service: "other",
      digest: "0".repeat(64),
      status: "succeeded",
      at: "2026-11-07T12:00:00Z",
      version: 4,
    },
  ];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.current.jobs = [
    {
      id: "original-job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      status: "succeeded",
      at: "2026-11-07T12:00:00Z",
      version: 4,
    },
  ];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 2);
  x.v.app.unmount();
});
test("root auth policy error exposes its first-invalid aria association, without staging", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("business-auth-excluded"), "/");
  await x.submit();
  assert.equal(x.h.focused, "business-auth-excluded");
  assert.equal(x.h.id("business-auth-excluded").props["aria-invalid"], true);
  assert.ok(
    x.h
      .id("business-auth-error")
      .text?.includes(m.business_auth_policy_invalid),
  );
  assert.ok(!x.calls.some((c) => c.path === "http/auth/stage"));
  x.v.app.unmount();
});
test("same-owner reauthentication preserves only checkable original receipt; another owner stays isolated", async () => {
  const x = setup(async () => ({
    id: "original-job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 4,
    status: "unknown",
    at: "2026-11-07T12:00:00Z",
    code: "persistence_uncertain",
  }));
  await flush();
  await click(x.button(m.edit));
  await x.submit();
  await click(x.button(m.execute));
  await click(x.h.id("account-expiry"));
  x.current.sessionStamp = "c".repeat(64);
  x.current.ownerStamp = "e".repeat(64);
  await set(x.h.id("login-username"), "testuser");
  await set(x.h.id("login-password"), "testpassword");
  await x.submit();
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-receipt-check"));
  await click(x.h.id("account-expiry"));
  x.current.sessionStamp = "f".repeat(64);
  x.current.ownerStamp = "b".repeat(64);
  await set(x.h.id("login-username"), "testuser");
  await set(x.h.id("login-password"), "testpassword");
  await x.submit();
  x.h.id("service-receipt-check");
  assert.ok(
    x.h.nodes().some((n) => n.text?.includes(m.serviceReceiptAuthUnavailable)),
  );
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.current.jobs = [
    {
      id: "original-job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      status: "succeeded",
      at: "2026-11-07T12:00:00Z",
      version: 4,
    },
  ];
  await click(x.h.id("service-receipt-check"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-receipt-check"));
  x.v.app.unmount();
});
test("non-auth recovered receipts use conditional guidance in all six locales", async () => {
  const expected = [
    "若原操作涉及访客认证，则无法恢复用户名及数量；仅在需要重新解锁时，重新输入整套凭据并审批。",
    "若原操作涉及訪客認證，則無法還原使用者名稱及數量；僅在需要重新解鎖時，重新輸入整套憑證並審批。",
    "若原事涉訪客認證，名數不可復得；唯須再解鎖時，重輸全套憑據而審之。",
    "If this operation involved visitor authentication, names and count are unavailable. Re-enter the complete credential set and approve unlocking only if needed.",
    "Si cette opération concernait l’authentification des visiteurs, les noms et le nombre sont indisponibles. Ressaisissez le jeu complet et approuvez le déverrouillage uniquement si nécessaire.",
    "Se ĉi tiu operacio rilatis al vizitanta aŭtentikigo, nomoj kaj nombro ne disponeblas. Reenigu la tutan aron kaj aprobu malŝloson nur se necese.",
  ];
  for (const kind of ["tcp", "udp", "http"])
    for (const [index, locale] of locales.entries()) {
      const x = setup(async () => ({
        id: "original-job",
        planId: "original",
        service: "docs",
        digest: "d".repeat(64),
        version: 4,
        status: "unknown",
        at: "2026-11-07T12:00:00Z",
        code: "persistence_uncertain",
      }));
      x.current.services = [
        {
          name: "docs",
          kind,
          listen: "127.0.0.1:8443",
          target: "127.0.0.1:8080",
          enabled: false,
        },
      ];
      await flush();
      await click(x.h.id(kind === "http" ? "nav-web" : "nav-forwarding"));
      await click(x.button(m.edit));
      await x.submit();
      await click(x.button(m.execute));
      await click(x.h.id("account-expiry"));
      x.current.sessionStamp = "c".repeat(64);
      await set(x.h.id("login-username"), "testuser");
      await set(x.h.id("login-password"), "testpassword");
      await x.submit();
      await set(x.h.id("top-locale"), locale);
      const banner = x.h.id("service-receipt-check").parent;
      assert.ok(
        banner?.children.some((n) => n.text?.includes(expected[index])),
        kind + "/" + locale,
      );
      assert.ok(!x.h.nodes().some((n) => n.props.id === "review"));
      assert.ok(!x.calls.some((c) => c.path === "http/auth/stage"));
      await x.submit();
      assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
      assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
      x.v.app.unmount();
    }
});
test("root submit ignores active IME composition even for disabled policy-only save", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  const f = x.h.nodes().find((n) => n.type === "form")!;
  f.props.onCompositionstart?.();
  await x.submit();
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  f.props.onCompositionend?.();
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.v.app.unmount();
});
test("enabled auth uses local stage preview, failed cancellation never restores secret or execution", async () => {
  const x = setup(undefined, (path) =>
    path === "cancel" || path === "http/auth/discard"
      ? Promise.reject(Error("lost"))
      : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "A distinct password 718263");
  await x.submit();
  assert.ok(x.calls.some((c) => c.path === "http/auth/preview"));
  assert.ok(!x.calls.some((c) => c.path === "preview"));
  const execute = x.button(m.execute);
  await click(x.button(m.cancel));
  await click(execute);
  assert.ok(!x.calls.some((c) => c.path === "execute"));
  assert.equal(x.h.id("business-auth-password").value, "");
  assert.equal(x.h.id("business-auth-username").value, "");
  await x.submit();
  assert.equal(x.h.focused, "business-auth-username");
  assert.equal(x.calls.filter((c) => c.path === "http/auth/stage").length, 1);
  x.v.app.unmount();
});
test("pending execute is sealed before dispatch; both terminal outcomes release only matching evidence", async () => {
  for (const status of ["succeeded", "failed"]) {
    let resolve!: (job: any) => void;
    const x = setup(
      () =>
        new Promise((r) => {
          resolve = r;
        }),
    );
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    const apply = x.button(m.execute),
      cancel = x.button(m.cancel);
    const pending = click(apply);
    await flush();
    await click(apply);
    await click(cancel);
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    assert.ok(!x.calls.some((c) => c.path === "cancel"));
    resolve({
      id: "job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      version: 4,
      status,
      at: "2026-11-07T12:00:00Z",
      code: status === "failed" ? "site_changed" : "",
    });
    await pending;
    await flush();
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 2, status);
    x.v.app.unmount();
  }
});
test("mismatched direct success never clears the root fence", async () => {
  for (const delta of [
    { planId: "foreign" },
    { service: "other" },
    { digest: "0".repeat(64) },
    { version: 99 },
    { id: "" },
    { operation: "http.frontend_tls" },
  ]) {
    const x = setup(async () => ({
      id: "job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      version: 4,
      status: "succeeded",
      at: "2026-11-07T12:00:00Z",
      ...delta,
    }));
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    await click(x.button(m.execute));
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    x.v.app.unmount();
  }
});
test("same-version refresh and preferences preserve credentials; confirmed new/load/copy, kind, route and logout clear them", async () => {
  for (const action of ["new", "load", "copy", "kind", "route", "logout"]) {
    const x = setup();
    await flush();
    await click(x.button(m.edit));
    await set(x.h.id("service-enabled"), true);
    await set(x.h.id("business-auth-username"), "visitor");
    await set(x.h.id("business-auth-password"), "A distinct password 718263");
    await set(x.h.id("top-theme"), "yaolu");
    await set(x.h.id("top-locale"), "en");
    await click(x.button(messages.en.refresh));
    assert.equal(
      x.h.id("business-auth-password").value,
      "A distinct password 718263",
    );
    assert.ok(!JSON.stringify(x.h.storage).includes("718263"));
    if (action === "new") await click(x.button(messages.en.serviceNew));
    if (action === "load") await click(x.button(messages.en.edit));
    if (action === "copy") await click(x.button(messages.en.serviceCopy));
    if (["new", "load", "copy"].includes(action)) {
      // Dirty replacement is now explicit; nothing is cleared before the choice.
      assert.equal(
        x.h.id("business-auth-password").value,
        "A distinct password 718263",
      );
      await click(x.h.id("service-draft-discard"));
    }
    if (action === "kind") await set(x.h.id("protocol"), "http");
    if (action === "route") {
      await click(x.h.id("nav-settings"));
      await click(x.h.id("nav-web"));
    }
    if (action === "logout") await click(x.h.id("account-signout"));
    assert.ok(
      !x.h
        .nodes()
        .some(
          (n) =>
            n.value === "A distinct password 718263" || n.value === "visitor",
        ),
      action,
    );
    if (action === "copy") {
      assert.equal(x.h.id("name").value, "");
      assert.equal(x.h.id("service-enabled").props.checked, undefined);
    }
    assert.ok(
      !x.calls.some((c) =>
        ["execute", "preview", "http/auth/stage"].includes(c.path),
      ),
      action,
    );
    x.v.app.unmount();
  }
});
test("static invalid fields focus in visible form order before later frontend errors", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("static-index"), "nested/index.html");
  await set(x.h.id("http-host"), "invalid");
  await x.submit();
  assert.equal(x.h.focused, "static-index");
  assert.equal(x.h.id("static-index").props["aria-invalid"], true);
  x.v.app.unmount();
});

test("malformed receipts cannot clear unknown; matching failures retain safe localized detail", async () => {
  for (const delta of [
    { at: undefined },
    { code: "site_changed" },
    { restoreVersion: 9 },
    { at: "invalid" },
  ]) {
    const x = setup(async () => ({
      id: "job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      version: 4,
      status: "succeeded",
      at: "2026-11-07T12:00:00Z",
      ...delta,
    }));
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    await click(x.button(m.execute));
    await x.submit();
    assert.equal(
      x.calls.filter((c) => c.path === "preview").length,
      1,
      JSON.stringify(delta),
    );
    x.v.app.unmount();
  }
  for (const code of ["site_changed", "listen_failed", "redacted"]) {
    const x = setup(async () => ({
      id: "job",
      planId: "original",
      service: "docs",
      digest: "d".repeat(64),
      version: 4,
      status: "failed",
      code,
      at: "2026-11-07T12:00:00Z",
    }));
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    await click(x.button(m.execute));
    assert.ok(
      x.h
        .nodes()
        .some(
          (n) =>
            n.type === "strong" &&
            n.text === (code in m ? m[code as keyof typeof m] : m.error),
        ),
      code,
    );
    x.v.app.unmount();
  }
});
test("first observed unknown identity and timestamp bind later readback but not status/code", async () => {
  const original = {
    id: "job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 4,
    status: "unknown",
    code: "persistence_uncertain",
    at: "2026-11-07T12:00:00Z",
  };
  for (const lostResponse of [false, true]) {
    const x = setup(async () => {
      if (lostResponse) throw Error("lost");
      return original;
    });
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    await click(x.button(m.execute));
    if (lostResponse) {
      x.current.jobs = [original];
      await click(x.button(m.refresh));
    }
    for (const delta of [
      { id: "other" },
      { at: "2026-11-07T12:00:01Z" },
      { code: "site_changed" },
    ]) {
      x.current.jobs = [
        { ...original, status: "succeeded", code: "", ...delta },
      ];
      await click(x.button(m.refresh));
      await x.submit();
      assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
    }
    x.current.jobs = [{ ...original, status: "failed", code: "site_changed" }];
    await click(x.button(m.refresh));
    assert.ok(
      x.h.nodes().some((n) => n.type === "strong" && n.text === m.site_changed),
    );
    await x.submit();
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 2);
    x.v.app.unmount();
  }
});

test("cancel restores its enabled launching control only while it still owns focus", async () => {
  for (const changedFocus of [false, true]) {
    let resolve!: (v: any) => void;
    const x = setup(undefined, (path) =>
      path === "cancel"
        ? new Promise((r) => {
            resolve = r;
          })
        : undefined,
    );
    await flush();
    await click(x.button(m.edit));
    await x.submit();
    const trigger = x.button(m.preview);
    let restored = 0,
      disabledAtFocus = false;
    const focus = trigger.focus;
    trigger.focus = () => {
      restored++;
      for (let n: any = trigger; n; n = n.parent)
        if (n.props.disabled) disabledAtFocus = true;
      focus();
    };
    const cancel = x.button(m.cancel);
    cancel.focus();
    const pending = click(cancel);
    await flush();
    if (changedFocus) x.h.id("top-theme").focus();
    resolve({});
    await pending;
    await flush();
    assert.equal(restored, changedFocus ? 0 : 1);
    assert.equal(disabledAtFocus, false);
    x.v.app.unmount();
  }
});

test("same-event double preview stages the original credentials exactly once and retains review", async () => {
  const x = setup(undefined, (path, body) => {
    if (
      path === "http/auth/stage" &&
      (!body.users?.[0]?.username || !body.users?.[0]?.password)
    )
      return Promise.reject(Error("business_auth_invalid"));
    return undefined;
  });
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "A distinct password 718263");
  const form = x.h.nodes().find((n) => n.type === "form" && n.props.onSubmit)!;
  const first = form.props.onSubmit({ preventDefault() {} });
  const second = form.props.onSubmit({ preventDefault() {} });
  await Promise.all([first, second]);
  await flush();
  const stages = x.calls.filter((c) => c.path === "http/auth/stage");
  assert.equal(stages.length, 1);
  assert.equal(stages[0].body.users[0].username, "visitor");
  assert.equal(stages[0].body.users[0].password, "A distinct password 718263");
  assert.equal(x.calls.filter((c) => c.path === "http/auth/preview").length, 1);
  x.button(m.execute);
  assert.equal(x.h.id("business-auth-password").value, "");
  x.v.app.unmount();
});

test("root staging cancel escapes disabled ancestors and cannot release a newer preview busy owner", async () => {
  const stages: { resolve: (v: any) => void; signal?: AbortSignal }[] = [];
  const x = setup(undefined, (path, _body, signal) =>
    path === "http/auth/stage"
      ? new Promise((resolve) => stages.push({ resolve, signal }))
      : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "old");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  const old = x.submit();
  await flush();
  const cancel = x.h.id("business-auth-cancel-staging");
  let ancestor = cancel.parent;
  while (ancestor) {
    assert.ok(
      !(ancestor.type === "fieldset" && ancestor.props.disabled),
      "cancel must escape all disabled ancestors",
    );
    ancestor = ancestor.parent;
  }
  cancel.focus();
  await click(cancel);
  assert.equal(stages[0].signal?.aborted, true);
  assert.equal(x.h.focused, "root-preview");
  await set(x.h.id("business-auth-username"), "new");
  await set(x.h.id("business-auth-password"), "Other unique password 19281");
  const fresh = x.submit();
  await flush();
  stages[0].resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await old;
  assert.equal(x.h.id("business-auth-cancel-staging").props.disabled, false);
  assert.ok(x.h.nodes().some((n) => n.type === "fieldset" && n.props.disabled));
  stages[1].resolve({ id: "b".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await fresh;
  await flush();
  x.button(m.execute);
  assert.equal(x.calls.filter((c) => c.path === "http/auth/preview").length, 1);
  x.v.app.unmount();
});
test("late cancelled stage preserves the fully installed newer root review and exact plan", async () => {
  const stages: { resolve: (v: any) => void }[] = [];
  const x = setup(undefined, (path, body) => {
    if (path === "http/auth/stage")
      return new Promise((resolve) => stages.push({ resolve }));
    if (path === "http/auth/preview")
      return Promise.resolve({
        id: "newer-exact-plan",
        actor: "owner",
        version: 3,
        before: service(),
        after: structuredClone(body.spec),
        businessAuthUserCount: 2,
        digest: "f".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      });
  });
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "old");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  const old = x.submit();
  await flush();
  await click(x.h.id("business-auth-cancel-staging"));
  await set(x.h.id("business-auth-username"), " new first ");
  await set(x.h.id("business-auth-password"), "Other unique password 19281");
  await click(x.h.id("business-auth-add"));
  await set(x.h.id("business-auth-username-1"), "new second");
  await set(
    x.h.id("business-auth-password-1"),
    "Another unique password 19281",
  );
  const fresh = x.submit();
  await flush();
  stages[1].resolve({ id: "b".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await fresh;
  await flush();
  const check = () => {
    assert.deepEqual(
      x.h
        .id("business-auth-review-names")
        .children.filter((n) => n.type === "li")
        .map((n) => n.text),
      [" new first ", "new second"],
    );
    assert.equal(
      x.h.id("review-business-auth-count").text,
      m.businessAuthStagedCount.replace("{count}", "2"),
    );
    assert.equal(x.h.focused, "review");
    x.button(m.execute);
  };
  check();
  stages[0].resolve({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await old;
  await flush();
  check();
  assert.equal(x.calls.filter((c) => c.path === "http/auth/preview").length, 1);
  await click(x.button(m.cancel));
  assert.deepEqual(
    x.calls.filter((c) => c.path === "cancel").map((c) => c.body.planId),
    ["newer-exact-plan"],
  );
  x.v.app.unmount();
});
test("review distinguishes authoritative staged count from the original approved unknown count", async () => {
  const p = {
    id: "review",
    actor: "owner",
    version: 3,
    after: { ...service(), enabled: true },
    before: service(),
    digest: "a".repeat(64),
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
    businessAuthUserCount: 2,
  };
  const h = harness(async () => ({}));
  const v = h.mount("ConfigurationReview.vue", {
    plan: p,
    locale: "en",
    busy: false,
    uncertain: false,
  });
  await flush();
  assert.ok(h.id("review-business-auth-count").text?.includes("2"));
  assert.ok(h.id("review-business-auth-count").text?.includes("staged"));
  v.props.uncertain = true;
  await flush();
  assert.ok(h.id("review-business-auth-count").text?.includes("Original"));
  assert.ok(
    !h.nodes().some((n) => n.props.id === "business-auth-review-names"),
  );
  v.app.unmount();
});

test("a stale staging cancel control cannot cancel Execute or unlock its unknown receipt", async () => {
  let resolveStage!: (v: any) => void, resolveExecute!: (v: any) => void;
  const x = setup(
    async () =>
      new Promise((resolve) => {
        resolveExecute = resolve;
      }),
    (path) =>
      path === "http/auth/stage"
        ? new Promise((resolve) => {
            resolveStage = resolve;
          })
        : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  const preview = x.submit();
  await flush();
  const stale = x.h.id("business-auth-cancel-staging");
  resolveStage({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await preview;
  await flush();
  const execution = click(x.button(m.execute));
  await flush();
  await click(stale);
  assert.ok(x.h.nodes().some((n) => n.type === "fieldset" && n.props.disabled));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  resolveExecute({
    id: "original-job",
    planId: "original",
    service: "docs",
    digest: "d".repeat(64),
    version: 4,
    status: "unknown",
    code: "outcome_unknown",
    at: "2026-11-07T12:00:00Z",
  });
  await execution;
  await click(stale);
  assert.ok(x.h.nodes().some((n) => n.type === "fieldset" && n.props.disabled));
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "business-auth-cancel-staging"),
  );
  x.v.app.unmount();
});

test("staging cancellation never steals a newly chosen focus destination", async () => {
  let resolveStage!: (v: any) => void;
  const x = setup(undefined, (path) =>
    path === "http/auth/stage"
      ? new Promise((resolve) => {
          resolveStage = resolve;
        })
      : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("service-enabled"), true);
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  const pending = x.submit();
  await flush();
  const cancel = x.h.id("business-auth-cancel-staging");
  cancel.focus();
  const cancelling = cancel.props.onClick();
  x.h.id("top-locale").focus();
  await cancelling;
  await flush();
  assert.equal(x.h.focused, "top-locale");
  resolveStage({ id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" });
  await pending;
  assert.equal(x.h.focused, "top-locale");
  assert.equal(x.calls.filter((c) => c.path === "http/auth/preview").length, 0);
  x.v.app.unmount();
});

for (const change of [
  "directory",
  "identity",
  "unchanged",
  "refresh-first",
  "unrelated",
] as const)
  test(
    "static site after confirmed stop: new approval follows the current snapshot · " +
      change,
    async () => {
      const first: any = {
        ...service(),
        enabled: true,
        siteDigest: "2".repeat(64),
      };
      delete first.httpAuth;
      let live = first,
        number = 0;
      const x = setup(
        async (body, current) => {
          assert.equal(body.planId, "stop");
          live = { ...first, enabled: false };
          current.services = [live];
          current.version = current.appliedVersion = 4;
          current.runtime.docs = "stopped";
          const job = {
            id: "stop-job",
            planId: "stop",
            service: "docs",
            digest: "a".repeat(64),
            version: 4,
            status: "succeeded",
            at: "2026-11-07T12:00:00Z",
          };
          current.jobs = [job];
          return job;
        },
        (path, body) => {
          if (path !== "preview") return;
          const stop = ++number === 1;
          return Promise.resolve({
            id: stop ? "stop" : "start-" + number,
            actor: "owner",
            version: x.current.version,
            identityVersion: x.current.identityVersion,
            before: structuredClone(live),
            after: {
              ...body,
              siteDigest: stop ? first.siteDigest : "3".repeat(64),
            },
            digest: (stop ? "a" : "c").repeat(64),
            expires: "2099-01-01T00:00:00Z",
            cancelled: false,
          });
        },
      );
      x.current.services = [first];
      await flush();
      await click(x.button(m.refresh));
      await click(x.button(m.edit));
      await set(x.h.id("service-enabled"), false);
      await x.submit();
      await click(x.button(m.execute));
      assert.equal(number, 1);
      await set(x.h.id("service-enabled"), true);
      if (change === "directory" || change === "refresh-first") {
        live = { ...live, site: "manual", httpPathPrefix: "/manual" };
        x.current.services = [live];
        x.current.version = x.current.appliedVersion = 5;
      } else if (change === "identity") x.current.identityVersion++;
      if (change === "unrelated")
        x.current.version = x.current.appliedVersion = 5;
      const refreshFirst = change === "refresh-first";
      if (refreshFirst || change === "unrelated")
        await click(x.button(m.refresh));
      const before = x.calls.length;
      await x.submit();
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.path),
        refreshFirst ? [] : ["preview"],
      );
      if (!refreshFirst) {
        const request = x.calls.at(-1)!.body;
        assert.equal(request.site, "docs");
        assert.equal(request.siteDigest, undefined);
        assert.equal(request.enabled, true);
      }
      if (change !== "unchanged" && change !== "unrelated") {
        assert.ok(
          !x.h.nodes().some((n) => n.props.id === "review"),
          "stale snapshot must not open Execute",
        );
        assert.ok(x.h.nodes().some((n) => n.text?.includes(m.config_conflict)));
        await click(x.button(m.refresh));
        await x.submit();
        assert.equal(
          number,
          refreshFirst ? 1 : 2,
          "do not silently rebase the unreviewed draft",
        );
        await click(x.button(m.edit));
        await click(x.h.id("service-draft-discard"));
        await set(x.h.id("service-enabled"), true);
        await x.submit();
        assert.equal(number, refreshFirst ? 2 : 3);
        assert.equal(x.calls.at(-1)!.body.site, live.site);
        assert.equal(x.calls.at(-1)!.body.httpPathPrefix, live.httpPathPrefix);
      }
      x.button(m.execute);
      assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
      x.v.app.unmount();
    },
  );
