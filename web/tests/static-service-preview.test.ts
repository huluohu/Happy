/* eslint-disable @typescript-eslint/no-explicit-any -- Test-only mounted editor adapters. */
import test from "node:test";
import assert from "node:assert/strict";
import { nextTick } from "vue";
import type { Spec, Plan, StaticSitePolicy } from "../src/api.ts";
import { serviceDraft } from "../src/service-payload.ts";
import { staticPolicyError } from "../src/static-site-policy.ts";
import { setup, plain } from "./preview-mounted-harness.ts";
// Removing either active-frontend predicate in App.preview breaks this flow.
for (const kind of ["tcp", "udp", undefined] as const)
  for (const enabled of [false, true]) {
    test(`actual static→${kind ?? "default TCP"} preview omits hidden authentication with enabled=${enabled}`, async () => {
      const h = await setup(
        serviceDraft({
          kind: "static",
          name: "docs",
          site: "docs",
          listen: "127.0.0.1:18080",
          target: "127.0.0.1:19090",
          enabled,
          httpAuth: {
            version: "rebuild-v1",
            mode: "session",
            excludedPaths: ["/public"],
          },
          staticPolicy: {
            version: "rebuild-v1",
            indexFiles: ["index.html"],
            cacheMode: "revalidate",
          },
        }),
      );
      await h.change({ kind });
      const before = h.snapshot();
      await h.preview();
      assert.equal(h.errorCode.value, "");
      assert.equal(h.calls.length, 1);
      assert.equal(h.calls[0]!.path, "preview");
      assert.equal(h.plan.value?.after.kind, kind);
      assert.equal(h.plan.value?.after.enabled, enabled);
      assert.equal(h.plan.value?.after.httpAuth, undefined);
      assert.equal(h.plan.value?.after.staticPolicy, undefined);
      assert.deepEqual(h.authCalls, []);
      assert.deepEqual(h.focused, ["review"]);
      assert.deepEqual(h.snapshot(), before);
      assert.equal(h.busy.value, false);
    });
  }

function staticSource(enabled = true): Spec {
  return serviceDraft({
    kind: "static",
    name: "docs",
    site: "docs",
    enabled,
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    httpAuth: {
      version: "rebuild-v1",
      mode: "session",
      excludedPaths: ["/public"],
    },
    staticPolicy: {
      version: "rebuild-v1",
      indexFiles: ["index.html"],
      cacheMode: "revalidate",
    },
  });
}
// Drive the actual mounted StaticSitePolicyEditor event bindings.
function policyEditor(h: Awaited<ReturnType<typeof setup>>) {
  const node = (id: string) => h.host.id(id);
  const change = async (key: keyof StaticSitePolicy, value: any) => {
    await nextTick();
    const ids: Record<string, string> = {
      indexFiles: "static-index",
      notFoundFile: "static-not-found",
      spaFallback: "static-fallback",
      directoryListing: "static-listing",
      cacheMode: "static-cache",
    };
    if (key === "indexFiles")
      node(ids[key]!).props["onUpdate:modelValue"](value.join(", "));
    else {
      const n = node(ids[key]!);
      const handler = n.props.onInput ?? n.props.onChange;
      handler({ target: { value, checked: value } });
    }
    await nextTick();
  };
  return {
    change,
    indexes: {
      get value() {
        return node("static-index").value;
      },
      set value(v: string) {
        node("static-index").props["onUpdate:modelValue"](v);
      },
    },
    enabled: {
      set value(v: boolean) {
        node("static-policy-enabled").props["onUpdate:modelValue"](v);
      },
    },
    error: {
      get value() {
        return h.tried.value ? staticPolicyError(h.form.staticPolicy) : null;
      },
    },
  };
}

// Dropping policy detachment, kind projection or preview invalidation breaks these.
for (const copy of [false, true]) {
  test(`actual ${copy ? "copy" : "load"}→policy editor→static preview preserves source and exact policy`, async () => {
    const source = staticSource(false),
      original = structuredClone(source),
      h = await setup();
    const stableDraft = h.form;
    if (copy) {
      await h.newService(source);
      await h.change({ name: "docs-copy" });
    } else {
      await h.load(source);
      await h.flushDraft();
    }
    const e = policyEditor(h);
    e.indexes.value = "home.html, index.html";
    await e.change("notFoundFile", "errors/404.html");
    await e.change("directoryListing", true);
    await e.change("cacheMode", "no-store");
    await h.preview();
    assert.equal(h.plan.value?.after.name, copy ? "docs-copy" : "docs");
    assert.equal(h.plan.value?.after.enabled, false);
    assert.deepEqual(plain(h.plan.value?.after.staticPolicy), {
      version: "rebuild-v1",
      indexFiles: ["home.html", "index.html"],
      cacheMode: "no-store",
      notFoundFile: "errors/404.html",
      directoryListing: true,
    });
    assert.equal(h.plan.value?.after.target, "");
    assert.equal(h.form, stableDraft);
    assert.deepEqual(source, original);
    const approved = h.plan.value!;
    h.form.staticPolicy!.indexFiles!.push("late.html");
    await nextTick();
    assert.equal(h.plan.value, null, "real watcher retires stale approval");
    assert.deepEqual(plain(approved.after.staticPolicy?.indexFiles), [
      "home.html",
      "index.html",
    ]);
    assert.deepEqual(source, original);
  });
}
test("actual static editor changes invalidate approval and disabled policy is omitted", async () => {
  const h = await setup(staticSource(false)),
    e = policyEditor(h);
  await h.preview();
  assert.ok(h.plan.value);
  await e.change("cacheMode", "no-store");
  assert.equal(h.plan.value, null);
  e.enabled.value = false;
  await nextTick();
  await h.preview();
  assert.equal(h.plan.value?.after.staticPolicy, undefined);
  e.enabled.value = true;
  await nextTick();
  assert.equal(h.plan.value, null);
  await h.preview();
  assert.deepEqual(plain(h.plan.value?.after.staticPolicy), {
    version: "rebuild-v1",
    indexFiles: ["index.html"],
    cacheMode: "revalidate",
  });
});
for (const kind of ["tcp", "udp"] as const)
  for (const mode of ["basic", "session"] as const) {
    test(`actual static→${kind}→static retains ${mode} draft and active authentication admission`, async () => {
      const source = staticSource();
      source.httpAuth!.mode = mode;
      const h = await setup(source),
        before = h.snapshot();
      await h.change({ kind });
      await h.preview();
      assert.equal(h.calls.length, 1);
      assert.equal(h.plan.value?.after.httpAuth, undefined);
      await h.change({ kind: "static" });
      assert.equal(h.plan.value, null);
      await h.setAuthValid(false);
      await h.preview();
      assert.equal(h.plan.value, null);
      assert.equal(h.calls.length, 1);
      assert.deepEqual(h.authCalls, ["validate"]);
      await h.setAuthValid(true);
      await h.preview();
      assert.deepEqual(h.authCalls, ["validate", "validate", "preview"]);
      assert.deepEqual(plain(h.plan.value?.after.httpAuth), {
        version: "rebuild-v1",
        mode,
        excludedPaths: ["/public"],
      });
      assert.deepEqual(h.snapshot(), before);
      assert.deepEqual(source, before);
    });
  }
for (const kind of ["tcp", "udp"] as const) {
  test(`actual ${kind} ignores hidden invalid public policies but rejects them again when static`, async () => {
    const h = await setup(staticSource());
    await h.change({
      kind,
      staticPolicy: {
        version: "rebuild-v1",
        cacheMode: "no-store",
        indexFiles: ["../bad.html"],
      },
      httpAuth: {
        version: "rebuild-v1",
        mode: "session",
        excludedPaths: ["/../secret"],
      },
    });
    const before = h.snapshot();
    await h.preview();
    assert.equal(h.calls.length, 1);
    assert.equal(h.plan.value?.after.httpAuth, undefined);
    assert.equal(h.plan.value?.after.staticPolicy, undefined);
    assert.deepEqual(h.snapshot(), before);
    await h.change({ kind: "static" });
    await h.preview();
    assert.equal(h.errorCode.value, "static_policy_invalid");
    assert.equal(h.plan.value, null);
    assert.equal(h.calls.length, 1);
    assert.deepEqual(h.focused, ["review", "static-index"]);
    policyEditor(h).indexes.value = "index.html";
    await h.preview();
    assert.equal(h.errorCode.value, "business_auth_policy_invalid");
    assert.equal(h.calls.length, 1);
    assert.deepEqual(h.focused, [
      "review",
      "static-index",
      "business-auth-excluded",
    ]);
  });
}
for (const kind of ["http", "static"] as const)
  for (const enabled of [false, true]) {
    test(`actual active ${kind} with enabled=${enabled} still rejects invalid authentication`, async () => {
      const h = await setup(staticSource(enabled));
      await h.change({
        kind,
        httpAuth: {
          version: "rebuild-v1",
          mode: "session",
          excludedPaths: ["/"],
        },
      });
      await h.preview();
      assert.equal(h.errorCode.value, "business_auth_policy_invalid");
      assert.deepEqual(h.calls, []);
      assert.deepEqual(h.authCalls, []);
      assert.deepEqual(h.focused, ["business-auth-excluded"]);
      assert.deepEqual(h.focusBusy, [false]);
      assert.equal(h.plan.value, null);
    });
  }
for (const kind of ["http", "static"] as const) {
  test(`actual enabled ${kind} cannot bypass the active credential editor`, async () => {
    const h = await setup(staticSource());
    await h.change({ kind });
    await h.setAuthValid(false);
    await h.preview();
    assert.deepEqual(h.authCalls, ["validate"]);
    assert.deepEqual(h.calls, []);
    assert.equal(h.plan.value, null);
    assert.equal(h.key.value, "");
    assert.equal(h.busy.value, false);
  });
}
for (const enabled of [false, true]) {
  test(`actual HTTP redirect with enabled=${enabled} retains visible incompatible auth error`, async () => {
    const h = await setup(staticSource(enabled));
    await h.change({
      kind: "http",
      httpAction: "redirect",
      httpRedirectURL: "http://127.0.0.1:19090/",
    });
    await h.preview();
    assert.equal(h.errorCode.value, "business_auth_policy_invalid");
    assert.deepEqual(h.focused, ["business-auth-mode"]);
    assert.deepEqual(h.authCalls, []);
    assert.deepEqual(h.calls, []);
  });
}

const policyCases: [Partial<StaticSitePolicy>, string][] = [
  [{ indexFiles: ["index.html", "index.html"] }, "static-index"],
  [
    { indexFiles: ["1.html", "2.html", "3.html", "4.html", "5.html"] },
    "static-index",
  ],
  [{ indexFiles: ["folder/index.html"] }, "static-index"],
  [{ notFoundFile: "../404.html" }, "static-not-found"],
  [{ notFoundFile: "folder/.happy-auth/404.html" }, "static-not-found"],
  [{ notFoundFile: "404.html", spaFallback: "index.html" }, "static-fallback"],
  [{ spaFallback: "../index.html" }, "static-fallback"],
];
for (const [patch, field] of policyCases) {
  test(`actual static policy error ${JSON.stringify(patch)} precedes auth and focuses ${field}`, async () => {
    const h = await setup(staticSource()),
      e = policyEditor(h);
    for (const [key, value] of Object.entries(patch))
      await e.change(key as keyof StaticSitePolicy, value);
    const before = h.snapshot();
    await h.preview();
    assert.equal(h.errorCode.value, "static_policy_invalid");
    assert.equal(e.error.value, field);
    assert.deepEqual(h.focused, [field]);
    assert.deepEqual(h.focusBusy, [false]);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.authCalls, []);
    assert.deepEqual(h.snapshot(), before);
  });
}
for (const [patch, field, code] of [
  [{ name: "" }, "name", "invalid_spec"],
  [{ site: "bad site" }, "site-id", "invalid_site"],
] as const) {
  test(`actual earlier ${field} error precedes invalid static policy and auth`, async () => {
    const h = await setup(staticSource());
    await h.change({
      ...patch,
      staticPolicy: {
        version: "rebuild-v1",
        cacheMode: "revalidate",
        indexFiles: ["../bad.html"],
      },
    });
    await h.preview();
    assert.equal(h.errorCode.value, code);
    assert.deepEqual(h.focused, [field]);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.authCalls, []);
  });
}
for (const hold of [
  "busy",
  "pending",
  "unknown",
  "file-awaiting",
  "uncertain",
  "write-blocked",
  "read-only",
] as const) {
  test(`actual ${hold} guard blocks static preview/load/new/copy without destroying drafts`, async () => {
    const h = await setup(staticSource()),
      before = h.snapshot();
    if (hold === "busy") h.busy.value = true;
    if (hold === "pending") h.mutations.state("sibling", true, false, false);
    if (hold === "unknown") h.mutations.state("sibling", false, true, false);
    if (hold === "file-awaiting")
      h.mutations.state("files", false, false, true);
    if (hold === "uncertain") h.uncertainPlan.value = "original";
    if (hold === "write-blocked") h.state.value.writeBlocked = true;
    if (hold === "read-only") h.state.value.canWrite = false;
    h.errorCode.value = "prior-error";
    h.notice.value = "prior-notice";
    await h.load(staticSource(false));
    await h.newService();
    await h.newService(staticSource(false));
    await h.preview();
    assert.deepEqual(h.snapshot(), before);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.authCalls, []);
    assert.deepEqual(h.focused, []);
    assert.equal(h.tried.value, false);
    assert.equal(h.errorCode.value, "prior-error");
    assert.equal(h.notice.value, "prior-notice");
  });
}
for (const event of [false, true]) {
  test(`actual static composition ${event ? "event" : "state"} prevents submission`, async () => {
    const h = await setup(staticSource());
    h.serviceComposing.value = !event;
    await h.preview(event ? { isComposing: true } : undefined);
    assert.equal(h.tried.value, false);
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.authCalls, []);
  });
}
for (const stale of ["draft", "version", "identity", "session"] as const)
  for (const result of ["success", "failure"] as const) {
    test(`actual ${stale} invalidation rejects late static ${result}`, async () => {
      const h = await setup(staticSource(false));
      let resolve!: (value: Plan) => void, reject!: (error: Error) => void;
      h.response(
        () =>
          new Promise<Plan>((done, fail) => {
            resolve = done;
            reject = fail;
          }),
      );
      const pending = h.preview();
      await nextTick();
      await nextTick();
      assert.equal(h.calls.length, 1);
      assert.equal(h.busy.value, true);
      await h.preview();
      assert.equal(h.calls.length, 1);
      if (stale === "draft")
        await policyEditor(h).change("cacheMode", "no-store");
      if (stale === "version") h.state.value.version++;
      if (stale === "identity") h.state.value.identityVersion++;
      if (stale === "session") h.invalidateSession();
      if (result === "failure") reject(new Error("late transport failure"));
      else
        resolve({
          id: "stale",
          actor: "synthetic-owner",
          version: 7,
          before: null,
          after: h.calls[0]!.body,
          digest: "synthetic",
          cancelled: false,
          expires: "2099-01-01T00:00:00Z",
        });
      await pending;
      assert.equal(h.plan.value, null);
      assert.equal(h.key.value, "");
      assert.deepEqual(h.focused, []);
      assert.equal(h.errorCode.value, "");
      assert.equal(
        h.busy.value,
        false,
        "real workspace clear owns session busy reset",
      );
    });
  }

for (const enabled of [false, true]) {
  test(`actual static→TCP→HTTP preserves valid auth with enabled=${enabled} and ignores static policy`, async () => {
    const h = await setup(staticSource(enabled));
    policyEditor(h).indexes.value = "../invalid.html";
    await h.change({ kind: "tcp" });
    await h.preview();
    assert.equal(h.plan.value?.after.httpAuth, undefined);
    await h.change({ kind: "http" });
    assert.equal(h.plan.value, null);
    await h.preview();
    assert.equal(h.errorCode.value, "");
    assert.equal(h.plan.value?.after.kind, "http");
    assert.equal(h.plan.value?.after.enabled, enabled);
    assert.equal(h.plan.value?.after.staticPolicy, undefined);
    assert.deepEqual(plain(h.plan.value?.after.httpAuth), {
      version: "rebuild-v1",
      mode: "session",
      excludedPaths: ["/public"],
    });
    assert.deepEqual(h.authCalls, enabled ? ["validate", "preview"] : []);
    assert.equal(h.calls.length, enabled ? 1 : 2);
    assert.deepEqual(plain(h.form.staticPolicy?.indexFiles), [
      "../invalid.html",
    ]);
  });
}
for (const action of ["new", "load legacy", "copy legacy"] as const) {
  test(`actual ${action} clears previous static/auth policies and previews default TCP`, async () => {
    const h = await setup(staticSource()),
      legacy = serviceDraft({
        name: "legacy",
        listen: "127.0.0.1:18181",
        target: "127.0.0.1:19191",
        enabled: true,
      });
    const before = structuredClone(legacy);
    if (action === "new") {
      await h.host.id("nav-forwarding").props.onClick({ preventDefault() {} });
      await nextTick();
      await h.newService();
    }
    if (action === "load legacy") await h.load(legacy);
    if (action === "copy legacy") await h.newService(legacy);
    await h.flushDraft();
    if (action !== "load legacy") await h.change({ name: "new-rule" });
    await h.preview();
    assert.equal(h.errorCode.value, "");
    assert.equal(h.calls.length, 1);
    assert.equal(h.plan.value?.after.kind, "tcp");
    assert.equal(h.plan.value?.after.staticPolicy, undefined);
    assert.equal(h.plan.value?.after.httpAuth, undefined);
    assert.equal(h.form.staticPolicy, undefined);
    assert.equal(h.form.httpAuth, undefined);
    assert.equal(h.plan.value?.after.enabled, action === "load legacy");
    assert.deepEqual(h.authCalls, []);
    assert.deepEqual(legacy, before);
  });
}
