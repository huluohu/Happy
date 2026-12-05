/* eslint-disable @typescript-eslint/no-explicit-any -- Existing mounted Vue host and controlled API boundary. */
// Authored mounted regressions. Requires Vue/compiler-sfc/TypeScript; not a pure test.
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError, managementHeaders, setExpectedSession } from "../src/api.ts";
import { messages } from "../src/locales.ts";
const m = messages["zh-Hans"];
function deferred<T = any>() {
  let resolve!: (value: T) => void, reject!: (error: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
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
  staticPolicy: {
    version: "rebuild-v1",
    cacheMode: "revalidate",
    indexFiles: ["index.html"],
  },
});
function state(session = "a", owner = "b", version = 3) {
  return {
    sessionStamp: session.repeat(64),
    ownerStamp: owner.repeat(64),
    schema: 18,
    version,
    appliedVersion: version,
    identityVersion: 2,
    canWrite: true,
    canManageAccounts: true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [service()],
    snapshots: [],
    jobs: [] as any[],
    audit: [],
    runtime: {},
  };
}
function setup(t: test.TestContext, initial?: Promise<any>) {
  const current = state(),
    calls: string[] = [];
  let read = () => initial ?? Promise.resolve(structuredClone(current));
  let unmounted = false;
  const h = harness(
    (path, body) => {
      calls.push(path);
      if (path === "state") return read(); // The real deferred promise, no async wrapper.
      if (path === "auth/mode")
        return Promise.resolve({ kind: "local-account" });
      if (path === "preview")
        return Promise.resolve({
          id: "original",
          actor: "owner",
          version: current.version,
          after: structuredClone(body),
          before: service(),
          digest: "d".repeat(64),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
        });
      if (path === "execute")
        return Promise.resolve({
          id: "original-job",
          planId: "original",
          service: "docs",
          digest: "d".repeat(64),
          version: 4,
          status: "unknown",
          code: "persistence_uncertain",
          at: "2026-11-11T00:00:00Z",
        });
      if (path === "login" || path === "logout") return Promise.resolve({});
      throw new Error("Unexpected API request " + path);
    },
    undefined,
    {
      // Keep instanceof identical between injected errors and the mounted App.
      api: { APIError, setExpectedSession },
    },
  );
  const view = h.mount("App.vue");
  h.id("nav-web").props.onClick({ preventDefault() {} });
  const text = (node: N): string =>
    (node.text ?? "") + node.children.map(text).join("");
  const button = (label: string) => {
    const node = h
      .nodes()
      .find((n) => n.type === "button" && text(n).trim() === label);
    assert.ok(node, label + " button exists");
    return node;
  };
  const submit = () => {
    const node = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
    assert.ok(node, "actual form exists");
    return node.props.onSubmit({ preventDefault() {} });
  };
  const startRefresh = () =>
    button(m.refresh).props.onClick({ preventDefault() {} });
  const unmount = () => {
    if (!unmounted) {
      view.app.unmount();
      unmounted = true;
    }
  };
  const login = async () => {
    await set(h.id("login-username"), "owner");
    await set(h.id("login-password"), "synthetic-only");
    await submit();
    await flush();
  };
  t.after(() => {
    unmount();
    setExpectedSession("");
  });
  return {
    ...h,
    current,
    calls,
    button,
    text,
    submit,
    startRefresh,
    unmount,
    login,
    read: (request: () => Promise<any>) => {
      read = request;
    },
    has: (id: string) => h.nodes().some((n) => n.props.id === id),
    alertText: () =>
      h
        .nodes()
        .filter((n) => n.props.role === "alert")
        .map(text)
        .join(" "),
  };
}
function settle(transport: ReturnType<typeof deferred>, outcome: string) {
  if (outcome === "success") transport.resolve(state("a", "b", 99));
  else
    transport.reject(
      new APIError(outcome === "unauthorized" ? outcome : "conflict"),
    );
}
for (const entry of ["refresh", "restoreBrowserSession"] as const) {
  for (const outcome of ["success", "unauthorized", "other-error"]) {
    test(`mounted ${entry}: settled ${outcome} cannot republish after queued unmount`, async (t) => {
      const transport = deferred();
      const h = setup(
        t,
        entry === "restoreBrowserSession" ? transport.promise : undefined,
      );
      await flush();
      let pending: Promise<void> | undefined;
      if (entry === "refresh") {
        h.read(() => transport.promise);
        pending = h.startRefresh();
      }
      settle(transport, outcome);
      queueMicrotask(h.unmount);
      await pending;
      await flush();
      assert.deepEqual(managementHeaders(), {});
      assert.equal(
        h.has("login-username"),
        false,
        "unmounted tree stays absent",
      );
      assert.equal(
        h.calls.filter((path) => path === "state").length,
        entry === "refresh" ? 2 : 1,
      );
    });
    test(`mounted ${entry}: queued newer read survives old ${outcome}`, async (t) => {
      const old = deferred(),
        newer = deferred();
      const h = setup(
        t,
        entry === "restoreBrowserSession" ? old.promise : undefined,
      );
      await flush();
      let pending: Promise<void> | undefined;
      if (entry === "refresh") {
        h.read(() => old.promise);
        pending = h.startRefresh();
      }
      h.read(() => newer.promise);
      settle(old, outcome);
      const started = deferred<void>();
      let next: Promise<void>;
      queueMicrotask(() => {
        try {
          if (entry === "restoreBrowserSession") {
            // Invoke the actual native form handlers while its old tree is still mounted.
            h.id("login-username").props["onUpdate:modelValue"]("owner");
            h.id("login-password").props["onUpdate:modelValue"](
              "synthetic-only",
            );
            next = h.submit(); // signIn invalidates immediately, then refreshes.
          } else next = h.startRefresh();
          started.resolve();
        } catch (error) {
          started.reject(error);
        }
      });
      await started.promise;
      await pending;
      await flush();
      if (entry === "restoreBrowserSession")
        assert.equal(
          h.alertText(),
          "",
          "old restore failure cannot overwrite new login",
        );
      newer.resolve(state("e", "f", 4));
      await next!;
      await flush();
      assert.equal(h.has("login-username"), false);
      assert.equal(h.has("error"), false);
      assert.equal(managementHeaders()["X-Happy-Session"], "e".repeat(64));
      assert.ok(h.nodes().some((n) => n.type === "strong" && n.text === "4"));
      assert.equal(
        h.calls.filter((path) => path === "state").length,
        entry === "refresh" ? 3 : 2,
      );
    });
  }
  test(`mounted ${entry}: adoption invalidates internally and still reconciles original receipt`, async (t) => {
    const h = setup(t);
    await flush();
    await click(h.button(m.edit));
    await h.submit();
    await flush();
    await click(h.button(m.execute));
    assert.equal(h.calls.filter((path) => path === "execute").length, 1);
    if (entry === "restoreBrowserSession") await click(h.id("account-expiry"));
    h.current.sessionStamp = "c".repeat(64);
    h.current.version = h.current.appliedVersion = 4;
    h.current.jobs = [
      {
        id: "original-job",
        planId: "original",
        service: "docs",
        digest: "d".repeat(64),
        version: 4,
        status: "succeeded",
        at: "2026-11-11T00:00:00Z",
      },
    ];
    if (entry === "refresh") await h.startRefresh();
    else await click(h.button(m.authRetry)); // Actual retryAuthentication -> restore entry.
    await flush();
    assert.equal(h.has("login-username"), false);
    assert.equal(h.has("service-receipt-check"), false);
    assert.ok(
      h
        .nodes()
        .some((n) => n.props.role === "status" && h.text(n) === m.succeeded),
    );
    assert.equal(managementHeaders()["X-Happy-Session"], "c".repeat(64));
    assert.equal(
      h.calls.filter((path) => path === "execute").length,
      1,
      "readback never replays execute",
    );
  });
}
for (const outcome of ["success", "unauthorized", "other-error"]) {
  test(`mounted refresh: settled ${outcome} cannot cross queued session expiry`, async (t) => {
    const h = setup(t),
      transport = deferred();
    await flush();
    const expiry = h.id("account-expiry").props.onClick;
    h.read(() => transport.promise);
    const pending = h.startRefresh();
    settle(transport, outcome);
    queueMicrotask(() => expiry({ preventDefault() {} }));
    await pending;
    await flush();
    assert.ok(h.has("login-username"));
    assert.deepEqual(managementHeaders(), {});
    assert.ok(h.alertText().includes(m.authSessionEnded));
    assert.equal(h.calls.filter((path) => path === "state").length, 2);
  });
}
test("mounted restore ignores current unauthorized while refresh reports session ended", async (t) => {
  const h = setup(t, Promise.reject(new APIError("unauthorized")));
  await flush();
  assert.ok(h.has("login-username"));
  assert.equal(h.alertText(), "");
  h.read(() => Promise.resolve(state()));
  await h.login();
  h.read(() => Promise.reject(new APIError("unauthorized")));
  await h.startRefresh();
  await flush();
  assert.ok(h.has("login-username"));
  assert.ok(h.alertText().includes(m.authSessionEnded));
});
