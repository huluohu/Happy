/* eslint-disable @typescript-eslint/no-explicit-any -- Reviewer reproduction uses the mounted host adapter. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set, click } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
const m = messages["zh-Hans"];
const spec = () => ({
  name: "docs",
  kind: "static",
  listen: "127.0.0.1:8443",
  target: "",
  site: "docs",
  enabled: true,
  httpHost: "docs.test:8443",
  httpPathPrefix: "/docs",
  httpStripPrefix: true,
  frontendProtocol: "https",
  httpAuth: { version: "rebuild-v1", mode: "basic", excludedPaths: [] },
});
function setup(execute?: () => Promise<any>) {
  const state: any = {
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
    services: [spec()],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: any[] = [];
  let plan: any;
  const h = harness(async (path, body) => {
    calls.push({ path, body: structuredClone(body) });
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state") return structuredClone(state);
    if (path === "http/auth/stage")
      return { id: "a".repeat(48), expires: "2099-01-01T00:00:00Z" };
    if (path === "http/auth/discard") throw Error("discard unavailable");
    if (path === "preview" || path === "http/auth/preview")
      return (plan = {
        id: "approved",
        actor: "owner",
        businessAuthUserCount: 1,
        version: 3,
        after: structuredClone(body.spec ?? body),
        before: spec(),
        digest: "d".repeat(64),
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      });
    if (path === "execute" && execute) return execute();
    if (path === "execute")
      return {
        id: "job",
        planId: plan.id,
        service: "docs",
        digest: plan.digest,
        version: 4,
        status: "succeeded",
        at: "2026-11-07T12:00:00Z",
      };
    return {};
  });
  const v = h.mount("App.vue");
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
  return { h, v, calls, state, button, submit };
}
test("review: same-session draft edit attempts stage discard", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  await x.submit();
  await set(x.h.id("http-path"), "/changed");
  const discarded = x.calls.filter(
    (c) => c.path === "http/auth/discard",
  ).length;
  x.v.app.unmount();
  assert.equal(
    discarded,
    1,
    "editing public draft must discard acquired stage with same session authority",
  );
});
test("review: leaving route invalidates unsubmitted auth approval despite discard failure", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("business-auth-username"), "visitor");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  await x.submit();
  await click(x.h.id("nav-settings"));
  await click(x.h.id("nav-web"));
  const reviewAfterReturn = x.h
    .nodes()
    .some((n) => n.type === "button" && n.text?.trim() === m.execute);
  if (reviewAfterReturn) await click(x.button(m.execute));
  const executed = x.calls.filter((c) => c.path === "execute").length;
  x.v.app.unmount();
  assert.equal(
    executed,
    0,
    "old auth plan remains executable after route leave and failed discard",
  );
});
test("review: editing local credentials invalidates previous stage approval", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("business-auth-username"), "visitor-one");
  await set(x.h.id("business-auth-password"), "Long unique password 19281");
  await x.submit();
  await set(x.h.id("business-auth-username"), "visitor-two");
  await set(x.h.id("business-auth-password"), "Other unique password 28391");
  const stillExecutable = x.h
    .nodes()
    .some((n) => n.type === "button" && n.text?.trim() === m.execute);
  if (stillExecutable) await click(x.button(m.execute));
  const stagedNames = x.calls
    .filter((c) => c.path === "http/auth/stage")
    .map((c) => c.body.users[0].username);
  const executed = x.calls.filter((c) => c.path === "execute").length;
  x.v.app.unmount();
  assert.equal(
    executed,
    0,
    `still executes stage for ${JSON.stringify(stagedNames)} after changing the displayed credentials`,
  );
});

test("review: route leave preserves pending and unknown original receipt without replay", async () => {
  for (const pending of [false, true]) {
    let resolve!: (job: any) => void;
    const unknown = {
      id: "job",
      planId: "approved",
      service: "docs",
      digest: "d".repeat(64),
      version: 4,
      status: "unknown",
      code: "outcome_unknown",
      at: "2026-11-07T12:00:00Z",
    };
    const x = setup(() =>
      pending
        ? new Promise((r) => {
            resolve = r;
          })
        : Promise.resolve(unknown),
    );
    await flush();
    await click(x.button(m.edit));
    await set(x.h.id("business-auth-username"), "visitor");
    await set(x.h.id("business-auth-password"), "Long unique password 19281");
    await x.submit();
    const oldExecute = x.button(m.execute).props.onClick;
    const execute = oldExecute();
    await flush();
    await click(x.h.id("nav-settings"));
    await click(x.h.id("nav-web"));
    assert.ok(
      !x.h
        .nodes()
        .some(
          (n) =>
            n.type === "button" &&
            n.text?.trim() === m.execute &&
            !n.props.disabled,
        ),
    );
    await oldExecute();
    await x.submit();
    await flush();
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
    assert.equal(x.calls.filter((c) => c.path === "http/auth/stage").length, 1);
    assert.equal(
      x.calls.filter((c) => c.path === "http/auth/preview").length,
      1,
    );
    if (pending) resolve(unknown);
    await execute;
    await flush();
    assert.ok(
      !x.h
        .nodes()
        .some(
          (n) =>
            n.type === "button" &&
            n.text?.trim() === m.execute &&
            !n.props.disabled,
        ),
    );
    x.state.jobs = [{ ...unknown, status: "succeeded", code: "" }];
    await click(x.button(m.refresh));
    await flush();
    assert.ok(
      !x.h
        .nodes()
        .some((n) => n.type === "button" && n.text?.trim() === m.execute),
    );
    x.v.app.unmount();
  }
});
