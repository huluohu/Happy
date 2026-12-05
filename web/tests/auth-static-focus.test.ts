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
test("review: invalid credential focus is requested only after enabled state", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  const input = x.h.id("business-auth-username");
  let disabledAtFocus = false;
  let attempted = false;
  const original = input.focus;
  input.focus = () => {
    attempted = true;
    for (let n: any = input; n; n = n.parent)
      if (n.props.disabled) disabledAtFocus = true;
    original();
  };
  await x.submit();
  x.v.app.unmount();
  assert.equal(attempted, true);
  assert.equal(
    disabledAtFocus,
    false,
    "browser cannot focus inside disabled parent fieldset",
  );
});
test("review: invalid public prefix exposes field ARIA state", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("business-auth-excluded"), "/");
  await x.submit();
  const invalid = x.h.id("business-auth-excluded").props["aria-invalid"];
  const localError = x.h.id("business-auth-error").text;
  x.v.app.unmount();
  assert.equal(
    invalid,
    true,
    `invalid public prefix ARIA false with local error ${JSON.stringify(localError)}`,
  );
});
