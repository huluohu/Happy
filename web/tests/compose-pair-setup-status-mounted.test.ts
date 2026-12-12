import test from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";

test("unconfirmed private CA setup can refresh only its status without replaying install", async (t) => {
  let configured = 0;
  const calls: unknown[] = [];
  let outcome = "unknown";
  const h = harness(async (path, body) => {
    assert.equal(path, "http/tls/compose-pair-setup");
    assert.equal(body, undefined, "status refresh cannot submit a renewal command");
    calls.push(path);
    if (outcome === "failure") throw Error("connection_unknown");
    return { phase: outcome };
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true, blocked: true, locale: "en", authority: "owner-1", onConfigured: () => configured++,
  });
  t.after(() => view.app.unmount());
  const button = () => h.nodes().find((n) => n.props.id === "compose-renewal-status-refresh");
  const rendered = () => h.nodes().map((n) => n.text ?? "").join(" ");
  await flush();
  assert.equal(calls.length, 1);
  assert.match(rendered(), /last save is unconfirmed/);
  assert.ok(button(), "the unconfirmed message must offer a real status refresh");
  assert.equal(button()?.props.disabled, false, "management hold does not prevent readback");
  outcome = "failure";
  await click(button()!);
  assert.match(rendered(), /last save is unconfirmed/);
  assert.ok(h.nodes().some((node) => node.props.role === "alert"));
  assert.equal(configured, 0);
  outcome = "configured";
  await click(button()!);
  assert.equal(configured, 1);
  assert.equal(button(), undefined);
  assert.equal(calls.length, 3);
});

test("losing the install response hides the setup form until a fresh status read", async (t) => {
  let configured = 0, reads = 0;
  const actions: string[] = [];
  const h = harness(async (path, body) => {
    assert.equal(path, "http/tls/compose-pair-setup");
    if (body === undefined) return { phase: ++reads === 1 ? "ready" : "configured" };
    actions.push(body.action);
    if (body.action === "preview") return { phase: "ready", review: {
      token: "d".repeat(48), listen: "127.0.0.1:18443", hosts: ["owned.test", "edge.owned.test"],
      leafSHA256: "b".repeat(64), directory: "", expires: "2030-01-01T00:00:00Z",
    } };
    assert.equal(body.action, "install");
    assert.equal(body.confirm, true);
    throw Error("connection_unknown");
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true, blocked: false, locale: "en", authority: "owner-1", onConfigured: () => configured++,
  });
  t.after(() => view.app.unmount());
  await flush();
  const input = h.nodes().find((n) => n.type === "input" && n.props.type === "file");
  assert.ok(input);
  Object.assign(input, { files: [{ size: 2, text: async () => "{}" }] });
  const form = h.nodes().find((n) => n.type === "form");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  const confirm = h.nodes().find((n) => n.type === "button" && n.text?.trim() === "Confirm and save");
  assert.ok(confirm);
  await click(confirm);
  assert.equal(configured, 0);
  assert.ok(!h.nodes().some((n) => n.type === "form"), "do not offer a second preview when the save is unknown");
  await click(h.id("compose-renewal-status-refresh"));
  assert.equal(configured, 1);
  assert.equal(reads, 2);
  assert.deepEqual(actions, ["preview", "install"]);
});

test("first status failure offers a GET without suggesting a failed save", async (t) => {
  const calls: unknown[] = [];
  const h = harness(async (_, body) => {
    calls.push(body);
    if (calls.length === 1) throw Error("offline");
    return { phase: "ready" };
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true, blocked: true, locale: "en", authority: "owner-1",
  });
  t.after(() => view.app.unmount());
  await flush();
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  assert.doesNotMatch(h.nodes().map((n) => n.text).join(" "), /last save/i);
  await click(h.id("compose-renewal-status-refresh"));
  assert.deepEqual(calls, [undefined, undefined]);
  assert.ok(h.nodes().some((n) => n.type === "form"));
  assert.ok(!h.nodes().some((n) => n.props.role === "alert"));
});

for (const scenario of ["hold", "new owner", "sent", "sent then new owner", "lost authority"] as const) {
  test("private CA setup is bound to fresh review: " + scenario, async (t) => {
    const sent = scenario.startsWith("sent");
    const switchOwner = scenario.endsWith("new owner");
    let configured = 0, queued = false, reads = 0;
    const actions: string[] = [];
    let release: (() => void) | undefined;
    const wait = () => new Promise<void>((resolve) => { release = resolve; });
    const h = harness(async (path, body) => {
      assert.equal(path, "http/tls/compose-pair-setup");
      if (!body) {
        reads++;
        return { phase: reads > 1 && scenario === "sent" ? "configured" : "ready" };
      }
      actions.push(body.action);
      if (body.action === "preview") return { phase: "ready", review: {
        token: "a".repeat(48), hosts: ["owned.test"], listen: "127.0.0.1:18443",
        leafSHA256: "b".repeat(64), directory: "", expires: "2030-01-01T00:00:00Z",
      } };
      assert.equal(body.action, "install");
      if (sent) await wait();
      return { phase: "configured" };
    }, async (action, current) => {
      if (queued) {
        queued = false;
        await wait();
      }
      if (current?.() === false) throw Error("authentication_superseded");
      return action();
    });
    const view = h.mount("ComposePairRenewalSetup.vue", {
      active: true, blocked: false, locale: "en", authority: "owner-1", onConfigured: () => configured++,
    });
    t.after(() => view.app.unmount());
    await flush();
    const input = h.nodes().find((n) => n.type === "input" && n.props.type === "file");
    assert.ok(input);
    Object.assign(input, { files: [{ size: 2, text: async () => "{}" }] });
    await h.nodes().find((n) => n.type === "form")!.props.onSubmit({ preventDefault() {} });
    await flush();
    queued = !sent;
    const confirm = () => h.nodes().find((n) => n.type === "button" && n.text?.trim() === "Confirm and save");
    const pending = click(confirm()!);
    await flush();
    assert.ok(release);
    if (switchOwner) view.props.authority = "owner-2";
    else if (scenario === "lost authority") view.props.authority = "";
    else view.props.blocked = true;
    await flush();
    view.props.blocked = false;
    await flush();
    release();
    await pending;
    assert.equal(configured, 0);
    assert.ok(!confirm());
    if (scenario === "sent") {
      assert.ok(!h.nodes().some((n) => n.type === "form"));
      await click(h.id("compose-renewal-status-refresh"));
      assert.equal(configured, 1);
      assert.deepEqual(actions, ["preview","install"]);
    } else {
      assert.deepEqual(actions, sent ? ["preview", "install"] : ["preview"]);
      const text = h.nodes().map((n) => n.text).join(" ");
      if (scenario === "hold") assert.match(text, /not submitted/);
      else assert.doesNotMatch(text, /not submitted|last save|old.test/);
      assert.equal(h.nodes().some((n) => n.type === "form"), scenario !== "lost authority");
      assert.equal(reads, switchOwner ? 2 : 1);
    }
  });
}

test("TLS page renews setup authority and drops the old private CA review on account change", async (t) => {
  const actions: string[] = [];
  const h = harness(async (path, body) => {
    if (path === "http/tls")
      return { mode: "short-term-sealed-memory", version: 9, canManage: true, privateKeyMaxBytes: 4096, items: [] };
    assert.equal(path, "http/tls/compose-pair-setup");
    actions.push(body?.action ?? "read");
    if (!body) return { phase: "ready" };
    assert.equal(body.action, "preview");
    return { phase: "ready", review: {
      token: (actions.length === 2 ? "d" : "e").repeat(48), listen: "127.0.0.1:18443",
      hosts: [actions.length === 2 ? "old.test" : "new.test"],
      leafSHA256: "b".repeat(64), directory: "", expires: "2030-01-01T00:00:00Z",
    } };
  }, undefined, { components: ["./ComposePairRenewalSetup.vue"] });
  const v = h.mount("FrontendTLSView.vue", {
    state: {
      version: 9, identityVersion: 4, sessionStamp: "session", ownerStamp: "old-owner",
      canManageAccounts: true, writeBlocked: false, jobs: [], services: [],
    },
    locale: "en", active: true, blocked: false, recovery: null,
  });
  t.after(() => v.app.unmount());
  await flush();
  async function preview() {
    const field = h.id("compose-renewal-days").parent!.parent!;
    const file = h.nodes().find((n) => n.props.type === "file" && n.parent?.parent === field);
    assert.ok(file);
    Object.assign(file, { files: [{ size: 2, text: async () => "{}" }] });
    await field.parent!.props.onSubmit({ preventDefault() {} });
    await flush();
  }
  await preview();
  const confirm = h.nodes().find((n) => n.type === "button" && n.text?.trim() === "Confirm and save");
  assert.ok(confirm);
  v.props.state = { ...v.props.state, ownerStamp: "new-owner" };
  await flush();
  assert.ok(!h.nodes().some((n) => n.text?.includes("old.test")));
  await preview();
  assert.ok(h.nodes().some((n) => n.text?.includes("new.test")));
  await click(confirm);
  v.props.state = { ...v.props.state, sessionStamp: "" };
  await flush();
  assert.ok(!h.nodes().some((n) => n.text?.includes("new.test") || n.props.id === "compose-pair-heading"));
  assert.deepEqual(actions, ["read", "preview", "read", "preview"]);
});
