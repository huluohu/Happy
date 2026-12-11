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
    active: true, blocked: true, locale: "en", onConfigured: () => configured++,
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
    active: true, blocked: false, locale: "en", onConfigured: () => configured++,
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
