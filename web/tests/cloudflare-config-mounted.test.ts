/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled native form, controlled public typed config. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, set, click } from "./auth-static-harness.ts";
const cf = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
).services[0];
test("typed form edits exact current config, emits preview only, no token input and no silent rename", async (t) => {
  const proposals: any[] = [];
  const h = harness(async () => {
    throw Error("form must not call HTTP");
  });
  const state = { version: 1, identityVersion: 2, services: [cf], schema: 35 };
  const m = h.mount("CloudflareConfigForm.vue", {
    active: true,
    locale: "en",
    blocked: false,
    state,
    currentState: () => state,
    onPreview: (p: any) => proposals.push(p),
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  assert.equal(h.id("cf-config-name").props.readonly, true);
  await set(h.id("cf-config-content"), "192.0.2.4");
  await click(h.id("cf-config-preview"));
  assert.equal(proposals.length, 1);
  assert.deepEqual(proposals[0].before, cf);
  assert.equal(proposals[0].after.cloudflareDNS.content, "192.0.2.4");
  assert.equal(
    h.nodes().some((n) => n.props.type === "password"),
    false,
  );
});
test("form refuses stale target before props update and preserves invalid draft for correction", async (t) => {
  const proposals: any[] = [];
  let state: any = {
    version: 1,
    identityVersion: 2,
    services: [cf],
    schema: 35,
  };
  const h = harness(async () => {});
  const m = h.mount("CloudflareConfigForm.vue", {
    active: true,
    locale: "en",
    blocked: false,
    state,
    currentState: () => state,
    onPreview: (p: any) => proposals.push(p),
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  await set(h.id("cf-config-content"), "not-an-ip");
  await click(h.id("cf-config-preview"));
  assert.equal(proposals.length, 0);
  assert.equal(h.id("cf-config-content").value, "not-an-ip");
  await set(h.id("cf-config-content"), "192.0.2.4");
  state = { ...state, services: [{ ...cf, enabled: false }] };
  await click(h.id("cf-config-preview"));
  assert.equal(proposals.length, 0);
});

test("form identifies invalid field and does not steal foreign focus or focus after closing", async (t) => {
  const h = harness(async () => {});
  const state = { version: 1, identityVersion: 2, services: [cf], schema: 35 };
  const m = h.mount("CloudflareConfigForm.vue", {
    active: true,
    locale: "en",
    blocked: false,
    state,
    currentState: () => state,
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  await set(h.id("cf-config-zoneId"), "INVALID");
  const button = h.id("cf-config-preview");
  button.focus();
  await click(button);
  assert.equal(h.focused, "cf-config-zoneId");
  assert.equal(h.id("cf-config-zoneId").props["aria-invalid"], true);
  button.focus();
  const pending = button.props.onClick({});
  h.id("cf-config-name").focus();
  await pending;
  await flush();
  assert.equal(h.focused, "cf-config-name");
  button.focus();
  const closing = button.props.onClick({});
  m.props.active = false;
  await closing;
  await flush();
  assert.notEqual(h.focused, "cf-config-zoneId");
});
test("dirty form replacement requires explicit discard and never silently resets new defaults", async (t) => {
  const h = harness(async () => {});
  const state = { version: 1, identityVersion: 2, services: [cf], schema: 35 };
  const m = h.mount("CloudflareConfigForm.vue", {
    active: true,
    locale: "en",
    blocked: false,
    state,
    currentState: () => state,
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  await set(h.id("cf-config-content"), "192.0.2.6");
  await click(h.id("cf-config-new"));
  assert.equal(h.id("cf-config-content").value, "192.0.2.6");
  await click(
    h.nodes().find((n) => n.type === "button" && n.text === "Keep editing")!,
  );
  assert.equal(h.id("cf-config-content").value, "192.0.2.6");
  await click(h.id("cf-config-new"));
  await click(
    h.nodes().find((n) => n.type === "button" && n.text === "Discard draft")!,
  );
  assert.equal(h.id("cf-config-name").value, "");
  assert.equal((h.id("cf-config-enabled") as any).checked, false);
});

test("native composition lifecycle blocks button and ordinary submit until composition ends", async (t) => {
  const proposals: any[] = [];
  const h = harness(async () => {});
  const state = { version: 1, identityVersion: 2, services: [cf], schema: 35 };
  const m = h.mount("CloudflareConfigForm.vue", {
    active: true,
    locale: "zh-Hans",
    blocked: false,
    state,
    currentState: () => state,
    onPreview: (p: any) => proposals.push(p),
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  const form = h
    .nodes()
    .find((n) => n.type === "form" && n.contains(h.id("cf-config-name")))!;
  form.props.onCompositionstart({});
  await form.props.onSubmit({ preventDefault() {}, isComposing: false });
  await click(h.id("cf-config-preview"));
  assert.equal(proposals.length, 0);
  form.props.onCompositionend({});
  await form.props.onSubmit({ preventDefault() {}, isComposing: false });
  await flush();
  assert.equal(proposals.length, 1);
});
