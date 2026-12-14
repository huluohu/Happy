/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App and typed config component with controlled generic HTTP, not provider traffic. */
import test from "node:test";
import assert from "node:assert/strict";
import { APIError } from "../src/api.ts";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, set, click } from "./auth-static-harness.ts";
const original = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
const cf = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
).services[0];
function setup(
  mode: "success" | "unknown" = "success",
  options: {
    services?: any[];
    preview?: (p: any) => any;
    afterSave?: (state: any) => Promise<void>;
  } = {},
) {
  let state = {
    ...structuredClone(original),
    schema: options.services?.length ? 35 : 34,
    canManageMCPGrants: true,
    services: options.services ?? [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: any[] = [];
  let approved: any;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      if (path === "preview") {
        approved = {
          id: "a".repeat(48),
          actor: "owner",
          digest: "b".repeat(64),
          version: state.version,
          identityVersion: state.identityVersion,
          before:
            state.services.find((s: any) => s.name === (body as any).name) ??
            null,
          after: structuredClone(body),
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
        };
        return options.preview ? options.preview(approved) : approved;
      }
      if (path === "execute") {
        if (mode === "unknown") throw Error("lost response");
        const job = {
          id: "c".repeat(48),
          planId: approved.id,
          actor: "owner",
          digest: approved.digest,
          service: approved.after.name,
          version: state.version + 1,
          status: "succeeded",
          at: "2026-11-18T10:00:00Z",
        };
        state = {
          ...state,
          schema: 35,
          version: job.version,
          appliedVersion: job.version,
          services: [approved.after],
          jobs: [job],
          runtime: { [approved.after.name]: "ddns_cloudflare_locked" },
        };
        await options.afterSave?.(state);
        return job;
      }
      if (path === "cancel") return { cancelled: true };
      throw Error(path);
    },
    undefined,
    {
      api: { APIError },
      components: [
        "./CloudflareConfigForm.vue",
        "./ConfigurationReview.vue",
        "./ApprovalReview.vue",
      ],
      expose: [
        "prefs",
        "navigate",
        "state",
        "publishState",
        "execute",
        "uncertainPlan",
        "cloudflareConfigReview",
        "plan",
        "lastServiceResult",
        "cancel",
        "form",
        "authenticated",
      ],
    },
  );
  return { h, calls };
}
async function fill(h: ReturnType<typeof harness>) {
  await set(h.id("cf-config-name"), "new-dns");
  for (const k of [
    "credentialRef",
    "zoneId",
    "recordId",
    "recordName",
    "content",
  ])
    await set(h.id("cf-config-" + k), cf.cloudflareDNS[k]);
  await click(h.id("cf-config-preview"));
}
test("actual App typed create uses generic root approval exactly once and shows configuration-only receipt", async (t) => {
  const { h, calls } = setup();
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  assert.equal(calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(calls.find((c) => c.path === "preview").body.enabled, false);
  assert.ok(h.id("cf-config-review"));
  await Promise.all([r.execute(), r.execute()]);
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(r.lastServiceResult.value.outcome, "succeeded");
  assert.equal(r.state.value.runtime["new-dns"], "ddns_cloudflare_locked");
  assert.equal(
    calls.some((c) => /cloudflare|fixture/.test(c.path)),
    false,
  );
});
test("actual App old typed review cannot execute after navigation, and unknown never remints", async (t) => {
  const { h, calls } = setup("unknown");
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  r.navigate("overview");
  await r.execute();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
  r.navigate("ddns");
  await flush();
  await click(h.id("cf-config-preview"));
  await r.execute();
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 1);
  assert.ok(r.uncertainPlan.value);
  await r.execute();
  await click(h.id("cf-config-preview"));
  assert.equal(calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(calls.filter((c) => c.path === "preview").length, 2);
});

test("actual App editing preserves original enabled and before, refuses newer target, and cancel releases its owner", async (t) => {
  const { h, calls } = setup("success", { services: [cf] });
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await click(h.id("cf-config-edit-cloud-home"));
  await set(h.id("cf-config-content"), "192.0.2.5");
  await click(h.id("cf-config-preview"));
  assert.equal(r.plan.value.before.enabled, true);
  assert.equal(r.plan.value.after.enabled, true);
  await r.cancel();
  await flush();
  assert.equal(r.cloudflareConfigReview.value, null);
  assert.equal(r.plan.value, null);
  assert.equal(calls.filter((c) => c.path === "cancel").length, 1);
  await click(h.id("cf-config-preview"));
  r.state.value = { ...r.state.value, services: [{ ...cf, enabled: false }] };
  await r.execute();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});
test("actual App refuses forged preview diff and preserves existing root dirty draft", async (t) => {
  const { h, calls } = setup("success", {
    preview: (p) => ({ ...p, after: { ...p.after, enabled: true } }),
  });
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  assert.equal(r.plan.value, null);
  assert.equal(calls.filter((c) => c.path === "cancel").length, 1);
  await r.execute();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
  r.form.name = "unsaved-tcp";
  await click(h.id("cf-config-preview"));
  assert.equal(calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(r.form.name, "unsaved-tcp");
});
test("actual App late preview401 after leaving is not a logout or new approval", async (t) => {
  let reject!: (e: any) => void;
  const pending = new Promise((_resolve, rej) => {
    reject = rej;
  });
  const { h, calls } = setup("success", { preview: () => pending });
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  assert.equal(calls.filter((c) => c.path === "preview").length, 1);
  r.navigate("overview");
  reject(new APIError("unauthorized"));
  await flush();
  assert.equal(r.authenticated.value, true);
  assert.equal(r.plan.value, null);
  await r.execute();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});

test("actual App owner stamp change destroys old draft and rejects old review before render", async (t) => {
  const { h, calls } = setup();
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  r.state.value = { ...r.state.value, ownerStamp: "f".repeat(64) };
  await r.execute();
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
  assert.equal(h.id("cf-config-name").value, "");
  assert.equal(r.plan.value, null);
});

for (const edit of [false, true]) {
  test(`confirmed ${edit ? "edit" : "create"} becomes the baseline of the next independent DDNS review`, async (t) => {
    const { h, calls } = setup("success", { services: edit ? [cf] : [] });
    const m = h.mount("App.vue");
    t.after(() => m.app.unmount());
    await flush();
    const r = m.exposed.value.testState;
    r.navigate("ddns");
    await flush();
    if (edit) {
      await click(h.id("cf-config-edit-cloud-home"));
      await set(h.id("cf-config-content"), "192.0.2.5");
      await click(h.id("cf-config-preview"));
    } else await fill(h);
    await Promise.all([r.execute(), r.execute()]);
    await flush();
    assert.equal(r.lastServiceResult.value.outcome, "succeeded");
    assert.equal(calls.filter((c) => c.path === "preview").length, 1);
    await set(h.id("cf-config-content"), "192.0.2.9");
    await click(h.id("cf-config-preview"));
    assert.equal(calls.filter((c) => c.path === "preview").length, 2);
    assert.equal(
      r.plan.value.before.cloudflareDNS.content,
      edit ? "192.0.2.5" : cf.cloudflareDNS.content,
    );
    assert.equal(r.plan.value.after.cloudflareDNS.content, "192.0.2.9");
    assert.equal(r.plan.value.before.enabled, edit);
    assert.equal(calls.filter((c) => c.path === "execute").length, 1);
    assert.equal(
      calls.some((c) => /cloudflare|fixture/.test(c.path)),
      false,
    );
  });
}

for (const fault of [
  "lost",
  "missing job",
  "different job",
  "different target",
  "draft rewritten",
  "newer version",
  "different session",
]) {
  test(`DDNS does not adopt the saved baseline after ${fault}`, async (t) => {
    const { h, calls } = setup("success", {
      afterSave: async (state) => {
        if (fault === "lost") throw Error("lost after save");
        if (fault === "missing job") state.jobs = [];
        if (fault === "different job")
          state.jobs = [{ ...state.jobs[0], id: "d".repeat(48) }];
        if (fault === "different target")
          state.services[0].cloudflareDNS.recordId = "d".repeat(32);
        if (fault === "draft rewritten") {
          await set(h.id("cf-config-content"), "192.0.2.6");
          await set(h.id("cf-config-content"), cf.cloudflareDNS.content);
        }
        if (fault === "newer version") state.version++;
        if (fault === "different session") state.sessionStamp = "e".repeat(64);
      },
    });
    const m = h.mount("App.vue");
    t.after(() => m.app.unmount());
    await flush();
    const r = m.exposed.value.testState;
    r.navigate("ddns");
    await flush();
    await fill(h);
    await r.execute();
    await flush();
    assert.equal(calls.filter((c) => c.path === "execute").length, 1);
    if (fault === "different session") {
      assert.equal(h.id("cf-config-name").value, "");
    } else {
      assert.equal(r.state.value.services[0].name, "new-dns");
      await set(h.id("cf-config-content"), "192.0.2.9");
      await click(h.id("cf-config-preview"));
      assert.equal(calls.filter((c) => c.path === "preview").length, 1);
    }
  });
}
