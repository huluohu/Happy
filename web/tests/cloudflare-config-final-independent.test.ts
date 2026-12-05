/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App and typed config component with controlled generic HTTP, not provider traffic. */
import test from "node:test";
import { APIError } from "../src/api.ts";
import assert from "node:assert/strict";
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
    cancel?: () => any;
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
        return job;
      }
      if (path === "cancel")
        return options.cancel ? options.cancel() : { cancelled: true };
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
        "tab",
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
for (const back of [false, true])
  test(`independent CF cancellation current401 and generation control ${back}`, async (t) => {
    let reject!: (e: unknown) => void;
    const pending = new Promise((_, r) => (reject = r));
    const { h, calls } = setup("success", { cancel: () => pending });
    const m = h.mount("App.vue");
    t.after(() => m.app.unmount());
    await flush();
    const r = m.exposed.value.testState;
    r.prefs.locale = "en";
    r.navigate("ddns");
    await flush();
    await fill(h);
    const cancelling = r.cancel();
    await flush();
    if (back) {
      assert.equal(r.navigate("overview"), true);
      assert.equal(r.navigate("ddns"), true);
    }
    reject(new APIError("unauthorized"));
    await cancelling;
    await flush();
    assert.equal(r.authenticated.value, back);
    assert.equal(calls.filter((c) => c.path === "execute").length, 0);
  });
test("independent root CF review owned focus restores preview after explicit cancellation", async (t) => {
  const { h } = setup();
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  await flush();
  assert.equal(h.focused, "cf-config-review");
  h.id("cf-config-review").focus();
  await r.cancel();
  await flush();
  assert.equal(h.focused, "cf-config-preview");
});
