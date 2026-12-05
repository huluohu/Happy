/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App and typed config component with controlled generic HTTP, not provider traffic. */
import test from "node:test";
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
  options: { services?: any[]; preview?: (p: any) => any } = {},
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
      if (path === "cancel") return { cancelled: true };
      throw Error(path);
    },
    undefined,
    {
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
}
test("independent Chinese composition submit cannot create a Cloudflare review", async (t) => {
  const { h, calls } = setup();
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "zh-Hans";
  r.navigate("ddns");
  await flush();
  await fill(h);
  const field = h.id("cf-config-name");
  const form = h.nodes().find((n) => n.type === "form" && n.contains(field))!;
  await form.props.onSubmit({ preventDefault() {}, isComposing: true });
  await flush();
  assert.equal(
    calls.filter((c) => c.path === "preview").length,
    0,
    "IME confirmation must not create a backend review",
  );
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});
test("independent changed original draft retires old root review before execute", async (t) => {
  const { h, calls } = setup();
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await fill(h);
  await click(h.id("cf-config-preview"));
  await flush();
  assert.ok(r.plan.value);
  await set(h.id("cf-config-content"), "203.0.113.88");
  await r.execute();
  await flush();
  assert.equal(calls.filter((c) => c.path === "execute").length, 0);
});
