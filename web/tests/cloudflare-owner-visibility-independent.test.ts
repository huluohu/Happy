import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { CloudflareController } from "../src/cloudflare-operation-controller.ts";
import { harness, flush, set, click } from "./auth-static-harness.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const initial = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: f.review.identityVersion,
  configVersion: f.review.version,
};
const spec = f.state.services.find(
  (s: { name: string }) => s.name === f.review.service,
);
test("independent late execute retains original tuple and cannot auto execute across retirement", async () => {
  let context = { ...initial },
    active = true,
    resolve!: (v: unknown) => void;
  const calls: Array<{ action: string; body: unknown }> = [];
  const ctl = new CloudflareController(
    () => context,
    () => active,
    async (action, body, _c, _s, dispatch) => {
      calls.push({ action, body });
      if (action === "preview") return f.review;
      if (action === "execute") {
        dispatch?.();
        return new Promise((r) => (resolve = r));
      }
      throw Error("unexpected");
    },
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  await ctl.prepare(spec, true);
  const p = ctl.execute();
  const key = ctl.flow?.key;
  active = false;
  ctl.retire();
  context = { ...initial, session: "c".repeat(64), owner: "d".repeat(64) };
  resolve({ job: f.receipt });
  await p;
  assert.equal(ctl.flow?.job, null);
  assert.equal(ctl.flow?.key, key);
  assert.equal(ctl.flow?.uncertain, true);
  active = true;
  await ctl.execute();
  await ctl.recover();
  assert.equal(calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(calls.filter((c) => c.action === "receipt").length, 0);
});
test("independent mounted new owner cannot see previous owner job details", async (t) => {
  t.mock.method(Date, "now", () => Date.parse(f.review.observedAt));
  let context = { ...initial };
  const h = harness(async () => {});
  const m = h.mount("CloudflareOperation.vue", {
    active: true,
    locale: "en",
    services: f.state.services,
    context,
    current: () => context,
    liveActive: () => true,
    blocked: false,
    cancelReview: async () => {},
    request: async (
      action: string,
      _b: unknown,
      _c: unknown,
      _s: unknown,
      dispatch?: () => void,
    ) => {
      if (action === "descriptor")
        return {
          available: true,
          provider: "cloudflare-v1",
          credentials: [
            {
              ref: spec.cloudflareDNS.credentialRef,
              zoneId: spec.cloudflareDNS.zoneId,
            },
          ],
          maxConcurrent: 2,
        };
      if (action === "preview") return f.review;
      if (action === "execute") {
        dispatch?.();
        return { job: f.receipt };
      }
      throw Error("unexpected");
    },
  });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), spec.name);
  await set(h.id("cf-operation-consent"), true);
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  const review = h.id("cf-operation-review");
  const buttons = h
    .nodes()
    .filter((n) => n.type === "button" && review.contains(n));
  assert.equal(buttons.length, 2);
  await click(buttons[1]);
  assert.ok(
    h.nodes().some((n) => n.text?.includes(f.receipt.id)),
    "real prior result displayed",
  );
  context = { ...initial, session: "c".repeat(64), owner: "d".repeat(64) };
  m.props.context = context;
  await flush();
  assert.equal(
    h.nodes().some((n) => n.text?.includes(f.receipt.id)),
    false,
    "previous actor job must not publish into new owner view",
  );
});
