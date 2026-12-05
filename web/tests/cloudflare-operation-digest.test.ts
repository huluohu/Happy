import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import {
  cloudflareConfigDigest,
  cloudflareReviewDigest,
} from "../src/cloudflare-operation-digest.ts";
import { CloudflareController } from "../src/cloudflare-operation-controller.ts";
for (const name of ["verified", "verified-aaaa"])
  test(
    "Go actual HTTP " + name + " config and intent digest exact bytes",
    async () => {
      const f = JSON.parse(
          readFileSync(
            new URL(
              "./fixtures/cloudflare-http-tls/" + name + ".json",
              import.meta.url,
            ),
            "utf8",
          ),
        ),
        r = f.review;
      const spec = {
        enabled: true,
        target: "",
        listen: "",
        name: r.service,
        kind: "ddns",
        cloudflareDNS: {
          content: r.after,
          recordType: r.recordType,
          recordName: r.recordName,
          recordId: r.recordId,
          zoneId: r.zoneId,
          credentialRef: r.credentialRef,
          provider: r.provider,
        },
      };
      const digest = await cloudflareConfigDigest(spec);
      assert.equal(digest, f.receipt.job.cloudflareDNS.configDigest);
      assert.equal(await cloudflareReviewDigest(r, digest), r.digest);
    },
  );
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const context = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  configVersion: f.review.version,
  identityVersion: f.review.identityVersion,
};
const spec = f.state.services.find(
  (s: { name: string }) => s.name === f.review.service,
);
test("retirement while WebCrypto is pending cannot publish a review", async (t) => {
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  let release!: () => void, started!: () => void;
  const ready = new Promise<void>((r) => (started = r)),
    wait = new Promise<void>((r) => (release = r));
  t.mock.method(
    crypto.subtle,
    "digest",
    async (...args: Parameters<SubtleCrypto["digest"]>) => {
      started();
      await wait;
      return digest(...args);
    },
  );
  const controller = new CloudflareController(
    () => context,
    () => true,
    async () => f.review,
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  const pending = controller.prepare(spec, true);
  await ready;
  controller.retire();
  release();
  await pending;
  assert.equal(controller.review, null);
  assert.equal(controller.flow, null);
});
test("a previously bound receipt actor cannot change on terminal recovery", async () => {
  const { code, ...base } = f.receipt;
  assert.ok(code);
  let receipts = 0;
  const controller = new CloudflareController(
    () => context,
    () => true,
    async (action, _body, _c, _s, dispatch) => {
      if (action === "preview") return f.review;
      if (action === "execute") {
        dispatch?.();
        return { job: { ...base, status: "running" } };
      }
      receipts++;
      return { job: { ...f.receipt, actor: "f".repeat(64) } };
    },
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  await controller.prepare(spec, true);
  await controller.execute();
  await controller.recover();
  assert.equal(receipts, 1);
  assert.equal(controller.flow?.job?.status, "running");
  assert.equal(controller.flow?.job?.actor, f.receipt.actor);
});
