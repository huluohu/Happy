import { setExpectedSession } from "../src/api.ts";
import { cloudflareRequest } from "../src/cloudflare-operation-api.ts";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { CloudflareController } from "../src/cloudflare-operation-controller.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const c = {
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identityVersion: f.review.identityVersion,
  configVersion: f.review.version,
};
const spec = f.state.services.find(
  (s: { name: string }) => s.name === f.review.service,
);
test("explicit read consent precedes bound review and only one execute can dispatch", async () => {
  let executes = 0,
    reads = 0;
  const controller = new CloudflareController(
    () => c,
    () => true,
    async (action, body, _c, _signal, dispatch) => {
      if (action === "preview") {
        reads++;
        return f.review;
      }
      if (action === "execute") {
        executes++;
        dispatch?.();
        assert.equal((body as { confirm: string }).confirm, f.review.id);
        return { job: f.receipt };
      }
      throw Error("unexpected");
    },
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  await controller.prepare(spec, false);
  assert.equal(controller.review, null);
  await controller.prepare(spec, true);
  assert.deepEqual(controller.review, f.review);
  await controller.prepare(spec, true);
  assert.equal(reads, 1);
  assert.deepEqual(controller.review, f.review);
  await Promise.all([controller.execute(), controller.execute()]);
  assert.equal(executes, 1);
  assert.equal(controller.flow?.job?.status, "succeeded");
});
test("lost response preserves tuple; recovery never repeats execute or upgrades unknown from matching readback", async () => {
  let executes = 0;
  const unknown = {
    ...f.receipt,
    status: "unknown",
    code: "ddns_provider_unknown",
  };
  const controller = new CloudflareController(
    () => c,
    () => true,
    async (action, _body, _c, _signal, dispatch) => {
      if (action === "preview") return f.review;
      if (action === "execute") {
        executes++;
        dispatch?.();
        throw Error("network");
      }
      if (action === "receipt") return { job: unknown };
      if (action === "read-current")
        return {
          jobId: unknown.id,
          operationStatus: "unknown",
          historicalOutcome: "unknown",
          observedAt: unknown.at,
          content: unknown.cloudflareDNS.after,
          matchesTarget: true,
        };
      throw Error("unexpected");
    },
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  await controller.prepare(spec, true);
  await controller.execute();
  const key = controller.flow?.key;
  assert.equal(controller.flow?.uncertain, true);
  await controller.execute();
  await controller.recover();
  await controller.observe(true);
  assert.equal(executes, 1);
  assert.equal(controller.flow?.key, key);
  assert.equal(controller.flow?.job?.status, "unknown");
  assert.equal(controller.observation?.matchesTarget, true);
});
test("retirement suppresses late review without publishing or allowing PATCH", async () => {
  let resolve!: (v: unknown) => void;
  let active = true;
  const controller = new CloudflareController(
    () => c,
    () => active,
    async () => new Promise((r) => (resolve = r)),
  );
  const pending = controller.prepare(spec, true);
  active = false;
  controller.retire();
  resolve(f.review);
  await pending;
  assert.equal(controller.review, null);
  await controller.execute();
  assert.equal(controller.flow, null);
});

test("typed stale execute needs a fresh explicit review; ambiguous execute stays fenced", async (t) => {
  for (const response of [
    "approval_stale",
    "plan_missing",
    "missing-wrong-status",
    "cloudflare_dns_receipt_missing",
    "cloudflare_dns_unknown_fenced",
    "wrong-fence-status",
    "outcome_unknown",
    "cloudflare_dns_request_expired",
    "lost",
    "wrong-status",
  ]) {
    await t.test(response, async (sub) => {
      setExpectedSession(c.session);
      let previews = 0,
        executes = 0;
      const fetchStub = sub.mock.method(
        globalThis,
        "fetch",
        async (url, init) => {
          assert.equal(init?.mode, "same-origin");
          assert.equal(init?.redirect, "error");
          let status = 200;
          let value: unknown = f.review;
          if (url === "/api/ddns/cloudflare/preview") {
            previews++;
          } else {
            assert.equal(url, "/api/ddns/cloudflare/execute");
            executes++;
            if (response === "lost") throw Error("transport lost");
            status =
              response === "plan_missing" ||
              response === "cloudflare_dns_receipt_missing"
                ? 400
                : response === "cloudflare_dns_request_expired"
                  ? 408
                  : response === "wrong-status" ||
                      response === "wrong-fence-status"
                    ? 503
                    : 409;
            value = {
              code:
                response === "missing-wrong-status"
                  ? "plan_missing"
                  : response === "wrong-status"
                    ? "approval_stale"
                    : response === "wrong-fence-status"
                      ? "cloudflare_dns_unknown_fenced"
                      : response,
            };
          }
          return new Response(JSON.stringify(value), {
            status,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
            },
          });
        },
      );
      try {
        const controller = new CloudflareController(
          () => c,
          () => true,
          cloudflareRequest,
          () => {},
          () => Date.parse(f.review.observedAt),
        );
        await controller.prepare(spec, true);
        assert.equal(controller.review?.id, f.review.id);
        await controller.execute();
        assert.equal(executes, 1);
        assert.equal(previews, 1, "must not automatically start a new review");
        assert.equal(
          controller.review,
          null,
          "must never reuse the consumed UI review",
        );
        if (
          response === "approval_stale" ||
          response === "cloudflare_dns_unknown_fenced" ||
          response === "plan_missing"
        ) {
          assert.equal(controller.flow, null, "known pre-admission refusal");
          await controller.execute();
          assert.equal(executes, 1);
          await controller.prepare(spec, true);
          assert.equal(previews, 2, "only explicit fresh review may proceed");
          assert.equal(controller.review?.id, f.review.id);
          assert.equal(executes, 1);
        } else {
          assert.equal(controller.flow?.uncertain, true);
          await controller.prepare(spec, true);
          assert.equal(previews, 1);
          assert.equal(executes, 1);
        }
      } finally {
        fetchStub.mock.restore();
        setExpectedSession("");
      }
    });
  }
});
