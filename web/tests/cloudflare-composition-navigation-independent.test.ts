import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, click, set } from "./auth-static-harness.ts";
const fixture = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
test("independent navigation retires abandoned composition state", async (t) => {
  t.mock.method(Date, "now", () => Date.parse(fixture.review.observedAt));
  const context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: fixture.review.identityVersion,
    configVersion: fixture.review.version,
  };
  let previews = 0;
  const h = harness(async () => {}),
    m = h.mount("CloudflareOperation.vue", {
      active: true,
      locale: "en",
      services: fixture.state.services,
      context,
      current: () => context,
      liveActive: () => true,
      blocked: false,
      request: async (action: string) => {
        if (action === "descriptor")
          return {
            available: true,
            provider: "cloudflare-v1",
            maxConcurrent: 2,
            credentials: [
              {
                ref: fixture.review.credentialRef,
                zoneId: fixture.review.zoneId,
              },
            ],
          };
        previews++;
        return fixture.review;
      },
      cancelReview: async () => {},
    });
  t.after(() => m.app.unmount());
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), fixture.review.service);
  await set(h.id("cf-operation-consent"), true);
  const form = h.id("cf-operation-preview").parent!;
  form.props.onCompositionstart();
  await form.props.onSubmit({ preventDefault() {} });
  assert.equal(previews, 0);
  m.props.active = false;
  await flush();
  m.props.active = true;
  await flush();
  await click(h.id("cf-operation-load"));
  await set(h.id("cf-operation-service"), fixture.review.service);
  await set(h.id("cf-operation-consent"), true);
  await h
    .id("cf-operation-preview")
    .parent!.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(
    previews,
    1,
    "new explicit submit after navigation is not old composition",
  );
  assert.ok(h.id("cf-operation-review"));
});
