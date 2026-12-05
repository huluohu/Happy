import test from "node:test";
import assert from "node:assert/strict";
import {
  cloudConsent,
  cloudModel,
  decodeCloudWire,
  buildCloudConsent,
} from "../src/cloud-ai-model.ts";

const prompt = " Exact 原文 \n ";
const review = {
  id: "d".repeat(48),
  provider: "openai",
  model: "gpt-5.4-mini-2026-03-17",
  prompt,
  consent: "openai-external-disclosure-retention-and-charges-v1",
  expires: "2099-01-01T00:00:00Z",
};
test("explicit consent preserves exact reviewed prompt and provider, never a hidden context field", () => {
  assert.equal(cloudModel, review.model);
  assert.equal(cloudConsent, review.consent);
  assert.deepEqual(decodeCloudWire("preview", review), review);
  assert.deepEqual(buildCloudConsent(review, prompt, true), {
    reviewId: review.id,
    provider: "openai",
    consent: cloudConsent,
    confirm: true,
  });
  assert.throws(() => buildCloudConsent(review, prompt.trim(), true));
  assert.throws(() => buildCloudConsent(review, prompt, false));
  assert.throws(() =>
    decodeCloudWire("preview", { ...review, serviceNames: [] }),
  );
});
test("unavailable capability and uncertain receipts carry no prompt and no automatic fallback", () => {
  assert.deepEqual(decodeCloudWire("descriptor", { available: false }), {
    available: false,
  });
  assert.throws(() =>
    decodeCloudWire("descriptor", { available: false, model: cloudModel }),
  );
  assert.deepEqual(decodeCloudWire("result", { status: "no_result" }), {
    status: "no_result",
  });
  assert.deepEqual(decodeCloudWire("cancel", { status: "cancelled_locally" }), {
    status: "cancelled_locally",
  });
  assert.throws(() =>
    decodeCloudWire("result", { status: "no_result", text: "unconfirmed" }),
  );
});
