import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { createHash } from "node:crypto";
import {
  decodeCloudflareCapability,
  decodeCloudflareReview,
  decodeCloudflareJob,
  decodeCloudflareCurrent,
} from "../src/cloudflare-operation-model.ts";
const hashes = {
  "lost-response.json":
    "0188ab993e795583196f37ebb716c1f295771990d4af35aea487164ebfec7d4f",
  "revoke.json":
    "e21984d08fec167e13da0f870729023365fdabdd3c7e632832dea93133e82405",
  "verified-aaaa.json":
    "00a6bbd349462f0674fe7c1887c5bddf2afbf72eb425c45380063f50640d377f",
  "verified.json":
    "887d4826fc7106b36ea1a5c89df6940f8bee1512e1235d8a4ee0080f72c6d48b",
};
for (const [name, hash] of Object.entries(hashes))
  test("real owned TLS + HTTP capture " + name, () => {
    const bytes = readFileSync(
      new URL("./fixtures/cloudflare-http-tls/" + name, import.meta.url),
    );
    assert.equal(createHash("sha256").update(bytes).digest("hex"), hash);
    const v = JSON.parse(bytes.toString());
    assert.deepEqual(
      decodeCloudflareCapability(v.defaultDescriptor),
      v.defaultDescriptor,
    );
    assert.deepEqual(decodeCloudflareCapability(v.descriptor), v.descriptor);
    const review = decodeCloudflareReview(v.review);
    assert.deepEqual(review, v.review);
    for (const key of ["execute202", "receipt", "receiptAfterRead"]) {
      if (!v[key]) continue;
      const job = decodeCloudflareJob(v[key].job, "receipt");
      assert.deepEqual(job, v[key].job);
      assert.equal(job.planId, review.id);
      assert.equal(job.digest, review.digest);
      assert.equal(job.version, review.version);
    }
    if (v.readCurrent) {
      const job = decodeCloudflareJob(v.receipt.job, "receipt");
      assert.deepEqual(
        decodeCloudflareCurrent(v.readCurrent, job),
        v.readCurrent,
      );
      assert.equal(v.receiptAfterRead.job.status, "unknown");
    }
  });
