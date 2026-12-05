import test from "node:test";
import assert from "node:assert/strict";
import {
  rclonePayload,
  parseRcloneBandwidth,
  MAX_RCLONE_BYTES_PER_SECOND,
  rcloneFilter,
  decodeRcloneReview,
  rcloneComponentDigest,
  rcloneReviewDigest,
  decodeRcloneJob,
  recoveryFromReview,
  validateRcloneRequest,
  type RcloneReview,
} from "../src/rclone-model.ts";
export const file = {
  id: "f-" + "a".repeat(32),
  name: "source&文件.txt",
  bytes: 4,
  sha256: "b".repeat(64),
  revision: 1,
  trashed: false,
};
export async function fixture(): Promise<RcloneReview> {
  const v: RcloneReview = {
    id: "a".repeat(48),
    operation: "rclone.copy_private_file",
    version: 2,
    identityVersion: 3,
    file: { ...file },
    component: {
      revisionSchema: 2,
      id: "c".repeat(32),
      digest: "",
      request: {
        operation: "copy",
        source: { id: "d".repeat(32) },
        destination: { id: "e".repeat(32) },
        filter: {},
        allowDelete: false,
      },
      sourceRevision: "f".repeat(64),
      destinationRevision: "1".repeat(64),
      expiresAt: new Date(Date.now() + 90000).toISOString(),
      dryRun: true,
    },
    expires: new Date(Date.now() + 60000).toISOString(),
    digest: "",
  };
  v.component.digest = await rcloneComponentDigest(v.component);
  v.digest = await rcloneReviewDigest(v);
  return v;
}
test("rclone only emits exact private-file references and typed filters, not paths or credentials", () => {
  assert.deepEqual(rclonePayload(2, file, ""), {
    version: 2,
    file: { fileId: file.id, revision: 1, sha256: file.sha256 },
    filter: {},
  });
  assert.deepEqual(rcloneFilter("*.tmp\ncache/**"), {
    exclude: ["*.tmp", "cache/**"],
  });
  for (const p of ["../escape", "--config", "a:b", "a\\b"])
    assert.throws(() => rcloneFilter(p));
  assert.throws(() =>
    validateRcloneRequest("preview", {
      ...rclonePayload(2, file, ""),
      binaryPath: "/bin/sh",
    }),
  );
  assert.throws(() =>
    validateRcloneRequest("execute", {
      reviewId: "a".repeat(48),
      key: "k-" + "a".repeat(32),
      confirm: false,
    }),
  );
});
test("rclone review binds core and component digests, UTF8 source metadata and current versions", async () => {
  const v = await fixture();
  assert.equal(
    (
      await decodeRcloneReview(v, {
        version: 2,
        identityVersion: 3,
        file,
        filter: {},
      })
    ).id,
    v.id,
  );
  for (const edit of [
    (x: RcloneReview) => (x.file.name = "different"),
    (x: RcloneReview) => (x.component.request.source.id = "../x"),
    (x: RcloneReview) => (x.component.revisionSchema = 1),
    (x: RcloneReview) => (x.component.request.allowDelete = true),
  ]) {
    const bad = structuredClone(v);
    edit(bad);
    await assert.rejects(() =>
      decodeRcloneReview(bad, {
        version: 2,
        identityVersion: 3,
        file,
        filter: {},
      }),
    );
  }
});
test("rclone unknown receipt binding cannot be replaced with a different plan/destination/source", async () => {
  const review = await fixture();
  const recovery = recoveryFromReview(review, "2".repeat(64));
  const job = {
    rclone: {
      componentJobId: "3".repeat(32),
      componentPlanId: review.component.id,
      componentDigest: review.component.digest,
      source: { ...file },
      destinationId: review.component.request.destination.id,
      resultVerified: false,
    },
    operation: "rclone.copy_private_file",
    planId: review.id,
    id: "4".repeat(48),
    actor: "actor-" + "5".repeat(24),
    digest: review.digest,
    status: "unknown",
    code: "rclone_outcome_unknown",
    version: 2,
    at: new Date().toISOString(),
  };
  assert.equal(decodeRcloneJob(job, recovery).status, "unknown");
  assert.throws(() =>
    decodeRcloneJob({ ...job, digest: "0".repeat(64) }, recovery),
  );
  assert.throws(() =>
    decodeRcloneJob(
      { ...job, rclone: { ...job.rclone, destinationId: "0".repeat(32) } },
      recovery,
    ),
  );
  assert.throws(() =>
    decodeRcloneJob({ ...job, status: "succeeded", code: undefined }, recovery),
  );
});

test("rate uses whole canonical bytes per second without silently normalizing input", () => {
  assert.equal(parseRcloneBandwidth(""), 0);
  assert.equal(parseRcloneBandwidth("1"), 1);
  assert.equal(parseRcloneBandwidth("1073741824"), MAX_RCLONE_BYTES_PER_SECOND);
  for (const raw of ["0", " 1", "1e2", "1.0", "-1", "01", "1073741825"])
    assert.equal(parseRcloneBandwidth(raw), null);
  assert.equal(rclonePayload(2, file, "", 32768).bytesPerSecond, 32768);
  assert.deepEqual(rclonePayload(2, file, ""), {
    version: 2,
    file: { fileId: file.id, revision: file.revision, sha256: file.sha256 },
    filter: {},
  });
});
