import {
  rcloneComponentDigest,
  rcloneReviewDigest,
  type RcloneReview,
  type RcloneJob,
} from "../src/rclone-model.ts";
export const file = {
  id: "f-" + "a".repeat(32),
  name: "source&文件.txt",
  bytes: 4,
  sha256: "b".repeat(64),
  revision: 1,
  trashed: false,
};
export async function fixture(
  letter = "a",
  bytesPerSecond?: number,
): Promise<RcloneReview> {
  const v: RcloneReview = {
    id: letter.repeat(48),
    operation: "rclone.copy_private_file",
    version: 2,
    identityVersion: 3,
    file: { ...file },
    component: {
      revisionSchema: 2,
      id: (letter === "a" ? "c" : "f").repeat(32),
      digest: "",
      request: {
        operation: "copy",
        source: { id: "d".repeat(32) },
        destination: { id: (letter === "a" ? "e" : "0").repeat(32) },
        filter: {},
        allowDelete: false,
        ...(bytesPerSecond === undefined ? {} : { bytesPerSecond }),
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
export function receipt(
  review: RcloneReview,
  status: RcloneJob["status"] = "succeeded",
): RcloneJob {
  return {
    rclone: {
      componentJobId: (review.id.startsWith("a") ? "3" : "6").repeat(32),
      componentPlanId: review.component.id,
      componentDigest: review.component.digest,
      source: { ...review.file },
      destinationId: review.component.request.destination.id,
      resultVerified: status === "succeeded",
    },
    operation: "rclone.copy_private_file",
    planId: review.id,
    id: (review.id.startsWith("a") ? "4" : "7").repeat(48),
    actor: "actor-" + "5".repeat(24),
    digest: review.digest,
    status,
    ...(status === "unknown" ? { code: "rclone_outcome_unknown" } : {}),
    version: 2,
    at: new Date().toISOString(),
  };
}
export const capability = {
  available: true,
  component: {
    version: "rclone v1.76.0-DEV",
    sha256: "d".repeat(64),
    backends: ["local", "crypt-local"],
    mountAvailable: false,
    mountBlockedReason: "unavailable",
    remoteBlockedReason: "unavailable",
    productionQualified: false,
  },
  cryptAvailable: false,
  cryptBlockedReason: "qualified_vault_unavailable",
};
