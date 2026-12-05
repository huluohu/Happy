import type { Job, Plan } from "./api.ts";
// Detached public evidence only. Restoring it never restores an executable plan.
export interface ServiceReceipt {
  planId: string;
  service: string;
  digest: string;
  version: number;
  operation: string;
  restoreVersion: number;
  jobId: string;
  jobAt: string;
}
export function serviceReceipt(plan: Plan): ServiceReceipt {
  return {
    planId: plan.id,
    service: plan.after.name,
    digest: plan.digest,
    version: plan.version + 1,
    operation: plan.operation ?? "",
    restoreVersion: plan.restoreVersion ?? 0,
    jobId: "",
    jobAt: "",
  };
}
function publicJobShape(job: Job): boolean {
  if (!job || typeof job !== "object") return false;
  const code = job.code === undefined ? "" : job.code;
  return (
    typeof job.id === "string" &&
    /^[A-Za-z0-9_-]{1,128}$/.test(job.id) &&
    typeof job.at === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      job.at,
    ) &&
    Number.isFinite(Date.parse(job.at)) &&
    Number.isSafeInteger(job.version) &&
    job.version > 0 &&
    (job.operation === undefined || typeof job.operation === "string") &&
    (job.restoreVersion === undefined ||
      (Number.isSafeInteger(job.restoreVersion) && job.restoreVersion >= 0)) &&
    typeof code === "string" &&
    (code === "" || /^[a-z][a-z0-9_]{0,95}$/.test(code)) &&
    ["running", "unknown", "succeeded", "failed"].includes(job.status) &&
    (job.status !== "succeeded" || code === "") &&
    (job.status !== "failed" ||
      (code !== "" &&
        ![
          "interrupted",
          "persistence_uncertain",
          "outcome_unknown",
          "connection_unknown",
          "ddns_receipt_unknown",
        ].includes(code)))
  );
}
export function serviceReceiptMatches(
  receipt: ServiceReceipt,
  job: Job,
): boolean {
  return (
    publicJobShape(job) &&
    (!receipt.jobId || receipt.jobId === job.id) &&
    (!receipt.jobAt || receipt.jobAt === job.at) &&
    job.planId === receipt.planId &&
    job.service === receipt.service &&
    job.digest === receipt.digest &&
    job.version === receipt.version &&
    (job.operation ?? "") === receipt.operation &&
    (job.restoreVersion ?? 0) === receipt.restoreVersion
  );
}
export function serviceReceiptJob(
  receipt: ServiceReceipt | null,
  jobs: Job[],
): Job | null {
  if (!receipt || !Array.isArray(jobs)) return null;
  const matches = jobs.filter((j) => j && j.planId === receipt.planId);
  return matches.length === 1 && serviceReceiptMatches(receipt, matches[0])
    ? matches[0]
    : null;
}
export function serviceReceiptOutcome(
  receipt: ServiceReceipt | null,
  jobs: Job[],
): "unknown" | "succeeded" | "failed" {
  const job = serviceReceiptJob(receipt, jobs);
  return job?.status === "succeeded"
    ? "succeeded"
    : job?.status === "failed"
      ? "failed"
      : "unknown";
}
