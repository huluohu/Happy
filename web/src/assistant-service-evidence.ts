import type { Job } from "./api.ts";
import { serviceReceiptJob } from "./service-receipt.ts";
import type { ServiceConfigurationResult } from "./service-workspace.ts";

interface ApprovedChange {
  planId: string;
  service: string;
  proposedAtVersion: number;
}

// Only the current, uniquely bound terminal job is evidence. An execute
// response, a stale result or an unrelated recent job is not audit evidence.
export function assistantServiceEvidence(
  change: ApprovedChange,
  result: ServiceConfigurationResult | null,
  jobs: Job[],
): { id: string; at: string; outcome: "succeeded" | "failed" } | null {
  if (
    !result ||
    !/^[a-f0-9]{48}$/.test(change.planId) ||
    result.receipt.planId !== change.planId ||
    result.receipt.service !== change.service ||
    result.receipt.version !== change.proposedAtVersion + 1 ||
    result.receipt.operation !== "" ||
    result.receipt.restoreVersion !== 0 ||
    !/^[a-f0-9]{64}$/.test(result.receipt.digest) ||
    (result.outcome !== "succeeded" && result.outcome !== "failed")
  )
    return null;
  const job = serviceReceiptJob(result.receipt, jobs);
  if (
    !job ||
    job.status !== result.outcome ||
    !/^[a-f0-9]{48}$/.test(job.id) ||
    jobs.some(
      (other) =>
        other !== job &&
        typeof other?.id === "string" &&
        other.id.startsWith(job.id),
    )
  )
    return null;
  return { id: job.id, at: job.at, outcome: result.outcome };
}
