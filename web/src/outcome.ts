export function resolveOutcome(
  planId: string,
  jobs: { planId: string; status: string }[],
): "unknown" | "succeeded" | "failed" {
  const job = jobs.find((j) => j.planId === planId);
  return job?.status === "succeeded"
    ? "succeeded"
    : job?.status === "failed"
      ? "failed"
      : "unknown";
}
