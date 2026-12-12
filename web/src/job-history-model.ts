import { pageSlice } from "./navigation-model.ts";

export interface JobHistoryCriteria {
  service: string;
  status: string;
  idPrefix: string;
}
interface HistoryJob {
  id: string;
  service?: string;
  status: string;
}
export function jobHistoryPage<T extends HistoryJob>(
  jobs: readonly T[],
  criteria: JobHistoryCriteria,
  requested: number,
) {
  // Check raw lengths first: trimming an oversized criterion must not broaden it.
  if (
    criteria.service.length > 48 ||
    criteria.status.length > 64 ||
    criteria.idPrefix.length > 128
  )
    return pageSlice<T>([], requested, 20);
  const service = criteria.service.trim();
  const status = criteria.status.trim();
  const prefix = criteria.idPrefix.trim();
  const matching = jobs.filter(
    (job) =>
      (!service || job.service === service) &&
      (!status || job.status === status) &&
      (!prefix || job.id.startsWith(prefix)),
  );
  return pageSlice(matching.reverse(), requested, 20);
}
export function jobHistoryStatuses(
  jobs: readonly HistoryJob[],
  selected = "",
): string[] {
  const values = new Set(jobs.map((job) => job.status).filter(Boolean));
  if (selected) values.add(selected);
  return [...values];
}

// Rules refer to a specific operation. Never infer ownership from a shared
// service name, and never let the terminal history filter hide a live control.
export function observationHistoryPage<
  T extends HistoryJob & { operation?: string; planId: string },
>(
  jobs: readonly T[],
  operation: "stun.binding" | "ddns.fixture_sync",
  service: string,
  requested: number,
  boundPlanId = "",
) {
  const pinned: T[] = [],
    settled: T[] = [];
  const services = new Set<string>();
  for (const job of jobs) {
    if (job.operation !== operation) continue;
    if (
      (job.status !== "succeeded" && job.status !== "failed") ||
      (boundPlanId && job.planId === boundPlanId)
    ) {
      pinned.push(job);
      continue;
    }
    settled.push(job);
    if (job.service) services.add(job.service);
  }
  if (service) services.add(service);
  return {
    ...jobHistoryPage(
      settled,
      { service, status: "", idPrefix: "" },
      requested,
    ),
    pinned: pinned.reverse(),
    services: [...services].sort(),
    available: settled.length,
  };
}
