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
