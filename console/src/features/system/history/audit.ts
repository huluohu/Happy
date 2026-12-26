import { ApiError, download, request } from "../../../app/api";

/**
 * What the instance did, as its own record tells it: the audit log the
 * instance writes by receipt, the jobs those records answer to, and the
 * configuration snapshots each version left behind.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface AuditFilter {
  service?: string;
  action?: string;
  status?: string;
  from?: string;
  until?: string;
}

export interface AuditEntry {
  id: string;
  jobId: string;
  actor: string;
  service: string;
  action: string;
  status: string;
  at: string;
}

export interface AuditPage {
  entries: AuditEntry[];
  nextCursor?: string;
  snapshotAt: string;
}

/** Asks for one page of the record; the first page goes without a cursor. */
export function queryAudit(
  filter: AuditFilter,
  limit: number,
  cursor?: string,
): Promise<AuditPage> {
  return request<unknown>("/api/audit/query", {
    method: "POST",
    body: {
      ...cleanFilter(filter),
      ...(limit !== 25 ? { limit } : {}),
      ...(cursor ? { cursor } : {}),
    },
  }).then((value) => {
    const v = record(value);
    if (!Array.isArray(v.entries)) throw new Error("audit_invalid");
    return {
      entries: v.entries.map((row) => {
        const e = record(row);
        return {
          id: isText(e.id) ? e.id : "",
          jobId: isText(e.jobId) ? e.jobId : "",
          actor: isText(e.actor) ? e.actor : "",
          service: isText(e.service) ? e.service : "",
          action: isText(e.action) ? e.action : "",
          status: isText(e.status) ? e.status : "",
          at: isText(e.at) ? e.at : "",
        };
      }),
      ...(isText(v.nextCursor) && v.nextCursor
        ? { nextCursor: v.nextCursor }
        : {}),
      snapshotAt: isText(v.snapshotAt) ? v.snapshotAt : "",
    };
  });
}

function cleanFilter(filter: AuditFilter): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of ["service", "action", "status", "from", "until"] as const)
    if (filter[key]) out[key] = filter[key];
  return out;
}

/** Writes the record out as the instance renders it, in one file. */
export function exportAudit(
  filter: AuditFilter,
  limit: number,
  locale: string,
  format: "markdown" | "csv",
): Promise<{ filename: string; content: string }> {
  return download("/api/audit/export", {
    query: { ...cleanFilter(filter), ...(limit !== 25 ? { limit } : {}) },
    locale,
    format,
  });
}

/** Writes everything the filter names, not only the first pages. */
export function exportAuditAll(
  filter: AuditFilter,
  locale: string,
  format: "markdown" | "csv",
): Promise<{ filename: string; content: string }> {
  return download("/api/audit/export-all", {
    query: cleanFilter(filter),
    locale,
    format,
  });
}

export interface JobView {
  id: string;
  operation: string;
  service: string;
  status: string;
  code: string;
  version: number;
  at: string;
}

export interface SnapshotView {
  version: number;
  services: Record<string, unknown>[];
}

export interface StateView {
  version: number;
  jobs: JobView[];
  snapshots: SnapshotView[];
}

/** The instance's own state: its jobs and the snapshots of past versions. */
export function fetchHistoryState(): Promise<StateView> {
  return request<unknown>("/api/state").then((value) => {
    const v = record(value);
    if (!isCount(v.version) || !Array.isArray(v.jobs))
      throw new Error("state_invalid");
    return {
      version: v.version,
      jobs: v.jobs.map((row) => {
        const j = record(row);
        return {
          id: isText(j.id) ? j.id : "",
          operation: isText(j.operation) ? j.operation : "",
          service: isText(j.service) ? j.service : "",
          status: isText(j.status) ? j.status : "",
          code: isText(j.code) ? j.code : "",
          version: isCount(j.version) ? j.version : 0,
          at: isText(j.at) ? j.at : "",
        };
      }),
      snapshots: Array.isArray(v.snapshots)
        ? v.snapshots.map((row) => {
            const s = record(row);
            return {
              version: isCount(s.version) ? s.version : 0,
              services: Array.isArray(s.services)
                ? (s.services as Record<string, unknown>[])
                : [],
            };
          })
        : [],
    };
  });
}

/** When a time box's value is a moment, the instance reads it UTC. */
export function momentUTC(value: string): string {
  if (!value) return "";
  const at = new Date(value);
  return Number.isNaN(at.getTime()) ? "" : at.toISOString();
}

/** What a refused step of the record says, in the interface's own words. */
export function auditProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "invalid_audit_query":
      return "system.history.error.query";
    case "audit_busy":
    case "rate_limited":
      return "common.error.busy";
    case "forbidden":
      return "system.history.error.forbidden";
  }
  return "common.error.generic";
}
