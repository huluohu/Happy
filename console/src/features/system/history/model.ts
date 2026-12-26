import { ApiError, request } from "../../../app/api";

/**
 * The access log: what each service served, and the retention policy that
 * governs how long the record survives. Queries are paginated by cursor.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export interface AccessLogPolicy {
  enabled: boolean;
  retentionHours: number;
  maxEntries: number;
}

export interface AccessLogState {
  policy: AccessLogPolicy;
  version: number;
  status: string;
  dropped: number;
  retained: number;
}

export function fetchAccessLogState(): Promise<AccessLogState> {
  return request<unknown>("/api/access-log/policy").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    const policy = (v.policy ?? {}) as Record<string, unknown>;
    if (
      typeof policy.enabled !== "boolean" ||
      !isCount(policy.retentionHours) ||
      !isCount(policy.maxEntries) ||
      !isCount(v.version)
    )
      throw new Error("access_log_invalid");
    return {
      policy: {
        enabled: policy.enabled,
        retentionHours: policy.retentionHours,
        maxEntries: policy.maxEntries,
      },
      version: v.version,
      status: isText(v.status) ? v.status : "",
      dropped: isCount(v.dropped) ? v.dropped : 0,
      retained: isCount(v.retained) ? v.retained : 0,
    };
  });
}

export interface AccessLogEntry {
  id: string;
  service: string;
  method: string;
  status: number;
  at: string;
  durationMs: number;
}

export interface AccessLogPage {
  entries: AccessLogEntry[];
  nextCursor?: string;
  snapshotAt: string;
}

export interface AccessLogQuery {
  cursor?: string;
  limit?: number;
  service?: string;
  method?: string;
  statusClass?: number;
  from?: string;
  until?: string;
}

export function queryAccessLog(query: AccessLogQuery): Promise<AccessLogPage> {
  return request<unknown>("/api/access-log/query", {
    method: "POST",
    body: query,
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!Array.isArray(v.entries) || !isText(v.snapshotAt))
      throw new Error("access_log_invalid");
    return {
      entries: (v.entries as Record<string, unknown>[]).map((row) => ({
        id: isText(row.id) ? row.id : "",
        service: isText(row.service) ? row.service : "",
        method: isText(row.method) ? row.method : "",
        status: isCount(row.status) ? row.status : 0,
        at: isText(row.at) ? row.at : "",
        durationMs: isCount(row.durationMs) ? row.durationMs : 0,
      })),
      nextCursor: isText(v.nextCursor) ? v.nextCursor : undefined,
      snapshotAt: v.snapshotAt,
    };
  });
}

/** Asks what a retention policy change would do. */
export function previewPolicy(
  version: number,
  policy: AccessLogPolicy,
): Promise<{ id: string }> {
  return request<unknown>("/api/access-log/preview", {
    method: "POST",
    body: { version, policy },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("access_log_invalid");
    return { id: v.id };
  });
}

export function executePolicy(
  planId: string,
  key: string,
): Promise<{ status: string }> {
  return request<unknown>("/api/access-log/execute", {
    method: "POST",
    body: { planId, key, confirm: true },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return { status: typeof v.status === "string" ? v.status : "unknown" };
  });
}

/** Reads the policy change back, when the answer to confirming it was lost. */
export function policyReceipt(
  planId: string,
  key: string,
): Promise<{ status: string }> {
  return request<unknown>("/api/access-log/receipt", {
    method: "POST",
    body: { planId, key },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return { status: typeof v.status === "string" ? v.status : "unknown" };
  });
}

export function cancelPolicy(planId: string): Promise<void> {
  return request("/api/access-log/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused audit step says, in the interface's own words. */
export function accessLogProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "access_log_busy":
      return "common.error.busy";
    case "access_log_blocked":
      return "system.history.error.blocked";
    case "access_log_unknown":
      return "system.history.error.unknown";
    case "access_log_invalid":
    case "invalid_input":
      return "system.history.error.invalid";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
