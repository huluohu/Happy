import type { AuditQuery } from "./api";
import type { AuditFullFilter } from "./audit-full-export.ts";
// Explicit DTO projection: never forward page limit or cursor to a fresh export.
export function auditFullFilter(query: AuditQuery): AuditFullFilter {
  return Object.fromEntries(
    (["service", "action", "status", "from", "until"] as const)
      .filter((key) => !!query[key])
      .map((key) => [key, query[key]]),
  );
}
export function auditFullDraftMatches(
  draft: AuditQuery,
  active: AuditQuery | null,
): boolean {
  if (!active) return false;
  try {
    const query = {
      ...draft,
      from: draft.from ? new Date(draft.from).toISOString() : "",
      until: draft.until ? new Date(draft.until).toISOString() : "",
    };
    return (
      JSON.stringify(auditFullFilter(query)) ===
      JSON.stringify(auditFullFilter(active))
    );
  } catch {
    return false;
  }
}
