import { ApiError, request } from "../../../app/api";

/**
 * The icon library: named images the services' favicons come from. Items are
 * listed with their metadata, shown from /image, and changed through the
 * preview-execute contract (add / edit / delete).
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface IconItem {
  id: string;
  name: string;
  tags: string[];
  hash: string;
  bytes: number;
  revision: number;
  deleted: boolean;
  builtin: boolean;
}

export interface IconSnapshot {
  version: number;
  items: IconItem[];
  blocked: boolean;
}

export function fetchIcons(): Promise<IconSnapshot> {
  return request<unknown>("/api/icons").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isCount(v.version) || !Array.isArray(v.items))
      throw new Error("icons_invalid");
    return {
      version: v.version,
      blocked: v.blocked === true,
      items: (v.items as Record<string, unknown>[]).map((row) => ({
        id: isText(row.id) ? row.id : "",
        name: isText(row.name) ? row.name : "",
        tags: Array.isArray(row.tags) ? (row.tags as string[]) : [],
        hash: isText(row.hash) ? row.hash : "",
        bytes: isCount(row.bytes) ? row.bytes : 0,
        revision: isCount(row.revision) ? row.revision : 0,
        deleted: row.deleted === true,
        builtin: row.builtin === true,
      })),
    };
  });
}

export function iconImageUrl(id: string, hash: string): string {
  return `/api/icons/image?id=${encodeURIComponent(id)}&hash=${encodeURIComponent(hash)}`;
}

export interface IconPlan {
  id: string;
  version: number;
}

/** The verbs the instance reads: bring in, revise, remove, bring back. */
export type IconOperation = "import" | "update" | "delete" | "restore";

export interface IconDraft {
  operation: IconOperation;
  id?: string;
  name?: string;
  tags?: string[];
  data?: ArrayBuffer;
}

// The envelope carries the bytes as base64, built in chunks so a whole
// image never becomes one giant string append.
function encodeData(data: ArrayBuffer): string {
  const bytes = new Uint8Array(data);
  const parts: string[] = [];
  for (let at = 0; at < bytes.length; at += 0x8000)
    parts.push(String.fromCharCode(...bytes.subarray(at, at + 0x8000)));
  return btoa(parts.join(""));
}

/** Asks what one icon change would do. */
export function previewIcon(
  draft: IconDraft,
  version: number,
): Promise<IconPlan> {
  const body: Record<string, unknown> = {
    version,
    operation: draft.operation,
  };
  // A removal carries its id alone: the instance refuses anything else with it.
  if (draft.id) body.id = draft.id;
  if (draft.name) body.name = draft.name;
  if (draft.tags?.length) body.tags = draft.tags;
  if (draft.data) body.data = encodeData(draft.data);
  return request<unknown>("/api/icons/preview", {
    method: "POST",
    body,
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id) || !isCount(v.version)) throw new Error("icons_invalid");
    return { id: v.id, version: v.version };
  });
}

export function executeIcon(
  planId: string,
  key: string,
): Promise<{ status: string; code: string }> {
  return request<unknown>("/api/icons/execute", {
    method: "POST",
    body: { planId, key, confirm: true },
  }).then((value) => {
    const v = record(value);
    return {
      status: typeof v.status === "string" ? v.status : "unknown",
      code: typeof v.code === "string" ? v.code : "",
    };
  });
}

/** Reads a change back by the key it was confirmed with. */
export function receiptIcon(
  planId: string,
  key: string,
): Promise<{ status: string; code: string }> {
  return request<unknown>("/api/icons/receipt", {
    method: "POST",
    body: { planId, key },
  }).then((value) => {
    const v = record(value);
    return {
      status: typeof v.status === "string" ? v.status : "unknown",
      code: typeof v.code === "string" ? v.code : "",
    };
  });
}

export function cancelIcon(planId: string): Promise<void> {
  return request("/api/icons/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused icon step says, in the interface's own words. */
export function iconsProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "icon_capacity":
    case "rate_limited":
      return "common.error.busy";
    case "invalid_input":
      return "system.icons.error.invalid";
    case "icon_forbidden":
      return "system.icons.error.forbidden";
    case "icon_not_found":
      return "system.icons.error.not_found";
    case "icon_duplicate":
    case "icon_conflict":
      return "system.icons.error.duplicate";
    case "icon_expired":
    case "icon_storage_uncertain":
      return "system.icons.error.unavailable";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
