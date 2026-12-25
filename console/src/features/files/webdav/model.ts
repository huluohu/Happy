import { ApiError, executionKey, request } from "../../../app/api";

/**
 * The WebDAV services: what a resource is, who reads it, and the
 * initialization that creates one. The management answers only carry both
 * session stamps, which every request already sends.
 */

export interface WebDAVSubject {
  username: string;
  subjectID: string;
  retired: boolean;
  readOnlyFor?: string;
}

export interface WebDAVResource {
  status: string;
  code?: string;
  resourceID: string;
  service: string;
  phase: string;
  planID?: string;
  subjects: WebDAVSubject[];
  limits: { MaxFileBytes: number; MaxTotalBytes: number; MaxEntries: number };
  blocked: boolean;
}

export interface WebDAVResources {
  resources: WebDAVResource[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseSubject(value: unknown): WebDAVSubject {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).username) ||
    !isText((value as Record<string, unknown>).subjectID)
  ) {
    throw new Error("webdav_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    username: v.username as string,
    subjectID: v.subjectID as string,
    retired: v.retired === true,
    readOnlyFor: isText(v.readOnlyFor) ? v.readOnlyFor : undefined,
  };
}

function parseResource(value: unknown): WebDAVResource {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).status) ||
    !isText((value as Record<string, unknown>).resourceID) ||
    !isText((value as Record<string, unknown>).service) ||
    !isText((value as Record<string, unknown>).phase) ||
    !Array.isArray((value as Record<string, unknown>).subjects) ||
    typeof (value as Record<string, unknown>).limits !== "object"
  ) {
    throw new Error("webdav_invalid");
  }
  const v = value as Record<string, unknown>;
  const limits = v.limits as Record<string, unknown>;
  return {
    status: v.status as string,
    code: isText(v.code) ? v.code : undefined,
    resourceID: v.resourceID as string,
    service: v.service as string,
    phase: v.phase as string,
    planID: isText(v.planID) ? v.planID : undefined,
    subjects: (v.subjects as unknown[]).map(parseSubject),
    limits: {
      MaxFileBytes: isCount(limits.MaxFileBytes) ? limits.MaxFileBytes : 0,
      MaxTotalBytes: isCount(limits.MaxTotalBytes) ? limits.MaxTotalBytes : 0,
      MaxEntries: isCount(limits.MaxEntries) ? limits.MaxEntries : 0,
    },
    blocked: v.blocked === true,
  };
}

export function parseResources(value: unknown): WebDAVResources {
  // The instance answers with the bare list; a wrapper is tolerated.
  const list = Array.isArray(value)
    ? value
    : typeof value === "object" &&
        value !== null &&
        Array.isArray((value as Record<string, unknown>).resources)
      ? ((value as Record<string, unknown>).resources as unknown[])
      : null;
  if (!list) throw new Error("webdav_invalid");
  return { resources: list.map(parseResource) };
}

export function fetchResources(): Promise<WebDAVResources> {
  return request<unknown>("/api/webdav/resources", {
    method: "POST",
    body: {},
  }).then(parseResources);
}

export interface WebDAVInitPlan {
  id: string;
  operation: string;
  resourceID: string;
  service: string;
  expiresAt: string;
  digest: string;
}

function parseInitPlan(value: unknown): WebDAVInitPlan {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).resourceID) ||
    !isText((value as Record<string, unknown>).service)
  ) {
    throw new Error("webdav_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    operation: isText(v.operation) ? (v.operation as string) : "",
    resourceID: v.resourceID as string,
    service: v.service as string,
    expiresAt: isText(v.expiresAt) ? (v.expiresAt as string) : "",
    digest: isText(v.digest) ? (v.digest as string) : "",
  };
}

/** Asks to create one WebDAV service with its writers and readers. */
export function previewInitialize(input: {
  version: number;
  service: string;
  users: string[];
  readers?: { username: string; owner: string }[];
}): Promise<WebDAVInitPlan> {
  return request<unknown>("/api/webdav/initialize/preview", {
    method: "POST",
    body: {
      version: input.version,
      service: input.service,
      users: input.users,
      ...(input.readers?.length ? { readOnly: input.readers } : {}),
    },
  }).then(parseInitPlan);
}

export function initializeExecute(planId: string): Promise<unknown> {
  return request("/api/webdav/initialize/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  });
}

export function initializeCancel(planId: string): Promise<void> {
  return request("/api/webdav/initialize/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** Grants one reader on a stored resource. */
export function previewReader(input: {
  version: number;
  service: string;
  resourceId: string;
  reader: { username: string; owner: string };
}): Promise<WebDAVInitPlan> {
  return request<unknown>("/api/webdav/reader/preview", {
    method: "POST",
    body: input,
  }).then(parseInitPlan);
}

export function readerExecute(
  planId: string,
  digest: string,
): Promise<unknown> {
  return request("/api/webdav/reader/execute", {
    method: "POST",
    body: { planId, digest, key: executionKey(), confirm: true },
  });
}

/** What a refused WebDAV action says, in the interface's own words. */
export function webdavManagementProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "webdav_busy":
    case "storage_limit":
      return "common.error.busy";
    case "webdav_invalid":
    case "webdav_subject_invalid":
      return "files.webdav.error.invalid";
    case "webdav_forbidden":
      return "files.webdav.error.forbidden";
    case "webdav_not_found":
      return "files.webdav.error.not_found";
    case "webdav_conflict":
      return "files.webdav.error.conflict";
    case "webdav_reader_requires_stop":
      return "files.webdav.error.reader_requires_stop";
    case "config_conflict":
    case "identity_conflict":
      return "services.error.plan_expired";
    case "webdav_storage_uncertain":
    case "webdav_initialization_unconfirmed":
    case "webdav_resource_unavailable":
      return "files.webdav.error.unavailable";
  }
  return "common.error.generic";
}
