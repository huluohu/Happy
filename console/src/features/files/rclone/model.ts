import {
  ApiError,
  downloadBytes,
  executionKey,
  request,
} from "../../../app/api";

/**
 * The rclone component: what it can do, and the copy jobs it runs for the
 * vault's files — reviewed, executed, polled by progress, reconciled when
 * the answer is uncertain, and downloaded when the result is verified.
 */

export interface RcloneCapability {
  available: boolean;
  component?: {
    version: string;
    sha256: string;
    backends: string[];
    mountAvailable: boolean;
    mountBlockedReason?: string;
    remoteBlockedReason?: string;
    productionQualified: boolean;
  };
  cryptAvailable: boolean;
  cryptBlockedReason?: string;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseCapability(value: unknown): RcloneCapability {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).available !== "boolean" ||
    typeof (value as Record<string, unknown>).cryptAvailable !== "boolean"
  ) {
    throw new Error("rclone_invalid");
  }
  const v = value as Record<string, unknown>;
  const component = v.component;
  return {
    available: v.available as boolean,
    component:
      typeof component === "object" && component !== null
        ? {
            version: isText((component as Record<string, unknown>).version)
              ? ((component as Record<string, string>).version as string)
              : "",
            sha256: isText((component as Record<string, unknown>).sha256)
              ? ((component as Record<string, string>).sha256 as string)
              : "",
            backends: Array.isArray(
              (component as Record<string, unknown>).backends,
            )
              ? ((component as Record<string, unknown>).backends as string[])
              : [],
            mountAvailable:
              (component as Record<string, unknown>).mountAvailable === true,
            mountBlockedReason: isText(
              (component as Record<string, unknown>).mountBlockedReason,
            )
              ? ((component as Record<string, string>)
                  .mountBlockedReason as string)
              : undefined,
            remoteBlockedReason: isText(
              (component as Record<string, unknown>).remoteBlockedReason,
            )
              ? ((component as Record<string, string>)
                  .remoteBlockedReason as string)
              : undefined,
            productionQualified:
              (component as Record<string, unknown>).productionQualified ===
              true,
          }
        : undefined,
    cryptAvailable: v.cryptAvailable as boolean,
    cryptBlockedReason: isText(v.cryptBlockedReason)
      ? v.cryptBlockedReason
      : undefined,
  };
}

export function fetchCapability(): Promise<RcloneCapability> {
  return request<unknown>("/api/rclone/capability").then(parseCapability);
}

export interface RcloneReview {
  id: string;
  operation: string;
  expires: string;
  digest: string;
}

export function previewCopy(input: {
  version: number;
  file: { fileId: string; revision: number; sha256: string };
  destinationId?: string;
  filter?: { include?: string; exclude?: string };
  bytesPerSecond?: number;
}): Promise<RcloneReview> {
  return request<unknown>("/api/rclone/preview", {
    method: "POST",
    body: {
      version: input.version,
      file: input.file,
      ...(input.destinationId ? { destinationId: input.destinationId } : {}),
      ...(input.filter ? { filter: input.filter } : {}),
      ...(input.bytesPerSecond ? { bytesPerSecond: input.bytesPerSecond } : {}),
    },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("rclone_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      operation: isText(v.operation) ? (v.operation as string) : "",
      expires: isText(v.expires) ? (v.expires as string) : "",
      digest: isText(v.digest) ? (v.digest as string) : "",
    };
  });
}

export function executeCopy(reviewId: string): Promise<unknown> {
  return request("/api/rclone/execute", {
    method: "POST",
    body: { reviewId, key: executionKey(), confirm: true },
  });
}

export interface RcloneReceipt {
  id: string;
  status: string;
  code: string;
}

/** Reads a job back, when the answer to confirming it was lost. */
export function receiptCopy(jobId: string): Promise<RcloneReceipt> {
  return request<unknown>("/api/rclone/receipt", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    if (typeof value !== "object" || value === null)
      throw new Error("rclone_invalid");
    const v = value as Record<string, unknown>;
    if (!isText(v.id) || !isText(v.status)) throw new Error("rclone_invalid");
    return {
      id: v.id,
      status: v.status,
      code: isText(v.code) ? v.code : "",
    };
  });
}

export function cancelReview(reviewId: string): Promise<void> {
  return request("/api/rclone/review-cancel", {
    method: "POST",
    body: { reviewId },
  }).then(() => undefined);
}

export function cancelJob(jobId: string): Promise<void> {
  return request("/api/rclone/cancel", {
    method: "POST",
    body: { jobId },
  }).then(() => undefined);
}

export interface RcloneProgress {
  jobId: string;
  status: string;
  bytes: number;
  transfers: number;
  checks: number;
  errors: number;
}

export function fetchProgress(jobId: string): Promise<RcloneProgress> {
  return request<unknown>("/api/rclone/progress", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).status)
    ) {
      throw new Error("rclone_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      jobId: isText(v.jobId) ? (v.jobId as string) : jobId,
      status: v.status as string,
      bytes: isCount(v.bytes) ? v.bytes : 0,
      transfers: isCount(v.transfers) ? v.transfers : 0,
      checks: isCount(v.checks) ? v.checks : 0,
      errors: isCount(v.errors) ? v.errors : 0,
    };
  });
}

export interface ReconcileResult {
  jobId: string;
  originalStatus: string;
  matches: boolean;
  observationStatus: string;
  exitCode: number;
  observationOnly: boolean;
}

export function reconcileJob(jobId: string): Promise<ReconcileResult> {
  return request<unknown>("/api/rclone/reconcile", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).originalStatus)
    ) {
      throw new Error("rclone_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      jobId: isText(v.jobId) ? (v.jobId as string) : jobId,
      originalStatus: v.originalStatus as string,
      matches: v.matches === true,
      observationStatus: isText(v.observationStatus)
        ? (v.observationStatus as string)
        : "",
      exitCode: typeof v.exitCode === "number" ? v.exitCode : 0,
      observationOnly: v.observationOnly === true,
    };
  });
}

/** Downloads the verified copy result; only succeeded+verified jobs have one. */
export function downloadResult(jobId: string): Promise<{
  filename: string;
  bytes: ArrayBuffer;
}> {
  return downloadBytes("/api/rclone/download", { jobId });
}

/** What a refused rclone action says, in the interface's own words. */
export function rcloneProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rclone_busy":
      return "common.error.busy";
    case "rclone_invalid":
      return "files.rclone.error.invalid";
    case "rclone_forbidden":
      return "files.rclone.error.forbidden";
    case "rclone_not_found":
    case "rclone_result_unavailable":
      return "files.rclone.error.not_found";
    case "rclone_conflict":
    case "rclone_source_changed":
    case "rclone_source_invalid":
      return "files.rclone.error.source_changed";
    case "rclone_not_running":
      return "files.rclone.error.not_running";
    case "approval_binding":
    case "approval_consumed":
    case "idempotency_conflict":
      return "services.error.plan_expired";
    case "rclone_unknown":
    case "rclone_execution_failed":
    case "rclone_preview_failed":
    case "rclone_component_changed":
    case "rclone_unavailable":
      return "files.rclone.error.unavailable";
  }
  return "common.error.generic";
}
