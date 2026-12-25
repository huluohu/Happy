import { ApiError } from "../../../app/api";

/**
 * The storage report: how much room the management data volume has, as the
 * instance observed it. Bytes arrive as decimal strings; the page formats.
 */

export interface StorageCapacity {
  totalBytes: string;
  freeBytes: string;
  availableBytes: string;
  readOnly: boolean;
}

export interface StorageReport {
  schema: number;
  target: string;
  /** observed | unsupported | unavailable */
  status: string;
  sampledAt: string;
  capacity?: StorageCapacity;
  reason?: string;
  securityAssessment: string;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isDecimalString = (value: unknown): value is string =>
  isText(value) && /^\d+$/.test(value);

function parseCapacity(value: unknown): StorageCapacity | undefined {
  if (value === undefined || value === null) return undefined;
  if (
    typeof value !== "object" ||
    !isDecimalString((value as Record<string, unknown>).totalBytes) ||
    !isDecimalString((value as Record<string, unknown>).freeBytes) ||
    !isDecimalString((value as Record<string, unknown>).availableBytes)
  ) {
    throw new Error("storage_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    totalBytes: v.totalBytes as string,
    freeBytes: v.freeBytes as string,
    availableBytes: v.availableBytes as string,
    readOnly: v.readOnly === true,
  };
}

export function parseStorageReport(value: unknown): StorageReport {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).schema !== "number" ||
    !isText((value as Record<string, unknown>).target) ||
    !isText((value as Record<string, unknown>).status) ||
    !isText((value as Record<string, unknown>).sampledAt) ||
    !isText((value as Record<string, unknown>).securityAssessment)
  ) {
    throw new Error("storage_invalid");
  }
  const v = value as Record<string, unknown>;
  const capacity = v.capacity;
  return {
    schema: v.schema as number,
    target: v.target as string,
    status: v.status as string,
    sampledAt: v.sampledAt as string,
    capacity: parseCapacity(capacity),
    reason: isText(v.reason) ? v.reason : undefined,
    securityAssessment: v.securityAssessment as string,
  };
}

export function fetchStorageCapacity(): Promise<StorageReport> {
  return requestStorage();
}

async function requestStorage(): Promise<StorageReport> {
  const { request } = await import("../../../app/api");
  return request<unknown>("/api/storage/capacity").then(parseStorageReport);
}

/** What a refused read says, in the interface's own words. */
export function storageProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "storage_capacity_busy":
      return "common.error.busy";
    case "forbidden":
      return "files.storage.error.forbidden";
  }
  return "common.error.generic";
}

/** Reads a decimal byte count the way the interface shows it. */
export function formatBytes(decimal: string): string {
  const n = Number(decimal);
  if (!Number.isFinite(n)) return decimal;
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = n;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = value >= 100 || unit === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[unit]}`;
}
