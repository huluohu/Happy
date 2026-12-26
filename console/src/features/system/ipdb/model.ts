import { ApiError, executionKey, request } from "../../../app/api";

/**
 * The IP address database: one service per database file, queried by an
 * address, replaced by uploading a new file through the preview-execute
 * contract.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export interface IPDatabaseInfo {
  format: string;
  family: number;
  sha256: string;
  bytes: number;
  source: string;
  license: string;
}

export interface IPDBLookup {
  name: string;
  address: string;
  region: string;
  version: number;
  database: IPDatabaseInfo;
}

export function queryIPDatabase(
  name: string,
  address: string,
): Promise<IPDBLookup> {
  return request<unknown>("/api/ipdb/query", {
    method: "POST",
    body: { name, address },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.name) || !isText(v.address) || !isText(v.region))
      throw new Error("ipdb_invalid");
    return {
      name: v.name,
      address: v.address,
      region: v.region,
      version: isCount(v.version) ? v.version : 0,
      database: parseDatabase(v.database),
    };
  });
}

export interface IPDBResolution {
  address: string;
  matched: boolean;
  name?: string;
  region?: string;
  steps: { name: string; priority: number; status: string; sha256: string }[];
}

/** Resolves an address across every database in priority order. */
export function resolveAddress(address: string): Promise<IPDBResolution> {
  return request<unknown>("/api/ipdb/resolve", {
    method: "POST",
    body: { address },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.address) || typeof v.matched !== "boolean")
      throw new Error("ipdb_invalid");
    return {
      address: v.address,
      matched: v.matched,
      name: isText(v.name) ? v.name : undefined,
      region: isText(v.region) ? v.region : undefined,
      steps: Array.isArray(v.steps)
        ? (v.steps as Record<string, unknown>[]).map((row) => ({
            name: isText(row.name) ? row.name : "",
            priority: isCount(row.priority) ? row.priority : 0,
            status: isText(row.status) ? row.status : "",
            sha256: isText(row.sha256) ? row.sha256 : "",
          }))
        : [],
    };
  });
}

function parseDatabase(value: unknown): IPDatabaseInfo {
  const v = (value ?? {}) as Record<string, unknown>;
  return {
    format: isText(v.format) ? v.format : "",
    family: isCount(v.family) ? v.family : 0,
    sha256: isText(v.sha256) ? v.sha256 : "",
    bytes: isCount(v.bytes) ? v.bytes : 0,
    source: isText(v.source) ? v.source : "",
    license: isText(v.license) ? v.license : "",
  };
}

/** Uploads a candidate database file for review. */
export function previewIPDatabase(input: {
  name: string;
  priority: number;
  source: string;
  license: string;
  data: ArrayBuffer;
}): Promise<{ id: string }> {
  return request<unknown>("/api/ipdb/preview", {
    method: "POST",
    body: {
      name: input.name,
      priority: input.priority,
      source: input.source,
      license: input.license,
      data: "",
      // The bytes travel as base64 in the JSON envelope.
      ...encodeData(input.data),
    },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("ipdb_invalid");
    return { id: v.id };
  });
}

// The envelope carries the bytes as base64, built in chunks so a whole
// database file never becomes one giant string append.
function encodeData(data: ArrayBuffer): Record<string, string> {
  const bytes = new Uint8Array(data);
  const parts: string[] = [];
  for (let at = 0; at < bytes.length; at += 0x8000)
    parts.push(String.fromCharCode(...bytes.subarray(at, at + 0x8000)));
  return { data: btoa(parts.join("")) };
}

// Uploading follows the instance's one change contract: a plan reviewed
// here, committed through the shared execute, dropped by the shared cancel.
export function executeIPDatabase(planId: string): Promise<unknown> {
  return request<unknown>("/api/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  });
}

export function cancelIPDatabase(planId: string): Promise<void> {
  return request("/api/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused IP-database step says, in the interface's own words. */
export function ipdbProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "ipdb_busy":
      return "common.error.busy";
    case "ipdb_invalid":
    case "ipdb_address":
    case "ipdb_file":
      return "system.ipdb.error.invalid";
    case "forbidden":
      return "system.ipdb.error.forbidden";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
