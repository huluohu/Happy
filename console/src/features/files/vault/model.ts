import { ApiError, downloadBytes, rawPost, request } from "../../../app/api";

/**
 * The private file vault: a flat store of files the owner keeps, edited
 * through the same preview→confirm→receipt contract as everything else,
 * with the bytes themselves staged before a review ever opens.
 */

export interface VaultLimits {
  fileBytes: number;
  ownerFiles: number;
  payloadBytes: number;
  ownerReceipts: number;
}

export interface VaultItem {
  id: string;
  name: string;
  bytes: number;
  sha256: string;
  revision: number;
  trashed: boolean;
}

export interface VaultStage {
  id: string;
  name: string;
  bytes: number;
  sha256: string | null;
  /** staging | staged | consumed */
  status: string;
  expiresAt: string;
}

export interface VaultSnapshot {
  version: number;
  blocked: boolean;
  observation: string;
  items: VaultItem[];
  stages: VaultStage[];
  limits: VaultLimits;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseItem(value: unknown): VaultItem {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).name) ||
    !isCount((value as Record<string, unknown>).bytes) ||
    !isText((value as Record<string, unknown>).sha256) ||
    !isCount((value as Record<string, unknown>).revision)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    name: v.name as string,
    bytes: v.bytes as number,
    sha256: v.sha256 as string,
    revision: v.revision as number,
    trashed: v.trashed === true,
  };
}

function parseLimits(value: unknown): VaultLimits {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).fileBytes) ||
    !isCount((value as Record<string, unknown>).ownerFiles)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    fileBytes: v.fileBytes as number,
    ownerFiles: v.ownerFiles as number,
    payloadBytes: isCount(v.payloadBytes) ? v.payloadBytes : 0,
    ownerReceipts: isCount(v.ownerReceipts) ? v.ownerReceipts : 0,
  };
}

export function parseSnapshot(value: unknown): VaultSnapshot {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).version) ||
    typeof (value as Record<string, unknown>).blocked !== "boolean" ||
    !Array.isArray((value as Record<string, unknown>).items) ||
    !Array.isArray((value as Record<string, unknown>).stages)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version: v.version as number,
    blocked: v.blocked as boolean,
    observation: isText(v.observation) ? v.observation : "",
    items: (v.items as unknown[]).map(parseItem),
    stages: (v.stages as unknown[]).map((stage) => {
      const s = stage as Record<string, unknown>;
      if (!isText(s.id) || !isText(s.name) || !isCount(s.bytes)) {
        throw new Error("files_invalid");
      }
      return {
        id: s.id as string,
        name: s.name as string,
        bytes: s.bytes as number,
        sha256: isText(s.sha256) ? s.sha256 : null,
        status: isText(s.status) ? s.status : "staging",
        expiresAt: isText(s.expiresAt) ? s.expiresAt : "",
      };
    }),
    limits: parseLimits(v.limits),
  };
}

/** Reads the whole vault: items, staged uploads and the limits. */
export function fetchVault(): Promise<VaultSnapshot> {
  return request<unknown>("/api/files").then(parseSnapshot);
}

// ---- staging bytes -------------------------------------------------------------

export async function stageFile(
  name: string,
  bytes: ArrayBuffer,
): Promise<VaultStage> {
  const reserve = await request<unknown>("/api/files/stages", {
    method: "POST",
    body: { name, bytes: bytes.byteLength },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("files_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      name: isText(v.name) ? v.name : name,
      bytes: isCount(v.bytes) ? v.bytes : bytes.byteLength,
      sha256: isText(v.sha256) ? v.sha256 : null,
      status: isText(v.status) ? v.status : "staging",
      expiresAt: isText(v.expiresAt) ? v.expiresAt : "",
    };
  });
  const response = await rawPost("/api/files/stages/body", bytes, {
    "Content-Type": "application/octet-stream",
    "X-Happy-File-Stage": reserve.id,
  });
  return response.json().then(parseStage);
}

function parseStage(value: unknown): VaultStage {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).status)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    name: isText(v.name) ? (v.name as string) : "",
    bytes: isCount(v.bytes) ? (v.bytes as number) : 0,
    sha256: isText(v.sha256) ? (v.sha256 as string) : null,
    status: v.status as string,
    expiresAt: isText(v.expiresAt) ? (v.expiresAt as string) : "",
  };
}

/** Reads a staged upload back, to learn its server-side hash. */
export function readStage(stageId: string): Promise<VaultStage> {
  return request<unknown>("/api/files/stages/read", {
    method: "POST",
    body: { stageId },
  }).then(parseStage);
}

export function cancelStage(stageId: string): Promise<void> {
  return request("/api/files/stages/cancel", {
    method: "POST",
    body: { stageId },
  }).then(() => undefined);
}

// ---- mutations -------------------------------------------------------------------

export interface VaultPlan {
  id: string;
  operation: string;
  version: number;
  before: VaultItem | null;
  after: VaultItem;
  expiresAt: string;
  digest: string;
}

function parsePlan(value: unknown): VaultPlan {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).operation) ||
    !isCount((value as Record<string, unknown>).version) ||
    typeof (value as Record<string, unknown>).after !== "object"
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    operation: v.operation as string,
    version: v.version as number,
    before:
      typeof v.before === "object" && v.before !== null
        ? parseItem(v.before)
        : null,
    after: parseItem(v.after),
    expiresAt: isText(v.expiresAt) ? (v.expiresAt as string) : "",
    digest: isText(v.digest) ? (v.digest as string) : "",
  };
}

/** Asks what one mutation would do; publish, trash, restore or rename. */
export function previewMutation(mutation: {
  operation: "publish" | "trash" | "restore" | "rename";
  version: number;
  stageId?: string;
  fileId?: string;
  revision?: number;
  name?: string;
}): Promise<VaultPlan> {
  return request<unknown>("/api/files/preview", {
    method: "POST",
    body: {
      operation: mutation.operation,
      version: mutation.version,
      ...(mutation.stageId ? { stageId: mutation.stageId } : {}),
      ...(mutation.fileId ? { fileId: mutation.fileId } : {}),
      ...(mutation.revision !== undefined
        ? { revision: mutation.revision }
        : {}),
      ...(mutation.name ? { name: mutation.name } : {}),
    },
  }).then(parsePlan);
}

export interface VaultReceipt {
  id: string;
  planId: string;
  operation: string;
  fileId: string;
  before: VaultItem | null;
  after: VaultItem;
  status: string;
  recordedAt: string;
}

export function executeMutation(
  planId: string,
  key: string,
): Promise<VaultReceipt> {
  return request<unknown>("/api/files/execute", {
    method: "POST",
    body: { planId, key },
  }).then(parseReceipt);
}

export function vaultReceipt(planId: string): Promise<VaultReceipt> {
  return request<unknown>("/api/files/receipt", {
    method: "POST",
    body: { planId },
  }).then(parseReceipt);
}

function parseReceipt(value: unknown): VaultReceipt {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).planId) ||
    !isText((value as Record<string, unknown>).status)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    planId: v.planId as string,
    operation: isText(v.operation) ? (v.operation as string) : "",
    fileId: isText(v.fileId) ? (v.fileId as string) : "",
    before:
      typeof v.before === "object" && v.before !== null
        ? parseItem(v.before)
        : null,
    after:
      typeof v.after === "object" && v.after !== null
        ? parseItem(v.after)
        : parseItem(v.before),
    status: v.status as string,
    recordedAt: isText(v.recordedAt) ? (v.recordedAt as string) : "",
  };
}

export function cancelPlan(planId: string): Promise<void> {
  return request("/api/files/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

// ---- the store's first day -----------------------------------------------------

export interface InitPlan {
  id: string;
  version: number;
  storeId: string;
  expiresAt: string;
  digest: string;
}

/** Asks to create the store itself: the vault answers 409 until it exists. */
export function initializePreview(version: number): Promise<InitPlan> {
  return request<unknown>("/api/files/initialize/preview", {
    method: "POST",
    body: { version },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id) ||
      !isText((value as Record<string, unknown>).storeId) ||
      !isText((value as Record<string, unknown>).digest)
    ) {
      throw new Error("files_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      version: isCount(v.version) ? v.version : 0,
      storeId: v.storeId as string,
      expiresAt: isText(v.expiresAt) ? (v.expiresAt as string) : "",
      digest: v.digest as string,
    };
  });
}

export interface InitJob {
  id: string;
  status: string;
  code: string;
}

function parseInitJob(value: unknown): InitJob {
  if (typeof value !== "object" || value === null)
    throw new Error("files_invalid");
  const v = value as Record<string, unknown>;
  if (!isText(v.id) || !isText(v.status)) throw new Error("files_invalid");
  return { id: v.id, status: v.status, code: isText(v.code) ? v.code : "" };
}

export function initializeExecute(
  planId: string,
  key: string,
): Promise<InitJob> {
  return request("/api/files/initialize/execute", {
    method: "POST",
    body: { planId, key },
  }).then(parseInitJob);
}

/** Reads the store's creation back, when the answer to confirming it was lost. */
export function initializeReceipt(planId: string): Promise<InitJob> {
  return request("/api/files/initialize/receipt", {
    method: "POST",
    body: { planId },
  }).then(parseInitJob);
}

export function initializeCancel(planId: string): Promise<void> {
  return request("/api/files/initialize/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** Brings one file down: a POST with JSON that answers octet-stream. */
export function downloadFile(
  item: VaultItem,
): Promise<{ filename: string; bytes: ArrayBuffer }> {
  return downloadBytes("/api/files/download", {
    fileId: item.id,
    revision: item.revision,
    sha256: item.sha256,
  });
}

/** What a refused vault action says, in the interface's own words. */
export function vaultProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "files_busy":
      return "common.error.busy";
    case "files_invalid":
      return "files.vault.error.invalid";
    case "files_forbidden":
      return "files.vault.error.forbidden";
    case "files_not_found":
      return "files.vault.error.not_found";
    case "files_conflict":
    case "files_name_conflict":
      return "files.vault.error.conflict";
    case "files_expired":
      return "services.error.plan_expired";
    case "files_size":
      return "files.vault.error.size";
    case "files_media":
      return "files.vault.error.media";
    case "files_capacity":
      return "files.vault.error.capacity";
    case "files_not_initialized":
      return "files.vault.error.uninitialized";
    case "files_storage_unavailable":
    case "files_storage_read_only":
    case "files_storage_uncertain":
      return "files.vault.error.unavailable";
    case "config_conflict":
    case "approval_binding":
    case "approval_expired":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
