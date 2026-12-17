const fileErrorStatuses: Record<string, number> = {
  unauthorized: 401,
  origin_denied: 403,
  host_denied: 403,
  files_invalid: 400,
  files_forbidden: 403,
  files_not_found: 404,
  files_method: 405,
  files_conflict: 409,
  files_name_conflict: 409,
  files_expired: 409,
  files_size: 413,
  files_media: 415,
  files_range: 416,
  files_capacity: 429,
  files_busy: 429,
  files_storage_unavailable: 503,
  files_storage_read_only: 503,
  files_storage_uncertain: 503,
};
/** Canonical closed file error status contract for JSON and binary transports. */
export function validFileErrorStatus(code: string, status: number): boolean {
  return (
    status >= 400 &&
    status <= 599 &&
    Object.hasOwn(fileErrorStatuses, code) &&
    fileErrorStatuses[code] === status
  );
}
/** Closed private-file contracts. Raw JSON must be parsed here before object validation. */
export const MAX_FILE_BYTES = 16_777_216;
export const FILE_LIMITS = {
  fileBytes: MAX_FILE_BYTES,
  ownerFiles: 64,
  payloadBytes: 130_023_424,
  ownerReceipts: 256,
} as const;
type FileV1Operation = "publish" | "trash" | "restore";
export type FileOperation = FileV1Operation | "rename";
export interface FileItem {
  id: string;
  name: string;
  bytes: number;
  sha256: string;
  revision: number;
  trashed: boolean;
}
export interface FileStage {
  id: string;
  name: string;
  bytes: number;
  sha256: string | null;
  status: "reserved" | "uploading" | "ready" | "discarding";
  expiresAt: string;
}
export interface FileLimits {
  fileBytes: number;
  ownerFiles: number;
  payloadBytes: number;
  ownerReceipts: number;
}
export interface FileSnapshot {
  schema: 1 | 2;
  storeId: string;
  version: number;
  blocked: boolean;
  observation: "current" | "last_verified";
  items: FileItem[];
  stages: FileStage[];
  receipts: FileReceipt[];
  limits: FileLimits;
}
export interface FilePlan {
  id: string;
  operation: FileOperation;
  storeId: string;
  identityVersion: number;
  version: number;
  before: FileItem | null;
  after: FileItem;
  stageId: string | null;
  expiresAt: string;
  digest: string;
}
export interface FileReceipt {
  id: string;
  planId: string;
  operation: FileOperation;
  storeId: string;
  identityVersion: number;
  stageId: string | null;
  planDigest: string;
  fileId: string;
  baseVersion: number;
  resultVersion: number | null;
  before: FileItem | null;
  after: FileItem;
  status: "committed" | "not_applied" | "unknown";
  recordedAt: string;
}
export interface FileInitPlan {
  id: string;
  operation: "files.initialize";
  version: number;
  identityVersion: number;
  storeId: string;
  schemaFloor: 19;
  expiresAt: string;
  digest: string;
}
export type FileRecovery =
  | {
      kind: "initialize";
      planId: string;
      jobId: string | null;
      digest: string;
      version: number;
    }
  | {
      kind: "mutation";
      storeId: string;
      planId: string;
      operation: FileOperation;
      planDigest: string;
      fileId: string;
      baseVersion: number;
      expectedRevision: number;
      bytes: number;
      sha256: string;
    };
export interface FileState {
  pending: boolean;
  unknown: boolean;
  awaiting: boolean;
  dirty: boolean;
  recovery: FileRecovery | null;
}
export interface FileDownloadProgress {
  stage: "receiving" | "verifying";
  received: number;
}
export interface FileTransport {
  json<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T>;
  upload(stageId: string, file: File, signal: AbortSignal): Promise<FileStage>;
  download(
    item: FileItem,
    signal: AbortSignal,
    progress?: (event: FileDownloadProgress) => void,
  ): Promise<Blob>;
}
/** Local download UI state only; it is not an accepted server error code. */
export class FileDownloadInterrupted extends Error {
  constructor() {
    super("downloadInterrupted");
  }
}
const encoder = new TextEncoder();
const detached = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const invalid = (): never => {
  throw new Error("files_invalid");
};
export const fileErrors = [
  "unauthorized",
  "origin_denied",
  "host_denied",
  "files_invalid",
  "files_forbidden",
  "files_not_found",
  "files_method",
  "files_conflict",
  "files_name_conflict",
  "files_expired",
  "files_size",
  "files_media",
  "files_range",
  "files_capacity",
  "files_busy",
  "files_storage_unavailable",
  "files_storage_read_only",
  "files_storage_uncertain",
] as const;
export function fileError(error: unknown): string {
  const c =
    error && typeof error === "object" && "code" in error
      ? error.code
      : error instanceof Error
        ? error.message
        : "";
  return typeof c === "string" && (fileErrors as readonly string[]).includes(c)
    ? c
    : "offline";
}
const scalar = (s: string) => !/[\uD800-\uDFFF]/u.test(s);
export function validFileName(name: unknown): name is string {
  return (
    typeof name === "string" &&
    Array.from(name).length <= 120 &&
    encoder.encode(name).length <= 240 &&
    validFileNameCharacters(name)
  );
}

// Callers must separately enforce the length budget of their destination.
export function validFileNameCharacters(name: string): boolean {
  if (
    !scalar(name) ||
    name.length === 0 ||
    name.normalize("NFC") !== name ||
    /\.$|^[\p{White_Space}]|[\p{White_Space}]$/u.test(name) ||
    /[\p{Cc}\p{Cf}\p{Cs}/\\:<>"|?*\u2028\u2029]/u.test(name)
  )
    return false;
  for (const ch of name) {
    const n = ch.codePointAt(0)!;
    if ((n >= 0xfdd0 && n <= 0xfdef) || (n & 0xffff) >= 0xfffe) return false;
  }
  return !/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(name.split(".")[0]!);
}
const id = (v: unknown, prefix: string): v is string =>
  typeof v === "string" && new RegExp("^" + prefix + "[a-f0-9]{32}$").test(v);
const coreId = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{48}$/.test(v);
const hash = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const integer = (
  v: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  typeof v === "number" &&
  Number.isSafeInteger(v) &&
  !Object.is(v, -0) &&
  v >= min &&
  v <= max;
const instant = (v: unknown): v is string =>
  typeof v === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(v) &&
  Number.isFinite(Date.parse(v)) &&
  new Date(v).toISOString().slice(0, 19) === v.slice(0, 19);
function exact(v: unknown, keys: string[]): v is Record<string, unknown> {
  return (
    !!v &&
    typeof v === "object" &&
    !Array.isArray(v) &&
    Object.keys(v).length === keys.length &&
    keys.every((k) => Object.hasOwn(v, k))
  );
}
const itemKeys = ["id", "name", "bytes", "sha256", "revision", "trashed"];
function validItem(v: unknown): v is FileItem {
  return (
    exact(v, itemKeys) &&
    id(v.id, "f-") &&
    validFileName(v.name) &&
    integer(v.bytes, 0, MAX_FILE_BYTES) &&
    hash(v.sha256) &&
    integer(v.revision, 1) &&
    typeof v.trashed === "boolean"
  );
}
function validStage(v: unknown): v is FileStage {
  return (
    exact(v, ["id", "name", "bytes", "sha256", "status", "expiresAt"]) &&
    id(v.id, "s-") &&
    validFileName(v.name) &&
    integer(v.bytes, 0, MAX_FILE_BYTES) &&
    instant(v.expiresAt) &&
    (v.sha256 === null || hash(v.sha256)) &&
    (v.status === "reserved" || v.status === "uploading"
      ? v.sha256 === null
      : v.status === "ready"
        ? hash(v.sha256)
        : v.status === "discarding")
  );
}
function validBound(
  v: {
    operation: unknown;
    storeId: unknown;
    identityVersion: unknown;
    version: unknown;
    before: unknown;
    after: unknown;
    stageId: unknown;
  },
  protocolVersion: 1 | 2,
): boolean {
  if (
    !id(v.storeId, "fs-") ||
    !integer(v.identityVersion) ||
    !integer(v.version) ||
    !validItem(v.after)
  )
    return false;
  if (v.operation === "publish")
    return (
      v.before === null &&
      id(v.stageId, "s-") &&
      v.after.revision === 1 &&
      !v.after.trashed
    );
  if (
    (v.operation !== "trash" &&
      v.operation !== "restore" &&
      !(protocolVersion === 2 && v.operation === "rename")) ||
    !validItem(v.before) ||
    v.stageId !== null
  )
    return false;
  const b = v.before,
    a = v.after;
  return (
    b.revision < Number.MAX_SAFE_INTEGER &&
    a.revision === b.revision + 1 &&
    b.id === a.id &&
    b.bytes === a.bytes &&
    b.sha256 === a.sha256 &&
    (v.operation === "rename"
      ? b.name !== a.name && !b.trashed && !a.trashed
      : b.name === a.name &&
        b.trashed !== a.trashed &&
        a.trashed === (v.operation === "trash"))
  );
}
const canonicalItem = (v: FileItem | null) =>
  v === null
    ? null
    : {
        id: v.id,
        name: v.name,
        bytes: v.bytes,
        sha256: v.sha256,
        revision: v.revision,
        trashed: v.trashed,
      };
export function filePlanCanonical(
  p: Pick<
    FilePlan,
    | "operation"
    | "storeId"
    | "identityVersion"
    | "version"
    | "before"
    | "after"
    | "stageId"
  >,
  protocolVersion: 1 | 2 = 1,
): string {
  if (
    (protocolVersion !== 1 && protocolVersion !== 2) ||
    !validBound(p, protocolVersion)
  )
    return invalid();
  return JSON.stringify({
    operation: p.operation,
    storeId: p.storeId,
    identityVersion: p.identityVersion,
    version: p.version,
    before: canonicalItem(p.before),
    after: canonicalItem(p.after),
    stageId: p.stageId,
  }).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}
export async function fileSHA256(bytes: Uint8Array): Promise<string> {
  return Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}
export const filePlanDigest = (
  p: Parameters<typeof filePlanCanonical>[0],
  protocolVersion: 1 | 2 = 1,
) => fileSHA256(encoder.encode(filePlanCanonical(p, protocolVersion)));
/** Duplicate keys, scalar Unicode, depth, canonical unsigned integer tokens and byte cap precede JSON.parse. */
export function parseFileJSON(raw: string, maxBytes = 2_097_152): unknown {
  if (encoder.encode(raw).length > maxBytes || !scalar(raw)) return invalid();
  let at = 0;
  const ws = () => {
    while (/[ \r\n\t]/.test(raw[at] ?? "!")) at++;
  };
  const string = (): string => {
    const start = at++;
    while (at < raw.length) {
      const c = raw[at++]!;
      if (c === '"') {
        const s = JSON.parse(raw.slice(start, at));
        if (typeof s !== "string" || !scalar(s)) return invalid();
        return s;
      }
      if (c === "\\") at++;
    }
    return invalid();
  };
  const value = (depth: number): void => {
    if (depth > 16) return invalid();
    ws();
    const c = raw[at];
    if (c === "{") {
      at++;
      ws();
      const keys = new Set<string>();
      if (raw[at] === "}") {
        at++;
        return;
      }
      for (;;) {
        if (raw[at] !== '"') return invalid();
        const key = string();
        if (keys.has(key)) return invalid();
        keys.add(key);
        ws();
        if (raw[at++] !== ":") return invalid();
        value(depth + 1);
        ws();
        const end = raw[at++];
        if (end === "}") return;
        if (end !== ",") return invalid();
        ws();
      }
    }
    if (c === "[") {
      at++;
      ws();
      if (raw[at] === "]") {
        at++;
        return;
      }
      for (;;) {
        value(depth + 1);
        ws();
        const end = raw[at++];
        if (end === "]") return;
        if (end !== ",") return invalid();
      }
    }
    if (c === '"') {
      string();
      return;
    }
    for (const lit of ["true", "false", "null"]) {
      if (raw.startsWith(lit, at)) {
        at += lit.length;
        return;
      }
    }
    const m = /^(0|[1-9]\d*)/.exec(raw.slice(at));
    if (!m || !integer(Number(m[0]))) return invalid();
    at += m[0].length;
  };
  try {
    value(0);
    ws();
    if (at !== raw.length) return invalid();
    return JSON.parse(raw);
  } catch {
    return invalid();
  }
}
export async function validateFileRecord(
  type: string,
  v: unknown,
  protocolVersion: 1 | 2 = 1,
): Promise<void> {
  if (protocolVersion !== 1 && protocolVersion !== 2) return invalid();
  let valid = false;
  switch (type) {
    case "item":
      valid = validItem(v);
      break;
    case "stage":
      valid = validStage(v);
      break;
    case "limits":
      valid =
        exact(v, Object.keys(FILE_LIMITS)) &&
        Object.entries(FILE_LIMITS).every(([k, n]) => v[k] === n);
      break;
    case "plan":
      if (
        exact(v, [
          "id",
          "operation",
          "storeId",
          "identityVersion",
          "version",
          "before",
          "after",
          "stageId",
          "expiresAt",
          "digest",
        ]) &&
        id(v.id, "p-") &&
        instant(v.expiresAt) &&
        hash(v.digest)
      ) {
        try {
          valid =
            (await filePlanDigest(
              v as unknown as FilePlan,
              protocolVersion,
            )) === v.digest;
        } catch {
          valid = false;
        }
      }
      break;
    case "receipt":
      if (
        exact(v, [
          "id",
          "planId",
          "operation",
          "storeId",
          "identityVersion",
          "stageId",
          "planDigest",
          "fileId",
          "baseVersion",
          "resultVersion",
          "before",
          "after",
          "status",
          "recordedAt",
        ]) &&
        id(v.id, "r-") &&
        id(v.planId, "p-") &&
        validItem(v.after) &&
        v.fileId === v.after.id &&
        hash(v.planDigest) &&
        instant(v.recordedAt)
      ) {
        const r = v as unknown as FileReceipt;
        try {
          valid =
            (await filePlanDigest(
              {
                operation: r.operation,
                storeId: r.storeId,
                identityVersion: r.identityVersion,
                version: r.baseVersion,
                before: r.before,
                after: r.after,
                stageId: r.stageId,
              },
              protocolVersion,
            )) === r.planDigest &&
            (r.status === "committed"
              ? integer(r.baseVersion, 0, Number.MAX_SAFE_INTEGER - 1) &&
                r.resultVersion === r.baseVersion + 1
              : r.status === "not_applied"
                ? r.resultVersion === r.baseVersion
                : r.status === "unknown" && r.resultVersion === null);
        } catch {
          valid = false;
        }
      }
      break;
    case "snapshot":
      if (
        exact(v, [
          "schema",
          "storeId",
          "version",
          "blocked",
          "observation",
          "items",
          "stages",
          "receipts",
          "limits",
        ]) &&
        (v.schema === 1 || (protocolVersion === 2 && v.schema === 2)) &&
        id(v.storeId, "fs-") &&
        integer(v.version) &&
        typeof v.blocked === "boolean" &&
        (v.observation === "current" ||
          (v.observation === "last_verified" && v.blocked)) &&
        Array.isArray(v.items) &&
        Array.isArray(v.stages) &&
        Array.isArray(v.receipts) &&
        v.items.length + v.stages.length <= 64 &&
        v.stages.length <= 2 &&
        v.receipts.length <= 256
      ) {
        await validateFileRecord("limits", v.limits, protocolVersion);
        const ids = new Set<string>(),
          names = new Set<string>(),
          plans = new Set<string>();
        for (const item of v.items) {
          await validateFileRecord("item", item, protocolVersion);
          if (ids.has(item.id) || names.has(item.name)) return invalid();
          ids.add(item.id);
          names.add(item.name);
        }
        for (const stage of v.stages) {
          await validateFileRecord("stage", stage, protocolVersion);
          if (ids.has(stage.id) || names.has(stage.name)) return invalid();
          ids.add(stage.id);
          names.add(stage.name);
        }
        for (const r of v.receipts) {
          await validateFileRecord("receipt", r, protocolVersion);
          if (v.schema === 1 && r.operation === "rename") return invalid();
          if (ids.has(r.id) || plans.has(r.planId) || r.storeId !== v.storeId)
            return invalid();
          ids.add(r.id);
          plans.add(r.planId);
        }
        valid = true;
      }
      break;
    case "initPlan":
      valid =
        exact(v, [
          "id",
          "operation",
          "version",
          "identityVersion",
          "storeId",
          "schemaFloor",
          "expiresAt",
          "digest",
        ]) &&
        coreId(v.id) &&
        v.operation === "files.initialize" &&
        integer(v.version) &&
        integer(v.identityVersion) &&
        id(v.storeId, "fs-") &&
        v.schemaFloor === 19 &&
        instant(v.expiresAt) &&
        hash(v.digest);
      break;
    case "reserve":
      valid =
        exact(v, ["name", "bytes"]) &&
        validFileName(v.name) &&
        integer(v.bytes, 0, MAX_FILE_BYTES);
      break;
    case "mutation": {
      const operation =
        v && typeof v === "object" && "operation" in v ? v.operation : null;
      valid =
        exact(v, [
          "operation",
          "version",
          ...(operation === "publish"
            ? ["stageId"]
            : operation === "rename"
              ? ["fileId", "revision", "name"]
              : ["fileId", "revision"]),
        ]) &&
        integer(v.version) &&
        (v.operation === "publish"
          ? id(v.stageId, "s-")
          : (v.operation === "trash" ||
              v.operation === "restore" ||
              (protocolVersion === 2 &&
                v.operation === "rename" &&
                validFileName(v.name))) &&
            id(v.fileId, "f-") &&
            integer(v.revision, 1));
      break;
    }
    case "stageRequest":
      valid = exact(v, ["stageId"]) && id(v.stageId, "s-");
      break;
    case "planRequest":
      valid = exact(v, ["planId"]) && id(v.planId, "p-");
      break;
    case "execute":
      valid =
        exact(v, ["planId", "key"]) && id(v.planId, "p-") && id(v.key, "k-");
      break;
    case "download":
      valid =
        exact(v, ["fileId", "revision", "sha256"]) &&
        id(v.fileId, "f-") &&
        integer(v.revision, 1) &&
        hash(v.sha256);
      break;
    case "initialize":
      valid = exact(v, ["version"]) && integer(v.version);
      break;
    case "initPlanRequest":
      valid = exact(v, ["planId"]) && coreId(v.planId);
      break;
    case "initExecute":
      valid =
        exact(v, ["planId", "key"]) && coreId(v.planId) && id(v.key, "k-");
      break;
    case "cancel":
      valid = exact(v, ["cancelled"]) && v.cancelled === true;
      break;
    case "error":
      valid =
        exact(v, ["code"]) &&
        typeof v.code === "string" &&
        (fileErrors as readonly string[]).includes(v.code);
      break;
  }
  if (!valid) return invalid();
}
export async function decodeFileRecord(
  type: string,
  raw: string,
  protocolVersion: 1 | 2 = 1,
): Promise<unknown> {
  const v = parseFileJSON(
    raw,
    type === "error"
      ? 1024
      : [
            "reserve",
            "mutation",
            "stageRequest",
            "planRequest",
            "execute",
            "download",
            "initialize",
            "initPlanRequest",
            "initExecute",
          ].includes(type)
        ? 4096
        : 2_097_152,
  );
  await validateFileRecord(type, v, protocolVersion);
  return v;
}
export function filterFiles(
  items: FileItem[],
  query: string,
  trash: boolean,
): FileItem[] {
  const n = query.normalize("NFC");
  return items.filter((i) => i.trashed === trash && i.name.includes(n));
}
export type FileSortOrder = "catalog" | "name" | "largest" | "smallest";
// Browser-language natural sorting stays stable when the UI is relabeled.
const fileNameCollator = new Intl.Collator(undefined, { numeric: true });
export function sortVisibleFiles(
  items: readonly FileItem[],
  order: FileSortOrder,
): FileItem[] {
  const rows = [...items];
  if (order === "name")
    return rows.sort((a, b) => fileNameCollator.compare(a.name, b.name));
  if (order === "largest") return rows.sort((a, b) => b.bytes - a.bytes);
  if (order === "smallest") return rows.sort((a, b) => a.bytes - b.bytes);
  return rows;
}
function validRecovery(r: unknown): r is FileRecovery {
  if (exact(r, ["kind", "planId", "jobId", "digest", "version"]))
    return (
      r.kind === "initialize" &&
      coreId(r.planId) &&
      (r.jobId === null || coreId(r.jobId)) &&
      hash(r.digest) &&
      integer(r.version)
    );
  return (
    exact(r, [
      "kind",
      "storeId",
      "planId",
      "operation",
      "planDigest",
      "fileId",
      "baseVersion",
      "expectedRevision",
      "bytes",
      "sha256",
    ]) &&
    r.kind === "mutation" &&
    id(r.storeId, "fs-") &&
    id(r.planId, "p-") &&
    typeof r.operation === "string" &&
    ["publish", "trash", "restore", "rename"].includes(r.operation) &&
    hash(r.planDigest) &&
    id(r.fileId, "f-") &&
    integer(r.baseVersion) &&
    integer(r.expectedRevision, 1) &&
    integer(r.bytes, 0, MAX_FILE_BYTES) &&
    hash(r.sha256)
  );
}
function recoveryFor(p: FilePlan): Extract<FileRecovery, { kind: "mutation" }> {
  return {
    kind: "mutation",
    storeId: p.storeId,
    planId: p.id,
    operation: p.operation,
    planDigest: p.digest,
    fileId: p.after.id,
    baseVersion: p.version,
    expectedRevision: p.after.revision,
    bytes: p.after.bytes,
    sha256: p.after.sha256,
  };
}
interface FileRequestContext {
  initializingPreview: boolean;
  generation: number;
  signal: AbortSignal;
  sessionStamp: string;
  identityVersion: number;
  cleaned: boolean;
}
export class FileBrowserController {
  snapshot: FileSnapshot | null = null;
  private withdrawnStore: Pick<FileSnapshot, "storeId" | "blocked"> | null =
    null;
  // A committed receipt settles the operation, not the freshness of the
  // listing. Keep only a session-local lower bound, never a replacement row.
  private committedCatalog: {
    storeId: string;
    version: number;
    fileId: string;
    revision: number;
    waiting: boolean;
  } | null = null;
  get awaitingCommittedCatalog() {
    return this.committedCatalog?.waiting === true;
  }
  get needsCatalogReload() {
    return this.withdrawnStore !== null;
  }
  stageRecord: FileStage | null = null;
  private stageCancelReadback: { id: string; storeId: string | null } | null =
    null;
  get hasStageCancelReadback() {
    return this.stageCancelReadback !== null;
  }
  get canCheckStageCancellation() {
    const attempt = this.stageCancelReadback;
    return (
      !!attempt?.storeId &&
      this.stageRecord?.status === "discarding" &&
      this.stageRecord.id === attempt.id &&
      this.initialized &&
      !this.locked &&
      !this.recovery &&
      this.snapshot?.schema === 2 &&
      this.snapshot.observation === "current" &&
      this.snapshot.storeId === attempt.storeId
    );
  }
  plan: FilePlan | null = null;
  renameDraft: { item: FileItem; name: string } | null = null;
  initPlan: FileInitPlan | null = null;
  private selectedFile: File | null = null;
  private selectionUploaded = false;
  get selected() {
    return this.selectedFile;
  }
  set selected(file: File | null) {
    this.selectedFile = file;
    this.selectionUploaded = false;
  }
  name = "";
  error = "";
  notice = "";
  phase = "idle";
  pending = false;
  cancelling = false;
  unknown = false;
  awaiting = false;
  recovery: FileRecovery | null = null;
  canManage = false;
  initialized = false;
  externallyBlocked = false;
  active = true;
  identityVersion = 0;
  sessionStamp = "";
  mainVersion = 0;
  private expiryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private generation = 0;
  private disposed = false;
  private current: AbortController | null = null;
  private operation: FileRequestContext | null = null;
  private urls = new Map<string, ReturnType<typeof setTimeout>>();
  private receiptIdentity: { id: string; at: string } | null = null;
  downloadProgress: {
    stage: "waiting" | FileDownloadProgress["stage"];
    received: number;
    total: number;
  } | null = null;
  private activeDownload: {
    signal: AbortSignal;
    item: Pick<FileItem, "id" | "revision">;
    cleanup: Promise<void>;
  } | null = null;
  private interruptedDownload: {
    generation: number;
    storeId: FileSnapshot["storeId"];
    item: string;
  } | null = null;
  private transport: FileTransport;
  private onState: (state: FileState) => void;
  constructor(transport: FileTransport, onState: (state: FileState) => void) {
    this.transport = transport;
    this.onState = onState;
  }
  private clearExpiry() {
    for (const timer of this.expiryTimers.values()) clearTimeout(timer);
    this.expiryTimers.clear();
  }
  private expire(
    kind: "stage" | "plan" | "init",
    expiresAt: string,
    id: string,
  ) {
    const previous = this.expiryTimers.get(kind);
    if (previous) clearTimeout(previous);
    const timer = setTimeout(
      () => {
        this.expiryTimers.delete(kind);
        if (this.unknown || this.disposed) return;
        const matches =
          kind === "stage"
            ? this.stageRecord?.id === id
            : kind === "plan"
              ? this.plan?.id === id
              : this.initPlan?.id === id;
        if (!matches) return;
        if (kind === "stage") {
          this.interruptedDownload = null;
          this.downloadProgress = null;
          this.activeDownload = null;
          this.generation++;
          this.current?.abort();
          this.current = null;
          this.pending = false;
        }
        this.plan = this.initPlan = null;
        this.awaiting = false;
        this.phase = "expired";
        this.error = "files_expired";
        this.publish();
      },
      Math.max(0, Date.parse(expiresAt) - Date.now()),
    );
    (timer as unknown as { unref?: () => void }).unref?.();
    this.expiryTimers.set(kind, timer);
  }
  get dirty() {
    return (
      !!this.renameDraft ||
      !!this.name ||
      !!this.selected ||
      !!this.stageRecord ||
      !!this.plan ||
      !!this.initPlan
    );
  }
  get locked() {
    return (
      !this.active ||
      !this.canManage ||
      this.externallyBlocked ||
      !!this.snapshot?.blocked ||
      !!this.withdrawnStore?.blocked ||
      this.awaitingCommittedCatalog ||
      this.pending ||
      this.unknown ||
      this.awaiting
    );
  }
  private publish() {
    this.onState({
      pending: this.pending,
      unknown: this.unknown,
      awaiting: this.awaiting,
      dirty: this.dirty,
      recovery: detached(this.recovery),
    });
  }
  configure(canManage: boolean, initialized: boolean, blocked: boolean) {
    const lost =
      (this.canManage && !canManage) ||
      (this.initialized && !initialized) ||
      (!this.externallyBlocked && blocked);
    // A different owner page can publish a ready store without changing
    // the main version. This retires an unsent review, not a job receipt.
    const retirePreview =
      !this.initialized &&
      initialized &&
      !this.recovery &&
      !this.unknown &&
      (this.initPlan || this.operation?.initializingPreview);
    if (retirePreview && this.operation?.initializingPreview)
      this.operation.cleaned = true;
    this.canManage = canManage;
    this.initialized = initialized;
    this.externallyBlocked = blocked;
    if (!canManage && this.snapshot) {
      // Withdraw catalog and history, not the operator's unsent draft or
      // pending receipt. Keep the store binding and any existing write fence.
      const { storeId, blocked } = this.snapshot;
      this.withdrawnStore = { storeId, blocked };
      this.snapshot = null;
    }
    if (lost || retirePreview) this.invalidate(false);
    this.publish();
  }
  setMainVersion(version: number) {
    if (this.mainVersion !== version) {
      this.mainVersion = version;
      if (this.initPlan) {
        this.initPlan = null;
        this.awaiting = false;
        this.publish();
      }
    }
  }
  restoreRecovery(r: FileRecovery | null) {
    if (this.recovery) return;
    if (r && validRecovery(r)) {
      this.interruptedDownload = null;
      this.downloadProgress = null;
      this.activeDownload = null;
      this.generation++;
      this.current?.abort();
      this.current = null;
      this.operation = null;
      this.pending = this.cancelling = false;
      this.clearExpiry();
      this.stageRecord = null;
      this.stageCancelReadback = null;
      this.renameDraft = null;
      this.revokeDownloads();
      this.recovery = detached(r);
      this.unknown = true;
      this.plan = this.initPlan = null;
      this.awaiting = false;
      this.publish();
    }
  }
  select(file: File, name: string) {
    if (this.locked || this.renameDraft || this.stageRecord || this.plan)
      return;
    this.selected = file;
    this.name = name;
    this.error = "";
    this.publish();
  }
  private currentRenameSource(item: FileItem): boolean {
    return (
      this.snapshot?.schema === 2 &&
      this.snapshot.observation === "current" &&
      validItem(item) &&
      !item.trashed &&
      this.snapshot.items.some(
        (i) =>
          JSON.stringify(canonicalItem(i)) ===
          JSON.stringify(canonicalItem(item)),
      )
    );
  }
  startRename(item: FileItem): void {
    if (
      this.locked ||
      this.disposed ||
      !this.initialized ||
      !this.sessionStamp ||
      !integer(this.identityVersion, 1) ||
      this.selected ||
      this.name ||
      this.stageRecord ||
      this.plan ||
      this.initPlan ||
      !this.currentRenameSource(item)
    )
      return;
    this.renameDraft = { item: detached(item), name: item.name };
    this.error = this.notice = "";
    this.publish();
  }
  setRenameName(name: string): void {
    if (this.locked || !this.renameDraft) return;
    this.renameDraft.name = name;
    this.error = "";
    this.publish();
  }
  async previewRename(): Promise<void> {
    const draft = this.renameDraft;
    if (this.locked || !draft || !this.currentRenameSource(draft.item)) return;
    if (!validFileName(draft.name) || draft.name === draft.item.name) {
      this.error = validFileName(draft.name)
        ? "files_conflict"
        : "files_invalid";
      this.publish();
      return;
    }
    await this.preview("rename", detached(draft.item), draft.name);
  }
  get canDiscardRename() {
    // Storage fences reject admission, not abandonment of an unsent local name.
    // Pending, reviewed and unknown authority still belongs to its existing owner.
    return (
      !!this.renameDraft &&
      !this.disposed &&
      this.active &&
      this.canManage &&
      !this.pending &&
      !this.cancelling &&
      !this.unknown &&
      !this.awaiting &&
      !this.plan &&
      !this.initPlan &&
      !this.stageRecord &&
      !this.recovery
    );
  }
  discardRename(): void {
    if (!this.canDiscardRename) return;
    this.renameDraft = null;
    this.error = "";
    this.publish();
  }
  private begin(initializingPreview = false): FileRequestContext | null {
    if (
      this.pending ||
      !this.active ||
      !this.canManage ||
      this.disposed ||
      !this.sessionStamp ||
      !integer(this.identityVersion, 1)
    )
      return null;
    this.pending = true;
    this.error = "";
    this.interruptedDownload = null;
    this.current = new AbortController();
    const op = {
      initializingPreview,
      generation: this.generation,
      signal: this.current.signal,
      sessionStamp: this.sessionStamp,
      identityVersion: this.identityVersion,
      cleaned: false,
    };
    this.operation = op;
    this.publish();
    return op;
  }
  private live(op: { generation: number; signal: AbortSignal }) {
    return (
      !this.disposed &&
      this.active &&
      op.generation === this.generation &&
      !op.signal.aborted
    );
  }
  private finish(op: { generation: number; signal: AbortSignal }) {
    if (op.generation === this.generation) {
      this.pending = false;
      this.current = null;
      this.operation = null;
      this.publish();
    }
  }
  private async request<T>(
    path: string,
    type: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<T> {
    const value = await this.transport.json<unknown>(path, body, signal);
    await validateFileRecord(type, value, 2);
    return detached(value) as T;
  }
  async load() {
    if (!this.initialized) return;
    const op = this.begin();
    if (!op || !this.live(op)) return;
    this.phase = "loading";
    try {
      const s = await this.request<FileSnapshot>(
        "/api/files",
        "snapshot",
        undefined,
        op.signal,
      );
      if (!this.live(op)) return;
      const expected = this.snapshot ?? this.withdrawnStore;
      const floor = this.committedCatalog;
      const row = floor
        ? s.items.find((item) => item.id === floor.fileId)
        : undefined;
      if (
        (expected && expected.storeId !== s.storeId) ||
        (floor &&
          (s.storeId !== floor.storeId ||
            s.version < floor.version ||
            (row && row.revision < floor.revision)))
      ) {
        if (floor) this.committedCatalog = { ...floor, waiting: true };
        throw Error("files_conflict");
      }
      if (floor && s.observation === "current") {
        this.committedCatalog = {
          ...floor,
          version: s.version,
          revision: row?.revision ?? floor.revision,
          waiting: false,
        };
      }
      this.snapshot = s;
      this.withdrawnStore = null;
      this.phase = "idle";
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  async stage() {
    if (
      this.locked ||
      !this.initialized ||
      this.needsCatalogReload ||
      !this.selected ||
      this.renameDraft ||
      this.stageRecord ||
      this.plan
    )
      return;
    if (
      !validFileName(this.name) ||
      !integer(this.selected.size, 0, MAX_FILE_BYTES)
    ) {
      this.error = "files_invalid";
      this.publish();
      return;
    }
    const file = this.selected,
      name = this.name;
    const op = this.begin();
    if (!op) return;
    this.phase = "reserving";
    if (this.notice === "stageAbsent") this.notice = "";
    try {
      const stage = await this.request<FileStage>(
        "/api/files/stages",
        "stage",
        { name, bytes: file.size },
        op.signal,
      );
      if (!this.live(op)) {
        if (
          !op.cleaned &&
          op.sessionStamp === this.sessionStamp &&
          op.identityVersion === this.identityVersion
        )
          void this.cancelRemoteStage(stage.id);
        return;
      }
      if (
        stage.status !== "reserved" ||
        stage.name !== name ||
        stage.bytes !== file.size ||
        Date.parse(stage.expiresAt) <= Date.now() ||
        Date.parse(stage.expiresAt) > Date.now() + 600000
      )
        throw Error("files_invalid");
      this.stageRecord = stage;
      this.expire("stage", stage.expiresAt, stage.id);
      this.phase = "uploading";
      this.selectionUploaded = true;
      const ready = await this.transport.upload(stage.id, file, op.signal);
      await validateFileRecord("stage", ready);
      if (!this.live(op)) return;
      if (
        ready.id !== stage.id ||
        ready.name !== stage.name ||
        ready.bytes !== stage.bytes ||
        ready.expiresAt !== stage.expiresAt ||
        ready.status !== "ready" ||
        Date.parse(ready.expiresAt) <= Date.now()
      )
        throw Error("files_invalid");
      this.stageRecord = detached(ready);
      this.phase = "staged";
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  get uploadUnconfirmed() {
    return this.stageRecord?.status === "reserved" && this.selectionUploaded;
  }
  get canCheckStagedUpload() {
    return (
      this.uploadUnconfirmed &&
      !!this.selected &&
      this.initialized &&
      !this.locked &&
      !this.needsCatalogReload &&
      !this.plan &&
      !this.initPlan &&
      !this.recovery &&
      this.phase !== "expired"
    );
  }
  async checkStagedUpload(original: FileStage | null) {
    const file = this.selected;
    if (
      !this.canCheckStagedUpload ||
      !original ||
      this.stageRecord !== original ||
      !file ||
      !integer(file.size, 0, MAX_FILE_BYTES) ||
      file.size !== original.bytes ||
      Date.parse(original.expiresAt) <= Date.now()
    )
      return;
    const op = this.begin();
    if (!op) return;
    this.phase = "checking-stage";
    const current = () =>
      this.live(op) &&
      this.stageRecord === original &&
      this.selected === file &&
      Date.parse(original.expiresAt) > Date.now();
    try {
      const observed = await this.request<FileStage>(
        "/api/files/stages/read",
        "stage",
        { stageId: original.id },
        op.signal,
      );
      if (!current()) return;
      if (
        observed.id !== original.id ||
        observed.name !== original.name ||
        observed.bytes !== original.bytes ||
        observed.expiresAt !== original.expiresAt
      )
        throw Error("files_invalid");
      // Anything except Ready may be an in-flight original request. It is
      // not proof of failure and does not permit another transfer.
      if (observed.status !== "ready") return;
      const bytes = new Uint8Array(await file.arrayBuffer());
      try {
        if (!current()) return;
        if (bytes.byteLength !== original.bytes) throw Error("files_invalid");
        const digest = await fileSHA256(bytes);
        if (!current()) return;
        if (observed.sha256 !== digest) throw Error("files_invalid");
        this.stageRecord = observed;
        this.phase = "staged";
      } finally {
        bytes.fill(0);
      }
    } catch (e) {
      if (current()) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  private async preview(
    operation: FileOperation,
    item?: FileItem,
    renameName?: string,
  ) {
    if (
      this.locked ||
      !this.initialized ||
      !this.snapshot ||
      this.plan ||
      this.initPlan ||
      (operation !== "rename" && this.renameDraft) ||
      (operation === "rename" &&
        (!this.renameDraft ||
          this.selected ||
          this.name ||
          this.stageRecord ||
          !item ||
          !this.currentRenameSource(item) ||
          !validFileName(renameName) ||
          renameName === item.name))
    )
      return;
    const s = this.snapshot,
      stage = this.stageRecord;
    if (
      operation === "publish" &&
      (!stage ||
        stage.status !== "ready" ||
        Date.parse(stage.expiresAt) <= Date.now())
    ) {
      this.error = "files_expired";
      return;
    }
    if (
      operation !== "publish" &&
      (!item ||
        !validItem(item) ||
        item.trashed !== (operation === "restore") ||
        !s.items.some(
          (i) =>
            JSON.stringify(canonicalItem(i)) ===
            JSON.stringify(canonicalItem(item)),
        ))
    )
      return;
    const body =
      operation === "publish"
        ? { operation, version: s.version, stageId: stage!.id }
        : {
            operation,
            version: s.version,
            fileId: item!.id,
            revision: item!.revision,
            ...(operation === "rename" ? { name: renameName } : {}),
          };
    const op = this.begin();
    if (!op || !this.live(op)) return;
    try {
      const p = await this.request<FilePlan>(
        "/api/files/preview",
        "plan",
        body,
        op.signal,
      );
      if (!this.live(op)) {
        if (
          !op.cleaned &&
          op.sessionStamp === this.sessionStamp &&
          op.identityVersion === this.identityVersion
        )
          void this.cancelRemotePlan(p.id);
        return;
      }
      if (
        p.operation !== operation ||
        p.storeId !== s.storeId ||
        p.identityVersion !== this.identityVersion ||
        p.identityVersion < 1 ||
        p.version !== s.version ||
        Date.parse(p.expiresAt) <= Date.now() ||
        Date.parse(p.expiresAt) > Date.now() + 120000 ||
        (operation === "publish"
          ? p.stageId !== stage!.id ||
            p.after.name !== stage!.name ||
            p.after.bytes !== stage!.bytes ||
            p.after.sha256 !== stage!.sha256
          : JSON.stringify(canonicalItem(p.before)) !==
            JSON.stringify(canonicalItem(item!))) ||
        (operation === "rename" && p.after.name !== renameName)
      )
        throw Error("files_conflict");
      this.plan = p;
      this.expire("plan", p.expiresAt, p.id);
      this.awaiting = true;
      this.phase = "review";
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  previewPublish() {
    return this.preview("publish");
  }
  previewTrash(item: FileItem) {
    return this.preview("trash", item);
  }
  previewRestore(item: FileItem) {
    return this.preview("restore", item);
  }
  private key() {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return (
      "k-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
    );
  }
  private matches(r: FileReceipt, recovery: FileRecovery): boolean {
    if (recovery.kind !== "mutation") return false;
    const proposed = recoveryFor({
      id: r.planId,
      operation: recovery.operation,
      storeId: r.storeId,
      identityVersion: r.identityVersion,
      version: r.baseVersion,
      before: r.before,
      after: r.after,
      stageId: r.stageId,
      expiresAt: r.recordedAt,
      digest: r.planDigest,
    });
    return (
      r.operation === recovery.operation &&
      Object.entries(proposed).every(
        ([key, value]) => recovery[key as keyof FileRecovery] === value,
      )
    );
  }
  private acceptReceipt(r: FileReceipt, recovery: FileRecovery) {
    if (!this.matches(r, recovery)) throw Error("files_invalid");
    if (
      this.receiptIdentity &&
      (r.id !== this.receiptIdentity.id ||
        r.recordedAt !== this.receiptIdentity.at)
    )
      throw Error("files_invalid");
    this.receiptIdentity = { id: r.id, at: r.recordedAt };
    this.unknown = r.status === "unknown";
    if (r.status === "committed" && r.resultVersion !== null) {
      this.committedCatalog = {
        storeId: r.storeId,
        version: Math.max(
          r.resultVersion,
          this.snapshot?.storeId === r.storeId ? this.snapshot.version : 0,
          this.committedCatalog?.storeId === r.storeId
            ? this.committedCatalog.version
            : 0,
        ),
        fileId: r.fileId,
        revision: r.after.revision,
        waiting: true,
      };
    }
    this.notice = r.status;
    this.phase = r.status;
    if (!this.unknown) {
      this.recovery = null;
      this.clearExpiry();
      this.stageRecord = null;
      this.selected = null;
      this.name = "";
    }
    this.publish();
  }
  async approve() {
    const p = this.plan;
    if (
      this.pending ||
      this.unknown ||
      !this.active ||
      !this.canManage ||
      this.externallyBlocked ||
      this.snapshot?.blocked ||
      this.awaitingCommittedCatalog ||
      !p ||
      !this.awaiting ||
      p.identityVersion !== this.identityVersion
    )
      return;
    if (
      Date.parse(p.expiresAt) <= Date.now() ||
      (p.operation === "publish" &&
        (!this.stageRecord ||
          this.stageRecord.status !== "ready" ||
          this.stageRecord.id !== p.stageId ||
          Date.parse(this.stageRecord.expiresAt) <= Date.now() ||
          this.stageRecord.sha256 !== p.after.sha256 ||
          this.stageRecord.name !== p.after.name ||
          this.stageRecord.bytes !== p.after.bytes)) ||
      !this.snapshot ||
      p.version !== this.snapshot.version ||
      (p.operation === "rename" &&
        (!p.before || !this.currentRenameSource(p.before)))
    ) {
      await this.cancel();
      this.error = "files_expired";
      return;
    }
    const op = this.begin();
    if (!op || !this.live(op)) return;
    this.recovery = recoveryFor(p);
    // Capture the installed reference through the controller, including wrappers.
    const ownedRecovery = this.recovery;
    this.renameDraft = null;
    const r = detached(ownedRecovery);
    this.plan = null;
    this.awaiting = false;
    this.unknown = true;
    this.receiptIdentity = null;
    this.phase = "executing";
    this.publish();
    if (!this.live(op)) {
      // Execute has not been called. Retire only this provisional recovery,
      // never a replacement identity's attached evidence or a dispatched result.
      if (this.recovery === ownedRecovery) {
        this.recovery = null;
        this.unknown = false;
        this.clearExpiry();
        if (this.phase === "executing") this.phase = "cancelled";
        this.publish();
      }
      if (
        op.sessionStamp === this.sessionStamp &&
        op.identityVersion === this.identityVersion
      )
        void this.cancelRemotePlan(p.id);
      return;
    }
    let acceptedTerminal = false;
    try {
      const result = await this.request<FileReceipt>(
        "/api/files/execute",
        "receipt",
        { planId: p.id, key: this.key() },
        op.signal,
      );
      if (this.live(op)) {
        this.acceptReceipt(result, r);
        acceptedTerminal = result.status !== "unknown";
      }
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
    if (
      acceptedTerminal &&
      this.live(op) &&
      !this.pending &&
      !this.unknown &&
      !this.awaiting &&
      !this.recovery
    )
      await this.load();
  }
  async checkReceipt() {
    const recovery = this.recovery;
    if (!recovery || recovery.kind !== "mutation") return;
    const op = this.begin();
    if (!op || !this.live(op)) return;
    let acceptedTerminal = false;
    try {
      const r = await this.request<FileReceipt>(
        "/api/files/receipt",
        "receipt",
        { planId: recovery.planId },
        op.signal,
      );
      if (this.live(op)) {
        this.acceptReceipt(r, recovery);
        acceptedTerminal = r.status !== "unknown";
      }
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
    // Both publications may synchronously change authority or start newer work.
    // Only this check's accepted terminal receipt can authorize its refresh.
    // Existing durability fences block mutations, not recovery catalog reads.
    if (
      acceptedTerminal &&
      this.live(op) &&
      !this.pending &&
      !this.unknown &&
      !this.awaiting &&
      !this.recovery
    )
      await this.load();
  }
  async initializePreview(mainVersion: number) {
    if (
      this.locked ||
      this.initialized ||
      this.plan ||
      this.initPlan ||
      !integer(mainVersion)
    )
      return;
    this.mainVersion = mainVersion;
    const op = this.begin(true);
    if (!op || !this.live(op)) return;
    try {
      const p = await this.request<FileInitPlan>(
        "/api/files/initialize/preview",
        "initPlan",
        { version: mainVersion },
        op.signal,
      );
      if (!this.live(op)) {
        if (
          !op.cleaned &&
          op.sessionStamp === this.sessionStamp &&
          op.identityVersion === this.identityVersion
        )
          void this.request("/api/files/initialize/cancel", "cancel", {
            planId: p.id,
          }).catch(() => {});
        return;
      }
      if (
        p.version !== this.mainVersion ||
        p.version !== mainVersion ||
        p.identityVersion !== this.identityVersion ||
        p.identityVersion < 1 ||
        Date.parse(p.expiresAt) <= Date.now() ||
        Date.parse(p.expiresAt) > Date.now() + 120000
      )
        throw Error("files_conflict");
      this.initPlan = p;
      this.expire("init", p.expiresAt, p.id);
      this.awaiting = true;
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  private acceptInit(value: unknown, recovery: FileRecovery) {
    if (recovery.kind !== "initialize" || !value || typeof value !== "object")
      throw Error("files_invalid");
    const v = value as Record<string, unknown>;
    const keys = [
      "id",
      "planId",
      "actor",
      "digest",
      "status",
      "version",
      "at",
      "operation",
    ];
    const hasCode = Object.hasOwn(v, "code");
    const validStatusCode =
      ((v.status === "running" || v.status === "succeeded") && !hasCode) ||
      (v.status === "unknown" &&
        hasCode &&
        (v.code === "persistence_uncertain" || v.code === "interrupted"));
    if (
      !keys.every((k) => Object.hasOwn(v, k)) ||
      Object.keys(v).some((k) => !keys.includes(k) && k !== "code") ||
      !coreId(v.id) ||
      v.planId !== recovery.planId ||
      v.operation !== "files.initialize" ||
      v.digest !== recovery.digest ||
      v.version !== recovery.version ||
      typeof v.actor !== "string" ||
      !v.actor ||
      encoder.encode(v.actor).length > 240 ||
      !instant(v.at) ||
      (recovery.jobId !== null && v.id !== recovery.jobId) ||
      !validStatusCode
    )
      throw Error("files_invalid");
    if (
      this.receiptIdentity &&
      (v.id !== this.receiptIdentity.id || v.at !== this.receiptIdentity.at)
    )
      throw Error("files_invalid");
    this.receiptIdentity = { id: v.id, at: v.at };
    this.recovery = { ...recovery, jobId: v.id };
    if (v.status === "succeeded" && v.code === undefined) {
      this.unknown = false;
      this.recovery = null;
      this.notice = "initialized";
    }
    this.publish();
  }
  async initializeApprove() {
    const p = this.initPlan;
    if (
      this.initialized ||
      this.pending ||
      this.unknown ||
      !this.active ||
      !this.canManage ||
      this.externallyBlocked ||
      !p ||
      !this.awaiting ||
      p.version !== this.mainVersion ||
      p.identityVersion !== this.identityVersion ||
      Date.parse(p.expiresAt) <= Date.now()
    )
      return;
    const op = this.begin();
    if (!op || !this.live(op)) return;
    this.recovery = {
      kind: "initialize",
      planId: p.id,
      jobId: null,
      digest: p.digest,
      version: p.version,
    };
    const r = detached(this.recovery);
    this.initPlan = null;
    this.awaiting = false;
    this.unknown = true;
    this.receiptIdentity = null;
    this.publish();
    try {
      const job = await this.transport.json<unknown>(
        "/api/files/initialize/execute",
        { planId: p.id, key: this.key() },
        op.signal,
      );
      if (this.live(op)) this.acceptInit(job, r);
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  async initializeCheckReceipt() {
    const r = this.recovery;
    if (!r || r.kind !== "initialize") return;
    const op = this.begin();
    if (!op) return;
    try {
      const job = await this.transport.json<unknown>(
        "/api/files/initialize/receipt",
        { planId: r.planId },
        op.signal,
      );
      if (this.live(op)) this.acceptInit(job, r);
    } catch (e) {
      if (this.live(op)) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  async initializeCancel() {
    await this.cancel();
  }
  private async cancelRemoteStage(stageId: string) {
    try {
      await this.request("/api/files/stages/cancel", "cancel", { stageId });
    } catch {
      /* Route cleanup is best effort; no deletion claim or retry. */
    }
  }
  private async cancelRemotePlan(planId: string) {
    try {
      await this.request("/api/files/cancel", "cancel", { planId });
    } catch {
      /* Route cleanup is best effort; no deletion claim or retry. */
    }
  }
  async cancel() {
    // Once a stage-only cancel has an unknown transport result, a stale
    // button or the controller may only check that original cancellation.
    if (this.cancelling || this.stageCancelReadback) return;
    const p = this.plan,
      s = this.stageRecord,
      init = this.initPlan;
    const originalStore =
      s &&
      !p &&
      !init &&
      this.snapshot?.schema === 2 &&
      this.snapshot.observation === "current" &&
      !this.snapshot.blocked
        ? this.snapshot.storeId
        : null;
    this.stageCancelReadback = null;
    if (this.operation && (p || s || init)) this.operation.cleaned = true;
    this.interruptedDownload = null;
    this.downloadProgress = null;
    this.activeDownload = null;
    this.generation++;
    this.current?.abort();
    this.current = null;
    this.pending = false;
    this.clearExpiry();
    this.plan = null;
    this.initPlan = null;
    this.awaiting = false;
    // Cancel the current work, not earlier handoffs already owned by the
    // browser. Their original expiry and authority invalidation still apply.
    if (this.unknown) {
      this.publish();
      return;
    }
    const generation = this.generation;
    this.stageRecord = s ? { ...s, status: "discarding" } : null;
    this.phase = "cancelled";
    this.notice = "";
    this.pending = this.cancelling = !!(p || s || init);
    this.publish();
    try {
      if (init)
        await this.request("/api/files/initialize/cancel", "cancel", {
          planId: init.id,
        });
      else if (p)
        await this.request("/api/files/cancel", "cancel", { planId: p.id });
      else if (s)
        await this.request("/api/files/stages/cancel", "cancel", {
          stageId: s.id,
        });
      if (generation !== this.generation) return;
      this.stageRecord = null;
      this.error = "";
      this.notice = "cancelled";
    } catch (e) {
      if (generation === this.generation) {
        // A stage-only cancellation has no admitted mutation authority. A
        // strict404 means that reservation is absent, not that a mutation
        // receipt is absent. Never use this proof for a plan/initializer or
        // unknown execution; those retain their independent recovery owner.
        if (
          s &&
          !p &&
          !init &&
          !this.unknown &&
          fileError(e) === "files_not_found"
        ) {
          this.stageRecord = null;
          this.error = "";
          this.notice = "stageAbsent";
        } else {
          this.error = fileError(e);
          // Only this exact stage-only cancel can be checked. This is not
          // a publication, plan cancellation, or initializer receipt.
          if (
            s &&
            !p &&
            !init &&
            !this.recovery &&
            e &&
            typeof e === "object" &&
            "code" in e &&
            e.code === "connection_unknown"
          )
            this.stageCancelReadback = { id: s.id, storeId: originalStore };
        }
      }
    } finally {
      if (generation === this.generation) {
        this.pending = this.cancelling = false;
        this.publish();
      }
    }
  }
  async checkStageCancellation(original: FileStage | null) {
    const attempt = this.stageCancelReadback;
    if (
      !this.canCheckStageCancellation ||
      !attempt ||
      !original ||
      this.stageRecord !== original
    )
      return;
    const op = this.begin();
    if (!op) return;
    this.phase = "checking-stage";
    const current = () =>
      this.live(op) &&
      this.stageCancelReadback === attempt &&
      this.stageRecord === original &&
      this.snapshot?.storeId === attempt.storeId &&
      this.snapshot.observation === "current" &&
      !this.snapshot.blocked;
    try {
      try {
        const stage = await this.request<FileStage>(
          "/api/files/stages/read",
          "stage",
          { stageId: attempt.id },
          op.signal,
        );
        if (!current()) return;
        if (
          stage.id !== original.id ||
          stage.name !== original.name ||
          stage.bytes !== original.bytes ||
          stage.expiresAt !== original.expiresAt
        )
          throw Error("files_invalid");
        // A retained row is not conclusive, including Discarding/Ready.
        return;
      } catch (e) {
        // The canonical management transport only exposes a coded refusal
        // after validating the exact status and closed wire response.
        if (
          !e ||
          typeof e !== "object" ||
          !("code" in e) ||
          e.code !== "files_not_found"
        )
          throw e;
      }
      if (!current()) return;
      const proof = await this.request<FileSnapshot>(
        "/api/files",
        "snapshot",
        undefined,
        op.signal,
      );
      if (!current()) return;
      // Schema 2 lists every stage owned by this exact owner, identity
      // epoch and session. Neither a missing row in a fenced observation
      // nor absence on a different store releases the original picker.
      if (
        proof.schema !== 2 ||
        proof.storeId !== attempt.storeId ||
        proof.observation !== "current" ||
        proof.blocked ||
        proof.stages.some((stage) => stage.id === attempt.id)
      )
        throw Error("files_conflict");
      this.stageRecord = null;
      this.stageCancelReadback = null;
      this.notice = "stageAbsent";
    } catch (e) {
      if (current()) this.error = fileError(e);
    } finally {
      this.finish(op);
    }
  }
  private downloadRetryItem(): FileItem | undefined {
    const interrupted = this.interruptedDownload;
    const snapshot = this.snapshot;
    if (
      this.locked ||
      !this.initialized ||
      this.error !== "downloadInterrupted" ||
      !interrupted ||
      interrupted.generation !== this.generation ||
      snapshot?.observation !== "current" ||
      snapshot.storeId !== interrupted.storeId
    )
      return;
    return snapshot.items.find(
      (item) =>
        !item.trashed &&
        JSON.stringify(canonicalItem(item)) === interrupted.item,
    );
  }
  get canRetryDownload(): boolean {
    return this.downloadRetryItem() !== undefined;
  }
  get retryDownloadName(): string {
    return this.downloadRetryItem()?.name ?? "";
  }
  async retryDownload(): Promise<void> {
    const item = this.downloadRetryItem();
    if (item) await this.download(item);
  }
  get canCancelDownload(): boolean {
    return (
      !!this.activeDownload &&
      this.current?.signal === this.activeDownload.signal &&
      !!this.downloadProgress &&
      !this.activeDownload.signal.aborted
    );
  }
  get downloadStopping(): boolean {
    return (
      !!this.activeDownload &&
      this.current?.signal === this.activeDownload.signal &&
      !this.downloadProgress &&
      this.activeDownload.signal.aborted
    );
  }
  async cancelDownload(): Promise<Pick<FileItem, "id" | "revision"> | null> {
    if (!this.canCancelDownload || !this.current || !this.activeDownload)
      return null;
    const attempt = this.activeDownload;
    this.current.abort();
    this.downloadProgress = null;
    await attempt.cleanup;
    return attempt.item;
  }
  async download(item: FileItem) {
    if (
      this.locked ||
      !this.initialized ||
      !this.snapshot ||
      item.trashed ||
      !this.snapshot.items.some(
        (i) =>
          JSON.stringify(canonicalItem(i)) ===
          JSON.stringify(canonicalItem(item)),
      )
    )
      return;
    // Completed handoffs still retain their Blob until expiry; the active
    // payload slot alone does not bound this memory. Never retract an earlier
    // browser handoff merely to admit another download.
    if (this.urls.size >= 2) {
      this.error = "files_busy";
      this.publish();
      return;
    }
    const op = this.begin();
    if (!op) return;
    this.phase = "downloading";
    let settled!: () => void;
    const cleanup = new Promise<void>((resolve) => {
      settled = resolve;
    });
    this.activeDownload = {
      signal: op.signal,
      item: { id: item.id, revision: item.revision },
      cleanup,
    };
    this.downloadProgress = {
      stage: "waiting",
      total: item.bytes,
      received: 0,
    };
    if (this.notice === "handedOff" || this.notice === "downloadCancelled")
      this.notice = "";
    const liveProgress = () =>
      this.live(op) && this.current?.signal === op.signal;
    let received = 0;
    let verifying = false;
    let framePending = false;
    const observe = (event: FileDownloadProgress) => {
      if (
        !liveProgress() ||
        verifying ||
        !Number.isSafeInteger(event.received) ||
        event.received < received ||
        event.received > item.bytes
      )
        return;
      if (event.stage === "verifying") {
        if (event.received !== item.bytes) return;
        verifying = true;
        this.downloadProgress = {
          stage: "verifying",
          total: item.bytes,
          received: event.received,
        };
        return;
      }
      if (event.received === received) return;
      received = event.received;
      if (framePending) return;
      framePending = true;
      const paint = () => {
        framePending = false;
        if (liveProgress() && !verifying)
          this.downloadProgress = {
            stage: "receiving",
            total: item.bytes,
            received,
          };
      };
      if (typeof requestAnimationFrame === "function")
        requestAnimationFrame(paint);
      else queueMicrotask(paint);
    };
    try {
      const blob = await this.transport.download(
        detached(item),
        op.signal,
        observe,
      );
      if (!this.live(op)) return;
      if (blob.size !== item.bytes) throw Error("files_invalid");
      observe({ stage: "verifying", received: item.bytes });
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (!this.live(op)) return;
      if ((await fileSHA256(bytes)) !== item.sha256)
        throw Error("files_invalid");
      if (!this.live(op)) return;
      const url = URL.createObjectURL(blob);
      const timer = setTimeout(() => {
        URL.revokeObjectURL(url);
        this.urls.delete(url);
      }, 60000);
      this.urls.set(url, timer);
      const a = document.createElement("a");
      a.href = url;
      a.download = item.name;
      a.rel = "noreferrer";
      a.click();
      this.notice = "handedOff";
    } catch (e) {
      if (this.live(op)) {
        if (e instanceof FileDownloadInterrupted) {
          this.error = "downloadInterrupted";
          if (this.snapshot?.observation === "current")
            this.interruptedDownload = {
              generation: op.generation,
              storeId: this.snapshot.storeId,
              item: JSON.stringify(canonicalItem(item)),
            };
        } else this.error = fileError(e);
      }
    } finally {
      try {
        if (this.activeDownload?.signal === op.signal) {
          this.activeDownload = null;
          this.downloadProgress = null;
          if (op.signal.aborted) this.notice = "downloadCancelled";
        }
        this.finish(op);
      } finally {
        settled();
      }
    }
  }
  private revokeDownloads() {
    for (const [url, timer] of this.urls) {
      clearTimeout(timer);
      URL.revokeObjectURL(url);
    }
    this.urls.clear();
  }
  private invalidate(clearDraft: boolean) {
    this.renameDraft = null;
    this.clearExpiry();
    this.interruptedDownload = null;
    this.downloadProgress = null;
    this.activeDownload = null;
    if (this.notice === "downloadCancelled") this.notice = "";
    this.generation++;
    this.current?.abort();
    this.current = null;
    this.pending = this.cancelling = false;
    this.plan = this.initPlan = null;
    this.stageRecord = null;
    this.stageCancelReadback = null;
    this.awaiting = false;
    this.revokeDownloads();
    if (clearDraft) {
      this.selected = null;
      this.name = "";
      this.snapshot = null;
      this.withdrawnStore = null;
      this.committedCatalog = null;
      this.error = this.notice = "";
    }
    this.publish();
  }
  setActive(active: boolean) {
    if (this.active === active) return;
    const wasCancelling = this.cancelling;
    const stageWithUnconfirmedCancel = this.stageCancelReadback?.id;
    const p = this.plan,
      s = this.stageRecord,
      init = this.initPlan;
    if (!active && this.operation && (p || s || init))
      this.operation.cleaned = true;
    this.active = active;
    if (!active) {
      // Only an unuploaded local draft survives route hiding. Do not retain
      // payloads once staging began, or reconstruct authority from a receipt.
      // Upload provenance belongs to this selection, not a transient stage/phase.
      if (
        this.selectionUploaded ||
        s ||
        p ||
        this.phase === "uploading" ||
        this.recovery?.kind === "mutation"
      ) {
        this.selected = null;
        this.name = "";
      }
      this.invalidate(false);
      if (this.canManage && !this.unknown && !wasCancelling) {
        if (p) void this.cancelRemotePlan(p.id);
        else if (s && s.id !== stageWithUnconfirmedCancel)
          void this.cancelRemoteStage(s.id);
        if (init)
          void this.request("/api/files/initialize/cancel", "cancel", {
            planId: init.id,
          }).catch(() => {});
      }
    }
  }
  setAuthority(sessionStamp: string, identityVersion: number) {
    if (
      this.sessionStamp !== sessionStamp ||
      this.identityVersion !== identityVersion
    ) {
      this.recovery = null;
      this.unknown = false;
      this.invalidate(true);
      this.sessionStamp = sessionStamp;
      this.identityVersion = identityVersion;
      this.receiptIdentity = null;
    }
  }
  dispose() {
    this.setActive(false);
    this.disposed = true;
    this.invalidate(true);
  }
}
export function NewFileBrowserController(
  transport: FileTransport,
  onState: (state: FileState) => void,
): FileBrowserController {
  return new FileBrowserController(transport, onState);
}
