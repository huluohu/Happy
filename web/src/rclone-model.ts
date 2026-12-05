import {
  fileSHA256,
  validFileName,
  type FileItem,
} from "./file-browser-model.ts";
export type RcloneAction =
  | "capability"
  | "preview"
  | "execute"
  | "review-cancel"
  | "receipt"
  | "progress"
  | "cancel"
  | "reconcile";
export type RcloneTransport = (
  action: RcloneAction,
  body?: unknown,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
export interface RcloneFilter {
  include?: string[];
  exclude?: string[];
}
export interface RcloneComponentPlan {
  revisionSchema: number;
  id: string;
  digest: string;
  request: {
    operation: "copy";
    source: { id: string };
    destination: { id: string };
    filter: RcloneFilter;
    allowDelete: boolean;
    bytesPerSecond?: number;
  };
  sourceRevision: string;
  destinationRevision: string;
  expiresAt: string;
  dryRun: boolean;
}
export interface RcloneReview {
  id: string;
  operation: "rclone.copy_private_file";
  version: number;
  identityVersion: number;
  file: FileItem;
  component: RcloneComponentPlan;
  expires: string;
  digest: string;
}
export interface RcloneIntent {
  componentJobId: string;
  componentPlanId: string;
  componentDigest: string;
  source: FileItem;
  destinationId: string;
  resultVerified: boolean;
}
export interface RcloneJob {
  rclone: RcloneIntent;
  operation: "rclone.copy_private_file";
  planId: string;
  id: string;
  actor: string;
  digest: string;
  status: "running" | "succeeded" | "unknown";
  code?: string;
  version: number;
  at: string;
}
export interface RcloneRecovery {
  identityVersion: number;
  actor?: string;
  module: "rclone";
  operation: "rclone.copy_private_file";
  ownerStamp: string;
  planId: string;
  digest: string;
  componentPlanId: string;
  componentDigest: string;
  file: FileItem;
  destinationId: string;
  version: number;
  jobId: string | null;
}
export type RcloneReadContext = Omit<RcloneRecovery, "identityVersion"> & {
  kind: "history";
};
export type RcloneRecordContext = RcloneRecovery | RcloneReadContext;
export interface RcloneProgress {
  jobId: string;
  status: string;
  bytes: number;
  transfers: number;
  checks: number;
  errors: number;
  events: number;
}
export interface RcloneObservation {
  jobId: string;
  originalStatus: string;
  matches: boolean;
  observationStatus: "matches" | "not_verified";
  exitCode: number;
  observationOnly: true;
}
export interface RcloneCapability {
  available: boolean;
  component: {
    version: string;
    sha256: string;
    backends: string[] | null;
    mountAvailable: false;
    mountBlockedReason: string;
    remoteBlockedReason: string;
    productionQualified: false;
  };
  cryptAvailable: false;
  cryptBlockedReason: string;
}
const invalid = (): never => {
  throw Error("rclone_invalid");
};
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const integer = (
  v: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  Number.isSafeInteger(v) && Number(v) >= min && Number(v) <= max;
const instant = (v: unknown): v is string =>
  typeof v === "string" &&
  v.length < 50 &&
  v.endsWith("Z") &&
  Number.isFinite(Date.parse(v));
function object(
  v: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const o = v as Record<string, unknown>;
  if (
    Object.keys(o).some((k) => ![...required, ...optional].includes(k)) ||
    required.some((k) => !Object.hasOwn(o, k))
  )
    return invalid();
  return o;
}
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function item(v: unknown): FileItem {
  const o = object(v, ["id", "name", "bytes", "sha256", "revision", "trashed"]);
  if (
    typeof o.id !== "string" ||
    !/^f-[a-f0-9]{32}$/.test(o.id) ||
    typeof o.name !== "string" ||
    !validFileName(o.name) ||
    new TextEncoder().encode(o.name).length > 200 ||
    o.name.startsWith("-") ||
    !integer(o.bytes, 0, 16_777_216) ||
    !integer(o.revision, 1) ||
    !hex(o.sha256, 64) ||
    o.trashed !== false
  )
    return invalid();
  return clone(o) as unknown as FileItem;
}
export const sameRcloneSource = (a: FileItem, b: FileItem) =>
  a.id === b.id &&
  a.name === b.name &&
  a.bytes === b.bytes &&
  a.sha256 === b.sha256 &&
  a.revision === b.revision &&
  a.trashed === b.trashed;
export function rcloneFilter(value: string): RcloneFilter {
  const lines = value
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  if (lines.length > 16) return invalid();
  for (const s of lines)
    if (
      new TextEncoder().encode(s).length > 100 ||
      s.includes("..") ||
      /^[-]/.test(s) ||
      /[\r\\:]/u.test(s) ||
      s.includes("\0")
    )
      return invalid();
  return lines.length ? { exclude: lines } : {};
}
function filter(v: unknown): RcloneFilter {
  const o = object(v, [], ["include", "exclude"]);
  let count = 0;
  for (const key of ["include", "exclude"])
    if (Object.hasOwn(o, key)) {
      const a = o[key];
      if (
        !Array.isArray(a) ||
        a.length === 0 ||
        a.some(
          (s) =>
            typeof s !== "string" ||
            s.length === 0 ||
            new TextEncoder().encode(s).length > 100 ||
            s.includes("..") ||
            s.startsWith("-") ||
            /[\r\n\\:]/u.test(s) ||
            s.includes("\0"),
        )
      )
        return invalid();
      count += a.length;
    }
  if (count > 16) return invalid();
  return clone(o) as RcloneFilter;
}
export const MAX_RCLONE_BYTES_PER_SECOND = 1 << 30;
export function parseRcloneBandwidth(raw: string): number | null {
  if (raw === "") return 0;
  if (!/^[1-9][0-9]{0,9}$/.test(raw)) return null;
  const n = Number(raw);
  return n <= MAX_RCLONE_BYTES_PER_SECOND ? n : null;
}
export function rclonePayload(
  version: number,
  file: FileItem,
  excluded: string,
  bytesPerSecond = 0,
) {
  if (
    !integer(version) ||
    !integer(bytesPerSecond, 0, MAX_RCLONE_BYTES_PER_SECOND)
  )
    return invalid();
  const f = item(file);
  return {
    version,
    file: { fileId: f.id, revision: f.revision, sha256: f.sha256 },
    filter: rcloneFilter(excluded),
    ...(bytesPerSecond ? { bytesPerSecond } : {}),
  };
}
export function validateRcloneRequest(action: RcloneAction, body: unknown) {
  if (action === "capability") {
    if (body !== undefined) return invalid();
    return;
  }
  if (action === "preview") {
    const o = object(
      body,
      ["version", "file", "filter"],
      ["destinationId", "bytesPerSecond"],
    );
    const f = object(o.file, ["fileId", "revision", "sha256"]);
    if (
      !integer(o.version) ||
      typeof f.fileId !== "string" ||
      !/^f-[a-f0-9]{32}$/.test(f.fileId) ||
      !integer(f.revision, 1) ||
      !hex(f.sha256, 64) ||
      ("destinationId" in o && !hex(o.destinationId, 32)) ||
      ("bytesPerSecond" in o &&
        !integer(o.bytesPerSecond, 0, MAX_RCLONE_BYTES_PER_SECOND))
    )
      return invalid();
    filter(o.filter);
    return;
  }
  if (action === "execute") {
    const o = object(body, ["reviewId", "key", "confirm"]);
    if (
      !hex(o.reviewId, 48) ||
      typeof o.key !== "string" ||
      !/^k-[a-f0-9]{32}$/.test(o.key) ||
      o.confirm !== true
    )
      return invalid();
    return;
  }
  const key = action === "review-cancel" ? "reviewId" : "jobId";
  const o = object(body, [key]);
  if (!hex(o[key], 48)) return invalid();
}
const goJSON = (v: unknown) =>
  JSON.stringify(v).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
const digest = (v: unknown) => fileSHA256(new TextEncoder().encode(goJSON(v)));
const canonicalItem = (f: FileItem) => ({
  id: f.id,
  name: f.name,
  bytes: f.bytes,
  sha256: f.sha256,
  revision: f.revision,
  trashed: f.trashed,
});
function canonicalComponent(p: RcloneComponentPlan, empty = false) {
  return {
    revisionSchema: p.revisionSchema,
    id: p.id,
    digest: empty ? "" : p.digest,
    request: {
      operation: p.request.operation,
      source: { id: p.request.source.id },
      destination: { id: p.request.destination.id },
      filter: {
        ...(p.request.filter.include?.length
          ? { include: p.request.filter.include }
          : {}),
        ...(p.request.filter.exclude?.length
          ? { exclude: p.request.filter.exclude }
          : {}),
      },
      allowDelete: p.request.allowDelete,
      ...(p.request.bytesPerSecond
        ? { bytesPerSecond: p.request.bytesPerSecond }
        : {}),
    },
    sourceRevision: p.sourceRevision,
    destinationRevision: p.destinationRevision,
    expiresAt: p.expiresAt,
    dryRun: p.dryRun,
  };
}
export const rcloneComponentDigest = (p: RcloneComponentPlan) =>
  digest(canonicalComponent(p, true));
export const rcloneReviewDigest = (p: RcloneReview) =>
  digest({
    id: p.id,
    operation: p.operation,
    version: p.version,
    identityVersion: p.identityVersion,
    file: canonicalItem(p.file),
    component: canonicalComponent(p.component),
    expires: p.expires,
    digest: "",
  });
export async function decodeRcloneReview(
  v: unknown,
  expected: {
    version: number;
    identityVersion: number;
    file: FileItem;
    filter: RcloneFilter;
    bytesPerSecond?: number;
  },
): Promise<RcloneReview> {
  const o = object(v, [
    "id",
    "operation",
    "version",
    "identityVersion",
    "file",
    "component",
    "expires",
    "digest",
  ]);
  if (
    !hex(o.id, 48) ||
    o.operation !== "rclone.copy_private_file" ||
    o.version !== expected.version ||
    o.identityVersion !== expected.identityVersion ||
    !hex(o.digest, 64) ||
    !instant(o.expires) ||
    Date.parse(o.expires) <= Date.now()
  )
    return invalid();
  const f = item(o.file);
  if (!sameRcloneSource(f, expected.file)) return invalid();
  const p = object(o.component, [
    "revisionSchema",
    "id",
    "digest",
    "request",
    "sourceRevision",
    "destinationRevision",
    "expiresAt",
    "dryRun",
  ]);
  const r = object(
    p.request,
    ["operation", "source", "destination", "filter", "allowDelete"],
    ["bytesPerSecond"],
  );
  const src = object(r.source, ["id"]),
    dst = object(r.destination, ["id"]);
  if (
    p.revisionSchema !== 2 ||
    !hex(p.id, 32) ||
    !hex(p.digest, 64) ||
    !hex(p.sourceRevision, 64) ||
    !hex(p.destinationRevision, 64) ||
    !instant(p.expiresAt) ||
    Date.parse(o.expires) > Date.parse(p.expiresAt) ||
    r.operation !== "copy" ||
    r.allowDelete !== false ||
    !hex(src.id, 32) ||
    !hex(dst.id, 32) ||
    src.id === dst.id ||
    p.dryRun !== true ||
    ("bytesPerSecond" in r &&
      !integer(r.bytesPerSecond, 0, MAX_RCLONE_BYTES_PER_SECOND)) ||
    (r.bytesPerSecond ?? 0) !== (expected.bytesPerSecond ?? 0) ||
    goJSON(filter(r.filter)) !== goJSON(expected.filter)
  )
    return invalid();
  const review = clone(v) as RcloneReview;
  if (
    (await rcloneComponentDigest(review.component)) !==
      review.component.digest ||
    (await rcloneReviewDigest(review)) !== review.digest
  )
    return invalid();
  return review;
}
export function recoveryFromReview(
  v: RcloneReview,
  ownerStamp: string,
): RcloneRecovery {
  if (!hex(ownerStamp, 64)) return invalid();
  return {
    ownerStamp,
    identityVersion: v.identityVersion,
    module: "rclone",
    operation: "rclone.copy_private_file",
    planId: v.id,
    digest: v.digest,
    componentPlanId: v.component.id,
    componentDigest: v.component.digest,
    file: clone(v.file),
    destinationId: v.component.request.destination.id,
    version: v.version,
    jobId: null,
  };
}
export function decodeRcloneRecovery(v: unknown): RcloneRecovery {
  const o = object(
    v,
    [
      "identityVersion",
      "ownerStamp",
      "module",
      "operation",
      "planId",
      "digest",
      "componentPlanId",
      "componentDigest",
      "file",
      "destinationId",
      "version",
      "jobId",
    ],
    ["actor"],
  );
  if (
    !integer(o.identityVersion, 1) ||
    ("actor" in o &&
      (typeof o.actor !== "string" || !/^actor-[a-f0-9]{24}$/.test(o.actor))) ||
    o.module !== "rclone" ||
    o.operation !== "rclone.copy_private_file" ||
    !hex(o.ownerStamp, 64) ||
    !hex(o.planId, 48) ||
    !hex(o.digest, 64) ||
    !hex(o.componentPlanId, 32) ||
    !hex(o.componentDigest, 64) ||
    !hex(o.destinationId, 32) ||
    !integer(o.version) ||
    (o.jobId !== null && !hex(o.jobId, 48))
  )
    return invalid();
  item(o.file);
  return clone(v) as RcloneRecovery;
}
export function decodeRcloneJob(
  v: unknown,
  expected?: RcloneRecordContext,
): RcloneJob {
  const o = object(
    v,
    [
      "rclone",
      "operation",
      "planId",
      "id",
      "actor",
      "digest",
      "status",
      "version",
      "at",
    ],
    ["code"],
  );
  const r = object(o.rclone, [
    "componentJobId",
    "componentPlanId",
    "componentDigest",
    "source",
    "destinationId",
    "resultVerified",
  ]);
  const f = item(r.source);
  if (
    o.operation !== "rclone.copy_private_file" ||
    !hex(o.id, 48) ||
    !hex(o.planId, 48) ||
    !hex(o.digest, 64) ||
    !integer(o.version) ||
    !instant(o.at) ||
    typeof o.actor !== "string" ||
    !/^actor-[a-f0-9]{24}$/.test(o.actor) ||
    !["running", "succeeded", "unknown"].includes(String(o.status)) ||
    !hex(r.componentJobId, 32) ||
    !hex(r.componentPlanId, 32) ||
    !hex(r.componentDigest, 64) ||
    !hex(r.destinationId, 32) ||
    typeof r.resultVerified !== "boolean"
  )
    return invalid();
  if (
    (o.status === "succeeded" && r.resultVerified !== true) ||
    (o.status === "running" && r.resultVerified !== false) ||
    (o.status === "unknown" &&
      ![
        "rclone_outcome_unknown",
        "interrupted",
        "persistence_uncertain",
      ].includes(String(o.code))) ||
    (o.status !== "unknown" && Object.hasOwn(o, "code"))
  )
    return invalid();
  if (
    expected &&
    ((expected.actor !== undefined && o.actor !== expected.actor) ||
      o.planId !== expected.planId ||
      o.digest !== expected.digest ||
      o.version !== expected.version ||
      r.componentPlanId !== expected.componentPlanId ||
      r.componentDigest !== expected.componentDigest ||
      r.destinationId !== expected.destinationId ||
      !sameRcloneSource(f, expected.file) ||
      (expected.jobId !== null && expected.jobId !== o.id))
  )
    return invalid();
  return clone(v) as RcloneJob;
}
export function readContextFromJob(
  j: RcloneJob,
  ownerStamp: string,
): RcloneReadContext {
  if (!hex(ownerStamp, 64)) return invalid();
  return {
    kind: "history",
    module: "rclone",
    operation: "rclone.copy_private_file",
    ownerStamp,
    actor: j.actor,
    planId: j.planId,
    digest: j.digest,
    componentPlanId: j.rclone.componentPlanId,
    componentDigest: j.rclone.componentDigest,
    file: clone(j.rclone.source),
    destinationId: j.rclone.destinationId,
    version: j.version,
    jobId: j.id,
  };
}
export function decodeRcloneProgress(v: unknown, id: string): RcloneProgress {
  const o = object(v, [
    "jobId",
    "status",
    "bytes",
    "transfers",
    "checks",
    "errors",
    "events",
  ]);
  if (
    o.jobId !== id ||
    !["pending", "running", "succeeded", "unknown", "failed"].includes(
      String(o.status),
    ) ||
    ["bytes", "transfers", "checks", "errors", "events"].some(
      (k) => !integer(o[k]),
    )
  )
    return invalid();
  return clone(v) as RcloneProgress;
}
export function decodeRcloneObservation(
  v: unknown,
  id: string,
): RcloneObservation {
  const o = object(v, [
    "jobId",
    "originalStatus",
    "matches",
    "observationStatus",
    "exitCode",
    "observationOnly",
  ]);
  if (
    o.jobId !== id ||
    !["succeeded", "unknown"].includes(String(o.originalStatus)) ||
    typeof o.matches !== "boolean" ||
    o.observationOnly !== true ||
    !integer(o.exitCode, -1, 255) ||
    (o.matches
      ? o.observationStatus !== "matches" || o.exitCode !== 0
      : o.observationStatus !== "not_verified")
  )
    return invalid();
  return clone(v) as RcloneObservation;
}
export function decodeRcloneCapability(v: unknown): RcloneCapability {
  const o = object(v, [
    "available",
    "component",
    "cryptAvailable",
    "cryptBlockedReason",
  ]);
  const c = object(o.component, [
    "version",
    "sha256",
    "backends",
    "mountAvailable",
    "mountBlockedReason",
    "remoteBlockedReason",
    "productionQualified",
  ]);
  if (
    typeof o.available !== "boolean" ||
    o.cryptAvailable !== false ||
    o.cryptBlockedReason !== "qualified_vault_unavailable" ||
    c.mountAvailable !== false ||
    c.productionQualified !== false ||
    typeof c.version !== "string" ||
    c.version.length > 200 ||
    typeof c.mountBlockedReason !== "string" ||
    typeof c.remoteBlockedReason !== "string"
  )
    return invalid();
  if (o.available) {
    if (
      !c.version.startsWith("rclone v") ||
      !hex(c.sha256, 64) ||
      !Array.isArray(c.backends) ||
      c.backends.some((x) => !["local", "crypt-local"].includes(x))
    )
      return invalid();
  } else if (c.version !== "" || c.sha256 !== "" || c.backends !== null)
    return invalid();
  return clone(v) as RcloneCapability;
}

export function rcloneRecoveryKey(r: RcloneRecordContext): string {
  return JSON.stringify([
    r.module,
    r.planId,
    r.digest,
    r.operation,
    r.version,
    r.ownerStamp,
    r.componentPlanId,
    r.componentDigest,
    r.file.id,
    r.file.name,
    r.file.bytes,
    r.file.sha256,
    r.file.revision,
    r.destinationId,
  ]);
}

export function decodeRcloneReceiptJob(
  value: unknown,
  expected?: RcloneRecordContext,
): RcloneJob | null {
  try {
    return decodeRcloneJob(value, expected);
  } catch {
    return null;
  }
}
export const rcloneReceiptDecoder =
  (expected: RcloneRecovery) => (value: unknown) =>
    decodeRcloneReceiptJob(value, expected);
