import type { Job } from "./api.ts";
import { businessUsernameValid } from "./business-auth-model.ts";
export type FTPOperation = "ftp.start" | "ftp.stop";
export interface FTPContext {
  session: string;
  owner: string;
  identity: number;
  version: number;
  active: boolean;
  current: boolean;
  allowed: boolean;
  blocked: boolean;
}
export interface FTPConfig {
  ControlListen: string;
  PassiveFirst: number;
  PassiveLast: number;
  AllowedClients: string[];
  ServiceID: string;
  ImplicitTLS: boolean;
  MaxSessions: number;
  IdleTimeout: number;
  TransferTimeout: number;
  SessionTimeout: number;
}
export interface FTPSubject {
  username: string;
  subjectId: string;
}
export interface FTPRecord {
  name: string;
  revision: number;
  enabled: boolean;
  phase: "ready" | "initializing";
  ownerId: string;
  identityEpoch: string;
  resourceId: string;
  subjects: FTPSubject[];
  limits: { MaxFileBytes: number; MaxTotalBytes: number; MaxEntries: number };
  config: FTPConfig;
  certificate: string;
  certificateSHA256: string;
  materialId: string;
  materialRevision: number;
  leafSHA256: string;
  digest: string;
}
export interface FTPService extends FTPRecord {
  runtime: string;
  address?: string;
  occupancy?: { controlConnections: number; passivePortsReserved: number };
}
export interface FTPStatus {
  version: number;
  services: FTPService[];
  credentialMode: "transient-business-verifiers";
  tlsMode: "short-term-sealed-memory";
}
export interface FTPDraft {
  name: string;
  version: number;
  config: FTPConfig;
  authStageId: string;
  certificate: string;
  materialId: string;
}
export interface FTPReview {
  id: string;
  name: string;
  operation: FTPOperation;
  version: number;
  configVersion: number;
  identityVersion: number;
  digest: string;
  expires: string;
  record: FTPRecord;
}
export interface FTPForm {
  name: string;
  listen: string;
  passiveFirst: string;
  passiveLast: string;
  cidrs: string;
  implicit: boolean;
  maxSessions: string;
  idleSeconds: string;
  transferSeconds: string;
  sessionSeconds: string;
  certificate: string;
}
export interface FTPStage {
  id: string;
  expires: string;
}
export interface FTPTLSStage extends FTPStage {
  fingerprint: string;
  spki: string;
}
export interface FTPReceipt {
  module: "ftp";
  planId: string;
  digest: string;
  operation: FTPOperation;
  name: string;
  version: number;
  moduleVersion: number;
  ownerStamp: string;
  identityVersion: number;
  actor: string;
  resourceId: string;
  recordDigest: string;
  jobId: string;
  jobAt: string;
  state: "pending" | "unknown";
}
export type FTPEvidenceKey = Pick<
  FTPReceipt,
  | "module"
  | "planId"
  | "digest"
  | "operation"
  | "version"
  | "moduleVersion"
  | "ownerStamp"
  | "identityVersion"
>;
export interface FTPRecovery {
  receipts: FTPReceipt[];
}
/** The root supplies the named bounded strict API adapter, not raw fetch. */
export type FTPRequest = (
  path: string,
  body?: unknown,
  signal?: AbortSignal,
) => Promise<unknown>;
const name = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const uint = (
  v: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  Number.isSafeInteger(v) && Number(v) >= min && Number(v) <= max;
const obj = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);
const exact = (
  v: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): v is Record<string, unknown> =>
  obj(v) &&
  keys.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every((k) => keys.includes(k) || optional.includes(k));
const named = (v: unknown): v is string =>
  typeof v === "string" && name.test(v);
const operation = (v: unknown): v is FTPOperation =>
  v === "ftp.start" || v === "ftp.stop";
const textEncoder = new TextEncoder();
export const ftpCopy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function utc(v: unknown): v is string {
  if (
    typeof v !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(v)
  )
    return false;
  const d = new Date(v);
  return Number.isFinite(+d) && d.toISOString().slice(0, 19) === v.slice(0, 19);
}
const fresh = (v: unknown): v is string =>
  utc(v) && Date.parse(v) > Date.now() && Date.parse(v) <= Date.now() + 125_000;
function ip(value: string): number[] | null {
  const parts = value.split(".");
  return parts.length === 4 &&
    parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p) && +p <= 255)
    ? parts.map(Number)
    : null;
}
function endpoint(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const a = v.split(":");
  const address = ip(a[0] ?? "");
  return (
    a.length === 2 &&
    address?.[0] === 127 &&
    /^[1-9]\d{0,4}$/.test(a[1]!) &&
    +a[1]! >= 1024 &&
    +a[1]! <= 65535
  );
}
function prefix(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const a = v.split("/");
  const p = ip(a[0] ?? "");
  if (
    a.length !== 2 ||
    !p ||
    p[0] !== 127 ||
    !/^(?:[89]|[12]\d|3[012])$/.test(a[1]!)
  )
    return false;
  const bits = +a[1]!;
  const n = ((p[0]! << 24) >>> 0) + (p[1]! << 16) + (p[2]! << 8) + p[3]!;
  const mask = bits === 32 ? 0 : 2 ** (32 - bits) - 1;
  return (n & mask) === 0;
}
const configKeys = [
  "ControlListen",
  "PassiveFirst",
  "PassiveLast",
  "AllowedClients",
  "ServiceID",
  "ImplicitTLS",
  "MaxSessions",
  "IdleTimeout",
  "TransferTimeout",
  "SessionTimeout",
];
export function decodeFTPConfig(
  v: unknown,
  allowEmptyID = false,
): FTPConfig | null {
  if (
    !exact(v, configKeys) ||
    !endpoint(v.ControlListen) ||
    !uint(v.PassiveFirst, 1024, 65535) ||
    !uint(
      v.PassiveLast,
      v.PassiveFirst,
      Math.min(65535, v.PassiveFirst + 31),
    ) ||
    !Array.isArray(v.AllowedClients) ||
    v.AllowedClients.length < 1 ||
    v.AllowedClients.length > 8 ||
    !v.AllowedClients.every(prefix) ||
    typeof v.ImplicitTLS !== "boolean" ||
    !uint(v.MaxSessions, 1, 32) ||
    !uint(v.IdleTimeout, 1e9, 60e9) ||
    !uint(v.TransferTimeout, 1e9, 3600e9) ||
    !uint(v.SessionTimeout, Number(v.TransferTimeout), 86400e9) ||
    !(
      (allowEmptyID && v.ServiceID === "") ||
      (typeof v.ServiceID === "string" &&
        /^ftp-[a-f0-9]{32}$/.test(v.ServiceID))
    )
  )
    return null;
  return ftpCopy(v) as unknown as FTPConfig;
}
const recordKeys = [
  "name",
  "revision",
  "enabled",
  "phase",
  "ownerId",
  "identityEpoch",
  "resourceId",
  "subjects",
  "limits",
  "config",
  "certificate",
  "certificateSHA256",
  "materialId",
  "materialRevision",
  "leafSHA256",
  "digest",
];
export function decodeFTPRecord(v: unknown): FTPRecord | null {
  if (
    !exact(v, recordKeys) ||
    !named(v.name) ||
    !uint(v.revision) ||
    typeof v.enabled !== "boolean" ||
    !["ready", "initializing"].includes(String(v.phase)) ||
    !hex(v.ownerId, 64) ||
    !hex(v.identityEpoch, 64) ||
    typeof v.resourceId !== "string" ||
    !/^ftp-[a-f0-9]{32}$/.test(v.resourceId) ||
    !Array.isArray(v.subjects) ||
    v.subjects.length < 1 ||
    v.subjects.length > 8 ||
    !exact(v.limits, ["MaxFileBytes", "MaxTotalBytes", "MaxEntries"]) ||
    v.limits.MaxFileBytes !== 67108864 ||
    v.limits.MaxTotalBytes !== 268435456 ||
    v.limits.MaxEntries !== 1024 ||
    !named(v.certificate) ||
    !hex(v.certificateSHA256, 64) ||
    !hex(v.materialId, 48) ||
    !uint(v.materialRevision, 1) ||
    !hex(v.leafSHA256, 64) ||
    !hex(v.digest, 64)
  )
    return null;
  const c = decodeFTPConfig(v.config);
  if (!c || c.ServiceID !== v.resourceId) return null;
  const users = new Set<string>(),
    ids = new Set<string>();
  for (const s of v.subjects) {
    if (
      !exact(s, ["username", "subjectId"]) ||
      typeof s.username !== "string" ||
      !businessUsernameValid(s.username) ||
      s.username.toLowerCase() === "anonymous" ||
      users.has(s.username) ||
      typeof s.subjectId !== "string" ||
      !/^ftpsub-[a-f0-9]{32}$/.test(s.subjectId) ||
      ids.has(s.subjectId)
    )
      return null;
    users.add(s.username);
    ids.add(s.subjectId);
  }
  return ftpCopy(v) as unknown as FTPRecord;
}
const runtimes = [
  "stopped",
  "starting",
  "stopping",
  "listening",
  "failed",
  "restart_locked",
  "initialization_unknown",
  "revoked",
  "closed",
  "cancelled",
];
export function decodeFTPStatus(v: unknown): FTPStatus | null {
  if (
    !exact(v, ["version", "services", "credentialMode", "tlsMode"]) ||
    !uint(v.version) ||
    !Array.isArray(v.services) ||
    v.services.length > 16 ||
    v.credentialMode !== "transient-business-verifiers" ||
    v.tlsMode !== "short-term-sealed-memory"
  )
    return null;
  const names = new Set<string>(),
    resources = new Set<string>(),
    subjects = new Set<string>();
  for (const s of v.services) {
    if (
      !exact(s, [...recordKeys, "runtime"], ["address", "occupancy"]) ||
      !runtimes.includes(String(s.runtime))
    )
      return null;
    const base = { ...s };
    delete base.runtime;
    delete base.address;
    delete base.occupancy;
    const r = decodeFTPRecord(base);
    if (
      !r ||
      r.revision < 1 ||
      r.revision > Number(v.version) ||
      names.has(r.name) ||
      resources.has(r.resourceId) ||
      r.subjects.some((u) => subjects.has(u.subjectId)) ||
      (Object.hasOwn(s, "address") &&
        (s.runtime !== "listening" || s.address !== r.config.ControlListen)) ||
      (s.runtime === "listening" && !Object.hasOwn(s, "address")) ||
      (Object.hasOwn(s, "occupancy") &&
        (s.runtime !== "listening" ||
          !exact(s.occupancy, ["controlConnections", "passivePortsReserved"]) ||
          !uint(s.occupancy.controlConnections, 0, r.config.MaxSessions) ||
          !uint(
            s.occupancy.passivePortsReserved,
            0,
            r.config.PassiveLast - r.config.PassiveFirst + 1,
          ))) ||
      // ExecuteFTP saves enabled intent before the first run creates the
      // private resource. Only the subsequent ready row can be listening.
      (r.phase === "initializing" &&
        s.runtime !== "initialization_unknown" &&
        !(r.enabled && s.runtime === "starting"))
    )
      return null;
    names.add(r.name);
    resources.add(r.resourceId);
    r.subjects.forEach((u) => subjects.add(u.subjectId));
  }
  return ftpCopy(v) as unknown as FTPStatus;
}
export function ftpForm(source?: FTPRecord): FTPForm {
  const c = source?.config;
  return {
    name: source?.name ?? "",
    listen: c?.ControlListen ?? "127.0.0.1:23230",
    passiveFirst: String(c?.PassiveFirst ?? 23231),
    passiveLast: String(c?.PassiveLast ?? 23238),
    cidrs: c?.AllowedClients.join("\n") ?? "127.0.0.1/32",
    implicit: c?.ImplicitTLS ?? false,
    maxSessions: String(c?.MaxSessions ?? 8),
    idleSeconds: String((c?.IdleTimeout ?? 15e9) / 1e9),
    transferSeconds: String((c?.TransferTimeout ?? 120e9) / 1e9),
    sessionSeconds: String((c?.SessionTimeout ?? 3600e9) / 1e9),
    certificate: source?.certificate ?? "",
  };
}
const rawInt = (v: string, min: number, max: number) =>
  /^(?:0|[1-9]\d*)$/.test(v) && uint(Number(v), min, max);
// Launch policy only. Older saved records must remain readable for repair.
export function ftpPortField(f: FTPForm) {
  if (!endpoint(f.listen)) return "listen";
  if (!rawInt(f.passiveFirst, 1024, 65535)) return "passiveFirst";
  if (
    !rawInt(
      f.passiveLast,
      +f.passiveFirst,
      Math.min(65535, +f.passiveFirst + 31),
    )
  )
    return "passiveLast";
  const control = Number(f.listen.split(":")[1]);
  return control >= +f.passiveFirst && control <= +f.passiveLast
    ? "portConflict"
    : null;
}
interface RestartSource {
  inventory: FTPStatus;
  selected: FTPService;
}

// Saved Go durations are integer nanoseconds, not necessarily whole seconds.
// Only an unchanged, currently selected locked row may reuse those integers.
// Never reconstruct them by multiplying a fractional display value.
function retainedTimeouts(f: FTPForm, source?: RestartSource) {
  if (!source) return;
  const { inventory, selected } = source;
  if (
    selected.runtime !== "restart_locked" ||
    !selected.enabled ||
    selected.phase !== "ready" ||
    !inventory.services.includes(selected) ||
    selected.config.ServiceID !== selected.resourceId ||
    !decodeFTPConfig(selected.config)
  )
    return;
  const original = ftpForm(selected);
  if (
    (Object.keys(original) as (keyof FTPForm)[]).every(
      (k) => f[k] === original[k],
    )
  )
    return selected.config;
}

export function ftpField(
  f: FTPForm,
  source?: RestartSource,
): keyof FTPForm | null {
  if (!named(f.name)) return "name";
  const port = ftpPortField(f);
  if (port) return port === "portConflict" ? "listen" : port;
  const cidrs = f.cidrs.split("\n");
  if (cidrs.length < 1 || cidrs.length > 8 || !cidrs.every(prefix))
    return "cidrs";
  if (!rawInt(f.maxSessions, 1, 32)) return "maxSessions";
  if (!retainedTimeouts(f, source)) {
    if (!rawInt(f.idleSeconds, 1, 60)) return "idleSeconds";
    if (!rawInt(f.transferSeconds, 1, 3600)) return "transferSeconds";
    if (!rawInt(f.sessionSeconds, +f.transferSeconds, 86400))
      return "sessionSeconds";
  }
  if (!named(f.certificate)) return "certificate";
  return null;
}
export function ftpPayload(
  f: FTPForm,
  version: number,
  authStageId: string,
  materialId: string,
  source?: RestartSource,
): FTPDraft {
  const retained = retainedTimeouts(f, source);
  if (
    ftpField(f, source) ||
    (retained && source?.inventory.version !== version) ||
    !uint(version) ||
    !hex(authStageId, 48) ||
    !hex(materialId, 48)
  )
    throw Error("ftp_invalid");
  return {
    name: f.name,
    version,
    config: {
      ControlListen: f.listen,
      PassiveFirst: +f.passiveFirst,
      PassiveLast: +f.passiveLast,
      AllowedClients: f.cidrs.split("\n"),
      ServiceID: "",
      ImplicitTLS: f.implicit,
      MaxSessions: +f.maxSessions,
      IdleTimeout: retained?.IdleTimeout ?? +f.idleSeconds * 1e9,
      TransferTimeout: retained?.TransferTimeout ?? +f.transferSeconds * 1e9,
      SessionTimeout: retained?.SessionTimeout ?? +f.sessionSeconds * 1e9,
    },
    authStageId,
    certificate: f.certificate,
    materialId,
  };
}
export interface FTPReviewExpected {
  context: FTPContext;
  request?: FTPDraft;
  existing: FTPRecord | null;
  certificateSHA256?: string;
  leafSHA256?: string;
  usernames?: readonly string[];
}
export function decodeFTPReview(
  v: unknown,
  e: FTPReviewExpected,
): FTPReview | null {
  if (
    !exact(v, [
      "id",
      "name",
      "operation",
      "version",
      "configVersion",
      "identityVersion",
      "digest",
      "expires",
      "record",
    ]) ||
    !hex(v.id, 48) ||
    !named(v.name) ||
    !operation(v.operation) ||
    v.operation !== (e.request ? "ftp.start" : "ftp.stop") ||
    !uint(v.version) ||
    !uint(v.configVersion) ||
    !uint(v.identityVersion, 1) ||
    !hex(e.context.owner, 64) ||
    !hex(e.context.session, 64) ||
    v.configVersion !== e.context.version ||
    v.identityVersion !== e.context.identity ||
    !hex(v.digest, 64) ||
    !fresh(v.expires)
  )
    return null;
  const r = decodeFTPRecord(v.record);
  if (!r || r.name !== v.name) return null;
  if (v.operation === "ftp.stop") {
    if (
      !e.existing ||
      v.version < e.existing.revision ||
      JSON.stringify(r) !== JSON.stringify(e.existing)
    )
      return null;
  } else {
    const q = e.request;
    if (
      !q ||
      q.version !== v.version ||
      q.name !== v.name ||
      q.materialId !== r.materialId ||
      q.certificate !== r.certificate ||
      r.materialRevision !== e.context.version + 1 ||
      r.certificateSHA256 !== e.certificateSHA256 ||
      r.leafSHA256 !== e.leafSHA256 ||
      !e.usernames ||
      e.usernames.length !== r.subjects.length ||
      !e.usernames.every((u) => r.subjects.some((s) => s.username === u)) ||
      JSON.stringify({ ...r.config, ServiceID: "" }) !==
        JSON.stringify(q.config)
    )
      return null;
    if (e.existing) {
      const x = e.existing;
      if (
        x.phase !== "ready" ||
        r.phase !== x.phase ||
        r.enabled !== x.enabled ||
        r.revision !== x.revision ||
        r.ownerId !== x.ownerId ||
        r.identityEpoch !== x.identityEpoch ||
        r.resourceId !== x.resourceId ||
        JSON.stringify(r.subjects) !== JSON.stringify(x.subjects)
      )
        return null;
    } else if (r.phase !== "initializing" || r.revision !== 0 || r.enabled)
      return null;
  }
  return ftpCopy(v) as unknown as FTPReview;
}
export function decodeFTPStage(
  v: unknown,
  tls = false,
): FTPStage | FTPTLSStage | null {
  if (
    !exact(
      v,
      tls ? ["id", "expires", "fingerprint", "spki"] : ["id", "expires"],
    ) ||
    !hex(v.id, 48) ||
    !fresh(v.expires) ||
    (tls && (!hex(v.fingerprint, 64) || !hex(v.spki, 64)))
  )
    return null;
  return ftpCopy(v) as unknown as FTPStage;
}
/** Closed two-operation grammar; public state pseudonyms must be explicitly requested. */
export function decodeFTPJob(v: unknown, publicActor = false): Job | null {
  if (
    !exact(
      v,
      [
        "operation",
        "service",
        "planId",
        "id",
        "actor",
        "digest",
        "status",
        "version",
        "at",
      ],
      ["code"],
    ) ||
    !operation(v.operation) ||
    !named(v.service) ||
    !hex(v.planId, 48) ||
    !hex(v.id, 48) ||
    !hex(v.digest, 64) ||
    !uint(v.version) ||
    !utc(v.at) ||
    !(publicActor
      ? typeof v.actor === "string" && /^actor-[a-f0-9]{24}$/.test(v.actor)
      : hex(v.actor, 64))
  )
    return null;
  const coded = Object.hasOwn(v, "code");
  if (v.status === "running" || v.status === "succeeded") {
    if (coded) return null;
  } else if (v.status === "failed") {
    if (v.code !== "ftp_listener_unavailable") return null;
  } else if (v.status === "unknown") {
    if (
      ![
        "interrupted",
        "persistence_uncertain",
        "initialization_unconfirmed",
      ].includes(String(v.code))
    )
      return null;
  } else return null;
  return ftpCopy(v) as unknown as Job;
}
export function ftpReceipt(r: FTPReview, c: FTPContext): FTPReceipt {
  return {
    module: "ftp",
    planId: r.id,
    digest: r.digest,
    operation: r.operation,
    name: r.name,
    version: r.configVersion,
    moduleVersion: r.version,
    ownerStamp: c.owner,
    identityVersion: c.identity,
    actor: r.record.ownerId,
    resourceId: r.record.resourceId,
    recordDigest: r.record.digest,
    jobId: "",
    jobAt: "",
    state: "pending",
  };
}
export function ftpEvidenceKey(r: FTPReceipt): FTPEvidenceKey {
  return {
    module: r.module,
    planId: r.planId,
    digest: r.digest,
    operation: r.operation,
    version: r.version,
    moduleVersion: r.moduleVersion,
    ownerStamp: r.ownerStamp,
    identityVersion: r.identityVersion,
  };
}
export const ftpEvidenceSame = (a: FTPEvidenceKey, b: FTPEvidenceKey) =>
  JSON.stringify(ftpEvidenceKey(a as FTPReceipt)) ===
  JSON.stringify(ftpEvidenceKey(b as FTPReceipt));
export function ftpReceiptJob(e: FTPReceipt, v: unknown): Job | null {
  const j = decodeFTPJob(v);
  return j &&
    j.planId === e.planId &&
    j.digest === e.digest &&
    j.operation === e.operation &&
    j.service === e.name &&
    j.version === e.version &&
    j.actor === e.actor &&
    (!e.jobId || j.id === e.jobId) &&
    (!e.jobAt || j.at === e.jobAt)
    ? j
    : null;
}
const receiptKeys = [
  "module",
  "planId",
  "digest",
  "operation",
  "name",
  "version",
  "moduleVersion",
  "ownerStamp",
  "identityVersion",
  "actor",
  "resourceId",
  "recordDigest",
  "jobId",
  "jobAt",
  "state",
];
export function restoreFTPRecovery(v: unknown): FTPReceipt[] | null {
  if (v === null || v === undefined) return [];
  if (
    !exact(v, ["receipts"]) ||
    !Array.isArray(v.receipts) ||
    v.receipts.length > 32
  )
    return null;
  const seen = new Set<string>();
  for (const r of v.receipts) {
    if (
      !exact(r, receiptKeys) ||
      r.module !== "ftp" ||
      !hex(r.planId, 48) ||
      seen.has(r.planId) ||
      !hex(r.digest, 64) ||
      !operation(r.operation) ||
      !named(r.name) ||
      !uint(r.version) ||
      !uint(r.moduleVersion) ||
      !hex(r.ownerStamp, 64) ||
      !uint(r.identityVersion, 1) ||
      !hex(r.actor, 64) ||
      typeof r.resourceId !== "string" ||
      !/^ftp-[a-f0-9]{32}$/.test(r.resourceId) ||
      !hex(r.recordDigest, 64) ||
      !(
        (r.jobId === "" && r.jobAt === "") ||
        (hex(r.jobId, 48) && utc(r.jobAt))
      ) ||
      !["pending", "unknown"].includes(String(r.state))
    )
      return null;
    seen.add(r.planId);
  }
  return ftpCopy(v.receipts) as FTPReceipt[];
}
export function ftpContextSame(a: FTPContext, b: FTPContext): boolean {
  return (
    a.session === b.session &&
    a.owner === b.owner &&
    a.identity === b.identity &&
    a.version === b.version &&
    b.active &&
    b.current &&
    b.allowed &&
    !b.blocked
  );
}
export function ftpKeyBytes(value: string): boolean {
  return (
    value.length > 0 &&
    textEncoder.encode(value).length <= 4096 &&
    !/\p{Cs}/u.test(value) &&
    !value.startsWith("\uFEFF")
  );
}

export function ftpDecodeKey(bytes: Uint8Array): string {
  if (bytes.byteLength < 1 || bytes.byteLength > 4096)
    throw Error("ftp_invalid");
  const value = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  }).decode(bytes);
  if (!ftpKeyBytes(value)) throw Error("ftp_invalid");
  return value;
}

/** Unary adapter for shared complete public-state proof, never original-receipt settlement. */
export const decodeFTPPublicJob = (value: unknown): Job | null =>
  decodeFTPJob(value, true);

export type FTPAccountTarget = FTPSubject &
  Pick<FTPRecord, "name" | "revision" | "resourceId"> & {
    recordDigest: string;
  };
export type FTPAccountAction = "state" | "preview" | "suspend" | "cancel";
export type FTPAccountResult = FTPAccountTarget & {
  runId: string;
  reviewId?: string;
  expires?: number;
  state: "available" | "pending" | "review" | "draining" | "suspended";
};

export function decodeFTPAccount(
  v: unknown,
  target: FTPAccountTarget,
  action: FTPAccountAction,
  prior: FTPAccountResult | null,
): FTPAccountResult | null {
  const states = {
    state: ["available", "pending", "draining", "suspended"],
    preview: ["review"],
    cancel: ["available"],
    suspend: ["draining", "suspended"],
  };
  if (
    !obj(v) ||
    typeof v.state !== "string" ||
    !states[action].includes(v.state)
  )
    return null;
  const keys = [...Object.keys(target), "runId", "state"];
  if (v.state === "review") {
    keys.push("expires");
    if (!uint(v.expires, Date.now() + 1)) return null;
  }
  if (["review", "draining", "suspended"].includes(v.state)) {
    keys.push("reviewId");
    if (
      !hex(v.reviewId, 48) ||
      (prior?.reviewId && prior.reviewId !== v.reviewId)
    )
      return null;
  }
  if (
    !exact(v, keys) ||
    Object.entries(target).some(([key, value]) => v[key] !== value) ||
    !hex(v.runId, 48) ||
    (prior && prior.runId !== v.runId) ||
    (prior?.state === "suspended" && v.state !== "suspended") ||
    (prior?.state === "draining" &&
      !["draining", "suspended"].includes(v.state))
  )
    return null;
  return ftpCopy(v) as unknown as FTPAccountResult;
}
