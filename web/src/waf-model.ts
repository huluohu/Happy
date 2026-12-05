import type { Spec } from "./api.ts";
import type { ReceiptEvidence } from "./receipt-proof.ts";
import { receiptProof } from "./receipt-proof.ts";
import { decodeWAFJob, WAF_OPERATION, type WAFJob } from "./waf-job-model.ts";
export const WAF_ENGINE = "coraza-v3.8.1" as const;
export const WAF_POLICY = "coraza-typed-v1" as const;
export const WAF_RECEIPT_LIMIT = 64;
export const WAF_OPERATORS = [
  "detectSQLi",
  "detectXSS",
  "rx",
  "contains",
  "streq",
  "beginsWith",
  "endsWith",
] as const;
export const WAF_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
] as const;
export const WAF_VARIABLES: Record<number, readonly string[]> = {
  1: ["REQUEST_URI", "REQUEST_METHOD", "REQUEST_HEADERS", "REMOTE_ADDR"],
  2: [
    "REQUEST_URI",
    "REQUEST_METHOD",
    "REQUEST_HEADERS",
    "REMOTE_ADDR",
    "ARGS",
    "ARGS_GET",
    "ARGS_POST",
    "REQUEST_BODY",
  ],
  3: ["RESPONSE_STATUS", "RESPONSE_HEADERS"],
  4: ["RESPONSE_STATUS", "RESPONSE_HEADERS", "RESPONSE_BODY"],
};
export interface WAFRule {
  id: number;
  phase: number;
  variable: string;
  operator: string;
  pattern?: string;
}
export interface WAFException {
  method: string;
  path: string;
  ruleIDs: number[];
  reason: string;
}
export interface WAFPolicy {
  version: typeof WAF_POLICY;
  mode: "detect" | "enforce";
  rules: WAFRule[];
  exceptions?: WAFException[];
  maxRequestBytes: number;
  maxResponseBytes: number;
  maxHeaderBytes: number;
  maxConcurrent: number;
  timeoutMillis: number;
}
export interface WAFResult {
  digest: string;
  mode: string;
  blocked: boolean;
  matches: { ruleID: number; phase: number }[];
  excepted?: number[];
  code?: string;
}
export interface WAFVersion {
  revision: number;
  digest: string;
  specDigest: string;
  policy: WAFPolicy;
}
export type WAFStatus =
  | "unconfigured"
  | "disabled"
  | "stopped"
  | "approval_required"
  | "active"
  | "recovery_required"
  | "restart_locked"
  | "unknown"
  | "orphan_locked";
export interface WAFView {
  service: string;
  version: number;
  enabled: boolean;
  status: WAFStatus;
  digest: string;
  engine: typeof WAF_ENGINE;
  revision: number;
  historyLimit: 8;
  versions: WAFVersion[];
  requests: number;
  blocked: number;
  last: WAFResult;
  restartLocked: boolean;
  ledgerRemaining: number;
}
export interface WAFStage {
  id: string;
  service: string;
  digest: string;
  version: number;
  expires: string;
}
export interface WAFReview {
  restartRestore: boolean;
  service: string;
  enabled: boolean;
  digest: string;
  engine: typeof WAF_ENGINE;
  mode: "detect" | "enforce";
  rules: number;
  exceptions: number;
  specDigest: string;
  rollbackRevision?: number;
  policy: WAFPolicy;
}
export interface WAFPlan {
  id: string;
  actor: string;
  operation: typeof WAF_OPERATION;
  identityVersion: number;
  version: number;
  before: Spec;
  after: Spec;
  expires: string;
  digest: string;
  cancelled: false;
  waf: WAFReview;
}
export interface WAFExpectedReview {
  service: Spec;
  version: number;
  identityVersion: number;
  enabled: boolean;
  policy: WAFPolicy;
  policyDigest: string;
  restartRestore: boolean;
  rollbackRevision: number;
}
export interface WAFContext {
  session: string;
  owner: string;
  identity: number;
  version: number;
  active: boolean;
  current: boolean;
  allowed: boolean;
  blocked: boolean;
}
export interface WAFEvidenceKey extends ReceiptEvidence {
  module: "waf";
  operation: typeof WAF_OPERATION;
  service: string;
}
export interface WAFReceipt extends WAFEvidenceKey {
  jobId: string;
  jobAt: string;
  state: "pending" | "unknown";
}
export interface WAFRecovery {
  receipts: WAFReceipt[];
}
export interface WAFRestartRecoveryProof {
  read: WAFView;
  service: Spec;
  readContext: WAFContext;
  context: WAFContext;
  receipts: readonly WAFReceipt[];
  fresh: boolean;
}
export interface WAFRestartRecoveryIntent {
  service: string;
  spec: Spec;
  read: WAFView;
  context: WAFContext;
  originals: WAFEvidenceKey[];
}
export class WAFInputError extends Error {
  field: string;
  constructor(field = "") {
    super("waf_invalid");
    this.field = field;
  }
}
const invalid = (field = ""): never => {
  throw new WAFInputError(field);
};
export const wafCopy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function stable(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
  if (v && typeof v === "object")
    return (
      "{" +
      Object.keys(v)
        .sort()
        .map(
          (k) =>
            JSON.stringify(k) + ":" + stable((v as Record<string, unknown>)[k]),
        )
        .join(",") +
      "}"
    );
  return JSON.stringify(v) ?? "undefined";
}
export const wafSame = (a: unknown, b: unknown) => stable(a) === stable(b);
const integer = (
  v: unknown,
  min: number,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const serviceName = (v: unknown): v is string =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v);
function wireInstant(v: unknown, offset: boolean): v is string {
  if (typeof v !== "string") return false;
  const m =
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(
      v,
    );
  if (
    !m ||
    +m[1]! < 1 ||
    (!offset && m[7] !== "Z") ||
    !Number.isFinite(Date.parse(v))
  )
    return false;
  const wall = new Date(0);
  wall.setUTCFullYear(+m[1]!, +m[2]! - 1, +m[3]!);
  wall.setUTCHours(+m[4]!, +m[5]!, +m[6]!, 0);
  return [
    wall.getUTCFullYear(),
    wall.getUTCMonth() + 1,
    wall.getUTCDate(),
    wall.getUTCHours(),
    wall.getUTCMinutes(),
    wall.getUTCSeconds(),
  ].every((n, i) => n === +m[i + 1]!);
}
const instant = (v: unknown): v is string => wireInstant(v, false);
const expiryInstant = (v: unknown): v is string => wireInstant(v, true);

function exact(
  value: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return invalid();
  const v = value as Record<string, unknown>;
  if (
    !required.every((k) => Object.hasOwn(v, k)) ||
    Object.keys(v).some((k) => !required.includes(k) && !optional.includes(k))
  )
    return invalid();
  return v;
}
export function wafPolicyDraft(): WAFPolicy {
  return {
    version: WAF_POLICY,
    mode: "detect",
    rules: [{ id: 1001, phase: 2, variable: "ARGS", operator: "detectSQLi" }],
    maxRequestBytes: 65536,
    maxResponseBytes: 65536,
    maxHeaderBytes: 8192,
    maxConcurrent: 4,
    timeoutMillis: 1000,
  };
}
export function parseWAFPolicy(value: unknown): WAFPolicy {
  const p = exact(
    value,
    [
      "version",
      "mode",
      "rules",
      "maxRequestBytes",
      "maxResponseBytes",
      "maxHeaderBytes",
      "maxConcurrent",
      "timeoutMillis",
    ],
    ["exceptions"],
  );
  if (p.version !== WAF_POLICY) return invalid("waf-policy-version");
  if (p.mode !== "detect" && p.mode !== "enforce") return invalid("waf-mode");
  for (const [key, min, max] of [
    ["maxRequestBytes", 1, 1048576],
    ["maxResponseBytes", 1, 1048576],
    ["maxHeaderBytes", 1024, 32768],
    ["maxConcurrent", 1, 16],
    ["timeoutMillis", 10, 5000],
  ] as const)
    if (!integer(p[key], min, max)) return invalid("waf-" + key);
  if (!Array.isArray(p.rules) || p.rules.length < 1 || p.rules.length > 64)
    return invalid("waf-rules");
  const ids = new Set<number>();
  const rules = p.rules.map((value, index) => {
    const r = exact(
      value,
      ["id", "phase", "variable", "operator"],
      ["pattern"],
    );
    const field = (key: string) => `waf-rule-${index}-${key}`;
    if (!integer(r.id, 1000, 99999999) || ids.has(r.id))
      return invalid(field("id"));
    ids.add(r.id);
    if (!integer(r.phase, 1, 4)) return invalid(field("phase"));
    if (
      typeof r.variable !== "string" ||
      !WAF_VARIABLES[r.phase]?.includes(r.variable)
    )
      return invalid(field("variable"));
    if (
      typeof r.operator !== "string" ||
      !(WAF_OPERATORS as readonly string[]).includes(r.operator)
    )
      return invalid(field("operator"));
    const pattern = r.pattern ?? "";
    if (
      typeof pattern !== "string" ||
      pattern.length > 512 ||
      /[^\x20-\x7e]|["\\]/.test(pattern) ||
      pattern.includes("%{")
    )
      return invalid(field("pattern"));
    const detection = r.operator === "detectSQLi" || r.operator === "detectXSS";
    if (detection ? pattern !== "" : pattern === "")
      return invalid(field("pattern"));
    return {
      id: r.id,
      phase: r.phase,
      variable: r.variable,
      operator: r.operator,
      ...(pattern ? { pattern } : {}),
    } as WAFRule;
  });
  if (Object.hasOwn(p, "exceptions") && !Array.isArray(p.exceptions))
    return invalid("waf-exceptions");
  const raw = p.exceptions ?? [];
  if (!Array.isArray(raw) || raw.length > 8) return invalid("waf-exceptions");
  const routes = new Set<string>();
  const exceptions = raw.map((value, index) => {
    const x = exact(value, ["method", "path", "ruleIDs", "reason"]);
    const field = (key: string) => `waf-exception-${index}-${key}`;
    if (
      typeof x.method !== "string" ||
      !(WAF_METHODS as readonly string[]).includes(x.method)
    )
      return invalid(field("method"));
    if (
      typeof x.path !== "string" ||
      x.path.length > 1024 ||
      !x.path.startsWith("/") ||
      /[\p{Cc}\s%?#\\]/u.test(x.path) ||
      x.path.includes("//") ||
      x.path.split("/").some((p) => p === "." || p === "..")
    )
      return invalid(field("path"));
    if (
      typeof x.reason !== "string" ||
      !x.reason ||
      x.reason.length > 256 ||
      /[^\x20-\x7e]/.test(x.reason)
    )
      return invalid(field("reason"));
    if (
      !Array.isArray(x.ruleIDs) ||
      x.ruleIDs.length < 1 ||
      x.ruleIDs.length > 16 ||
      x.ruleIDs.some((id) => !integer(id, 1000, 99999999) || !ids.has(id)) ||
      new Set(x.ruleIDs).size !== x.ruleIDs.length
    )
      return invalid(field("ruleIDs"));
    const route = x.method + " " + x.path;
    if (routes.has(route)) return invalid(field("path"));
    routes.add(route);
    return {
      method: x.method,
      path: x.path,
      ruleIDs: [...x.ruleIDs] as number[],
      reason: x.reason,
    } as WAFException;
  });
  return {
    version: WAF_POLICY,
    mode: p.mode,
    rules,
    ...(exceptions.length ? { exceptions } : {}),
    maxRequestBytes: p.maxRequestBytes as number,
    maxResponseBytes: p.maxResponseBytes as number,
    maxHeaderBytes: p.maxHeaderBytes as number,
    maxConcurrent: p.maxConcurrent as number,
    timeoutMillis: p.timeoutMillis as number,
  };
}
export function wafEligibleService(value: unknown): value is Spec {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const s = value as Record<string, unknown>;
  return (
    serviceName(s.name) &&
    s.kind === "http" &&
    (s.httpAction === undefined ||
      s.httpAction === "" ||
      s.httpAction === "proxy") &&
    s.webSocket !== true &&
    s.httpTransfer == null &&
    s.grpc == null &&
    s.httpText == null &&
    (s.httpRedirectURL === undefined || s.httpRedirectURL === "")
  );
}
export function parseWAFView(
  value: unknown,
  service: string,
  version: number,
): WAFView {
  const v = exact(value, [
    "service",
    "version",
    "enabled",
    "status",
    "digest",
    "engine",
    "revision",
    "historyLimit",
    "versions",
    "requests",
    "blocked",
    "last",
    "restartLocked",
    "ledgerRemaining",
  ]);
  if (
    !serviceName(v.service) ||
    v.service !== service ||
    v.version !== version ||
    !integer(v.version, 0) ||
    typeof v.enabled !== "boolean" ||
    v.engine !== WAF_ENGINE ||
    typeof v.restartLocked !== "boolean" ||
    !integer(v.ledgerRemaining, 0, 16) ||
    v.historyLimit !== 8 ||
    !integer(v.revision, 0) ||
    !integer(v.requests, 0) ||
    !integer(v.blocked, 0) ||
    v.blocked > v.requests ||
    !Array.isArray(v.versions) ||
    v.versions.length > 8
  )
    return invalid();
  const statuses: WAFStatus[] = [
    "unconfigured",
    "disabled",
    "stopped",
    "approval_required",
    "active",
    "recovery_required",
    "restart_locked",
    "unknown",
    "orphan_locked",
  ];
  if (!statuses.includes(v.status as WAFStatus)) return invalid();
  let previous = 0;
  const versions = v.versions.map((raw) => {
    const h = exact(raw, ["revision", "digest", "specDigest", "policy"]);
    if (
      !integer(h.revision, 1, version) ||
      h.revision <= previous ||
      !hex(h.digest, 64) ||
      !hex(h.specDigest, 64)
    )
      return invalid();
    previous = h.revision;
    return {
      revision: h.revision,
      digest: h.digest,
      specDigest: h.specDigest,
      policy: parseWAFPolicy(h.policy),
    };
  });
  const lastVersion = versions.at(-1);
  if (
    lastVersion
      ? v.revision !== lastVersion.revision || v.digest !== lastVersion.digest
      : v.revision !== 0 || v.digest !== ""
  )
    return invalid();
  if (
    ["restart_locked", "unknown", "orphan_locked"].includes(
      v.status as string,
    ) !== v.restartLocked
  )
    return invalid();
  if (
    (v.status === "active" && (!v.enabled || !lastVersion)) ||
    (v.status === "disabled" && (v.enabled || !lastVersion)) ||
    (["stopped", "approval_required"].includes(v.status as string) &&
      (!v.enabled || !lastVersion)) ||
    (v.status === "restart_locked" && !lastVersion) ||
    (["unconfigured", "orphan_locked"].includes(v.status as string) &&
      (v.enabled || lastVersion))
  )
    return invalid();
  const r = exact(
    v.last,
    ["digest", "mode", "blocked", "matches"],
    ["excepted", "code"],
  );
  if (
    typeof r.blocked !== "boolean" ||
    (r.digest !== "" && r.digest !== v.digest) ||
    (r.mode !== "" && r.mode !== lastVersion?.policy.mode) ||
    (r.matches !== null && !Array.isArray(r.matches))
  )
    return invalid();
  const rawMatches = r.matches ?? [];
  if (!Array.isArray(rawMatches) || rawMatches.length > 64) return invalid();
  const matches = rawMatches.map((raw) => {
    const m = exact(raw, ["ruleID", "phase"]);
    if (
      !integer(m.ruleID, 1000, 99999999) ||
      !integer(m.phase, 1, 4) ||
      !lastVersion?.policy.rules.some(
        (rule) => rule.id === m.ruleID && rule.phase === m.phase,
      )
    )
      return invalid();
    return { ruleID: m.ruleID, phase: m.phase };
  });
  if (
    Object.hasOwn(r, "excepted") &&
    (!Array.isArray(r.excepted) ||
      r.excepted.length > 16 ||
      r.excepted.some(
        (id) =>
          !integer(id, 1000, 99999999) ||
          !lastVersion?.policy.rules.some((rule) => rule.id === id),
      ) ||
      new Set(r.excepted).size !== r.excepted.length)
  )
    return invalid();
  if (
    Object.hasOwn(r, "code") &&
    ![
      "waf_budget_exhausted",
      "waf_canceled",
      "waf_protocol_unsupported",
      "waf_unavailable",
    ].includes(r.code as string)
  )
    return invalid();
  return wafCopy({
    ...v,
    versions,
    last: { ...r, matches },
  }) as unknown as WAFView;
}
export function parseWAFStage(
  value: unknown,
  service: string,
  version: number,
): WAFStage {
  const v = exact(value, ["id", "service", "digest", "version", "expires"]);
  if (
    !hex(v.id, 48) ||
    v.service !== service ||
    !serviceName(v.service) ||
    !hex(v.digest, 64) ||
    v.version !== version ||
    !expiryInstant(v.expires) ||
    Date.parse(v.expires) <= Date.now()
  )
    return invalid();
  return wafCopy(v) as unknown as WAFStage;
}
export function parseWAFPlan(
  value: unknown,
  expected: WAFExpectedReview,
): WAFPlan {
  const v = exact(value, [
    "id",
    "actor",
    "operation",
    "identityVersion",
    "version",
    "before",
    "after",
    "expires",
    "digest",
    "cancelled",
    "waf",
  ]);
  if (
    !hex(v.id, 48) ||
    !hex(v.actor, 64) ||
    v.operation !== WAF_OPERATION ||
    v.version !== expected.version ||
    v.identityVersion !== expected.identityVersion ||
    !wafEligibleService(v.after) ||
    !wafSame(v.after, expected.service) ||
    !wafSame(v.before, expected.service) ||
    !expiryInstant(v.expires) ||
    Date.parse(v.expires) <= Date.now() ||
    !hex(v.digest, 64) ||
    v.cancelled !== false
  )
    return invalid();
  const r = exact(
    v.waf,
    [
      "restartRestore",
      "service",
      "enabled",
      "digest",
      "engine",
      "mode",
      "rules",
      "exceptions",
      "specDigest",
      "policy",
    ],
    ["rollbackRevision"],
  );
  const policy = parseWAFPolicy(r.policy);
  if (
    r.service !== expected.service.name ||
    r.enabled !== expected.enabled ||
    r.digest !== expected.policyDigest ||
    !hex(r.digest, 64) ||
    r.engine !== WAF_ENGINE ||
    r.mode !== policy.mode ||
    r.rules !== policy.rules.length ||
    r.exceptions !== (policy.exceptions?.length ?? 0) ||
    !hex(r.specDigest, 64) ||
    r.restartRestore !== expected.restartRestore ||
    (r.rollbackRevision ?? 0) !== expected.rollbackRevision ||
    !wafSame(policy, parseWAFPolicy(expected.policy)) ||
    (Object.hasOwn(r, "rollbackRevision") && !integer(r.rollbackRevision, 1))
  )
    return invalid();
  return wafCopy({ ...v, waf: { ...r, policy } }) as unknown as WAFPlan;
}
export function wafContextSame(a: WAFContext, b: WAFContext): boolean {
  return (
    a.session === b.session &&
    a.owner === b.owner &&
    a.identity === b.identity &&
    a.version === b.version &&
    a.active === b.active &&
    a.current === b.current &&
    a.allowed === b.allowed &&
    a.blocked === b.blocked
  );
}
export function wafDetachedReceipt(
  plan: WAFPlan,
  context: WAFContext,
): WAFReceipt {
  if (
    !hex(context.owner, 64) ||
    !integer(context.identity, 1) ||
    plan.version !== context.version ||
    plan.identityVersion !== context.identity
  )
    return invalid();
  return {
    module: "waf",
    planId: plan.id,
    digest: plan.digest,
    operation: WAF_OPERATION,
    service: plan.after.name,
    version: plan.version + 1,
    ownerStamp: context.owner,
    identityVersion: context.identity,
    jobId: "",
    jobAt: "",
    state: "pending",
  };
}
export function wafReceiptKey(r: WAFReceipt): WAFEvidenceKey {
  return {
    module: "waf",
    planId: r.planId,
    digest: r.digest,
    operation: WAF_OPERATION,
    service: r.service,
    version: r.version,
    ownerStamp: r.ownerStamp,
    identityVersion: r.identityVersion,
  };
}
export function wafReceiptJob(
  r: WAFReceipt,
  value: unknown,
  c: WAFContext,
): WAFJob | null {
  if (
    !restoreWAFRecovery({ receipts: [r] }) ||
    !integer(c.identity, 1) ||
    !hex(c.owner, 64)
  )
    return null;
  const j = decodeWAFJob(value);
  if (
    !j ||
    j.service !== r.service ||
    (r.jobId && r.jobId !== j.id) ||
    (r.jobAt && r.jobAt !== j.at)
  )
    return null;
  const base: ReceiptEvidence = {
    module: r.module,
    planId: r.planId,
    digest: r.digest,
    operation: r.operation,
    version: r.version,
    ownerStamp: r.ownerStamp,
    identityVersion: r.identityVersion,
  };
  return receiptProof(
    base,
    [j],
    { ownerStamp: c.owner, identityVersion: c.identity },
    decodeWAFJob,
  ) === "succeeded" ||
    (j.status === "unknown" &&
      c.owner === r.ownerStamp &&
      c.identity >= r.identityVersion &&
      j.planId === r.planId &&
      j.digest === r.digest &&
      j.version === r.version)
    ? j
    : null;
}
export function restoreWAFRecovery(value: unknown): WAFReceipt[] | null {
  try {
    if (value === null || value === undefined) return [];
    const v = exact(value, ["receipts"]);
    if (!Array.isArray(v.receipts) || v.receipts.length > WAF_RECEIPT_LIMIT)
      return null;
    const seen = new Set<string>();
    return v.receipts.map((raw) => {
      const r = exact(raw, [
        "module",
        "planId",
        "digest",
        "operation",
        "service",
        "version",
        "ownerStamp",
        "identityVersion",
        "jobId",
        "jobAt",
        "state",
      ]);
      if (
        r.module !== "waf" ||
        r.operation !== WAF_OPERATION ||
        !hex(r.planId, 48) ||
        !hex(r.digest, 64) ||
        !serviceName(r.service) ||
        !integer(r.version, 1) ||
        !hex(r.ownerStamp, 64) ||
        !integer(r.identityVersion, 1) ||
        (r.state !== "pending" && r.state !== "unknown") ||
        typeof r.jobId !== "string" ||
        typeof r.jobAt !== "string" ||
        (r.jobId === ""
          ? r.jobAt !== ""
          : !hex(r.jobId, 48) || !instant(r.jobAt))
      )
        return invalid();
      const key = stable(wafReceiptKey(r as unknown as WAFReceipt));
      if (seen.has(key)) return invalid();
      seen.add(key);
      return { ...r, state: "unknown" } as unknown as WAFReceipt;
    });
  } catch {
    return null;
  }
}
export function canPrepareRestartRecovery(p: WAFRestartRecoveryProof): boolean {
  try {
    const read = parseWAFView(p.read, p.service.name, p.context.version);
    if (
      !restoreWAFRecovery({ receipts: p.receipts }) ||
      ![p.readContext, p.context].every(
        (c) =>
          hex(c.session, 64) &&
          hex(c.owner, 64) &&
          integer(c.identity, 1) &&
          integer(c.version, 0) &&
          [c.active, c.current, c.allowed, c.blocked].every(
            (v) => typeof v === "boolean",
          ),
      )
    )
      return false;
    return (
      p.fresh &&
      read.restartLocked &&
      ["restart_locked", "unknown"].includes(read.status) &&
      read.ledgerRemaining > 0 &&
      wafEligibleService(p.service) &&
      wafContextSame(p.readContext, p.context) &&
      hex(p.context.session, 64) &&
      hex(p.context.owner, 64) &&
      integer(p.context.identity, 1) &&
      p.context.active &&
      p.context.current &&
      p.context.allowed &&
      !p.context.blocked &&
      p.receipts.length > 0 &&
      p.receipts.length < WAF_RECEIPT_LIMIT &&
      p.receipts.every(
        (r) =>
          r.service === p.service.name &&
          r.ownerStamp === p.context.owner &&
          r.identityVersion <= p.context.identity,
      )
    );
  } catch {
    return false;
  }
}
export function wafRestartRecoveryIntent(
  p: WAFRestartRecoveryProof,
): WAFRestartRecoveryIntent | null {
  return canPrepareRestartRecovery(p)
    ? {
        service: p.service.name,
        spec: wafCopy(p.service),
        read: wafCopy(p.read),
        context: { ...p.context },
        originals: p.receipts.map(wafReceiptKey),
      }
    : null;
}
// Verified ExecuteWAF pre-commit branches only. Missing/consumed/idempotent or
// unrecognized outcomes never erase a dispatched attempt's unknown evidence.
export function wafDefiniteRejection(code: string, status?: unknown): boolean {
  if (status === 401) return code === "unauthorized";
  if (status === 403)
    return code === "forbidden" || code === "approval_binding";
  if (status === 409) return code === "config_conflict";
  return (
    status === 400 &&
    [
      "invalid_key",
      "approval_expired",
      "capacity",
      "cancelled",
      "identity_uninitialized",
      "waf_invalid",
      "waf_protocol_unsupported",
      "waf_restart_locked",
      "storage_limit",
    ].includes(code)
  );
}

// Raw canonical transport only. The component owns one auth transaction per HTTP.
export type WAFRequest = (
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  onDispatch?: () => boolean | void,
) => Promise<unknown>;
