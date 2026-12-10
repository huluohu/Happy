import {
  cloudflareRecordName,
  decodeCloudflareDNSSpec,
} from "./cloudflare-dns-model.ts";
import { nativeIPv6 } from "./backend-address.ts";
export const CLOUDFLARE_OPERATION = "ddns.cloudflare_update" as const;
export interface CloudflareIntent {
  provider: "cloudflare-v1";
  credentialRef: string;
  zoneId: string;
  recordId: string;
  recordName: string;
  recordType: "A" | "AAAA";
  before: string;
  after: string;
  configDigest: string;
}
export interface CloudflareJob {
  id: string;
  planId: string;
  operation: typeof CLOUDFLARE_OPERATION;
  service: string;
  actor: string;
  digest: string;
  status: "running" | "succeeded" | "unknown";
  code?: string;
  version: number;
  at: string;
  cloudflareDNS: CloudflareIntent;
}
export interface CloudflareAuditEntry {
  id: string;
  jobId: string;
  actor: string;
  service: string;
  action: typeof CLOUDFLARE_OPERATION;
  status: CloudflareJob["status"];
  at: string;
}
const bad = (): never => {
  throw Error("cloudflare_operation_invalid");
};
export function cloudflareObject(
  value: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !required.every((k) => Object.hasOwn(value, k)) ||
    Object.keys(value).some((k) => ![...required, ...optional].includes(k))
  )
    return bad();
  return value as Record<string, unknown>;
}
export function cloudflareHex(value: unknown, length: number): value is string {
  return (
    typeof value === "string" && new RegExp(`^[a-f0-9]{${length}}$`).test(value)
  );
}
export function cloudflareVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}
export function cloudflareServiceName(value: unknown): value is string {
  return (
    typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(value)
  );
}
// Strict RFC3339Nano scalar, retaining fractional nanoseconds for comparisons.
export function cloudflareInstant(value: unknown, utc = false): bigint | null {
  if (typeof value !== "string" || value.length > 35) return null;
  const m =
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(
      value,
    );
  if (!m || (utc && m[3] !== "Z")) return null;
  const wall = Date.parse(m[1] + "Z"),
    hours = Number(m[5] ?? 0),
    minutes = Number(m[6] ?? 0);
  if (
    !Number.isFinite(wall) ||
    new Date(wall).toISOString().slice(0, 19) !== m[1] ||
    hours > 23 ||
    minutes > 59
  )
    return null;
  return (
    BigInt(wall - (hours * 60 + minutes) * (m[4] === "-" ? -1 : 1) * 60000) *
      1000000n +
    BigInt((m[2] ?? "").padEnd(9, "0"))
  );
}
export function cloudflareProviderIP(
  type: string,
  value: unknown,
): value is string {
  if (typeof value !== "string") return false;
  if (type === "AAAA") return nativeIPv6(value) !== undefined;
  return (
    type === "A" &&
    value.split(".").length === 4 &&
    value
      .split(".")
      .every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255)
  );
}
export function decodeCloudflareIntent(value: unknown): CloudflareIntent {
  const v = cloudflareObject(value, [
    "provider",
    "credentialRef",
    "zoneId",
    "recordId",
    "recordName",
    "recordType",
    "before",
    "after",
    "configDigest",
  ]);
  if (
    !Object.values(v).every((x) => typeof x === "string") ||
    !cloudflareHex(v.configDigest, 64)
  )
    return bad();
  const c = decodeCloudflareDNSSpec({
    kind: "ddns",
    name: "evidence",
    listen: "",
    target: "",
    enabled: false,
    cloudflareDNS: {
      provider: v.provider,
      credentialRef: v.credentialRef,
      zoneId: v.zoneId,
      recordId: v.recordId,
      recordName: v.recordName,
      recordType: v.recordType,
      content: v.after,
    },
  }).cloudflareDNS;
  if (!cloudflareProviderIP(c.recordType, v.before)) return bad();
  return {
    provider: "cloudflare-v1",
    credentialRef: c.credentialRef,
    zoneId: c.zoneId,
    recordId: c.recordId,
    recordName: c.recordName,
    recordType: c.recordType,
    before: v.before,
    after: c.content,
    configDigest: v.configDigest,
  };
}
export function decodeCloudflareJob(
  value: unknown,
  projection: "public" | "receipt",
): CloudflareJob {
  const v = cloudflareObject(
    value,
    [
      "id",
      "planId",
      "operation",
      "service",
      "actor",
      "digest",
      "status",
      "version",
      "at",
      "cloudflareDNS",
    ],
    ["code"],
  );
  if (
    !cloudflareHex(v.id, 48) ||
    !cloudflareHex(v.planId, 48) ||
    v.operation !== CLOUDFLARE_OPERATION ||
    !cloudflareServiceName(v.service) ||
    !cloudflareHex(v.digest, 64) ||
    !cloudflareVersion(v.version) ||
    cloudflareInstant(v.at, true) === null ||
    v.at === "0001-01-01T00:00:00Z" ||
    typeof v.actor !== "string" ||
    (projection === "public"
      ? !/^actor-[a-f0-9]{24}$/.test(v.actor)
      : !cloudflareHex(v.actor, 64))
  )
    return bad();
  if (
    v.status === "running"
      ? Object.hasOwn(v, "code")
      : v.status === "succeeded"
        ? v.code !== "ddns_provider_response_verified"
        : v.status === "unknown"
          ? ![
              "ddns_provider_unknown",
              "persistence_uncertain",
              "interrupted",
            ].includes(v.code as string)
          : true
  )
    return bad();
  const metadata = decodeCloudflareIntent(v.cloudflareDNS);
  return { ...v, cloudflareDNS: metadata } as unknown as CloudflareJob;
}
export function decodeCloudflareAuditEntry(
  value: unknown,
): CloudflareAuditEntry {
  const v = cloudflareObject(value, [
    "id",
    "jobId",
    "actor",
    "service",
    "action",
    "status",
    "at",
  ]);
  if (
    typeof v.id !== "string" ||
    !/^event-[a-f0-9]{24}$/.test(v.id) ||
    typeof v.jobId !== "string" ||
    !/^job-[a-f0-9]{24}$/.test(v.jobId) ||
    typeof v.actor !== "string" ||
    !/^actor-[a-f0-9]{24}$/.test(v.actor) ||
    !cloudflareServiceName(v.service) ||
    v.action !== CLOUDFLARE_OPERATION ||
    !["running", "succeeded", "unknown"].includes(v.status as string) ||
    cloudflareInstant(v.at, true) === null ||
    v.at === "0001-01-01T00:00:00Z"
  )
    return bad();
  return { ...v } as unknown as CloudflareAuditEntry;
}

export interface CloudflareReview {
  id: string;
  operation: typeof CLOUDFLARE_OPERATION;
  service: string;
  version: number;
  identityVersion: number;
  digest: string;
  expires: string;
  provider: "cloudflare-v1";
  origin: "https://api.cloudflare.com";
  credentialRef: string;
  zoneId: string;
  recordId: string;
  recordName: string;
  recordType: "A" | "AAAA";
  before: string;
  after: string;
  observedAt: string;
  noOp: boolean;
  externalCAS: false;
}
export function decodeCloudflareReview(value: unknown): CloudflareReview {
  const v = cloudflareObject(value, [
    "id",
    "operation",
    "service",
    "version",
    "identityVersion",
    "digest",
    "expires",
    "provider",
    "origin",
    "credentialRef",
    "zoneId",
    "recordId",
    "recordName",
    "recordType",
    "before",
    "after",
    "observedAt",
    "noOp",
    "externalCAS",
  ]);
  const expires = cloudflareInstant(v.expires),
    observed = cloudflareInstant(v.observedAt, true);
  if (
    !cloudflareHex(v.id, 48) ||
    v.operation !== CLOUDFLARE_OPERATION ||
    !cloudflareServiceName(v.service) ||
    !cloudflareVersion(v.version) ||
    !cloudflareVersion(v.identityVersion) ||
    !cloudflareHex(v.digest, 64) ||
    expires === null ||
    observed === null ||
    expires <= observed ||
    v.origin !== "https://api.cloudflare.com" ||
    v.externalCAS !== false ||
    typeof v.noOp !== "boolean" ||
    v.noOp !== (v.before === v.after)
  )
    return bad();
  decodeCloudflareIntent({
    provider: v.provider,
    credentialRef: v.credentialRef,
    zoneId: v.zoneId,
    recordId: v.recordId,
    recordName: v.recordName,
    recordType: v.recordType,
    before: v.before,
    after: v.after,
    configDigest: "0".repeat(64),
  });
  return { ...v } as unknown as CloudflareReview;
}
export interface CloudflareUnresolvedView {
  id: string;
  service: string;
  recordName: string;
  recordType: "A" | "AAAA";
  after: string;
  at: string;
}

export interface CloudflareCapability {
  available: boolean;
  provider: "cloudflare-v1";
  credentials: { ref: string; zoneId: string }[];
  maxConcurrent: 2;
  recentUnresolved?: CloudflareUnresolvedView[];
}
export function decodeCloudflareCapability(
  value: unknown,
): CloudflareCapability {
  const v = cloudflareObject(
    value,
    ["available", "provider", "credentials", "maxConcurrent"],
    ["recentUnresolved"],
  );
  if (
    typeof v.available !== "boolean" ||
    v.provider !== "cloudflare-v1" ||
    v.maxConcurrent !== 2 ||
    !Array.isArray(v.credentials) ||
    v.credentials.length > 16 ||
    v.available !== v.credentials.length > 0
  )
    return bad();
  const seen = new Set<string>();
  const credentials = v.credentials.map((item) => {
    const c = cloudflareObject(item, ["ref", "zoneId"]);
    if (
      typeof c.ref !== "string" ||
      !/^[a-z][a-z0-9-]{0,31}$/.test(c.ref) ||
      !cloudflareHex(c.zoneId, 32) ||
      seen.has(c.ref)
    )
      return bad();
    seen.add(c.ref);
    return { ref: c.ref, zoneId: c.zoneId };
  });
  let recentUnresolved: CloudflareUnresolvedView[] | undefined;
  if (Object.hasOwn(v, "recentUnresolved")) {
    if (
      !v.available ||
      !Array.isArray(v.recentUnresolved) ||
      v.recentUnresolved.length < 1 ||
      v.recentUnresolved.length > 8
    )
      return bad();
    const ids = new Set<string>();
    recentUnresolved = v.recentUnresolved.map((item) => {
      const r = cloudflareObject(item, [
        "id",
        "service",
        "recordName",
        "recordType",
        "after",
        "at",
      ]);
      if (
        !cloudflareHex(r.id, 48) ||
        ids.has(r.id) ||
        !cloudflareServiceName(r.service) ||
        typeof r.recordName !== "string" ||
        !cloudflareRecordName(r.recordName) ||
        (r.recordType !== "A" && r.recordType !== "AAAA") ||
        !cloudflareProviderIP(r.recordType, r.after) ||
        cloudflareInstant(r.at, true) === null
      )
        return bad();
      ids.add(r.id);
      return r as unknown as CloudflareUnresolvedView;
    });
  }
  return {
    available: v.available,
    provider: "cloudflare-v1",
    maxConcurrent: 2,
    credentials,
    ...(recentUnresolved ? { recentUnresolved } : {}),
  };
}
export interface CloudflareCurrent {
  jobId: string;
  operationStatus: "unknown";
  observedAt: string;
  content: string;
  matchesTarget: boolean;
  historicalOutcome: "unknown";
}
export function decodeCloudflareCurrent(
  value: unknown,
  job: CloudflareJob | CloudflareUnresolvedView,
): CloudflareCurrent {
  const v = cloudflareObject(value, [
    "jobId",
    "operationStatus",
    "observedAt",
    "content",
    "matchesTarget",
    "historicalOutcome",
  ]);
  const knownJob = "cloudflareDNS" in job ? job : null;
  const target = "cloudflareDNS" in job ? job.cloudflareDNS : job;
  if (
    (knownJob !== null && knownJob.status !== "unknown") ||
    v.jobId !== job.id ||
    v.operationStatus !== "unknown" ||
    v.historicalOutcome !== "unknown" ||
    cloudflareInstant(v.observedAt, true) === null ||
    !cloudflareProviderIP(target.recordType, v.content) ||
    typeof v.matchesTarget !== "boolean" ||
    v.matchesTarget !== (v.content === target.after)
  )
    return bad();
  return { ...v } as unknown as CloudflareCurrent;
}
