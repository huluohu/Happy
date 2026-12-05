// Closed M22 public protocol. This file grants no authority; native/core own
// credentials, fixed origin/argv and the original issued-session approval.
export type CloudflaredOperation =
  | "cloudflared.prepare"
  | "cloudflared.start"
  | "cloudflared.stop";
export type CloudflaredAction =
  | "status"
  | "prepare/preview"
  | "prepare/execute"
  | "prepare/cancel"
  | "prepare/receipt"
  | "live/preview"
  | "live/execute"
  | "live/cancel"
  | "live/receipt";
export interface CloudflaredContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  configVersion: number;
}
export interface CloudflaredDefinition {
  tunnelID: string;
  hostname: string;
  origin: string;
  originHost: string;
}
export interface CloudflaredComponent {
  modified: boolean;
  candidateSourceCommit?: string;
  version: string;
  sha256: string;
  platform: string;
  sourceURL: string;
  licenseURL: string;
  liveQualified: false;
}
export interface CloudflaredService {
  name: string;
  sourceService: string;
  definition: CloudflaredDefinition;
  revision: number;
  runtime: "unavailable" | "closed" | "unknown" | "not_connected";
  blockedReason: string;
  planID: string;
  jobID: string;
  digest: string;
}
export interface CloudflaredStatus {
  version: number;
  configVersion: number;
  componentAvailable: boolean;
  component: CloudflaredComponent;
  liveAvailable: boolean;
  blockedReason: string;
  services: CloudflaredService[];
}
interface CloudflaredBaseReview {
  id: string;
  operation: CloudflaredOperation;
  name: string;
  version: number;
  configVersion: number;
  identityVersion: number;
  sourceService: string;
  definition: CloudflaredDefinition;
  expires: string;
  digest: string;
}
export interface CloudflaredPrepareReview extends CloudflaredBaseReview {
  operation: "cloudflared.prepare";
  component: CloudflaredComponent;
  liveAvailable: false;
  blockedReason: "remote_origin_scope_unproven";
}
export interface CloudflaredLiveReview extends CloudflaredBaseReview {
  operation: "cloudflared.start" | "cloudflared.stop";
  componentSHA256: string;
  trustSHA256: string;
  runID?: string;
}
export type CloudflaredReview =
  | CloudflaredPrepareReview
  | CloudflaredLiveReview;
export interface CloudflaredReviewExpected {
  operation: CloudflaredOperation;
  name: string;
  version: number;
  configVersion: number;
  identityVersion: number;
  sourceService: string;
  definition: CloudflaredDefinition;
  componentSHA256: string;
}
export interface CloudflaredJob {
  operation: CloudflaredOperation;
  service: string;
  planId: string;
  id: string;
  actor: string;
  digest: string;
  status: "succeeded" | "unknown";
  version: number;
  at: string;
  code?: "interrupted" | "persistence_uncertain";
}
export interface CloudflaredEvidence {
  module: "cloudflared";
  ownerStamp: string;
  sessionStamp: string;
  identityVersion: number;
  version: number;
  configVersion: number;
  operation: CloudflaredOperation;
  planId: string;
  digest: string;
  name: string;
  sourceService: string;
  definition: CloudflaredDefinition;
  componentSHA256: string;
  trustSHA256: string | null;
  runID: string | null;
  jobId: string | null;
  actor: string | null;
  at: string | null;
}
export type CloudflaredTransport = (
  action: CloudflaredAction,
  body: unknown,
  context: CloudflaredContext,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
export interface CloudflaredSource {
  name: string;
  origin: string;
  originHost: string;
  ready: boolean;
}
export const restrictedCloudflaredSHA =
  "f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec";
const upstreamSource =
    "https://github.com/cloudflare/cloudflared/releases/tag/2026.11.0",
  upstreamLicense =
    "https://github.com/cloudflare/cloudflared/blob/2026.11.0/LICENSE";
const invalid = (): never => {
  throw Error("cloudflared_invalid");
};
function object(
  v: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const r = v as Record<string, unknown>;
  if (
    required.some((k) => !Object.hasOwn(r, k)) ||
    Object.keys(r).some((k) => !required.includes(k) && !optional.includes(k))
  )
    return invalid();
  return r;
}
function text(v: unknown): string {
  if (typeof v !== "string" || /[\uD800-\uDFFF]/u.test(v)) return invalid();
  return v;
}
function hex(v: unknown, n: number): string {
  const s = text(v);
  if (s.length !== n || !/^[a-f0-9]+$/.test(s)) return invalid();
  return s;
}
function integer(v: unknown, min = 0): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min)
    return invalid();
  return v;
}
function bool(v: unknown): boolean {
  if (typeof v !== "boolean") return invalid();
  return v;
}
function name(v: unknown): string {
  const s = text(v);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(s)) return invalid();
  return s;
}
function timestamp(v: unknown): string {
  const s = text(v),
    ms = Date.parse(s);
  if (/^0001-01-01T00:00:00(?:\.0{1,9})?Z$/.test(s)) return invalid();
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(s) ||
    !Number.isFinite(ms) ||
    new Date(ms).toISOString().slice(0, 19) !== s.slice(0, 19)
  )
    return invalid();
  return s;
}
function operation(v: unknown): CloudflaredOperation {
  if (
    v !== "cloudflared.prepare" &&
    v !== "cloudflared.start" &&
    v !== "cloudflared.stop"
  )
    return invalid();
  return v;
}
function actor(v: unknown): string {
  const s = text(v);
  if (!/^actor-[a-f0-9]{24}$/.test(s)) return invalid();
  return s;
}
function hostname(v: unknown): string {
  const s = text(v);
  if (
    !s.length ||
    s.length > 253 ||
    !s.split(".").every((p) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))
  )
    return invalid();
  const parts = s.split(".");
  if (
    parts.length === 4 &&
    parts.every(
      (p) => /^\d+$/.test(p) && Number(p) <= 255 && String(Number(p)) === p,
    )
  )
    return invalid();
  return s;
}
function tunnel(v: unknown): string {
  const s = text(v);
  if (
    !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(s) ||
    s === "00000000-0000-0000-0000-000000000000"
  )
    return invalid();
  return s;
}
function localSource(
  originValue: unknown,
  hostValue: unknown,
): { origin: string; originHost: string } {
  const origin = text(originValue),
    originHost = text(hostValue),
    m = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{3,4})$/.exec(origin);
  if (!m || Number(m[1]) < 1024 || Number(m[1]) > 65535) return invalid();
  const at = originHost.lastIndexOf(":");
  if (at < 1 || originHost.slice(at + 1) !== m[1]) return invalid();
  hostname(originHost.slice(0, at));
  return { origin, originHost };
}
export function decodeCloudflaredDefinition(v: unknown): CloudflaredDefinition {
  const r = object(v, ["tunnelID", "hostname", "origin", "originHost"]);
  return {
    tunnelID: tunnel(r.tunnelID),
    hostname: hostname(r.hostname),
    ...localSource(r.origin, r.originHost),
  };
}
export function decodeCloudflaredSources(value: unknown): CloudflaredSource[] {
  if (!Array.isArray(value) || value.length > 10000) return invalid();
  const out = value.map((v) => {
    const r = object(v, ["name", "origin", "originHost", "ready"]);
    return {
      name: name(r.name),
      ...localSource(r.origin, r.originHost),
      ready: bool(r.ready),
    };
  });
  if (new Set(out.map((s) => s.name)).size !== out.length) return invalid();
  return out;
}
// Root calls this with its already strictly admitted current public State. It
// projects eligibility only, not authority, and never supplies native input URLs.
export function cloudflaredSourceOptions(
  services: readonly unknown[],
  runtime: Record<string, string>,
  managementPort: number,
): CloudflaredSource[] {
  if (
    !Array.isArray(services) ||
    services.length > 10000 ||
    !runtime ||
    typeof runtime !== "object" ||
    Array.isArray(runtime) ||
    integer(managementPort, 1) > 65535
  )
    return invalid();
  const out: CloudflaredSource[] = [];
  for (const raw of services) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const r = raw as Record<string, unknown>;
    if (
      r.kind !== "http" ||
      (r.frontendProtocol !== undefined &&
        r.frontendProtocol !== "" &&
        r.frontendProtocol !== "http") ||
      (r.httpPathPrefix !== undefined && r.httpPathPrefix !== "") ||
      (r.httpStripPrefix !== undefined && r.httpStripPrefix !== false)
    )
      continue;
    try {
      const n = name(r.name),
        source = localSource("http://" + text(r.listen), r.httpHost);
      if (Number(source.origin.split(":").at(-1)) === managementPort) continue;
      out.push({
        name: n,
        ...source,
        ready: r.enabled === true && runtime[n] === "listening",
      });
    } catch {
      /* Non-eligible HTTP services remain available in their canonical editor. */
    }
  }
  return decodeCloudflaredSources(out);
}
function definitionSame(a: CloudflaredDefinition, b: CloudflaredDefinition) {
  return (
    a.tunnelID === b.tunnelID &&
    a.hostname === b.hostname &&
    a.origin === b.origin &&
    a.originHost === b.originHost
  );
}
export function decodeCloudflaredContext(v: unknown): CloudflaredContext {
  const r = object(v, [
    "sessionStamp",
    "ownerStamp",
    "identityVersion",
    "configVersion",
  ]);
  return {
    sessionStamp: hex(r.sessionStamp, 64),
    ownerStamp: hex(r.ownerStamp, 64),
    identityVersion: integer(r.identityVersion, 1),
    configVersion: integer(r.configVersion),
  };
}
export function sameCloudflaredContext(
  a: CloudflaredContext,
  b: CloudflaredContext,
) {
  return (
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion &&
    a.configVersion === b.configVersion
  );
}
function component(v: unknown, empty = false): CloudflaredComponent {
  const r = object(
    v,
    [
      "modified",
      "version",
      "sha256",
      "platform",
      "sourceURL",
      "licenseURL",
      "liveQualified",
    ],
    ["candidateSourceCommit"],
  );
  const modified = bool(r.modified),
    version = text(r.version),
    sha256 = text(r.sha256),
    platform = text(r.platform),
    sourceURL = text(r.sourceURL),
    licenseURL = text(r.licenseURL);
  if (r.liveQualified !== false) return invalid();
  if (empty) {
    if (
      modified ||
      [version, sha256, platform, sourceURL, licenseURL].some(Boolean) ||
      Object.hasOwn(r, "candidateSourceCommit")
    )
      return invalid();
    return {
      modified,
      version,
      sha256,
      platform,
      sourceURL,
      licenseURL,
      liveQualified: false,
    };
  }
  if (sourceURL !== upstreamSource || licenseURL !== upstreamLicense)
    return invalid();
  if (modified) {
    if (
      r.candidateSourceCommit !== "9c29d765a3b39d86e0f41da77f1a95aedb0f0bc9" ||
      version !== "2026.11.0-happy-localonly.2" ||
      sha256 !== restrictedCloudflaredSHA ||
      platform !== "linux/amd64"
    )
      return invalid();
    return {
      modified,
      candidateSourceCommit: r.candidateSourceCommit,
      version,
      sha256,
      platform,
      sourceURL,
      licenseURL,
      liveQualified: false,
    };
  }
  if (
    Object.hasOwn(r, "candidateSourceCommit") ||
    version !== "2026.11.0" ||
    !(
      (platform === "linux/amd64" &&
        sha256 ===
          "51f7c68b57ed7269164075d7e789efce5b59355982f06392deeb037d982a51fd") ||
      (platform === "linux/arm64" &&
        sha256 ===
          "abe54a006acf9faf2d19ee9d953cb0d0804e92f59c5382a162e57b84d086f56f")
    )
  )
    return invalid();
  return {
    modified,
    version,
    sha256,
    platform,
    sourceURL,
    licenseURL,
    liveQualified: false,
  };
}
export function decodeCloudflaredStatus(
  v: unknown,
  context?: CloudflaredContext,
): CloudflaredStatus {
  const r = object(v, [
      "version",
      "configVersion",
      "componentAvailable",
      "component",
      "liveAvailable",
      "blockedReason",
      "services",
    ]),
    version = integer(r.version),
    configVersion = integer(r.configVersion),
    componentAvailable = bool(r.componentAvailable),
    metadata = component(r.component, !componentAvailable),
    liveAvailable = bool(r.liveAvailable),
    blockedReason = text(r.blockedReason);
  if (context && version !== decodeCloudflaredContext(context).configVersion)
    return invalid();
  if (
    (liveAvailable &&
      (!componentAvailable || !metadata.modified || blockedReason !== "")) ||
    (!liveAvailable &&
      ![
        "remote_origin_scope_unproven",
        "cloudflared_trust_unavailable",
      ].includes(blockedReason))
  )
    return invalid();
  if (!Array.isArray(r.services) || r.services.length > 16) return invalid();
  const services = r.services.map((v) => {
    const s = object(v, [
        "name",
        "sourceService",
        "definition",
        "revision",
        "runtime",
        "blockedReason",
        "planID",
        "jobID",
        "digest",
      ]),
      runtime = text(s.runtime),
      reason = text(s.blockedReason),
      revision = integer(s.revision, 1);
    if (
      revision > configVersion ||
      !["unavailable", "closed", "unknown", "not_connected"].includes(runtime)
    )
      return invalid();
    if (
      (runtime === "unavailable" &&
        reason !== "remote_origin_scope_unproven") ||
      (runtime === "closed" &&
        ![
          "provider_connectivity_unverified",
          "cloudflared_source_invalid",
        ].includes(reason)) ||
      (runtime === "unknown" &&
        !["interrupted", "persistence_uncertain"].includes(reason)) ||
      (runtime === "not_connected" &&
        (reason !== "provider_connectivity_unverified" ||
          !metadata.modified ||
          !componentAvailable))
    )
      return invalid();
    return {
      name: name(s.name),
      sourceService: name(s.sourceService),
      definition: decodeCloudflaredDefinition(s.definition),
      revision,
      runtime: runtime as CloudflaredService["runtime"],
      blockedReason: reason,
      planID: hex(s.planID, 48),
      jobID: hex(s.jobID, 48),
      digest: hex(s.digest, 64),
    };
  });
  for (const key of ["name", "planID", "jobID"] as const)
    if (new Set(services.map((s) => s[key])).size !== services.length)
      return invalid();
  return {
    version,
    configVersion,
    componentAvailable,
    component: metadata,
    liveAvailable,
    blockedReason,
    services,
  };
}
export function decodeCloudflaredReview(
  v: unknown,
  expected: CloudflaredReviewExpected,
  now = Date.now(),
): CloudflaredReview {
  const op = operation(
      object(v, ["operation"], Object.keys((v ?? {}) as object)).operation,
    ),
    prepare = op === "cloudflared.prepare";
  const base = [
      "id",
      "operation",
      "name",
      "version",
      "configVersion",
      "identityVersion",
      "sourceService",
      "definition",
      "expires",
      "digest",
    ],
    r = object(
      v,
      [
        ...base,
        ...(prepare
          ? ["component", "liveAvailable", "blockedReason"]
          : ["componentSHA256", "trustSHA256"]),
      ],
      !prepare && op === "cloudflared.stop" ? ["runID"] : [],
    );
  const review: CloudflaredBaseReview = {
    id: hex(r.id, 48),
    operation: op,
    name: name(r.name),
    version: integer(r.version),
    configVersion: integer(r.configVersion),
    identityVersion: integer(r.identityVersion, 1),
    sourceService: name(r.sourceService),
    definition: decodeCloudflaredDefinition(r.definition),
    expires: timestamp(r.expires),
    digest: hex(r.digest, 64),
  };
  if (
    review.operation !== expected.operation ||
    review.name !== expected.name ||
    review.version !== expected.version ||
    review.configVersion !== expected.configVersion ||
    review.identityVersion !== expected.identityVersion ||
    review.sourceService !== expected.sourceService ||
    !definitionSame(
      review.definition,
      decodeCloudflaredDefinition(expected.definition),
    ) ||
    Date.parse(review.expires) <= now
  )
    return invalid();
  if (prepare) {
    const metadata = component(r.component);
    if (
      metadata.sha256 !== expected.componentSHA256 ||
      r.liveAvailable !== false ||
      r.blockedReason !== "remote_origin_scope_unproven"
    )
      return invalid();
    return {
      ...review,
      operation: "cloudflared.prepare",
      component: metadata,
      liveAvailable: false,
      blockedReason: "remote_origin_scope_unproven",
    };
  }
  const componentSHA256 = hex(r.componentSHA256, 64),
    trustSHA256 = hex(r.trustSHA256, 64);
  if (
    componentSHA256 !== restrictedCloudflaredSHA ||
    componentSHA256 !== expected.componentSHA256
  )
    return invalid();
  if (op === "cloudflared.stop")
    return {
      ...review,
      operation: op,
      componentSHA256,
      trustSHA256,
      runID: hex(r.runID, 48),
    };
  return {
    ...review,
    operation: "cloudflared.start",
    componentSHA256,
    trustSHA256,
  };
}
export function decodeCloudflaredJob(
  v: unknown,
  review?: CloudflaredReview,
): CloudflaredJob {
  const r0 = object(v, ["status"], Object.keys((v ?? {}) as object)),
    needsCode = r0.status === "unknown",
    r = object(v, [
      "operation",
      "service",
      "planId",
      "id",
      "actor",
      "digest",
      "status",
      "version",
      "at",
      ...(needsCode ? ["code"] : []),
    ]);
  const op = operation(r.operation);
  if (r.status !== "succeeded" && r.status !== "unknown") return invalid();
  if (
    needsCode &&
    r.code !== "interrupted" &&
    r.code !== "persistence_uncertain"
  )
    return invalid();
  const j: CloudflaredJob = {
    operation: op,
    service: name(r.service),
    planId: hex(r.planId, 48),
    id: hex(r.id, 48),
    actor: actor(r.actor),
    digest: hex(r.digest, 64),
    status: r.status,
    version: integer(r.version),
    at: timestamp(r.at),
    ...(needsCode ? { code: r.code as CloudflaredJob["code"] } : {}),
  };
  if (
    review &&
    (j.operation !== review.operation ||
      j.service !== review.name ||
      j.planId !== review.id ||
      j.digest !== review.digest ||
      j.version !== review.version)
  )
    return invalid();
  return j;
}
export function cloudflaredEvidence(
  review: CloudflaredReview,
  context: CloudflaredContext,
): CloudflaredEvidence {
  const c = decodeCloudflaredContext(context);
  if (
    c.configVersion !== review.version ||
    c.identityVersion !== review.identityVersion
  )
    return invalid();
  return decodeCloudflaredEvidence({
    module: "cloudflared",
    ownerStamp: c.ownerStamp,
    sessionStamp: c.sessionStamp,
    identityVersion: c.identityVersion,
    version: review.version,
    configVersion: review.configVersion,
    operation: review.operation,
    planId: review.id,
    digest: review.digest,
    name: review.name,
    sourceService: review.sourceService,
    definition: { ...review.definition },
    componentSHA256:
      review.operation === "cloudflared.prepare"
        ? review.component.sha256
        : review.componentSHA256,
    trustSHA256:
      review.operation === "cloudflared.prepare" ? null : review.trustSHA256,
    runID: review.operation === "cloudflared.stop" ? review.runID : null,
    jobId: null,
    actor: null,
    at: null,
  });
}
export function decodeCloudflaredEvidence(v: unknown): CloudflaredEvidence {
  const r = object(v, [
      "module",
      "ownerStamp",
      "sessionStamp",
      "identityVersion",
      "version",
      "configVersion",
      "operation",
      "planId",
      "digest",
      "name",
      "sourceService",
      "definition",
      "componentSHA256",
      "trustSHA256",
      "runID",
      "jobId",
      "actor",
      "at",
    ]),
    op = operation(r.operation),
    componentSHA256 = hex(r.componentSHA256, 64);
  if (r.module !== "cloudflared") return invalid();
  if (op === "cloudflared.prepare") {
    if (
      r.trustSHA256 !== null ||
      r.runID !== null ||
      ![
        restrictedCloudflaredSHA,
        "51f7c68b57ed7269164075d7e789efce5b59355982f06392deeb037d982a51fd",
        "abe54a006acf9faf2d19ee9d953cb0d0804e92f59c5382a162e57b84d086f56f",
      ].includes(componentSHA256)
    )
      return invalid();
  } else if (
    componentSHA256 !== restrictedCloudflaredSHA ||
    r.trustSHA256 === null ||
    (op === "cloudflared.start" && r.runID !== null) ||
    (op === "cloudflared.stop" && r.runID === null)
  )
    return invalid();
  const pinned = r.jobId !== null;
  if (
    pinned
      ? r.actor === null || r.at === null
      : r.actor !== null || r.at !== null
  )
    return invalid();
  return {
    module: "cloudflared",
    ownerStamp: hex(r.ownerStamp, 64),
    sessionStamp: hex(r.sessionStamp, 64),
    identityVersion: integer(r.identityVersion, 1),
    version: integer(r.version),
    configVersion: integer(r.configVersion),
    operation: op,
    planId: hex(r.planId, 48),
    digest: hex(r.digest, 64),
    name: name(r.name),
    sourceService: name(r.sourceService),
    definition: decodeCloudflaredDefinition(r.definition),
    componentSHA256,
    trustSHA256: r.trustSHA256 === null ? null : hex(r.trustSHA256, 64),
    runID: r.runID === null ? null : hex(r.runID, 48),
    jobId: pinned ? hex(r.jobId, 48) : null,
    actor: pinned ? actor(r.actor) : null,
    at: pinned ? timestamp(r.at) : null,
  };
}
export function cloudflaredEvidenceKey(value: CloudflaredEvidence): string {
  const e = decodeCloudflaredEvidence(value);
  return JSON.stringify([
    e.module,
    e.ownerStamp,
    e.sessionStamp,
    e.identityVersion,
    e.version,
    e.configVersion,
    e.operation,
    e.planId,
    e.digest,
    e.name,
    e.sourceService,
    e.definition.tunnelID,
    e.definition.hostname,
    e.definition.origin,
    e.definition.originHost,
    e.componentSHA256,
    e.trustSHA256,
    e.runID,
  ]);
}
export function cloudflaredReceiptJob(
  v: unknown,
  value: CloudflaredEvidence,
): CloudflaredJob {
  const e = decodeCloudflaredEvidence(value),
    j = decodeCloudflaredJob(v);
  if (
    j.operation !== e.operation ||
    j.service !== e.name ||
    j.planId !== e.planId ||
    j.digest !== e.digest ||
    j.version !== e.version ||
    (e.jobId !== null &&
      (j.id !== e.jobId || j.actor !== e.actor || j.at !== e.at))
  )
    return invalid();
  return j;
}
export function cloudflaredReceiptDecoder(e: CloudflaredEvidence) {
  const fixed = decodeCloudflaredEvidence(e);
  return (v: unknown): CloudflaredJob | null => {
    try {
      return cloudflaredReceiptJob(v, fixed);
    } catch {
      return null;
    }
  };
}
export function pinCloudflaredEvidence(
  e: CloudflaredEvidence,
  j: CloudflaredJob,
): CloudflaredEvidence {
  cloudflaredReceiptJob(j, e);
  return decodeCloudflaredEvidence({
    ...e,
    jobId: j.id,
    actor: j.actor,
    at: j.at,
  });
}
export function mergeCloudflaredRecovery(
  existing: CloudflaredEvidence[],
  incoming: unknown,
): CloudflaredEvidence[] {
  if (!Array.isArray(incoming) || incoming.length > 64) return invalid();
  const out = Array.from(existing, decodeCloudflaredEvidence),
    seen = new Set<string>();
  for (const raw of incoming) {
    const e = decodeCloudflaredEvidence(raw),
      key = cloudflaredEvidenceKey(e);
    if (seen.has(key)) return invalid();
    seen.add(key);
    if (
      out.some(
        (x) =>
          x.ownerStamp === e.ownerStamp &&
          x.planId === e.planId &&
          cloudflaredEvidenceKey(x) !== key,
      )
    )
      return invalid();
    const at = out.findIndex((x) => cloudflaredEvidenceKey(x) === key);
    if (at < 0) {
      out.push(e);
      continue;
    }
    const old = out[at];
    if (
      old.jobId !== null &&
      e.jobId !== null &&
      (old.jobId !== e.jobId || old.actor !== e.actor || old.at !== e.at)
    )
      return invalid();
    if (old.jobId === null && e.jobId !== null) out[at] = e;
  }
  if (out.length > 64) return invalid();
  return out;
}
export function validateCloudflaredRequest(
  action: CloudflaredAction,
  body: unknown,
): void {
  if (action === "status") {
    object(body, []);
    return;
  }
  if (action === "prepare/preview") {
    const r = object(body, [
      "name",
      "version",
      "sourceService",
      "tunnelID",
      "hostname",
    ]);
    name(r.name);
    integer(r.version);
    name(r.sourceService);
    tunnel(r.tunnelID);
    hostname(r.hostname);
    return;
  }
  if (action === "live/preview") {
    const r = object(body, ["operation", "name", "configVersion"]);
    if (
      r.operation !== "cloudflared.start" &&
      r.operation !== "cloudflared.stop"
    )
      return invalid();
    name(r.name);
    integer(r.configVersion);
    return;
  }
  if (action === "prepare/execute" || action === "live/execute") {
    const r = object(body, ["planId", "key", "confirm"]);
    hex(r.planId, 48);
    if (
      typeof r.key !== "string" ||
      !/^k-[a-f0-9]{32}$/.test(r.key) ||
      r.confirm !== true
    )
      return invalid();
    return;
  }
  if (
    [
      "prepare/cancel",
      "prepare/receipt",
      "live/cancel",
      "live/receipt",
    ].includes(action)
  ) {
    const r = object(body, ["planId"]);
    hex(r.planId, 48);
    return;
  }
  return invalid();
}
export function decodeCloudflaredCancelled(v: unknown): boolean {
  return object(v, ["cancelled"]).cancelled === true || invalid();
}
