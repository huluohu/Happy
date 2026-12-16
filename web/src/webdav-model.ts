import type { Plan, Spec, WebDAVPolicy } from "./api.ts";
import { businessUsernameValid } from "./business-auth-model.ts";
export interface WebDAVContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
}
export interface WebDAVLimits {
  MaxFileBytes: number;
  MaxTotalBytes: number;
  MaxEntries: number;
}
export interface WebDAVSubject {
  username: string;
  subjectID: string;
  retired: boolean;
  readOnlyFor?: string;
}
export type WebDAVReaderAlias = { username: string; owner: string };
export interface WebDAVResource {
  resourceID: string;
  service: string;
  phase: "initializing" | "ready";
  status: "running" | "succeeded" | "unknown";
  code: string;
  planID: string;
  subjects: WebDAVSubject[];
  limits: WebDAVLimits;
  blocked: boolean;
}
export interface WebDAVInitPlan {
  id: string;
  operation: "webdav.initialize" | "webdav.grant_reader";
  version: number;
  identityVersion: number;
  resourceID: string;
  service: string;
  subjects: WebDAVSubject[];
  limits: WebDAVLimits;
  schemaFloor: 22;
  expiresAt: string;
  digest: string;
}
export type WebDAVSpec = Spec & { kind: "webdav"; webdav: WebDAVPolicy };
export interface WebDAVDraft {
  name: string;
  resourceID: string;
  listen: string;
  httpHost: string;
  httpPathPrefix: string;
  maxRequestBytes: string;
  requestTimeoutSeconds: string;
  enabled: boolean;
  network?: Spec["network"];
}
export interface WebDAVReceipt {
  module: "webdav";
  planId: string;
  digest: string;
  operation: "" | "webdav.initialize" | "webdav.grant_reader";
  version: number;
  ownerStamp: string;
  identityVersion: number;
  service: string;
}
export interface WebDAVJob {
  id: string;
  planId: string;
  digest: string;
  operation?: string;
  service: string;
  actor: string;
  version: number;
  status: "running" | "succeeded" | "failed" | "unknown";
  code?: string;
  at: string;
  restoreVersion?: number;
}
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const invalid = (): never => {
  throw Error("webdav_invalid");
};
const object = (
  v: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const r = v as Record<string, unknown>;
  if (
    !required.every((k) => Object.hasOwn(r, k)) ||
    Object.keys(r).some((k) => !required.includes(k) && !optional.includes(k))
  )
    return invalid();
  return r;
};
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const integer = (
  v: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const name = (v: unknown): v is string =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v);
const resourceID = (v: unknown): v is string =>
  typeof v === "string" && /^dav-[a-f0-9]{32}$/.test(v);
const instant = (v: unknown): v is string =>
  typeof v === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
    v,
  ) &&
  Number.isFinite(Date.parse(v));
function limits(value: unknown): WebDAVLimits {
  const v = object(value, ["MaxFileBytes", "MaxTotalBytes", "MaxEntries"]);
  if (
    v.MaxFileBytes !== 67108864 ||
    v.MaxTotalBytes !== 268435456 ||
    v.MaxEntries !== 1024
  )
    return invalid();
  return copy(v) as unknown as WebDAVLimits;
}
function subjects(value: unknown): WebDAVSubject[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8)
    return invalid();
  const names = new Set(),
    ids = new Set();
  const result = value.map((item) => {
    const v = object(
      item,
      ["username", "subjectID", "retired"],
      ["readOnlyFor"],
    );
    if (
      typeof v.username !== "string" ||
      !businessUsernameValid(v.username) ||
      typeof v.subjectID !== "string" ||
      !/^davsub-[a-f0-9]{32}$/.test(v.subjectID) ||
      typeof v.retired !== "boolean" ||
      (Object.hasOwn(v, "readOnlyFor") &&
        (typeof v.readOnlyFor !== "string" ||
          !businessUsernameValid(v.readOnlyFor))) ||
      names.has(v.username) ||
      ids.has(v.subjectID)
    )
      return invalid();
    names.add(v.username);
    ids.add(v.subjectID);
    return copy(v) as unknown as WebDAVSubject;
  });
  for (const row of result) {
    if (!row.readOnlyFor) continue;
    const owner = result.find(
      (item) => item.username === row.readOnlyFor && !item.readOnlyFor,
    );
    if (!owner || (owner.retired && !row.retired)) return invalid();
  }
  return result;
}

export function parseWebDAVReaderAliases(
  value: string,
  writers: string[],
): WebDAVReaderAlias[] | null {
  if (!value) return [];
  const lines = value.split("\n");
  if (lines.length + writers.length > 8) return null;
  const aliases: WebDAVReaderAlias[] = [];
  const used = new Set(writers);
  for (const line of lines) {
    const at = line.indexOf("=");
    if (at < 1) return null;
    const username = line.slice(0, at),
      owner = line.slice(at + 1);
    if (
      !businessUsernameValid(username) ||
      !writers.includes(owner) ||
      used.has(username)
    )
      return null;
    used.add(username);
    aliases.push({ username, owner });
  }
  return aliases;
}
export function parseWebDAVResources(value: unknown): WebDAVResource[] {
  if (!Array.isArray(value) || value.length > 16) return invalid();
  const ids = new Set();
  return value.map((item) => {
    const v = object(item, [
      "resourceID",
      "service",
      "phase",
      "status",
      "code",
      "planID",
      "subjects",
      "limits",
      "blocked",
    ]);
    if (
      !resourceID(v.resourceID) ||
      ids.has(v.resourceID) ||
      !name(v.service) ||
      !["initializing", "ready"].includes(v.phase as string) ||
      !["running", "succeeded", "unknown"].includes(v.status as string) ||
      typeof v.blocked !== "boolean" ||
      !hex(v.planID, 48) ||
      !validInitStatus(v.status, v.code) ||
      (v.phase === "initializing" && v.status === "succeeded") ||
      (!v.blocked && (v.phase !== "ready" || v.status !== "succeeded"))
    )
      return invalid();
    ids.add(v.resourceID);
    return {
      ...copy(v),
      subjects: subjects(v.subjects),
      limits: limits(v.limits),
    } as unknown as WebDAVResource;
  });
}
function validInitStatus(status: unknown, code: unknown) {
  return (
    ((status === "running" || status === "succeeded") && code === "") ||
    (status === "unknown" &&
      [
        "interrupted",
        "persistence_uncertain",
        "initialization_unconfirmed",
      ].includes(code as string))
  );
}
export function parseWebDAVInitPlan(
  value: unknown,
  service: string,
  users: string[],
  version: number,
  identityVersion: number,
  readers: WebDAVReaderAlias[] = [],
): WebDAVInitPlan {
  const v = object(value, [
    "id",
    "operation",
    "version",
    "identityVersion",
    "resourceID",
    "service",
    "subjects",
    "limits",
    "schemaFloor",
    "expiresAt",
    "digest",
  ]);
  const s = subjects(v.subjects);
  if (
    !hex(v.id, 48) ||
    !hex(v.digest, 64) ||
    v.operation !== "webdav.initialize" ||
    v.version !== version ||
    !integer(v.version) ||
    v.identityVersion !== identityVersion ||
    !integer(v.identityVersion, 1) ||
    !resourceID(v.resourceID) ||
    v.service !== service ||
    !name(v.service) ||
    v.schemaFloor !== 22 ||
    !instant(v.expiresAt) ||
    Date.parse(v.expiresAt) <= Date.now() ||
    s.some((u, i) => {
      const alias = readers[i - users.length];
      return (
        u.retired ||
        u.username !== (i < users.length ? users[i] : alias?.username) ||
        u.readOnlyFor !== alias?.owner
      );
    }) ||
    s.length !== users.length + readers.length
  )
    return invalid();
  return {
    ...copy(v),
    subjects: s,
    limits: limits(v.limits),
  } as unknown as WebDAVInitPlan;
}
export function parseWebDAVReaderGrantPlan(
  value: unknown,
  resource: WebDAVResource,
  writer: WebDAVSubject,
  username: string,
  version: number,
  identityVersion: number,
): WebDAVInitPlan {
  const v = object(value, [
    "id",
    "operation",
    "version",
    "identityVersion",
    "resourceID",
    "service",
    "subjects",
    "limits",
    "schemaFloor",
    "expiresAt",
    "digest",
  ]);
  if (
    v.operation !== "webdav.grant_reader" ||
    v.resourceID !== resource.resourceID
  )
    return invalid();
  const plan = parseWebDAVInitPlan(
    { ...v, operation: "webdav.initialize" },
    resource.service,
    [writer.username],
    version,
    identityVersion,
    [{ username, owner: writer.username }],
  );
  if (
    plan.subjects[0].subjectID !== writer.subjectID ||
    resource.subjects.some(
      (u) =>
        u.subjectID === plan.subjects[1].subjectID || u.username === username,
    )
  )
    return invalid();
  return { ...plan, operation: "webdav.grant_reader" };
}
const port = (v: unknown): v is string =>
  typeof v === "string" &&
  /^127\.0\.0\.1:[1-9]\d{3,4}$/.test(v) &&
  integer(Number(v.split(":")[1]), 1024, 65535);
function authority(host: unknown, listen: string): host is string {
  if (typeof host !== "string" || host.length > 260) return false;
  const [h, p, ...more] = host.split(":");
  return (
    more.length === 0 &&
    p === listen.split(":")[1] &&
    !!h &&
    h.split(".").every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))
  );
}
const mount = (v: unknown): v is string =>
  typeof v === "string" &&
  v.length <= 1024 &&
  v.startsWith("/") &&
  v !== "/" &&
  !v.endsWith("/") &&
  v
    .slice(1)
    .split("/")
    .every(
      (s) =>
        /^[a-zA-Z0-9._~-]+$/.test(s) && ![".", "..", ".happy-auth"].includes(s),
    );
function policy(value: unknown): WebDAVPolicy {
  const v = object(value, [
    "version",
    "resourceID",
    "maxRequestBytes",
    "requestTimeoutSeconds",
  ]);
  if (
    v.version !== "private-dav-v1" ||
    !resourceID(v.resourceID) ||
    !integer(v.maxRequestBytes, 1, 1073741824) ||
    !integer(v.requestTimeoutSeconds, 1, 3600)
  )
    return invalid();
  return copy(v) as unknown as WebDAVPolicy;
}
export function decodeWebDAVSpec(value: unknown): WebDAVSpec | null {
  try {
    const v = object(
      value,
      [
        "kind",
        "name",
        "listen",
        "target",
        "enabled",
        "frontendProtocol",
        "httpHost",
        "httpPathPrefix",
        "httpAuth",
        "webdav",
      ],
      ["httpStripPrefix"],
    );
    const auth = object(v.httpAuth, ["version", "mode"], ["excludedPaths"]);
    if (
      v.kind !== "webdav" ||
      !name(v.name) ||
      !port(v.listen) ||
      v.target !== "" ||
      typeof v.enabled !== "boolean" ||
      v.frontendProtocol !== "https" ||
      !authority(v.httpHost, v.listen) ||
      !mount(v.httpPathPrefix) ||
      auth.version !== "rebuild-v1" ||
      auth.mode !== "basic" ||
      (auth.excludedPaths !== undefined &&
        (!Array.isArray(auth.excludedPaths) ||
          auth.excludedPaths.length !== 0)) ||
      (v.httpStripPrefix !== undefined && v.httpStripPrefix !== false)
    )
      return null;
    policy(v.webdav);
    return copy(v) as unknown as WebDAVSpec;
  } catch {
    return null;
  }
}
export function webdavDraft(source?: WebDAVSpec): WebDAVDraft {
  return {
    name: source?.name ?? "",
    resourceID: source?.webdav.resourceID ?? "",
    listen: source?.listen ?? "127.0.0.1:23001",
    httpHost: source?.httpHost ?? "dav.test:23001",
    httpPathPrefix: source?.httpPathPrefix ?? "/dav",
    maxRequestBytes: String(source?.webdav.maxRequestBytes ?? 67108864),
    requestTimeoutSeconds: String(source?.webdav.requestTimeoutSeconds ?? 120),
    enabled: source?.enabled ?? false,
  };
}
export function webdavField(d: WebDAVDraft): keyof WebDAVDraft | null {
  if (!name(d.name)) return "name";
  if (!resourceID(d.resourceID)) return "resourceID";
  if (!port(d.listen)) return "listen";
  if (!authority(d.httpHost, d.listen)) return "httpHost";
  // Match the gateway's concrete HTTP host and ASCII mount limits before
  // BusinessAuthEditor consumes the credentials for a new preview.
  const host = d.httpHost.slice(0, d.httpHost.indexOf(":"));
  const labels = host.split(".");
  if (
    host.length > 253 ||
    labels.length < 2 ||
    host.endsWith(".localhost") ||
    (labels.length === 4 &&
      labels.every((s) => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255))
  )
    return "httpHost";
  if (!mount(d.httpPathPrefix) || d.httpPathPrefix.length > 256)
    return "httpPathPrefix";
  if (
    !/^[1-9]\d{0,9}$/.test(d.maxRequestBytes) ||
    !integer(Number(d.maxRequestBytes), 1, 1073741824)
  )
    return "maxRequestBytes";
  if (
    !/^[1-9]\d{0,3}$/.test(d.requestTimeoutSeconds) ||
    !integer(Number(d.requestTimeoutSeconds), 1, 3600)
  )
    return "requestTimeoutSeconds";
  if (typeof d.enabled !== "boolean") return "enabled";
  return null;
}
export function webdavPayload(d: WebDAVDraft, r: WebDAVResource): WebDAVSpec {
  if (
    webdavField(d) ||
    r.resourceID !== d.resourceID ||
    r.service !== d.name ||
    r.blocked ||
    r.phase !== "ready"
  )
    return invalid();
  return {
    kind: "webdav",
    name: d.name,
    listen: d.listen,
    target: "",
    enabled: d.enabled,
    frontendProtocol: "https",
    httpHost: d.httpHost,
    httpPathPrefix: d.httpPathPrefix,
    httpAuth: { version: "rebuild-v1", mode: "basic" },
    webdav: {
      version: "private-dav-v1",
      resourceID: d.resourceID,
      maxRequestBytes: Number(d.maxRequestBytes),
      requestTimeoutSeconds: Number(d.requestTimeoutSeconds),
    },
  };
}
const stable = (v: unknown): string =>
  Array.isArray(v)
    ? "[" + v.map(stable).join(",") + "]"
    : v && typeof v === "object"
      ? "{" +
        Object.keys(v)
          .sort()
          .map(
            (k) =>
              JSON.stringify(k) +
              ":" +
              stable((v as Record<string, unknown>)[k]),
          )
          .join(",") +
        "}"
      : (JSON.stringify(v) ?? "undefined");
export function parseWebDAVConfigurationPlan(
  value: unknown,
  requested: WebDAVSpec,
  source: WebDAVSpec | undefined,
  version: number,
  identity: number,
): Plan {
  const v = object(
    value,
    [
      "id",
      "actor",
      "version",
      "identityVersion",
      "before",
      "after",
      "expires",
      "digest",
      "cancelled",
    ],
    ["operation", "restoreVersion", "businessAuthUserCount", "httpDomainMode"],
  );
  const after = decodeWebDAVSpec(v.after),
    before = v.before === null ? null : decodeWebDAVSpec(v.before);
  if (
    !hex(v.id, 48) ||
    !hex(v.digest, 64) ||
    typeof v.actor !== "string" ||
    !v.actor ||
    v.version !== version ||
    v.identityVersion !== identity ||
    v.cancelled !== false ||
    !instant(v.expires) ||
    Date.parse(v.expires) <= Date.now() ||
    (v.operation !== undefined && v.operation !== "") ||
    (v.restoreVersion !== undefined && v.restoreVersion !== 0) ||
    !after ||
    stable(after) !== stable(requested) ||
    (source ? stable(before) !== stable(source) : v.before !== null) ||
    (after.enabled && !integer(v.businessAuthUserCount, 1, 8)) ||
    (v.businessAuthUserCount !== undefined &&
      !integer(v.businessAuthUserCount, 1, 8)) ||
    (v.httpDomainMode !== undefined && typeof v.httpDomainMode !== "string")
  )
    return invalid();
  return copy(v) as unknown as Plan;
}
export function sameWebDAVContext(a: WebDAVContext, b: WebDAVContext) {
  return (
    hex(a.sessionStamp, 64) &&
    hex(a.ownerStamp, 64) &&
    integer(a.identityVersion, 1) &&
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion
  );
}
export function webdavReceipt(
  plan: WebDAVInitPlan | Plan,
  c: WebDAVContext,
  kind: "initialization" | "configuration",
): WebDAVReceipt {
  return {
    module: "webdav",
    planId: plan.id,
    digest: plan.digest,
    operation:
      kind === "initialization" ? (plan as WebDAVInitPlan).operation : "",
    version: plan.version + (kind === "initialization" ? 0 : 1),
    ownerStamp: c.ownerStamp,
    identityVersion: c.identityVersion,
    service:
      kind === "initialization"
        ? (plan as WebDAVInitPlan).service
        : (plan as Plan).after.name,
  };
}
export function parseWebDAVJob(value: unknown): WebDAVJob | null {
  try {
    const v = object(
      value,
      ["id", "planId", "digest", "service", "actor", "version", "status", "at"],
      ["operation", "code", "restoreVersion"],
    );
    if (
      (Object.hasOwn(v, "operation") && typeof v.operation !== "string") ||
      (Object.hasOwn(v, "code") && typeof v.code !== "string") ||
      (Object.hasOwn(v, "restoreVersion") && v.restoreVersion !== 0)
    )
      return null;
    const op = v.operation ?? "",
      code = v.code ?? "";
    if (
      !hex(v.id, 48) ||
      !hex(v.planId, 48) ||
      !hex(v.digest, 64) ||
      !name(v.service) ||
      typeof v.actor !== "string" ||
      !(/^actor-[a-f0-9]{24}$/.test(v.actor) || hex(v.actor, 64)) ||
      !integer(v.version) ||
      !instant(v.at) ||
      !["running", "succeeded", "failed", "unknown"].includes(
        v.status as string,
      ) ||
      (v.restoreVersion !== undefined && v.restoreVersion !== 0)
    )
      return null;
    if (op === "webdav.initialize") {
      if (v.status === "failed" || !validInitStatus(v.status, code))
        return null;
    } else if (op === "webdav.grant_reader") {
      if (
        !(v.status === "succeeded" && code === "") &&
        !(v.status === "unknown" && code === "persistence_uncertain")
      )
        return null;
    } else if (
      op !== "" ||
      !integer(v.version, 1) ||
      ((v.status === "running" || v.status === "succeeded") && code !== "") ||
      (v.status === "unknown" &&
        !["interrupted", "persistence_uncertain"].includes(code as string)) ||
      (v.status === "failed" &&
        (typeof code !== "string" ||
          ![
            "redacted",
            "site_unavailable",
            "site_changed",
            "site_limit",
            "unsafe_site_entry",
            "site_platform_unavailable",
            "listen_failed",
            "business_auth_material_unavailable",
            "business_auth_expired",
            "webdav_resource_unavailable",
            "webdav_policy_invalid",
            "storage_limit",
          ].includes(code)))
    )
      return null;
    return copy(v) as unknown as WebDAVJob;
  } catch {
    return null;
  }
}
export function webdavReceiptJob(
  e: WebDAVReceipt,
  jobs: unknown[],
): WebDAVJob | null {
  const candidates = jobs.filter(
    (v) =>
      v &&
      typeof v === "object" &&
      (v as Record<string, unknown>).planId === e.planId,
  );
  if (candidates.length !== 1) return null;
  const j = parseWebDAVJob(candidates[0]);
  return j &&
    j.digest === e.digest &&
    (j.operation ?? "") === e.operation &&
    j.version === e.version &&
    j.service === e.service
    ? j
    : null;
}

// Public owner-scoped RAM evidence only, never an executable Plan or key.
export function parseWebDAVRecovery(value: unknown): WebDAVReceipt[] {
  if (!Array.isArray(value) || value.length > 64) return invalid();
  const seen = new Set<string>();
  return value.map((item) => {
    const v = object(item, [
      "module",
      "planId",
      "digest",
      "operation",
      "version",
      "ownerStamp",
      "identityVersion",
      "service",
    ]);
    if (
      v.module !== "webdav" ||
      !hex(v.planId, 48) ||
      seen.has(v.planId) ||
      !hex(v.digest, 64) ||
      (v.operation !== "" &&
        v.operation !== "webdav.initialize" &&
        v.operation !== "webdav.grant_reader") ||
      !integer(v.version, v.operation === "" ? 1 : 0) ||
      !hex(v.ownerStamp, 64) ||
      !integer(v.identityVersion, 1) ||
      !name(v.service)
    )
      return invalid();
    seen.add(v.planId);
    return copy(v) as unknown as WebDAVReceipt;
  });
}
export function sameWebDAVReceipt(a: WebDAVReceipt, b: WebDAVReceipt): boolean {
  return (
    a.module === b.module &&
    a.planId === b.planId &&
    a.digest === b.digest &&
    a.operation === b.operation &&
    a.version === b.version &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion &&
    a.service === b.service
  );
}
