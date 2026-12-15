// A persisted Docker revision is exactly one retained action record.
export const dockerRecordLimit = 64;
export type DockerOperation = "docker.start" | "docker.stop";
export interface DockerContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  configVersion: number;
}
export type DockerAction =
  | "status"
  | "inspect"
  | "stats"
  | "preview"
  | "execute"
  | "cancel"
  | "receipt";
export type DockerRequest = (
  action: DockerAction,
  body: unknown,
  context: DockerContext,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
export interface DockerSnapshot {
  target: string;
  containerId: string;
  imageId: string;
  securitySHA256: string;
  binding: string;
  stateSHA256: string;
  running: boolean;
  status: "created" | "exited" | "running";
  observedAt: string;
}
export interface DockerResourceSample {
  target: string;
  containerId: string;
  stateSHA256: string;
  sampledAt: string;
  memoryUsageBytes?: number;
  memoryLimitBytes?: number;
  pids?: number;
  cpuPercentHundredths?: number;
  networkRxBytes?: number;
  networkTxBytes?: number;
  blockReadBytes?: number;
  blockWriteBytes?: number;
  healthStatus?: "starting" | "healthy" | "unhealthy";
}
export interface DockerReview {
  id: string;
  operation: DockerOperation;
  target: string;
  version: number;
  configVersion: number;
  identityVersion: number;
  expires: string;
  before: DockerSnapshot;
  desiredRunning: boolean;
  stopSeconds: 3;
  digest: string;
}
export interface DockerJob {
  operation: DockerOperation;
  service: string;
  planId: string;
  id: string;
  actor: string;
  digest: string;
  status: "running" | "succeeded" | "failed" | "unknown";
  version: number;
  at: string;
  code?: string;
}
export interface DockerReceipt {
  job: DockerJob;
  target: string;
  moduleVersion: number;
  before: DockerSnapshot;
  after?: DockerSnapshot;
}
export interface DockerTarget {
  Name: string;
  ContainerID: string;
  ImageID: string;
  RequiredLabels: Record<string, string>;
  SecuritySHA256: string;
}
export interface DockerDescriptor {
  name: string;
  ownerId: string;
  binding: string;
  apiVersion: "1.53";
  targets: DockerTarget[];
}
export interface DockerStatus {
  available: boolean;
  version: number;
  runtime: "restart_locked" | "configured_not_observed";
  blocked: boolean;
  receipts: DockerReceipt[];
  descriptor?: DockerDescriptor;
}
export interface DockerEvidence {
  module: "docker";
  planId: string;
  digest: string;
  operation: DockerOperation;
  target: string;
  version: number;
  configVersion: number;
  identityVersion: number;
  ownerStamp: string;
  binding: string;
  securitySHA256: string;
  stateSHA256: string;
  jobId?: string;
}
export type DockerRecovery = DockerEvidence[];
function bad(): never {
  throw Error("docker_response_invalid");
}
function object(
  v: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (
    !v ||
    typeof v !== "object" ||
    Array.isArray(v) ||
    (Object.getPrototypeOf(v) !== null &&
      Object.getPrototypeOf(Object.getPrototypeOf(v)) !== null)
  )
    return bad();
  const d = Object.getOwnPropertyDescriptors(v);
  if (
    Reflect.ownKeys(v).length !== Object.keys(d).length ||
    Object.keys(d).some(
      (k) =>
        (!required.includes(k) && !optional.includes(k)) || !("value" in d[k]),
    ) ||
    required.some((k) => !Object.hasOwn(d, k))
  )
    return bad();
  return v as Record<string, unknown>;
}
function text(v: unknown): string {
  if (typeof v !== "string") return bad();
  return v;
}
function hex(v: unknown, n = 64): string {
  const s = text(v);
  if (s.length !== n || !/^[a-f0-9]+$/.test(s)) return bad();
  return s;
}
function name(v: unknown): string {
  const s = text(v);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(s)) return bad();
  return s;
}
function integer(v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max)
    return bad();
  return v;
}
function bool(v: unknown): boolean {
  if (typeof v !== "boolean") return bad();
  return v;
}
function date(v: unknown): string {
  const s = text(v);
  if (/^0001-01-01T00:00:00(?:\.0{1,9})?Z$/.test(s)) return bad();
  if (
    !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(s) ||
    !Number.isFinite(Date.parse(s)) ||
    new Date(s).toISOString().slice(0, 19) !== s.slice(0, 19)
  )
    return bad();
  return s;
}
function operation(v: unknown): DockerOperation {
  if (v !== "docker.start" && v !== "docker.stop") return bad();
  return v;
}
function image(v: unknown): string {
  const s = text(v);
  if (!s.startsWith("sha256:")) return bad();
  hex(s.slice(7));
  return s;
}
export function sameDockerContext(a: DockerContext, b: DockerContext): boolean {
  return (
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion &&
    a.configVersion === b.configVersion
  );
}
export function decodeDockerSnapshot(v: unknown): DockerSnapshot {
  const r = object(v, [
    "target",
    "containerId",
    "imageId",
    "securitySHA256",
    "binding",
    "stateSHA256",
    "running",
    "status",
    "observedAt",
  ]);
  const running = bool(r.running);
  if (
    running
      ? r.status !== "running"
      : r.status !== "created" && r.status !== "exited"
  )
    return bad();
  return {
    target: name(r.target),
    containerId: hex(r.containerId),
    imageId: image(r.imageId),
    securitySHA256: hex(r.securitySHA256),
    binding: hex(r.binding),
    stateSHA256: hex(r.stateSHA256),
    running,
    status: r.status as DockerSnapshot["status"],
    observedAt: date(r.observedAt),
  };
}
export function decodeDockerResourceSample(v: unknown): DockerResourceSample {
  const r = object(
    v,
    ["target", "containerId", "stateSHA256", "sampledAt"],
    [
      "memoryUsageBytes",
      "memoryLimitBytes",
      "pids",
      "cpuPercentHundredths",
      "networkRxBytes",
      "networkTxBytes",
      "blockReadBytes",
      "blockWriteBytes",
      "healthStatus",
    ],
  );
  const out: DockerResourceSample = {
    target: name(r.target),
    containerId: hex(r.containerId),
    stateSHA256: hex(r.stateSHA256),
    sampledAt: date(r.sampledAt),
  };
  for (const key of ["memoryUsageBytes", "memoryLimitBytes", "pids"] as const) {
    if (Object.hasOwn(r, key)) out[key] = integer(r[key]);
  }
  if (Object.hasOwn(r, "cpuPercentHundredths"))
    out.cpuPercentHundredths = integer(r.cpuPercentHundredths, 0, 40_960_000);
  for (const [left, right] of [
    ["networkRxBytes", "networkTxBytes"],
    ["blockReadBytes", "blockWriteBytes"],
  ] as const) {
    const reported = Object.hasOwn(r, left);
    if (reported !== Object.hasOwn(r, right)) return bad();
    if (reported) {
      out[left] = integer(r[left]);
      out[right] = integer(r[right]);
    }
  }
  if (Object.hasOwn(r, "healthStatus")) {
    if (
      r.healthStatus !== "starting" &&
      r.healthStatus !== "healthy" &&
      r.healthStatus !== "unhealthy"
    )
      return bad();
    out.healthStatus = r.healthStatus;
  }
  return out;
}
export function decodeDockerReview(v: unknown): DockerReview {
  const r = object(v, [
    "id",
    "operation",
    "target",
    "version",
    "configVersion",
    "identityVersion",
    "expires",
    "before",
    "desiredRunning",
    "stopSeconds",
    "digest",
  ]);
  const before = decodeDockerSnapshot(r.before),
    op = operation(r.operation),
    desired = bool(r.desiredRunning),
    target = name(r.target);
  if (
    desired !== (op === "docker.start") ||
    before.running === desired ||
    before.target !== target ||
    r.stopSeconds !== 3
  )
    return bad();
  return {
    id: hex(r.id, 48),
    operation: op,
    target,
    version: integer(r.version, 0, dockerRecordLimit - 1),
    configVersion: integer(r.configVersion),
    identityVersion: integer(r.identityVersion, 1),
    expires: date(r.expires),
    before,
    desiredRunning: desired,
    stopSeconds: 3,
    digest: hex(r.digest),
  };
}
export function decodeDockerJob(v: unknown, publicActor = false): DockerJob {
  const r = object(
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
  );
  const status = text(r.status);
  if (!["running", "succeeded", "failed", "unknown"].includes(status))
    return bad();
  const has = Object.hasOwn(r, "code");
  if (has !== (status === "failed" || status === "unknown")) return bad();
  if (
    (status === "failed" &&
      !["docker_cancelled", "docker_preflight_denied"].includes(
        text(r.code),
      )) ||
    (status === "unknown" &&
      ![
        "docker_outcome_unknown",
        "interrupted",
        "persistence_uncertain",
      ].includes(text(r.code)))
  )
    return bad();
  const actor = text(r.actor);
  if (!(publicActor ? /^actor-[a-f0-9]{24}$/ : /^[a-f0-9]{64}$/).test(actor))
    return bad();
  return {
    operation: operation(r.operation),
    service: name(r.service),
    planId: hex(r.planId, 48),
    id: hex(r.id, 48),
    actor,
    digest: hex(r.digest),
    status: status as DockerJob["status"],
    version: integer(r.version),
    at: date(r.at),
    ...(has ? { code: text(r.code) } : {}),
  };
}
export function decodeDockerPublicJob(v: unknown): DockerJob {
  return decodeDockerJob(v, true);
}
function sameScope(a: DockerSnapshot, b: DockerSnapshot) {
  return (
    a.target === b.target &&
    a.containerId === b.containerId &&
    a.imageId === b.imageId &&
    a.securitySHA256 === b.securitySHA256 &&
    a.binding === b.binding
  );
}
export function decodeDockerReceipt(v: unknown): DockerReceipt {
  const r = object(v, ["job", "target", "moduleVersion", "before"], ["after"]);
  const job = decodeDockerJob(r.job),
    before = decodeDockerSnapshot(r.before),
    target = name(r.target),
    after = Object.hasOwn(r, "after")
      ? decodeDockerSnapshot(r.after)
      : undefined;
  if (
    target !== job.service ||
    target !== before.target ||
    before.running === (job.operation === "docker.start") ||
    (after &&
      (!sameScope(before, after) ||
        after.running !== (job.operation === "docker.start"))) ||
    (job.status === "succeeded" && !after) ||
    ((job.status === "failed" || job.status === "running") && after)
  )
    return bad();
  return {
    job,
    target,
    moduleVersion: integer(r.moduleVersion, 1, dockerRecordLimit),
    before,
    ...(after ? { after } : {}),
  };
}
function descriptor(v: unknown): DockerDescriptor {
  const r = object(v, ["name", "ownerId", "binding", "apiVersion", "targets"]);
  if (
    r.apiVersion !== "1.53" ||
    !Array.isArray(r.targets) ||
    r.targets.length < 1 ||
    r.targets.length > 16
  )
    return bad();
  const targets = r.targets.map((v) => {
    const t = object(v, [
      "Name",
      "ContainerID",
      "ImageID",
      "RequiredLabels",
      "SecuritySHA256",
    ]);
    const labels = object(
      t.RequiredLabels,
      [],
      Object.keys((t.RequiredLabels ?? {}) as object),
    );
    if (Object.keys(labels).length < 1 || Object.keys(labels).length > 8)
      return bad();
    const copy: Record<string, string> = {};
    for (const [k, v] of Object.entries(labels)) {
      if (
        !k.startsWith("io.happy.") ||
        k.length > 128 ||
        typeof v !== "string" ||
        v.length < 1 ||
        v.length > 128 ||
        /[\r\n\0]/.test(k + v)
      )
        return bad();
      copy[k] = v;
    }
    return {
      Name: name(t.Name),
      ContainerID: hex(t.ContainerID),
      ImageID: image(t.ImageID),
      RequiredLabels: copy,
      SecuritySHA256: hex(t.SecuritySHA256),
    };
  });
  if (
    new Set(targets.map((t) => t.Name)).size !== targets.length ||
    new Set(targets.map((t) => t.ContainerID)).size !== targets.length
  )
    return bad();
  return {
    name: name(r.name),
    ownerId: hex(r.ownerId),
    binding: hex(r.binding),
    apiVersion: "1.53",
    targets,
  };
}
export function decodeDockerStatus(v: unknown): DockerStatus {
  const r = object(
    v,
    ["available", "version", "runtime", "blocked", "receipts"],
    ["descriptor"],
  );
  const available = bool(r.available),
    version = integer(r.version, 0, dockerRecordLimit),
    blocked = bool(r.blocked);
  if (
    r.runtime !== (available ? "configured_not_observed" : "restart_locked") ||
    Object.hasOwn(r, "descriptor") !== available ||
    !Array.isArray(r.receipts) ||
    r.receipts.length > version
  )
    return bad();
  const receipts = r.receipts.map(decodeDockerReceipt);
  if (
    new Set(receipts.map((x) => x.job.id)).size !== receipts.length ||
    new Set(receipts.map((x) => x.job.planId)).size !== receipts.length ||
    receipts.some((x) => x.moduleVersion > version) ||
    (!blocked && receipts.some((x) => x.job.status === "unknown"))
  )
    return bad();
  return {
    available,
    version,
    runtime: r.runtime as DockerStatus["runtime"],
    blocked,
    receipts,
    ...(available ? { descriptor: descriptor(r.descriptor) } : {}),
  };
}
export function dockerEvidence(
  r: DockerReview,
  c: DockerContext,
): DockerEvidence {
  if (
    r.identityVersion !== c.identityVersion ||
    r.configVersion !== c.configVersion
  )
    return bad();
  return decodeDockerEvidence({
    module: "docker",
    planId: r.id,
    digest: r.digest,
    operation: r.operation,
    target: r.target,
    version: r.version,
    configVersion: r.configVersion,
    identityVersion: r.identityVersion,
    ownerStamp: c.ownerStamp,
    binding: r.before.binding,
    securitySHA256: r.before.securitySHA256,
    stateSHA256: r.before.stateSHA256,
  });
}
export function decodeDockerEvidence(v: unknown): DockerEvidence {
  const r = object(
    v,
    [
      "module",
      "planId",
      "digest",
      "operation",
      "target",
      "version",
      "configVersion",
      "identityVersion",
      "ownerStamp",
      "binding",
      "securitySHA256",
      "stateSHA256",
    ],
    ["jobId"],
  );
  if (r.module !== "docker") return bad();
  return {
    module: "docker",
    planId: hex(r.planId, 48),
    digest: hex(r.digest),
    operation: operation(r.operation),
    target: name(r.target),
    version: integer(r.version, 0, dockerRecordLimit - 1),
    configVersion: integer(r.configVersion),
    identityVersion: integer(r.identityVersion, 1),
    ownerStamp: hex(r.ownerStamp),
    binding: hex(r.binding),
    securitySHA256: hex(r.securitySHA256),
    stateSHA256: hex(r.stateSHA256),
    ...(Object.hasOwn(r, "jobId") ? { jobId: hex(r.jobId, 48) } : {}),
  };
}
export function dockerEvidenceKey(e: DockerEvidence): string {
  return JSON.stringify([
    e.module,
    e.ownerStamp,
    e.identityVersion,
    e.configVersion,
    e.version,
    e.target,
    e.operation,
    e.planId,
    e.digest,
    e.binding,
    e.securitySHA256,
    e.stateSHA256,
  ]);
}
export function mergeDockerRecovery(
  existing: readonly DockerEvidence[],
  incoming: unknown,
): DockerRecovery {
  if (!Array.isArray(incoming) || incoming.length > 64) return bad();
  const out = existing.map(decodeDockerEvidence);
  const seen = new Set<string>();
  for (const raw of incoming) {
    const e = decodeDockerEvidence(raw),
      k = dockerEvidenceKey(e);
    if (seen.has(k)) return bad();
    seen.add(k);
    const old = out.find((x) => x.planId === e.planId);
    if (old) {
      if (
        dockerEvidenceKey(old) !== k ||
        (old.jobId && e.jobId && old.jobId !== e.jobId)
      )
        return bad();
      if (e.jobId) old.jobId = e.jobId;
    } else out.push(e);
  }
  if (out.length > 64) return bad();
  return out;
}
export function dockerReceiptMatches(
  e: DockerEvidence,
  r: DockerReceipt,
): boolean {
  return (
    r.job.planId === e.planId &&
    r.job.digest === e.digest &&
    r.job.operation === e.operation &&
    r.target === e.target &&
    r.job.version === e.configVersion &&
    r.moduleVersion === e.version + 1 &&
    r.before.binding === e.binding &&
    r.before.securitySHA256 === e.securitySHA256 &&
    r.before.stateSHA256 === e.stateSHA256 &&
    (!e.jobId || e.jobId === r.job.id) &&
    (r.job.status === "succeeded" || r.job.status === "failed")
  );
}

// Only the synchronous settlement event from the verified receipt read may
// reach the parent. Never serialize an identity pin into a recovery capsule.
const settling = new WeakMap<object, string>();
export function withDockerSettlement(
  original: DockerEvidence,
  receipt: DockerReceipt,
  send: () => void,
) {
  settling.set(receipt, JSON.stringify([dockerEvidenceKey(original), receipt]));
  try {
    send();
  } finally {
    settling.delete(receipt);
  }
}
export function currentDockerSettlement(
  original: DockerEvidence,
  event: unknown,
  receipt: DockerReceipt,
) {
  return (
    typeof event === "object" &&
    event !== null &&
    settling.get(event) ===
      JSON.stringify([dockerEvidenceKey(original), receipt]) &&
    dockerReceiptMatches(original, receipt)
  );
}

export function decodeDockerCancelled(v: unknown): true {
  const r = object(v, ["cancelled"]);
  if (r.cancelled !== true) return bad();
  return true;
}
