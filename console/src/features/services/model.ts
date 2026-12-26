import { ApiError, download, request } from "../../app/api";

/**
 * A service as the instance stores it, whatever its kind. A page edits the
 * fields it knows and sends the rest back as it found them, so a change made
 * on one page never drops what another page owns.
 */
export type StoredSpec = Record<string, unknown> & { name: string };

export interface ServicesState {
  version: number;
  appliedVersion: number;
  writeBlocked: boolean;
  /** How the front end last saw an HTTP service's traffic, by name. */
  httpDiagnostics: Record<
    string,
    {
      code?: string;
      status?: number;
      requests?: number;
      responses?: number;
      rejected?: number;
      failures?: number;
      at?: string;
    }
  >;
  /** The asking member is an unrestricted owner, as on /api/state. */
  canWrite: boolean;
  /**
   * The deployment's private network is spoken for by another policy, and the
   * asking member may open rules onto it. Absent answers mean no and no.
   */
  privateNetworkBlocked: boolean;
  canConfigurePrivateNetwork: boolean;
  services: StoredSpec[];
  /** How a service is doing, by name. No entry means nothing runs for it. */
  runtime: Record<string, string>;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const isText = (value: unknown): value is string => typeof value === "string";
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseSpec(value: unknown): StoredSpec {
  if (!isRecord(value) || !isText(value.name) || !value.name)
    throw new Error("service_invalid");
  return value as StoredSpec;
}

// A service the list cannot read is a list it cannot trust.
const named = (value: unknown): StoredSpec => {
  try {
    return parseSpec(value);
  } catch {
    throw new Error("services_invalid");
  }
};

export function parseServicesState(value: unknown): ServicesState {
  if (
    !isRecord(value) ||
    !isCount(value.version) ||
    !isCount(value.appliedVersion) ||
    !isFlag(value.writeBlocked) ||
    !isFlag(value.canWrite) ||
    !Array.isArray(value.services)
  ) {
    throw new Error("services_invalid");
  }
  const runtime: Record<string, string> = {};
  if (value.runtime !== undefined) {
    if (
      !isRecord(value.runtime) ||
      !Object.values(value.runtime).every(isText)
    ) {
      throw new Error("services_invalid");
    }
    Object.assign(runtime, value.runtime);
  }
  const httpDiagnostics: ServicesState["httpDiagnostics"] = {};
  if (value.httpDiagnostics !== undefined) {
    if (!isRecord(value.httpDiagnostics)) {
      throw new Error("services_invalid");
    }
    for (const [name, entry] of Object.entries(value.httpDiagnostics)) {
      if (!isRecord(entry)) throw new Error("services_invalid");
      httpDiagnostics[name] = {
        ...(typeof entry.code === "string" ? { code: entry.code } : {}),
        ...(typeof entry.status === "number" ? { status: entry.status } : {}),
        ...(typeof entry.requests === "number"
          ? { requests: entry.requests }
          : {}),
        ...(typeof entry.responses === "number"
          ? { responses: entry.responses }
          : {}),
        ...(typeof entry.rejected === "number"
          ? { rejected: entry.rejected }
          : {}),
        ...(typeof entry.failures === "number"
          ? { failures: entry.failures }
          : {}),
        ...(typeof entry.at === "string" ? { at: entry.at } : {}),
      };
    }
  }
  return {
    version: value.version,
    appliedVersion: value.appliedVersion,
    writeBlocked: value.writeBlocked,
    canWrite: value.canWrite,
    privateNetworkBlocked: value.privateNetworkBlocked === true,
    canConfigurePrivateNetwork: value.canConfigurePrivateNetwork === true,
    services: value.services.map(named),
    runtime,
    httpDiagnostics,
  };
}

export function fetchServices(): Promise<ServicesState> {
  return request<unknown>("/api/services").then(parseServicesState);
}

/** What the server will commit: the service as it is and as it would be. */
export interface ServicePlan {
  id: string;
  version: number;
  /** null when the service does not exist yet. */
  before: StoredSpec | null;
  after: StoredSpec;
  expires: string;
}

// A service the plan cannot read is a plan it cannot trust.
const planned = (value: unknown): StoredSpec => {
  try {
    return parseSpec(value);
  } catch {
    throw new Error("service_plan_invalid");
  }
};

export function parseServicePlan(value: unknown): ServicePlan {
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isCount(value.version) ||
    !isText(value.expires)
  ) {
    throw new Error("service_plan_invalid");
  }
  return {
    id: value.id,
    version: value.version,
    before:
      value.before === null || value.before === undefined
        ? null
        : planned(value.before),
    after: planned(value.after),
    expires: value.expires,
  };
}

/** Asks the server to review a whole service; the answer is what it would commit. */
export function previewService(
  spec: Record<string, unknown>,
): Promise<ServicePlan> {
  return request<unknown>("/api/preview", { method: "POST", body: spec }).then(
    parseServicePlan,
  );
}

export type JobStatus = "running" | "succeeded" | "failed" | "unknown";

/** How a committed change ended. `unknown` means the outcome has to be read back. */
export interface ServiceJob {
  id: string;
  status: JobStatus;
  /** The server's own reason for a failure, or empty. */
  code: string;
  service: string;
  at: string;
}

export function parseServiceJob(value: unknown): ServiceJob {
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isText(value.at) ||
    (value.status !== "running" &&
      value.status !== "succeeded" &&
      value.status !== "failed" &&
      value.status !== "unknown")
  ) {
    throw new Error("service_job_invalid");
  }
  return {
    id: value.id,
    status: value.status,
    code: isText(value.code) ? value.code : "",
    service: isText(value.service) ? value.service : "",
    at: value.at,
  };
}

/**
 * Commits a reviewed plan. The key is tied to the plan, so asking again about
 * the same plan, after a lost reply, is answered with the same job.
 */
export function executeService(plan: ServicePlan): Promise<ServiceJob> {
  return request<unknown>("/api/execute", {
    method: "POST",
    body: { planId: plan.id, key: `${plan.id}-console`, confirm: true },
  }).then(parseServiceJob);
}

/** Drops a plan that was reviewed and not committed. */
export function cancelService(planId: string): Promise<void> {
  return request("/api/cancel", { method: "POST", body: { planId } }).then(
    () => undefined,
  );
}

/** What a refused change says, in the interface's own words. */
export function serviceProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.rate_limited";
  }
  if (error.code.endsWith("_busy")) return "common.error.busy";
  const reasons: Record<string, string> = {
    invalid_input: "services.error.invalid_input",
    invalid_spec: "services.error.invalid_spec",
    invalid_saved_spec: "services.error.invalid_spec",
    listen_conflict: "services.error.listen_conflict",
    forward_cycle: "services.error.forward_cycle",
    tcp_policy_invalid: "services.error.tcp_policy_invalid",
    tcp_policy_change_requires_stop:
      "services.error.tcp_policy_change_requires_stop",
    invalid_udp_policy: "services.error.invalid_udp_policy",
    management_target_denied: "services.error.management_target_denied",
    // The rule's private-network approval is malformed or does not hold.
    network_invalid: "services.error.network_invalid",
    network_management_policy_required:
      "services.error.network_management_policy_required",
    network_management_network_reserved:
      "services.error.network_management_network_reserved",
    network_management_port_reserved:
      "services.error.network_management_port_reserved",
    // Enabling a rule dials its target once; nothing else retries it.
    target_unreachable: "services.error.target_unreachable",
    capacity: "services.error.capacity",
    forbidden: "services.error.forbidden",
    network_owner_required: "services.error.forbidden",
    // The review is no longer good for anything: the change has to be reviewed again.
    plan_missing: "services.error.plan_expired",
    approval_binding: "services.error.plan_expired",
    approval_expired: "services.error.plan_expired",
    approval_stale: "services.error.plan_expired",
    approval_consumed: "services.error.plan_expired",
    cancelled: "services.error.plan_expired",
    config_conflict: "services.error.plan_expired",
    identity_conflict: "services.error.plan_expired",
    // A change cannot be admitted right now; nothing was committed.
    recovery_required: "services.error.unavailable",
    write_blocked: "services.error.unavailable",
    outcome_unknown: "services.error.outcome_unknown",
    idempotency_conflict: "services.error.outcome_unknown",
  };
  return reasons[error.code] ?? "common.error.generic";
}

// ---- stopping many services at once ---------------------------------------------

const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** The kinds a bulk stop may touch; everything else keeps its own page. */
export function bulkStoppable(kind: unknown): boolean {
  return (
    kind === "" ||
    kind === "tcp" ||
    kind === "udp" ||
    kind === "http" ||
    kind === "static"
  );
}

export interface BulkStopReviewItem {
  name: string;
  kind: string;
  childPlanId: string;
  beforeDigest: string;
  afterDigest: string;
}

/** What stopping these services together would do, as the instance explains it. */
export interface BulkStopReview {
  batchId: string;
  digest: string;
  baseVersion: number;
  expiresAt: string;
  items: BulkStopReviewItem[];
  /** Words the instance uses for its own guarantees, shown as they are. */
  semantics: string;
  restart: string;
  capacityGuarantee: string;
}

const bulkStopItem = (value: unknown): BulkStopReviewItem => {
  const v = record(value);
  return {
    name: isText(v.name) ? v.name : "",
    kind: isText(v.kind) ? v.kind : "",
    childPlanId: isText(v.childPlanId) ? v.childPlanId : "",
    beforeDigest: isText(v.beforeDigest) ? v.beforeDigest : "",
    afterDigest: isText(v.afterDigest) ? v.afterDigest : "",
  };
};

export function previewBulkStop(
  names: string[],
  version: number,
): Promise<BulkStopReview> {
  return request<unknown>("/api/services/bulk-stop/preview", {
    method: "POST",
    body: { names: [...names].sort(), version },
  }).then((value) => {
    const v = record(value);
    if (
      !isText(v.batchId) ||
      !isText(v.digest) ||
      !isCount(v.baseVersion) ||
      !isText(v.expiresAt) ||
      !Array.isArray(v.items) ||
      v.items.length === 0
    ) {
      throw new Error("bulk_stop_invalid");
    }
    return {
      batchId: v.batchId,
      digest: v.digest,
      baseVersion: v.baseVersion,
      expiresAt: v.expiresAt,
      items: v.items.map(bulkStopItem),
      semantics: isText(v.semantics) ? v.semantics : "",
      restart: isText(v.restart) ? v.restart : "",
      capacityGuarantee: isText(v.capacityGuarantee) ? v.capacityGuarantee : "",
    };
  });
}

export interface BulkStopItemStatus {
  name: string;
  kind: string;
  childPlanId: string;
  state: string;
  jobId: string;
  code: string;
}

export interface BulkStopStatus {
  batchId: string;
  state: string;
  cancelRequested: boolean;
  code: string;
  items: BulkStopItemStatus[];
  finishedAt?: string;
}

/** A batch that will not change again; the polling stops here. */
const bulkStopEnded = new Set([
  "completed",
  "cancelled",
  "expired",
  "halted",
  "unknown",
]);

export function bulkStopOver(state: string): boolean {
  return bulkStopEnded.has(state);
}

function parseBulkStopStatus(value: unknown): BulkStopStatus {
  const v = record(value);
  if (!isText(v.batchId) || !isText(v.state) || !Array.isArray(v.items))
    throw new Error("bulk_stop_invalid");
  return {
    batchId: v.batchId,
    state: v.state,
    cancelRequested: v.cancelRequested === true,
    code: isText(v.code) ? v.code : "",
    items: v.items.map((row) => {
      const r = record(row);
      return {
        name: isText(r.name) ? r.name : "",
        kind: isText(r.kind) ? r.kind : "",
        childPlanId: isText(r.childPlanId) ? r.childPlanId : "",
        state: isText(r.state) ? r.state : "",
        jobId: isText(r.jobId) ? r.jobId : "",
        code: isText(r.code) ? r.code : "",
      };
    }),
    ...(isText(v.finishedAt) ? { finishedAt: v.finishedAt } : {}),
  };
}

export function startBulkStop(
  batchId: string,
  digest: string,
): Promise<BulkStopStatus> {
  return request<unknown>("/api/services/bulk-stop/execute", {
    method: "POST",
    body: { batchId, digest, confirm: true },
  }).then(parseBulkStopStatus);
}

export function readBulkStop(batchId: string): Promise<BulkStopStatus> {
  return request<unknown>("/api/services/bulk-stop/status", {
    method: "POST",
    body: { batchId },
  }).then(parseBulkStopStatus);
}

export function cancelBulkStop(batchId: string): Promise<unknown> {
  return request<unknown>("/api/services/bulk-stop/cancel", {
    method: "POST",
    body: { batchId },
  });
}

export interface BulkStopReceipt {
  name: string;
  childPlanId: string;
  /** `receipt` when the instance saw the stop end, else `unresolved`. */
  observation: string;
  status?: string;
  code?: string;
}

/** Asks what became of each stop, for the ones the page missed. */
export function bulkStopReceipts(
  items: { name: string; childPlanId: string }[],
): Promise<BulkStopReceipt[]> {
  return request<unknown>("/api/services/bulk-stop/receipts", {
    method: "POST",
    body: { items },
  }).then((value) => {
    const v = record(value);
    if (!Array.isArray(v.items)) throw new Error("bulk_stop_invalid");
    return v.items.map((row: unknown) => {
      const r = record(row);
      const job = record(r.job);
      return {
        name: isText(r.name) ? r.name : "",
        childPlanId: isText(r.childPlanId) ? r.childPlanId : "",
        observation: isText(r.observation) ? r.observation : "unresolved",
        ...(isText(job.status) ? { status: job.status } : {}),
        ...(isText(job.code) ? { code: job.code } : {}),
      };
    });
  });
}

/** What a refused bulk stop says, in the interface's own words. */
export function bulkStopProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "bulk_stop_busy":
    case "rate_limited":
      return "common.error.busy";
    case "bulk_stop_unavailable":
      return "services.error.bulk_unavailable";
    case "confirmation_required":
      return "services.error.confirmation";
    case "bulk_stop_mismatch":
      return "services.error.bulk_mismatch";
    case "capacity":
      return "services.error.capacity";
    case "config_conflict":
      return "services.error.plan_expired";
    case "invalid_input":
      return "services.error.invalid_input";
    case "forbidden":
      return "services.error.forbidden";
    case "recovery_required":
    case "write_blocked":
      return "services.error.unavailable";
  }
  return "common.error.generic";
}

// ---- carrying the configuration out --------------------------------------------

/**
 * Writes one service configuration file with what the instance holds now.
 * The server names the file; the browser saves it as-is.
 */
export function exportServiceConfig(
  version: number,
  names: string[],
): Promise<{ filename: string; content: string }> {
  return download("/api/services/export", {
    version,
    names: [...names].sort(),
  });
}

/** What a refused export says, in the interface's own words. */
export function exportProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "service_export_busy":
    case "rate_limited":
      return "common.error.busy";
    case "service_export_unsupported_kind":
      return "services.error.export_kind";
    case "service_export_limit":
      return "services.error.export_limit";
    case "invalid_input":
      return "services.error.invalid_input";
    case "config_conflict":
      return "services.error.plan_expired";
    case "forbidden":
      return "services.error.forbidden";
  }
  return "common.error.generic";
}

/** Where each kind of service is managed in this console. */
export const kindRoutes: Record<string, string> = {
  tcp: "forwarding",
  udp: "forwarding",
  http: "web",
  static: "web",
  certificate: "certificates",
  ddns: "ddns",
  stun: "stun",
  wol: "wol",
  grpc: "grpc",
  webdav: "webdav",
  ftp: "ftp",
  rclone: "rclone",
  docker: "docker",
  dlna: "dlna",
  terminal: "terminal",
  waf: "waf",
  ipdb: "ipdb",
  schedule: "schedules",
  mcp: "mcp",
  files: "files",
  storage: "storage",
  frp: "frp",
  cloudflared: "cloudflare-tunnel",
};

export function kindRoute(kind: unknown): string | undefined {
  return typeof kind === "string" ? kindRoutes[kind] : undefined;
}
