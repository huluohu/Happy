import { ApiError, request } from "../../app/api";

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
