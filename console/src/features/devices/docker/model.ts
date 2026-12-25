import { ApiError, request } from "../../../app/api";

/** The Docker module: one target, started and stopped through review. */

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
  apiVersion: string;
  targets: DockerTarget[];
}

export interface DockerReceiptEntry {
  job: {
    id: string;
    status: string;
    at: string;
    code?: string;
  };
  target: string;
  moduleVersion: number;
  before?: DockerSnapshot;
  after?: DockerSnapshot;
}

export interface DockerSnapshot {
  target: string;
  containerId: string;
  imageId: string;
  securitySHA256: string;
  binding: string;
  stateSHA256: string;
  running: boolean;
  status: string;
  observedAt: string;
}

export interface DockerStatus {
  available: boolean;
  version: number;
  runtime: string;
  blocked: boolean;
  descriptor?: DockerDescriptor;
  receipts: DockerReceiptEntry[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseSnapshot(value: unknown): DockerSnapshot {
  if (typeof value !== "object" || value === null)
    throw new Error("docker_invalid");
  const v = value as Record<string, unknown>;
  return {
    target: isText(v.target) ? v.target : "",
    containerId: isText(v.containerId) ? v.containerId : "",
    imageId: isText(v.imageId) ? v.imageId : "",
    securitySHA256: isText(v.securitySHA256) ? v.securitySHA256 : "",
    binding: isText(v.binding) ? v.binding : "",
    stateSHA256: isText(v.stateSHA256) ? v.stateSHA256 : "",
    running: v.running === true,
    status: isText(v.status) ? v.status : "",
    observedAt: isText(v.observedAt) ? v.observedAt : "",
  };
}

function parseReceiptEntry(value: unknown): DockerReceiptEntry {
  if (typeof value !== "object" || value === null)
    throw new Error("docker_invalid");
  const v = value as Record<string, unknown>;
  const job = v.job as Record<string, unknown> | undefined;
  return {
    job: {
      id: job && isText(job.id) ? job.id : "",
      status: job && isText(job.status) ? job.status : "",
      at: job && isText(job.at) ? job.at : "",
      code: job && isText(job.code) ? (job.code as string) : undefined,
    },
    target: isText(v.target) ? v.target : "",
    moduleVersion: isCount(v.moduleVersion) ? v.moduleVersion : 0,
    before:
      typeof v.before === "object" && v.before !== null
        ? parseSnapshot(v.before)
        : undefined,
    after:
      typeof v.after === "object" && v.after !== null
        ? parseSnapshot(v.after)
        : undefined,
  };
}

export function parseStatus(value: unknown): DockerStatus {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).available !== "boolean" ||
    typeof (value as Record<string, unknown>).version !== "number"
  ) {
    throw new Error("docker_invalid");
  }
  const v = value as Record<string, unknown>;
  const descriptor = v.descriptor as Record<string, unknown> | undefined;
  return {
    available: v.available as boolean,
    version: v.version as number,
    runtime: isText(v.runtime) ? v.runtime : "",
    blocked: v.blocked === true,
    descriptor:
      typeof descriptor === "object" && descriptor !== null
        ? {
            name: isText(descriptor.name) ? descriptor.name : "",
            ownerId: isText(descriptor.ownerId) ? descriptor.ownerId : "",
            binding: isText(descriptor.binding) ? descriptor.binding : "",
            apiVersion: isText(descriptor.apiVersion)
              ? descriptor.apiVersion
              : "",
            targets: Array.isArray(descriptor.targets)
              ? (descriptor.targets as unknown[]).map((t) => {
                  const r = t as Record<string, unknown>;
                  return {
                    Name: isText(r.Name) ? r.Name : "",
                    ContainerID: isText(r.ContainerID) ? r.ContainerID : "",
                    ImageID: isText(r.ImageID) ? r.ImageID : "",
                    RequiredLabels:
                      typeof r.RequiredLabels === "object" &&
                      r.RequiredLabels !== null
                        ? (r.RequiredLabels as Record<string, string>)
                        : {},
                    SecuritySHA256: isText(r.SecuritySHA256)
                      ? r.SecuritySHA256
                      : "",
                  };
                })
              : [],
          }
        : undefined,
    receipts: Array.isArray(v.receipts)
      ? (v.receipts as unknown[]).map(parseReceiptEntry)
      : [],
  };
}

export function fetchDockerStatus(): Promise<DockerStatus> {
  return request<unknown>("/api/docker/status", {
    method: "POST",
    body: {},
  }).then(parseStatus);
}

export interface DockerSnapshotResult extends DockerSnapshot {
  healthStatus?: string;
  memoryUsageBytes?: number;
  cpuPercentHundredths?: number;
}

export function inspectDocker(target: string): Promise<DockerSnapshotResult> {
  return request<unknown>("/api/docker/inspect", {
    method: "POST",
    body: { target },
  }).then((value) => {
    const snapshot = parseSnapshot(value);
    const v = value as Record<string, unknown>;
    return {
      ...snapshot,
      healthStatus: isText(v.healthStatus) ? v.healthStatus : undefined,
      memoryUsageBytes: isCount(v.memoryUsageBytes)
        ? v.memoryUsageBytes
        : undefined,
      cpuPercentHundredths: isCount(v.cpuPercentHundredths)
        ? v.cpuPercentHundredths
        : undefined,
    };
  });
}

export interface DockerStats {
  target: string;
  containerId: string;
  stateSHA256: string;
  healthStatus?: string;
  sampledAt: string;
  memoryUsageBytes?: number;
  memoryLimitBytes?: number;
  pids?: number;
  cpuPercentHundredths?: number;
  networkRxBytes?: number;
  networkTxBytes?: number;
  blockReadBytes?: number;
}

/** One resource sample of a running container. */
export function statsDocker(target: string): Promise<DockerStats> {
  return request<unknown>("/api/docker/stats", {
    method: "POST",
    body: { target },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.target)) throw new Error("docker_invalid");
    const num = (k: string) =>
      isCount(v[k]) ? (v[k] as number) : undefined;
    return {
      target: v.target as string,
      containerId: isText(v.containerId) ? v.containerId : "",
      stateSHA256: isText(v.stateSHA256) ? v.stateSHA256 : "",
      healthStatus: isText(v.healthStatus) ? v.healthStatus : undefined,
      sampledAt: isText(v.sampledAt) ? v.sampledAt : "",
      memoryUsageBytes: num("memoryUsageBytes"),
      memoryLimitBytes: num("memoryLimitBytes"),
      pids: num("pids"),
      cpuPercentHundredths: num("cpuPercentHundredths"),
      networkRxBytes: num("networkRxBytes"),
      networkTxBytes: num("networkTxBytes"),
      blockReadBytes: num("blockReadBytes"),
    };
  });
}

export interface DockerReview {
  id: string;
  operation: string;
  target: string;
  expires: string;
  digest: string;
  desiredRunning: boolean;
}

export function previewDocker(input: {
  operation: string;
  target: string;
  version: number;
}): Promise<DockerReview> {
  return request<unknown>("/api/docker/preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("docker_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      operation: isText(v.operation) ? (v.operation as string) : "",
      target: isText(v.target) ? (v.target as string) : "",
      expires: isText(v.expires) ? (v.expires as string) : "",
      digest: isText(v.digest) ? (v.digest as string) : "",
      desiredRunning: (v as Record<string, unknown>).desiredRunning === true,
    };
  });
}

export function executeDocker(planId: string): Promise<unknown> {
  return request("/api/docker/execute", {
    method: "POST",
    body: { planId, key: `${planId}-console`, confirm: true },
  });
}

export function cancelDocker(planId: string): Promise<void> {
  return request("/api/docker/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

export function dockerProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "capacity":
    case "docker_busy":
      return "common.error.busy";
    case "docker_invalid":
      return "devices.docker.error.invalid";
    case "docker_conflict":
      return "devices.docker.error.conflict";
    case "docker_recovery_required":
    case "recovery_required":
      return "devices.docker.error.recovery";
    case "outcome_unknown":
      return "devices.docker.error.outcome_unknown";
    case "docker_transport_denied":
      return "devices.docker.error.tls_required";
    case "plan_missing":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
