import { ApiError, request } from "../../../app/api";
import { serviceProblem } from "../../services/model";
import type { StoredSpec } from "../../services/model";

/**
 * The gRPC reverse proxies: h2 services that pass through to loopback or
 * private upstreams, with named routes and pinned server certificates. The
 * upstream's health is probed directly.
 */

export interface GRPCRoute {
  service: string;
  target: string;
  serverName: string;
  rootPEM?: string;
}

export interface GRPCPolicy {
  version: "loopback-h2-v1" | "private-upstream-h2-v1";
  maxRPCSeconds: number;
  maxConcurrentRPCs: number;
  serverName: string;
  rootPEM?: string;
  primaryService?: string;
  serviceRoutes?: GRPCRoute[];
  upstreamCIDR?: string;
  frontendSourceCIDRs?: string[];
}

export interface GRPCService {
  name: string;
  listen: string;
  target: string;
  enabled: boolean;
  frontendProtocol: string;
  httpHost: string;
  grpc: GRPCPolicy;
  spec: StoredSpec;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseRoute(value: unknown): GRPCRoute {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).service) ||
    !isText((value as Record<string, unknown>).target) ||
    !isText((value as Record<string, unknown>).serverName)
  ) {
    throw new Error("grpc_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    service: v.service as string,
    target: v.target as string,
    serverName: v.serverName as string,
    rootPEM: isText(v.rootPEM) ? v.rootPEM : undefined,
  };
}

function parseGRPCPolicy(value: unknown): GRPCPolicy {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).version) ||
    !isText((value as Record<string, unknown>).serverName) ||
    !isCount((value as Record<string, unknown>).maxRPCSeconds) ||
    !isCount((value as Record<string, unknown>).maxConcurrentRPCs)
  ) {
    throw new Error("grpc_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version:
      v.version === "private-upstream-h2-v1"
        ? "private-upstream-h2-v1"
        : "loopback-h2-v1",
    maxRPCSeconds: v.maxRPCSeconds as number,
    maxConcurrentRPCs: v.maxConcurrentRPCs as number,
    serverName: v.serverName as string,
    rootPEM: isText(v.rootPEM) ? v.rootPEM : undefined,
    primaryService: isText(v.primaryService) ? v.primaryService : undefined,
    serviceRoutes: Array.isArray(v.serviceRoutes)
      ? (v.serviceRoutes as unknown[]).map(parseRoute)
      : undefined,
    upstreamCIDR: isText(v.upstreamCIDR) ? v.upstreamCIDR : undefined,
    frontendSourceCIDRs:
      Array.isArray(v.frontendSourceCIDRs) &&
      v.frontendSourceCIDRs.every(isText)
        ? (v.frontendSourceCIDRs as string[])
        : undefined,
  };
}

export function isGRPCService(spec: StoredSpec): boolean {
  return spec.kind === "grpc";
}

export function parseGRPCService(spec: StoredSpec): GRPCService {
  if (
    !isGRPCService(spec) ||
    typeof spec.listen !== "string" ||
    typeof spec.target !== "string" ||
    typeof spec.enabled !== "boolean"
  ) {
    throw new Error("grpc_invalid");
  }
  return {
    name: spec.name,
    listen: spec.listen,
    target: spec.target,
    enabled: spec.enabled,
    frontendProtocol: spec.frontendProtocol === "https" ? "https" : "",
    httpHost: isText(spec.httpHost) ? spec.httpHost : "",
    grpc: parseGRPCPolicy(spec.grpc),
    spec,
  };
}

export function grpcServices(state: { services: StoredSpec[] }): GRPCService[] {
  return state.services.filter(isGRPCService).map(parseGRPCService);
}

// ---- the form -------------------------------------------------------------------

export interface GRPCDraft {
  name: string;
  listenPort: string;
  targetPort: string;
  enabled: boolean;
  frontendProtocol: boolean;
  httpHost: string;
  version: GRPCPolicy["version"];
  upstreamCIDR: string;
  maxRPCSeconds: string;
  maxConcurrentRPCs: string;
  serverName: string;
  rootPEM: string;
  /** The service forwarded to the main target; the routes name others. */
  primaryService: string;
  routes: GRPCRoute[];
}

export function newGRPCDraft(): GRPCDraft {
  return {
    name: "",
    listenPort: "",
    targetPort: "",
    enabled: false,
    frontendProtocol: false,
    httpHost: "",
    version: "loopback-h2-v1",
    upstreamCIDR: "",
    maxRPCSeconds: "60",
    maxConcurrentRPCs: "8",
    serverName: "",
    rootPEM: "",
    primaryService: "",
    routes: [],
  };
}

export function draftOf(service: GRPCService): GRPCDraft {
  return {
    name: service.name,
    listenPort: service.listen.split(":")[1] ?? "",
    targetPort: service.target.split(":")[1] ?? "",
    enabled: service.enabled,
    frontendProtocol: service.frontendProtocol === "https",
    httpHost: service.httpHost.split(":")[0] ?? "",
    version: service.grpc.version,
    upstreamCIDR: service.grpc.upstreamCIDR ?? "",
    maxRPCSeconds: String(service.grpc.maxRPCSeconds),
    maxConcurrentRPCs: String(service.grpc.maxConcurrentRPCs),
    serverName: service.grpc.serverName,
    rootPEM: "",
    primaryService: service.grpc.primaryService ?? "",
    routes: service.grpc.serviceRoutes?.map((route) => ({ ...route })) ?? [],
  };
}

// ---- validation, mirrored on grpc_policy.go ---------------------------------------

export type Field =
  | "name"
  | "listenPort"
  | "targetPort"
  | "httpHost"
  | "upstreamCIDR"
  | "maxRPCSeconds"
  | "maxConcurrentRPCs"
  | "serverName"
  | "rootPEM"
  | "routes"
  | "form";

export type DraftProblems = Partial<Record<Field, string>>;

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const portOf = (text: string): number | null =>
  /^\d{1,5}$/.test(text) ? Number(text) : null;
const validPort = (port: number | null): port is number =>
  port !== null && port >= 1024 && port <= 65535;
const servicePattern = /^([A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*$/;
const canonicalPrefix =
  /^10\.(?:\d{1,3})\.\d{1,3}\.\d{1,3}\/(?:2[4-9]|3[0-2])$|^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\/(?:2[4-9]|3[0-2])$|^192\.168\.\d{1,3}\.\d{1,3}\/(?:2[4-9]|3[0-2])$/;

export function validUpstreamCIDR(raw: string): boolean {
  // RFC1918, /24.., canonical; the server re-checks the octets.
  if (!canonicalPrefix.test(raw)) return false;
  const [ip, bits] = raw.split("/");
  const size = 2 ** (32 - Number(bits));
  const octets = ip.split(".").map(Number);
  const n =
    ((octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>>
    0;
  return n % size === 0;
}

export function routeProblem(
  route: GRPCRoute,
  index: number,
  seen: string[],
  own?: {
    listen: string;
    target: string;
    primaryService?: string;
  },
): string | null {
  if (!servicePattern.test(route.service) || route.service.length > 160)
    return `service${index}`;
  if (seen.filter((s) => s === route.service).length > 1)
    return `service${index}`;
  if (
    !/^127\.0\.0\.1:\d{4,5}$/.test(route.target) &&
    !/^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}\.\d{1,3}:\d{4,5}$/.test(
      route.target,
    )
  ) {
    return `target${index}`;
  }
  // A route points at a different backend than the proxy's own target.
  if (own && (route.target === own.listen || route.target === own.target)) {
    return `target${index}`;
  }
  if (!route.serverName || route.serverName.length > 253)
    return `serverName${index}`;
  return null;
}

export function draftProblems(
  draft: GRPCDraft,
  taken: readonly string[],
  editing?: string,
  own?: { listen: string; target: string },
): DraftProblems {
  const found: DraftProblems = {};
  if (!namePattern.test(draft.name)) found.name = "name_invalid";
  else if (draft.name !== editing && taken.includes(draft.name))
    found.name = "name_taken";
  const listenPort = portOf(draft.listenPort);
  const targetPort = portOf(draft.targetPort);
  if (!validPort(listenPort)) found.listenPort = "port_invalid";
  if (!validPort(targetPort)) found.targetPort = "port_invalid";
  if (
    validPort(listenPort) &&
    validPort(targetPort) &&
    listenPort === targetPort
  ) {
    found.form = "same_endpoint";
  }
  if (draft.frontendProtocol) {
    if (!draft.httpHost || !/^[a-z0-9][a-z0-9.-]*$/.test(draft.httpHost)) {
      found.httpHost = "host_invalid";
    }
  }
  if (
    draft.version === "private-upstream-h2-v1" &&
    !validUpstreamCIDR(draft.upstreamCIDR)
  ) {
    found.upstreamCIDR = "cidr_invalid";
  }
  const seconds = Number(draft.maxRPCSeconds);
  if (!/^\d{1,3}$/.test(draft.maxRPCSeconds) || seconds < 1 || seconds > 300) {
    found.maxRPCSeconds = "range_invalid";
  }
  const concurrent = Number(draft.maxConcurrentRPCs);
  if (
    !/^\d{1,2}$/.test(draft.maxConcurrentRPCs) ||
    concurrent < 1 ||
    concurrent > 16
  ) {
    found.maxConcurrentRPCs = "range_invalid";
  }
  if (!draft.serverName || draft.serverName.length > 253) {
    found.serverName = "server_name_invalid";
  }
  if (withRoutesFlag(draft) && !servicePattern.test(draft.primaryService)) {
    found.routes = "route_invalid";
  }
  if (
    draft.routes.length > 8 ||
    draft.routes.some((route, index) =>
      routeProblem(
        route,
        index,
        draft.routes.map((r) => r.service),
        own ?? {
          listen: `127.0.0.1:${draft.listenPort}`,
          target: `127.0.0.1:${draft.targetPort}`,
          primaryService: draft.primaryService,
        },
      ),
    )
  ) {
    found.routes = "route_invalid";
  }
  return found;
}

const withRoutesFlag = (draft: GRPCDraft) => draft.routes.length > 0;

const endpoint = (port: string) => `127.0.0.1:${port}`;

/**
 * The spec to send for review. Only the gRPC-allowed fields go out; the
 * routes carry the server's own names, and the PEM budget stays whole.
 */
export function payload(draft: GRPCDraft, original?: GRPCService): StoredSpec {
  const routes = draft.routes.map((route) => ({
    service: route.service,
    target: route.target,
    serverName: route.serverName,
    ...(route.rootPEM ? { rootPEM: route.rootPEM } : {}),
  }));
  const withRoutes = routes.length > 0;
  const grpc: Record<string, unknown> = {
    version: draft.version,
    maxRPCSeconds: Number(draft.maxRPCSeconds),
    maxConcurrentRPCs: Number(draft.maxConcurrentRPCs),
    serverName: draft.serverName,
    ...(draft.rootPEM ? { rootPEM: draft.rootPEM } : {}),
    ...(withRoutes
      ? { primaryService: draft.primaryService, serviceRoutes: routes }
      : {}),
    ...(draft.version === "private-upstream-h2-v1"
      ? { upstreamCIDR: draft.upstreamCIDR }
      : {}),
  };
  return {
    ...(original?.spec ?? {}),
    kind: "grpc",
    name: draft.name,
    listen: endpoint(draft.listenPort),
    target: endpoint(draft.targetPort),
    enabled: draft.enabled,
    grpc,
    ...(draft.frontendProtocol
      ? {
          frontendProtocol: "https",
          httpHost: `${draft.httpHost}:${draft.listenPort}`,
        }
      : {}),
  } as StoredSpec;
}

// ---- the health probe -------------------------------------------------------------

export type HealthStatus =
  "serving" | "not_serving" | "unknown" | "unimplemented" | "unavailable";

/** Asks the machine how the upstream answers gRPC health checks right now. */
export function probeHealth(input: {
  name: string;
  version: number;
  service?: string;
}): Promise<HealthStatus> {
  return request<{ status: HealthStatus }>("/api/grpc/upstream-health", {
    method: "POST",
    body: {
      name: input.name,
      version: input.version,
      ...(input.service ? { service: input.service } : {}),
    },
  }).then((value) => value.status);
}

/** What a refused gRPC action says, in the interface's own words. */
export function grpcProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "grpc_health_busy":
      return "common.error.busy";
    case "grpc_policy_invalid":
      return "sites.grpc.error.invalid";
    case "invalid_input":
      return "sites.grpc.error.invalid";
    case "config_conflict":
      return "services.error.plan_expired";
    case "forbidden":
      return "sites.grpc.error.forbidden";
  }
  return serviceProblem(error);
}
