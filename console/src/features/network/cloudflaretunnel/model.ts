import { ApiError, request, executionKey } from "../../../app/api";
import { serviceProblem } from "../../services/model";
import type { StoredSpec } from "../../services/model";

/**
 * The Cloudflare Tunnel management: which managed component and tunnel
 * credentials this instance has, and the tunnel services running through
 * them. Nothing here talks to Cloudflare's API; the tunnel's own binary
 * carries the credentials.
 */

export interface TunnelDefinition {
  tunnelID: string;
  hostname: string;
  origin: string;
  originHost: string;
}

export interface TunnelComponent {
  modified: boolean;
  candidateSourceCommit?: string;
  version: string;
  sha256: string;
  platform: string;
  sourceURL: string;
  licenseURL: string;
  liveQualified: false;
}

export interface TunnelService {
  name: string;
  sourceService: string;
  definition: TunnelDefinition;
  revision: number;
  /** unavailable | closed | unknown | not_connected, as the server reports. */
  runtime: string;
  blockedReason: string;
  planID: string;
  jobID: string;
  digest: string;
}

export interface TunnelState {
  version: number;
  configVersion: number;
  componentAvailable: boolean;
  component: TunnelComponent;
  liveAvailable: boolean;
  blockedReason: string;
  services: TunnelService[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseDefinition(value: unknown): TunnelDefinition {
  if (
    !isRecord(value) ||
    !isText(value.tunnelID) ||
    !isText(value.hostname) ||
    !isText(value.origin) ||
    !isText(value.originHost)
  ) {
    throw new Error("cloudflared_invalid");
  }
  return {
    tunnelID: value.tunnelID,
    hostname: value.hostname,
    origin: value.origin,
    originHost: value.originHost,
  };
}

function parseComponent(value: unknown): TunnelComponent {
  if (!isRecord(value) || !isText(value.version) || !isText(value.sha256))
    throw new Error("cloudflared_invalid");
  return {
    modified: value.modified === true,
    candidateSourceCommit:
      typeof value.candidateSourceCommit === "string"
        ? value.candidateSourceCommit
        : undefined,
    version: value.version,
    sha256: value.sha256,
    platform: isText(value.platform) ? value.platform : "",
    sourceURL: isText(value.sourceURL) ? value.sourceURL : "",
    licenseURL: isText(value.licenseURL) ? value.licenseURL : "",
    liveQualified: false,
  };
}

export function parseTunnelState(value: unknown): TunnelState {
  if (
    !isRecord(value) ||
    !isCount(value.version) ||
    !isCount(value.configVersion) ||
    !isRecord(value.component) ||
    !Array.isArray(value.services)
  ) {
    throw new Error("cloudflared_invalid");
  }
  return {
    version: value.version,
    configVersion: value.configVersion,
    componentAvailable: value.componentAvailable === true,
    component: parseComponent(value.component),
    liveAvailable: value.liveAvailable === true,
    blockedReason: isText(value.blockedReason) ? value.blockedReason : "",
    services: value.services.map(parseService),
  };
}

function parseService(value: unknown): TunnelService {
  if (
    !isRecord(value) ||
    !isText(value.name) ||
    !isText(value.sourceService) ||
    !isCount(value.revision)
  ) {
    throw new Error("cloudflared_invalid");
  }
  return {
    name: value.name,
    sourceService: value.sourceService,
    definition: parseDefinition(value.definition),
    revision: value.revision,
    runtime: isText(value.runtime) ? value.runtime : "",
    blockedReason: isText(value.blockedReason) ? value.blockedReason : "",
    planID: isText(value.planID) ? value.planID : "",
    jobID: isText(value.jobID) ? value.jobID : "",
    digest: isText(value.digest) ? value.digest : "",
  };
}

/** Reads the whole tunnel context: component, credentials state and services. */
export function fetchTunnelState(): Promise<TunnelState> {
  return request<unknown>("/api/cloudflared/status", {
    method: "POST",
    body: {},
  }).then(parseTunnelState);
}

/** What one prepare (create or change) would store. */
export interface PrepareReview {
  id: string;
  operation: string;
  name: string;
  sourceService: string;
  definition: TunnelDefinition;
  expires: string;
  digest: string;
}

export function parsePrepareReview(value: unknown): PrepareReview {
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isText(value.operation) ||
    !isText(value.name) ||
    !isText(value.expires) ||
    !isText(value.digest)
  ) {
    throw new Error("cloudflared_invalid");
  }
  return {
    id: value.id,
    operation: value.operation,
    name: value.name,
    sourceService: isText(value.sourceService) ? value.sourceService : "",
    definition: parseDefinition(value.definition),
    expires: value.expires,
    digest: value.digest,
  };
}

/**
 * Asks the server to prepare one tunnel service. The version binds the plan
 * to the configuration the reader saw; the server derives origin and
 * origin-host from the named source service itself.
 */
export function previewPrepare(
  draft: {
    name: string;
    sourceService: string;
    tunnelID: string;
    hostname: string;
  },
  version: number,
): Promise<PrepareReview> {
  return request<unknown>("/api/cloudflared/prepare/preview", {
    method: "POST",
    body: { ...draft, version },
  }).then(parsePrepareReview);
}

/** Commits a prepared service. Same envelope as the generic execute. */
export function executePrepare(review: PrepareReview): Promise<unknown> {
  return request("/api/cloudflared/prepare/execute", {
    method: "POST",
    body: { planId: review.id, key: executionKey(), confirm: true },
  });
}

/** Drops a prepared service that was not committed. */
export function cancelPrepare(planId: string): Promise<void> {
  return request("/api/cloudflared/prepare/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused tunnel action says, in the interface's own words. */
export function tunnelProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.rate_limited";
    case "cloudflared_busy":
      return "common.error.busy";
    case "cloudflared_https_required":
      return "network.cloudflaretunnel.error.https_required";
    case "cloudflared_source_invalid":
      return "network.cloudflaretunnel.error.source_invalid";
    case "cloudflared_credentials_unavailable":
      return "network.cloudflaretunnel.error.credentials_unavailable";
    case "cloudflared_validation_unavailable":
      return "network.cloudflaretunnel.error.validation_unavailable";
    case "cloudflared_limit":
      return "network.cloudflaretunnel.error.limit";
    case "cloudflared_conflict":
      return "network.cloudflaretunnel.error.conflict";
    case "cloudflared_storage_uncertain":
    case "cloudflared_cancelled":
    case "cloudflared_unavailable":
    case "cloudflared_live_unavailable":
    case "cloudflared_transport_unavailable":
      return "network.cloudflaretunnel.error.unavailable";
  }
  const shared: Record<string, string> = {
    cloudflared_invalid: "network.cloudflaretunnel.error.invalid",
    cloudflared_forbidden: "services.error.forbidden",
    confirmation_required: "services.error.plan_expired",
    plan_missing: "services.error.plan_expired",
    approval_expired: "services.error.plan_expired",
    invalid_input: "services.error.invalid_input",
    capacity: "services.error.capacity",
    forbidden: "services.error.forbidden",
  };
  return shared[error.code] ?? serviceProblem(error);
}

/**
 * The forwarding services a tunnel can route to, as the server accepts them:
 * plain HTTP on this machine's loopback, a business Host, no path prefix.
 */
export function tunnelSources(
  services: readonly StoredSpec[],
): { name: string; hostname: string }[] {
  return services
    .filter((spec) => {
      if (spec.kind !== "http" || spec.enabled !== true) return false;
      const listen = typeof spec.listen === "string" ? spec.listen : "";
      if (!listen.startsWith("127.0.0.1:")) return false;
      if (typeof spec.httpHost !== "string" || !spec.httpHost) return false;
      if (typeof spec.httpPathPrefix === "string" && spec.httpPathPrefix)
        return false;
      if (spec.frontendProtocol) return false;
      return true;
    })
    .map((spec) => ({
      name: spec.name,
      hostname: String(spec.httpHost),
    }));
}
