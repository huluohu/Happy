import { sessionStamps } from "../../../app/api";

/**
 * An external MCP server the instance connects to: its tools and resources
 * are listed here, called here, and its access is granted, refreshed and
 * revoked here. The connection itself comes from an owner-private profile
 * at startup; where the instance holds none, this whole card answers that
 * the feature is not enabled.
 */

const STAMP = /^[a-f0-9]{64}$/;
const REVIEW_ID = /^[a-f0-9]{48}$/;
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const CAPACITY = 32 * 1024;

export type ExternalAction =
  | "list"
  | "disconnect"
  | "revoke"
  | "call"
  | "resources"
  | "resource-pages"
  | "resource-preview"
  | "resource-read"
  | "authorize";

export interface ExternalReview {
  id: string;
  target: string;
  privateIP: string;
  action: string;
  tool: string;
  resource: string;
  resourceURI: string;
  expires: string;
}

export type ExternalState =
  | { state: "oauth_pending"; endpoint: string; issuer: string; scope: string }
  | {
      state: "approval_required";
      endpoint: string;
      privateIP?: string;
      accessExpired?: true;
    }
  | {
      state: "connected";
      endpoint: string;
      accessExpired?: true;
      resourceNames?: true;
      browserReauthorize?: true;
      issuer?: string;
      scope?: string;
      privateIP?: string;
      revocationEndpoint?: string;
      tool?: string;
    }
  | { state: "disconnected" | "refresh_unconfirmed" };

export type ExternalResult =
  | {
      state: "listed" | "resources_listed" | "resource_pages_listed";
      names: string[];
      limited: boolean;
    }
  | { state: "disconnected" | "provider_request_accepted" | "authorized" }
  | { state: "called"; tool: string; text: string }
  | { state: "resource_read"; resource: string; text: string };

export class ExternalMissingReview extends Error {}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("mcp_external_unconfirmed");
  return value as Record<string, unknown>;
}

function endpointOK(value: unknown): boolean {
  return (
    typeof value === "string" &&
    value.length <= 2048 &&
    /^https:\/\/[A-Za-z0-9.-]+:[0-9]{1,5}\/[A-Za-z0-9_./~-]+$/.test(value)
  );
}

function issuerOK(issuer: unknown, endpoint: string): boolean {
  return typeof issuer === "string" && issuer.length > 0 && issuer !== endpoint;
}

function privateIP(value: unknown): value is string {
  return typeof value === "string" && /^[0-9.]{7,15}$/.test(value);
}

/**
 * Reads one reply with the instance's discipline: a bounded JSON body,
 * read in full or not at all.
 */
async function content(response: Response): Promise<Record<string, unknown>> {
  const advertised = response.headers.get("Content-Length") ?? "";
  if (
    !/^[1-9][0-9]{0,4}$/.test(advertised) ||
    Number(advertised) > CAPACITY ||
    response.headers.get("Content-Type") !== "application/json" ||
    !response.body
  )
    throw new Error("mcp_external_unconfirmed");
  const payload = new Uint8Array(Number(advertised));
  const reader = response.body.getReader();
  let read = 0;
  try {
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      if (!item.value.length || item.value.length > payload.length - read)
        throw new Error("mcp_external_unconfirmed");
      payload.set(item.value, read);
      read += item.value.length;
    }
  } finally {
    if (read !== payload.length) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  if (read !== payload.length) throw new Error("mcp_external_unconfirmed");
  try {
    return record(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload)),
    );
  } catch {
    throw new Error("mcp_external_unconfirmed");
  }
}

const SAFE = new Set([
  "mcp_external_not_enabled",
  "mcp_external_forbidden",
  "mcp_external_busy",
  "mcp_external_review_required",
  "mcp_external_not_available",
  "mcp_external_access_expired",
  "mcp_external_provider_credentials_rejected",
  "mcp_external_call_unconfirmed",
  "mcp_external_resource_unconfirmed",
  "mcp_external_resource_changed",
  "mcp_external_provider_unconfirmed_local_disconnected",
]);

type Suffix =
  | ""
  | "/preview"
  | "/execute"
  | "/cancel"
  | `/oauth/${"preview" | "start" | "status" | "finish" | "cancel"}`;

async function externalRequest(
  suffix: Suffix,
  payload?: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const stamps = sessionStamps();
  if (!stamps || !STAMP.test(stamps.session) || !STAMP.test(stamps.owner))
    throw new Error("mcp_external_forbidden");
  const response = await fetch(`/api/mcp/external${suffix}`, {
    method: payload ? "POST" : "GET",
    headers: {
      "X-Happy-Session": stamps.session,
      "X-Happy-Owner": stamps.owner,
      ...(payload ? { "Content-Type": "application/json" } : {}),
    },
    body: payload ? JSON.stringify(payload) : undefined,
  });
  const body = await content(response);
  if (response.status !== 200) {
    const code = typeof body.code === "string" ? body.code : "";
    if (
      suffix === "/oauth/status" &&
      response.status === 409 &&
      code === "mcp_external_review_required" &&
      Object.keys(body).length === 1
    )
      throw new ExternalMissingReview(code);
    throw new Error(SAFE.has(code) ? code : "mcp_external_unconfirmed");
  }
  return body;
}

function parseState(body: Record<string, unknown>): ExternalState {
  const viewEndpoint = typeof body.endpoint === "string" ? body.endpoint : "";
  const viewIssuer = typeof body.issuer === "string" ? body.issuer : "";
  if (
    body.state === "oauth_pending" &&
    endpointOK(viewEndpoint) &&
    issuerOK(viewIssuer, viewEndpoint)
  )
    return {
      state: "oauth_pending",
      endpoint: viewEndpoint,
      issuer: viewIssuer,
      scope: typeof body.scope === "string" ? body.scope : "",
    };
  if (body.state === "approval_required" && endpointOK(viewEndpoint))
    return {
      state: "approval_required",
      endpoint: viewEndpoint,
      ...(privateIP(body.privateIP) ? { privateIP: body.privateIP } : {}),
      ...(body.accessExpired === true ? { accessExpired: true } : {}),
    };
  if (body.state === "disconnected" || body.state === "refresh_unconfirmed")
    return { state: body.state };
  if (body.state === "connected" && endpointOK(viewEndpoint)) {
    const browserReauthorize =
      body.browserReauthorize === true &&
      body.accessExpired === true &&
      issuerOK(viewIssuer, viewEndpoint);
    return {
      state: "connected",
      endpoint: viewEndpoint,
      ...(body.accessExpired === true ? { accessExpired: true } : {}),
      ...(body.resourceNames === true ? { resourceNames: true } : {}),
      ...(browserReauthorize
        ? {
            browserReauthorize: true,
            issuer: viewIssuer,
            scope: typeof body.scope === "string" ? body.scope : "",
          }
        : {}),
      ...(privateIP(body.privateIP) ? { privateIP: body.privateIP } : {}),
      ...(typeof body.revocationEndpoint === "string"
        ? { revocationEndpoint: body.revocationEndpoint }
        : {}),
      ...(typeof body.tool === "string" && TOOL_NAME.test(body.tool)
        ? { tool: body.tool }
        : {}),
    };
  }
  throw new Error("mcp_external_unconfirmed");
}

/** Asks how the external connection stands. */
export function readExternalMCP(): Promise<ExternalState> {
  return externalRequest("").then(parseState);
}

function parseReview(
  body: Record<string, unknown>,
  action: ExternalAction,
  expectedResource?: string,
): ExternalReview {
  if (
    body.action !== action ||
    !endpointOK(body.target) ||
    typeof body.id !== "string" ||
    !REVIEW_ID.test(body.id) ||
    typeof body.expires !== "string" ||
    !Number.isFinite(Date.parse(body.expires)) ||
    (action === "call"
      ? typeof body.tool !== "string" || !TOOL_NAME.test(body.tool)
      : body.tool !== undefined) ||
    (action === "resource-preview" || action === "resource-read"
      ? body.resource !== expectedResource
      : body.resource !== undefined)
  )
    throw new Error("mcp_external_unconfirmed");
  return {
    id: typeof body.id === "string" ? body.id : "",
    target: typeof body.target === "string" ? body.target : "",
    privateIP: privateIP(body.privateIP) ? body.privateIP : "",
    action: action,
    tool: typeof body.tool === "string" ? body.tool : "",
    resource: typeof body.resource === "string" ? body.resource : "",
    resourceURI: typeof body.resourceURI === "string" ? body.resourceURI : "",
    expires: body.expires,
  };
}

/** Asks what one action would do; the answer binds a 90-second intent. */
export function previewExternalMCP(
  action: ExternalAction,
  expectedResource?: string,
): Promise<ExternalReview> {
  return externalRequest("/preview", {
    action,
    ...(expectedResource !== undefined ? { resource: expectedResource } : {}),
  }).then((body) => parseReview(body, action, expectedResource));
}

export function parseResult(
  body: Record<string, unknown>,
  review: ExternalReview,
): ExternalResult {
  if (
    body.state === "listed" ||
    body.state === "resources_listed" ||
    body.state === "resource_pages_listed"
  ) {
    if (!Array.isArray(body.names)) throw new Error("mcp_external_unconfirmed");
    return {
      state: body.state,
      names: (body.names as unknown[]).filter(
        (name): name is string => typeof name === "string",
      ),
      limited: body.limited === true,
    };
  }
  if (body.state === "called")
    return {
      state: "called",
      tool: review.tool,
      text: typeof body.text === "string" ? body.text : "",
    };
  if (body.state === "resource_read")
    return {
      state: "resource_read",
      resource: review.resource,
      text: typeof body.text === "string" ? body.text : "",
    };
  if (
    body.state === "disconnected" ||
    body.state === "provider_request_accepted" ||
    body.state === "authorized"
  )
    return { state: body.state };
  throw new Error("mcp_external_unconfirmed");
}

/** Carries out the reviewed action. */
export function executeExternalMCP(
  review: ExternalReview,
): Promise<ExternalResult> {
  return externalRequest("/execute", {
    planId: review.id,
    confirm: true,
  }).then((body) => parseResult(body, review));
}

/** Drops a reviewed action that was not carried out. */
export function cancelExternalMCP(planId: string): Promise<void> {
  return externalRequest("/cancel", { planId }).then(() => undefined);
}

// ---- the browser OAuth bridge -----------------------------------------------------

export interface OAuthPreview {
  id: string;
  endpoint: string;
  issuer: string;
  scope: string;
  expires: string;
}

/** Stages a browser authorization; the flow starts once confirmed. */
export function oauthPreview(): Promise<OAuthPreview> {
  return externalRequest("/oauth/preview", {}).then((body) => {
    if (typeof body.id !== "string" || !REVIEW_ID.test(body.id))
      throw new Error("mcp_external_unconfirmed");
    return {
      id: body.id,
      endpoint: typeof body.endpoint === "string" ? body.endpoint : "",
      issuer: typeof body.issuer === "string" ? body.issuer : "",
      scope: typeof body.scope === "string" ? body.scope : "",
      expires: typeof body.expires === "string" ? body.expires : "",
    };
  });
}

/** Opens the flow: the answer carries Microsoft-style provider's own link. */
export function oauthStart(
  id: string,
): Promise<{ state: string; link: string }> {
  return externalRequest("/oauth/start", { id, confirm: true }).then(
    (body) => ({
      state: typeof body.state === "string" ? body.state : "",
      link: typeof body.link === "string" ? body.link : "",
    }),
  );
}

/** Asks whether the provider has answered in its own window. */
export function oauthCheck(): Promise<string> {
  return externalRequest("/oauth/status").then((body) =>
    typeof body.state === "string" ? body.state : "",
  );
}

/** Completes a ready flow; at most once. */
export function oauthFinish(id: string): Promise<string> {
  return externalRequest("/oauth/finish", { id, confirm: true }).then((body) =>
    typeof body.state === "string" ? body.state : "",
  );
}

export function oauthCancel(id: string): Promise<string> {
  return externalRequest("/oauth/cancel", { id, confirm: true }).then((body) =>
    typeof body.state === "string" ? body.state : "",
  );
}

/** What a refused external step says, in the interface's own words. */
export function externalProblem(error: unknown): string {
  const code = error instanceof Error ? error.message : "";
  switch (code) {
    case "mcp_external_not_enabled":
      return "automation.mcp.external.error.notEnabled";
    case "mcp_external_forbidden":
      return "automation.mcp.external.error.forbidden";
    case "mcp_external_busy":
      return "common.error.busy";
    case "mcp_external_review_required":
      return "automation.mcp.external.error.review";
    case "mcp_external_not_available":
      return "automation.mcp.external.error.notAvailable";
    case "mcp_external_access_expired":
      return "automation.mcp.external.error.expired";
    case "mcp_external_provider_credentials_rejected":
      return "automation.mcp.external.error.credentials";
    case "mcp_external_provider_unconfirmed_local_disconnected":
      return "automation.mcp.external.error.disconnected";
    case "network_error":
      return "common.error.network";
  }
  return "common.error.generic";
}

/** Asks how the external connection stands (page-facing alias). */
export function fetchExternalMCPState(): Promise<ExternalState> {
  return readExternalMCP();
}
