export type AssistantExternalMode = "tool" | "resource" | "disconnect";

import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { validPrivateIPv4 } from "./private-ipv4.ts";

export type ExternalAction =
  | "authorize"
  | "list"
  | "resources"
  | "resource-pages"
  | "resource-preview"
  | "resource-read"
  | "disconnect"
  | "revoke"
  | "call";
export type ExternalState = {
  state:
    | "connected"
    | "disconnected"
    | "refresh_unconfirmed"
    | "oauth_pending"
    | "approval_required";
  issuer?: string;
  scope?: string;
  endpoint?: string;
  privateIP?: string;
  accessExpired?: true;
  browserReauthorize?: true;
  resourceNames?: true;
  revocationEndpoint?: string;
  tool?: string;
};
export type ExternalReview = {
  id: string;
  target: string;
  privateIP?: string;
  action: ExternalAction;
  expires: string;
  tool?: string;
  resource?: string;
  resourceURI?: string;
};
export type ExternalResult =
  | {
      state: "listed" | "resources_listed" | "resource_pages_listed";
      names: string[];
      limited: boolean;
    }
  | { state: "disconnected" | "provider_request_accepted" | "authorized" }
  | { state: "called"; tool: string; text: string }
  | { state: "resource_review"; review: ExternalReview }
  | { state: "resource_read"; resource: string; text: string };
export type ExternalIdentity = { owner: string; session: string };

const path = "mcp/external";
const sha = /^[a-f0-9]{64}$/;
const id = /^[a-f0-9]{48}$/;
const toolName = /^[A-Za-z0-9_.-]{1,128}$/;
function resourceName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value !== "" &&
    value.trim() === value &&
    new TextEncoder().encode(value).length <= 96 &&
    !/[^\p{L}\p{N} _.()-]/u.test(value)
  );
}
const capacity = 32 * 1024;
const safeErrors = new Set([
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
const invalid = () => Error("mcp_external_unconfirmed");

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw invalid();
  return value as Record<string, unknown>;
}
function hasOnly(row: Record<string, unknown>, keys: string[]) {
  return Object.keys(row).every((key) => keys.includes(key));
}
function endpoint(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 2048 &&
    /^https:\/\/[A-Za-z0-9.-]+:[0-9]{1,5}\/[A-Za-z0-9_./~-]+$/.test(value)
  );
}
async function content(res: Response, signal: AbortSignal) {
  const advertised = res.headers.get("Content-Length") ?? "";
  if (
    !/^[1-9][0-9]{0,4}$/.test(advertised) ||
    Number(advertised) > capacity ||
    res.headers.get("Content-Type") !== "application/json" ||
    !res.body
  )
    throw invalid();
  const payload = new Uint8Array(Number(advertised));
  const reader = res.body.getReader();
  let read = 0;
  try {
    for (;;) {
      const item = await reader.read();
      signal.throwIfAborted();
      if (item.done) break;
      if (!item.value.length || item.value.length > payload.length - read)
        throw invalid();
      payload.set(item.value, read);
      read += item.value.length;
    }
  } finally {
    if (read !== payload.length) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  if (read !== payload.length) throw invalid();
  return object(
    parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(payload),
      capacity,
    ),
  );
}

// Only the status route can establish that a local browser review is gone.
// A matching error message from a failed transport isn't such a response.
export class MissingBrowserOAuthReview extends Error {}

async function externalMCPRequest(
  suffix:
    | ""
    | "/preview"
    | "/execute"
    | "/cancel"
    | `/oauth/${"preview" | "start" | "status" | "finish" | "cancel"}`,
  identity: ExternalIdentity,
  lifetime: AbortSignal,
  payload?:
    | { action: ExternalAction; resource?: string }
    | { planId: string; confirm?: true }
    | { id: string; confirm: true }
    | Record<string, never>,
) {
  const route = path + suffix;
  const owner = identity.owner;
  const headers = managementHeaders(route);
  if (
    !sha.test(identity.owner) ||
    !sha.test(identity.session) ||
    headers["X-Happy-Session"] !== identity.session
  )
    throw Error("mcp_external_forbidden");
  const close = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    close.signal,
    AbortSignal.timeout(11_000),
  ]);
  try {
    signal.throwIfAborted();
    const res = await fetch("/api/" + route, {
      method: payload ? "POST" : "GET",
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      headers: {
        ...headers,
        "X-Happy-Owner": identity.owner,
        ...(payload ? { "Content-Type": "application/json" } : {}),
      },
      body: payload ? JSON.stringify(payload) : undefined,
      signal,
    });
    signal.throwIfAborted();
    const body = await content(res, signal);
    if (suffix === "/oauth/status") {
      signal.throwIfAborted();
      if (
        res.redirected ||
        managementHeaders(route)["X-Happy-Session"] !==
          headers["X-Happy-Session"] ||
        identity.session !== headers["X-Happy-Session"] ||
        identity.owner !== owner
      )
        throw invalid();
      if (
        res.status === 409 &&
        res.headers.get("Cache-Control") === "no-store" &&
        hasOnly(body, ["code"]) &&
        body.code === "mcp_external_review_required"
      )
        throw new MissingBrowserOAuthReview(body.code);
    }
    if (res.status !== 200) {
      const safe = typeof body.code === "string" && safeErrors.has(body.code);
      throw safe ? Error(String(body.code)) : invalid();
    }
    return body;
  } finally {
    close.abort();
  }
}

export async function readExternalMCP(
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<ExternalState> {
  const body = await externalMCPRequest("", identity, signal);
  if (
    body.state === "oauth_pending" &&
    endpoint(body.endpoint) &&
    validOAuthIssuer(body.issuer, body.endpoint) &&
    (body.scope === undefined || validOAuthScope(body.scope)) &&
    hasOnly(body, ["state", "endpoint", "issuer", "scope"])
  )
    return {
      state: body.state,
      endpoint: body.endpoint,
      issuer: body.issuer,
      scope: body.scope ?? "",
    };
  if (
    body.state === "approval_required" &&
    endpoint(body.endpoint) &&
    (body.privateIP === undefined || validPrivateIPv4(body.privateIP)) &&
    (body.accessExpired === undefined || body.accessExpired === true) &&
    hasOnly(body, ["state", "endpoint", "privateIP", "accessExpired"])
  )
    return {
      state: body.state,
      endpoint: body.endpoint,
      ...(body.privateIP !== undefined ? { privateIP: body.privateIP } : {}),
      ...(body.accessExpired === true ? { accessExpired: true } : {}),
    };
  const browserReauthorize =
    body.browserReauthorize === true &&
    endpoint(body.endpoint) &&
    body.accessExpired === true &&
    validOAuthIssuer(body.issuer, body.endpoint) &&
    (body.scope === undefined || validOAuthScope(body.scope));
  if (
    body.state === "connected" &&
    (browserReauthorize ||
      (body.browserReauthorize === undefined &&
        body.issuer === undefined &&
        body.scope === undefined)) &&
    endpoint(body.endpoint) &&
    (body.accessExpired === undefined || body.accessExpired === true) &&
    (body.resourceNames === undefined || body.resourceNames === true) &&
    (body.privateIP === undefined || validPrivateIPv4(body.privateIP)) &&
    (body.revocationEndpoint === undefined ||
      endpoint(body.revocationEndpoint)) &&
    (body.tool === undefined ||
      (typeof body.tool === "string" && toolName.test(body.tool))) &&
    hasOnly(body, [
      "state",
      "endpoint",
      "privateIP",
      "revocationEndpoint",
      "accessExpired",
      "resourceNames",
      "tool",
      "browserReauthorize",
      "issuer",
      "scope",
    ])
  ) {
    return {
      state: body.state,
      endpoint: body.endpoint,
      ...(body.accessExpired === true ? { accessExpired: true } : {}),
      ...(body.resourceNames === true ? { resourceNames: true } : {}),
      ...(browserReauthorize
        ? {
            browserReauthorize: true,
            issuer: String(body.issuer),
            scope: String(body.scope ?? ""),
          }
        : {}),
      ...(body.privateIP !== undefined ? { privateIP: body.privateIP } : {}),
      revocationEndpoint: body.revocationEndpoint,
      tool: typeof body.tool === "string" ? body.tool : undefined,
    };
  }
  if (
    (body.state === "disconnected" || body.state === "refresh_unconfirmed") &&
    hasOnly(body, ["state"])
  )
    return { state: body.state };
  throw invalid();
}

export async function previewExternalMCP(
  action: ExternalAction,
  target: string,
  identity: ExternalIdentity,
  signal: AbortSignal,
  expectedTool?: string,
  expectedPrivateIP?: string,
  expectedResource?: string,
): Promise<ExternalReview> {
  if (
    action === "resource-read" ||
    (action === "resource-preview"
      ? !resourceName(expectedResource)
      : expectedResource !== undefined)
  )
    throw invalid();
  const body = await externalMCPRequest("/preview", identity, signal, {
    action,
    ...(expectedResource !== undefined ? { resource: expectedResource } : {}),
  });
  return reviewed(
    body,
    action,
    target,
    expectedTool,
    expectedPrivateIP,
    expectedResource,
  );
}

function resourceIdentifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    new TextEncoder().encode(value).length <= 512 &&
    /^[a-z][a-z0-9+.-]*:/i.test(value) &&
    !/^https?:/i.test(value) &&
    !/[?#\\\s\p{Cc}\p{Cf}�]/u.test(value)
  );
}

function reviewed(
  body: Record<string, unknown>,
  action: ExternalAction,
  target: string,
  expectedTool?: string,
  expectedPrivateIP?: string,
  expectedResource?: string,
): ExternalReview {
  if (
    body.action !== action ||
    body.target !== target ||
    !endpoint(body.target) ||
    body.privateIP !== expectedPrivateIP ||
    (expectedPrivateIP !== undefined && !validPrivateIPv4(expectedPrivateIP)) ||
    typeof body.id !== "string" ||
    !id.test(body.id) ||
    typeof body.expires !== "string" ||
    !Number.isFinite(Date.parse(body.expires)) ||
    (action === "call"
      ? !expectedTool ||
        !toolName.test(expectedTool) ||
        body.tool !== expectedTool
      : body.tool !== undefined) ||
    (action === "resource-preview" || action === "resource-read"
      ? !resourceName(expectedResource) || body.resource !== expectedResource
      : body.resource !== undefined) ||
    (action === "resource-read"
      ? !resourceIdentifier(body.resourceURI)
      : body.resourceURI !== undefined) ||
    !hasOnly(body, [
      "id",
      "target",
      "privateIP",
      "action",
      "expires",
      "tool",
      "resource",
      "resourceURI",
    ])
  )
    throw invalid();
  return {
    id: body.id,
    expires: body.expires,
    action,
    target,
    ...(expectedPrivateIP !== undefined
      ? { privateIP: expectedPrivateIP }
      : {}),
    ...(expectedTool ? { tool: expectedTool } : {}),
    ...(expectedResource ? { resource: expectedResource } : {}),
    ...(resourceIdentifier(body.resourceURI)
      ? { resourceURI: body.resourceURI }
      : {}),
  };
}

export async function executeExternalMCP(
  review: ExternalReview,
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<ExternalResult> {
  if (
    !id.test(review.id) ||
    (review.action === "resource-preview" && !resourceName(review.resource)) ||
    (review.action === "resource-read" &&
      (!resourceName(review.resource) ||
        !resourceIdentifier(review.resourceURI)))
  )
    throw invalid();
  const body = await externalMCPRequest("/execute", identity, signal, {
    planId: review.id,
    confirm: true,
  });
  if (review.action === "resource-preview") {
    const next = reviewed(
      body,
      "resource-read",
      review.target,
      undefined,
      review.privateIP,
      review.resource,
    );
    if (next.id === review.id) throw invalid();
    return { state: "resource_review", review: next };
  }
  if (review.action === "resource-read") {
    if (
      !resourceName(review.resource) ||
      !resourceIdentifier(review.resourceURI) ||
      body.state !== "resource_read" ||
      body.resource !== review.resource ||
      typeof body.text !== "string" ||
      new TextEncoder().encode(body.text).length > 4096 ||
      /[\p{Cc}\p{Cf}�]/u.test(
        body.text.replaceAll("\n", "").replaceAll("\t", ""),
      ) ||
      !hasOnly(body, ["state", "resource", "text"])
    )
      throw invalid();
    return { state: body.state, resource: review.resource, text: body.text };
  }
  if (
    ((review.action === "list" && body.state === "listed") ||
      (review.action === "resources" && body.state === "resources_listed") ||
      (review.action === "resource-pages" &&
        body.state === "resource_pages_listed")) &&
    typeof body.limited === "boolean" &&
    Array.isArray(body.names) &&
    body.names.length <= 32 &&
    body.names.every((x) =>
      review.action !== "list"
        ? resourceName(x)
        : typeof x === "string" && toolName.test(x),
    ) &&
    new Set(body.names).size === body.names.length &&
    hasOnly(body, ["state", "limited", "names"])
  ) {
    return { state: body.state, limited: body.limited, names: body.names };
  }
  if (
    review.action === "call" &&
    typeof review.tool === "string" &&
    toolName.test(review.tool) &&
    body.state === "called" &&
    body.tool === review.tool &&
    typeof body.text === "string" &&
    new TextEncoder().encode(body.text).length <= 4096 &&
    !/[\p{Cc}\p{Cf}\uFFFD]/u.test(body.text.replaceAll("\n", "")) &&
    hasOnly(body, ["state", "tool", "text"])
  ) {
    return { state: "called", tool: review.tool, text: body.text };
  }
  if (
    ((review.action === "revoke" &&
      body.state === "provider_request_accepted") ||
      (review.action === "disconnect" && body.state === "disconnected") ||
      (review.action === "authorize" && body.state === "authorized")) &&
    hasOnly(body, ["state"])
  )
    return { state: body.state };
  throw invalid();
}

export async function cancelExternalMCP(
  planId: string,
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<void> {
  if (!id.test(planId)) throw invalid();
  const body = await externalMCPRequest("/cancel", identity, signal, {
    planId,
  });
  if (body.state !== "cancelled" || !hasOnly(body, ["state"])) throw invalid();
}

export type BrowserOAuthReview = {
  id: string;
  endpoint: string;
  issuer: string;
  scope: string;
  expires: string;
};
const oauthCallback = "/api/mcp/external/oauth/callback";

function validOAuthIssuer(value: unknown, target: string): value is string {
  if (
    typeof value !== "string" ||
    !/^https:\/\/[A-Za-z0-9.-]+:[0-9]{1,5}$/.test(value)
  )
    return false;
  try {
    return new URL(value).origin === new URL(target).origin;
  } catch {
    return false;
  }
}
function validOAuthScope(scope: unknown): scope is string {
  return typeof scope === "string" && /^[A-Za-z0-9._:/-]{1,120}$/.test(scope);
}
export async function previewMCPBrowserOAuth(
  current: ExternalState,
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<BrowserOAuthReview> {
  if (
    (current.state !== "oauth_pending" &&
      !(
        current.state === "connected" &&
        current.accessExpired &&
        current.browserReauthorize
      )) ||
    !endpoint(current.endpoint) ||
    !validOAuthIssuer(current.issuer, current.endpoint) ||
    !validOAuthScope(current.scope)
  )
    throw invalid();
  const row = await externalMCPRequest("/oauth/preview", identity, signal, {});
  if (
    !hasOnly(row, ["id", "endpoint", "issuer", "scope", "expires"]) ||
    typeof row.id !== "string" ||
    !id.test(row.id) ||
    row.endpoint !== current.endpoint ||
    row.issuer !== current.issuer ||
    row.scope !== current.scope ||
    typeof row.expires !== "string" ||
    !Number.isFinite(Date.parse(row.expires))
  )
    throw invalid();
  return {
    id: row.id,
    endpoint: current.endpoint,
    issuer: current.issuer,
    scope: current.scope,
    expires: row.expires,
  };
}

export async function startMCPBrowserOAuth(
  review: BrowserOAuthReview,
  managementOrigin: string,
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<string> {
  if (!id.test(review.id)) throw invalid();
  const row = await externalMCPRequest("/oauth/start", identity, signal, {
    id: review.id,
    confirm: true,
  });
  if (
    row.state !== "waiting" ||
    !hasOnly(row, ["state", "link"]) ||
    typeof row.link !== "string" ||
    row.link.length > 4096
  )
    throw invalid();
  try {
    const link = new URL(row.link);
    if (
      link.protocol !== "https:" ||
      link.origin !== new URL(review.issuer).origin ||
      link.username ||
      link.password ||
      link.hash
    )
      throw invalid();
    const q = link.searchParams;
    const keys = [
      "response_type",
      "client_id",
      "scope",
      "resource",
      "redirect_uri",
      "state",
      "code_challenge",
      "code_challenge_method",
    ];
    let queryCount = 0;
    q.forEach(() => {
      queryCount++;
    });
    if (
      queryCount !== keys.length ||
      keys.some((key) => q.getAll(key).length !== 1)
    )
      throw invalid();
    const redirect = new URL(q.get("redirect_uri") ?? "");
    if (
      redirect.origin !== new URL(managementOrigin).origin ||
      redirect.protocol !== "https:" ||
      redirect.pathname !== oauthCallback ||
      redirect.username ||
      redirect.password ||
      redirect.search ||
      redirect.hash ||
      q.get("resource") !== review.endpoint ||
      q.get("scope") !== review.scope ||
      q.get("response_type") !== "code" ||
      q.get("code_challenge_method") !== "S256" ||
      !/^[A-Za-z0-9._~-]{1,128}$/.test(q.get("client_id") ?? "") ||
      !/^[A-Za-z0-9_-]{43}$/.test(q.get("state") ?? "") ||
      !/^[A-Za-z0-9_-]{43}$/.test(q.get("code_challenge") ?? "")
    )
      throw invalid();
    return link.href;
  } catch {
    throw invalid();
  }
}
export async function checkMCPBrowserOAuth(
  identity: ExternalIdentity,
  signal: AbortSignal,
): Promise<"waiting" | "ready" | "denied" | "expired"> {
  const row = await externalMCPRequest("/oauth/status", identity, signal);
  if (
    hasOnly(row, ["state"]) &&
    (row.state === "waiting" ||
      row.state === "ready" ||
      row.state === "denied" ||
      row.state === "expired")
  )
    return row.state;
  throw invalid();
}
export async function endMCPBrowserOAuth(
  action: "finish" | "cancel",
  review: BrowserOAuthReview,
  identity: ExternalIdentity,
  signal: AbortSignal,
) {
  if (!id.test(review.id)) throw invalid();
  const row = await externalMCPRequest(`/oauth/${action}`, identity, signal, {
    id: review.id,
    confirm: true,
  });
  if (
    !hasOnly(row, ["state"]) ||
    row.state !== (action === "finish" ? "connected" : "cancelled")
  )
    throw invalid();
}
