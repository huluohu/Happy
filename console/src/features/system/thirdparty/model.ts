import { ApiError, executionKey, request } from "../../../app/api";

/**
 * Third-party sign-in: OpenID Connect providers, and which of their users
 * are which Happy accounts. A provider is kept whole — its endpoints and
 * the addresses Happy may reach them at — and every change is reviewed
 * before it is applied, with the owner's password again.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};
const texts = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter(isText) : [];

/** The server keeps at most this many providers, and this many address pins for one endpoint. */
export const providerLimit = 16;
export const pinLimit = 8;

export const algorithms = ["RS256", "ES256", "EdDSA"] as const;
export type Algorithm = (typeof algorithms)[number];
export type ClientAuth = "none" | "client_secret_basic";

/** Where the provider sends the browser back to; the server insists on exactly this. */
export const callbackPath = "/api/oidc/callback";
export function callbackURL(): string {
  return window.location.origin + callbackPath;
}

/** The one document the provider's other addresses are published under. */
export function discoveryURL(issuer: string): string {
  return issuer.replace(/\/+$/, "") + "/.well-known/openid-configuration";
}

export interface ProviderConfig {
  providerID: string;
  issuer: string;
  clientID: string;
  redirectURI: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksURI: string;
  algorithms: Algorithm[];
  clientAuth: ClientAuth;
  requireResponseIssuer: boolean;
}

export interface Provider {
  config: ProviderConfig;
  /** The addresses Happy may reach each endpoint at, by endpoint. */
  pins: Record<string, string[]>;
  enabled: boolean;
  revision: number;
}

export interface Mapping {
  id: string;
  providerId: string;
  issuer: string;
  subject: string;
  accountId: string;
  enabled: boolean;
  revision: number;
}

export interface Configuration {
  version: number;
  providers: Provider[];
  mappings: Mapping[];
  /** Whether this instance can read a provider's client secret. */
  credentialResolverAvailable: boolean;
}

function parseConfig(value: unknown): ProviderConfig {
  const v = record(value);
  return {
    providerID: isText(v.providerID) ? v.providerID : "",
    issuer: isText(v.issuer) ? v.issuer : "",
    clientID: isText(v.clientID) ? v.clientID : "",
    redirectURI: isText(v.redirectURI) ? v.redirectURI : "",
    authorizationEndpoint: isText(v.authorizationEndpoint)
      ? v.authorizationEndpoint
      : "",
    tokenEndpoint: isText(v.tokenEndpoint) ? v.tokenEndpoint : "",
    jwksURI: isText(v.jwksURI) ? v.jwksURI : "",
    algorithms: texts(v.algorithms).filter((a): a is Algorithm =>
      (algorithms as readonly string[]).includes(a),
    ),
    clientAuth:
      v.clientAuth === "client_secret_basic" ? "client_secret_basic" : "none",
    requireResponseIssuer: v.requireResponseIssuer === true,
  };
}

export function fetchConfiguration(): Promise<Configuration> {
  return request<unknown>("/api/oidc/configuration").then((value) => {
    const v = record(value);
    if (
      !isCount(v.version) ||
      !Array.isArray(v.providers) ||
      !Array.isArray(v.mappings)
    )
      throw new Error("oidc_state_invalid");
    return {
      version: v.version,
      credentialResolverAvailable: v.credentialResolverAvailable === true,
      providers: v.providers.map((row) => {
        const p = record(row);
        const pins: Record<string, string[]> = {};
        for (const [endpoint, addresses] of Object.entries(record(p.pins)))
          pins[endpoint] = texts(addresses);
        return {
          config: parseConfig(p.config),
          pins,
          enabled: p.enabled === true,
          revision: isCount(p.revision) ? p.revision : 0,
        };
      }),
      mappings: v.mappings.map((row) => {
        const m = record(row);
        return {
          id: isText(m.id) ? m.id : "",
          providerId: isText(m.providerId) ? m.providerId : "",
          issuer: isText(m.issuer) ? m.issuer : "",
          subject: isText(m.subject) ? m.subject : "",
          accountId: isText(m.accountId) ? m.accountId : "",
          enabled: m.enabled === true,
          revision: isCount(m.revision) ? m.revision : 0,
        };
      }),
    };
  });
}

export interface ProviderDraft {
  config: ProviderConfig;
  pins: Record<string, string[]>;
  enabled: boolean;
}

/** The endpoints Happy itself talks to, and so pins: discovery, token and keys. */
export function pinnedEndpoints(config: ProviderConfig): string[] {
  return [discoveryURL(config.issuer), config.tokenEndpoint, config.jwksURI];
}

export type ProviderProblem =
  | "providerID"
  | "issuer"
  | "clientID"
  | "authorizationEndpoint"
  | "tokenEndpoint"
  | "jwksURI"
  | "algorithms"
  | "pins";

/** A usable address: not unspecified, not multicast, and spelled out in full. */
export function isAddress(value: string): boolean {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    // The URL parser accepts only a complete IPv6 literal between brackets.
    if (!/^[0-9a-fA-F:.]+$/.test(value) || !value.includes(":")) return false;
    try {
      new URL(`http://[${value}]/`);
      return true;
    } catch {
      return false;
    }
  }
  const parts = value.split(".").map(Number);
  if (parts.some((part) => part > 255)) return false;
  const first = parts[0]!;
  return first !== 0 && (first < 224 || first > 239);
}

/** Addresses as a person writes them: separated by spaces, commas or new lines. */
export function parseAddresses(text: string): string[] {
  return [...new Set(text.split(/[\s,，]+/).filter(Boolean))];
}

function httpsProblem(value: string): boolean {
  if (!value || value.length > 2048) return true;
  try {
    const url = new URL(value);
    return (
      url.protocol !== "https:" ||
      !url.hostname ||
      !!url.username ||
      !!url.password ||
      !!url.search ||
      !!url.hash
    );
  } catch {
    return true;
  }
}

/**
 * What is wrong with a provider before anything is sent, in the server's
 * own terms, so the form can say it on the field.
 */
export function providerProblems(
  draft: ProviderDraft,
): Partial<Record<ProviderProblem, boolean>> {
  const c = draft.config;
  const problems: Partial<Record<ProviderProblem, boolean>> = {};
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(c.providerID))
    problems.providerID = true;
  if (httpsProblem(c.issuer)) problems.issuer = true;
  if (!c.clientID || c.clientID.length > 512) problems.clientID = true;
  if (httpsProblem(c.authorizationEndpoint))
    problems.authorizationEndpoint = true;
  if (httpsProblem(c.tokenEndpoint)) problems.tokenEndpoint = true;
  if (httpsProblem(c.jwksURI)) problems.jwksURI = true;
  if (c.algorithms.length < 1 || c.algorithms.length > 3)
    problems.algorithms = true;
  for (const endpoint of pinnedEndpoints(c)) {
    const pins = draft.pins[endpoint] ?? [];
    if (
      pins.length < 1 ||
      pins.length > pinLimit ||
      pins.some((address) => !isAddress(address))
    ) {
      problems.pins = true;
      break;
    }
  }
  return problems;
}

export interface MappingDraft {
  providerId: string;
  subject: string;
  accountId: string;
  /** Take back a link instead of making one. */
  revoke: boolean;
}

export type OIDCOperation = "identity.oidc.provider" | "identity.oidc.mapping";

export interface Plan {
  id: string;
  operation: OIDCOperation;
  version: number;
  oidcVersion: number;
  providerBefore: Provider | null;
  providerAfter: Provider | null;
  mappingBefore: Mapping | null;
  mappingAfter: Mapping | null;
  expires: string;
}

function parseProvider(value: unknown): Provider | null {
  if (typeof value !== "object" || value === null) return null;
  const p = record(value);
  const pins: Record<string, string[]> = {};
  for (const [endpoint, addresses] of Object.entries(record(p.pins)))
    pins[endpoint] = texts(addresses);
  return {
    config: parseConfig(p.config),
    pins,
    enabled: p.enabled === true,
    revision: isCount(p.revision) ? p.revision : 0,
  };
}

function parseMapping(value: unknown): Mapping | null {
  if (typeof value !== "object" || value === null) return null;
  const m = record(value);
  return {
    id: isText(m.id) ? m.id : "",
    providerId: isText(m.providerId) ? m.providerId : "",
    issuer: isText(m.issuer) ? m.issuer : "",
    subject: isText(m.subject) ? m.subject : "",
    accountId: isText(m.accountId) ? m.accountId : "",
    enabled: m.enabled === true,
    revision: isCount(m.revision) ? m.revision : 0,
  };
}

function parsePlan(value: unknown): Plan {
  const v = record(value);
  const operation = v.operation;
  if (
    !isText(v.id) ||
    (operation !== "identity.oidc.provider" &&
      operation !== "identity.oidc.mapping")
  )
    throw new Error("oidc_state_invalid");
  return {
    id: v.id,
    operation,
    version: isCount(v.version) ? v.version : 0,
    oidcVersion: isCount(v.oidcVersion) ? v.oidcVersion : 0,
    providerBefore: parseProvider(v.providerBefore),
    providerAfter: parseProvider(v.providerAfter),
    mappingBefore: parseMapping(v.mappingBefore),
    mappingAfter: parseMapping(v.mappingAfter),
    expires: isText(v.expires) ? v.expires : "",
  };
}

/** Asks what keeping a provider would do. */
export function previewProvider(
  draft: ProviderDraft,
  password: string,
): Promise<Plan> {
  const c = draft.config;
  return request<unknown>("/api/oidc/provider-preview", {
    method: "POST",
    body: {
      // The server takes every member, exactly these, and no other.
      config: {
        providerID: c.providerID,
        issuer: c.issuer,
        clientID: c.clientID,
        redirectURI: callbackURL(),
        authorizationEndpoint: c.authorizationEndpoint,
        tokenEndpoint: c.tokenEndpoint,
        jwksURI: c.jwksURI,
        algorithms: c.algorithms,
        clientAuth: c.clientAuth,
        requireResponseIssuer: c.requireResponseIssuer,
      },
      pins: draft.pins,
      enabled: draft.enabled,
      currentPassword: password,
    },
  }).then(parsePlan);
}

/** Asks what linking a provider's user to an account would do, or taking the link back. */
export function previewMapping(
  draft: MappingDraft,
  password: string,
): Promise<Plan> {
  return request<unknown>("/api/oidc/mapping-preview", {
    method: "POST",
    body: {
      providerId: draft.providerId,
      subject: draft.subject,
      accountId: draft.accountId,
      revoke: draft.revoke,
      currentPassword: password,
    },
  }).then(parsePlan);
}

export interface OIDCJob {
  id: string;
  planId: string;
  operation: OIDCOperation;
  status: string;
  code: string;
}

/** Keeps the change the plan describes. */
export function executeOIDC(planId: string): Promise<OIDCJob> {
  return request<unknown>("/api/oidc/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  }).then((value) => {
    const v = record(value);
    const operation = v.operation;
    if (
      !isText(v.id) ||
      !isText(v.planId) ||
      !isText(v.status) ||
      (operation !== "identity.oidc.provider" &&
        operation !== "identity.oidc.mapping")
    )
      throw new Error("oidc_state_invalid");
    return {
      id: v.id,
      planId: v.planId,
      operation,
      status: v.status,
      code: isText(v.code) ? v.code : "",
    };
  });
}

export function cancelOIDC(planId: string): Promise<void> {
  return request("/api/oidc/cancel-change", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused third-party sign-in step says, in the interface's own words. */
export function thirdPartyProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.rate_limited";
    case "reauth_failed":
      return "system.thirdParty.error.reauth";
    case "oidc_redirect_invalid":
      return "system.thirdParty.error.redirect";
    case "oidc_credential_unavailable":
      return "system.thirdParty.error.credential";
    case "oidc_issuer_immutable":
      return "system.thirdParty.error.issuer";
    case "oidc_unchanged":
      return "system.thirdParty.error.unchanged";
    case "account_missing":
      return "system.thirdParty.error.account";
    case "capacity":
      return "system.thirdParty.error.limit";
    case "identity_conflict":
      return "system.thirdParty.error.changed";
    case "config_conflict":
    case "oidc_conflict":
      return "services.error.plan_expired";
    case "oidc_invalid":
    case "invalid_input":
      return "system.thirdParty.error.invalid";
    case "forbidden":
      return "system.thirdParty.error.forbidden";
  }
  return "common.error.generic";
}
