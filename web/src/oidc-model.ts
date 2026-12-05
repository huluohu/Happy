import { nativeIPv6 } from "./backend-address.ts";
import type { ProfileAccount } from "./profile-model.ts";
export interface OIDCSessionContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
}
export interface OIDCConfig {
  providerID: string;
  issuer: string;
  clientID: string;
  redirectURI: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksURI: string;
  algorithms: string[];
  clientAuth: "none" | "client_secret_basic";
  requireResponseIssuer: boolean;
}
export interface OIDCProviderDraft {
  config: OIDCConfig;
  pins: Record<string, string[]>;
  enabled: boolean;
}
export interface OIDCProvider extends OIDCProviderDraft {
  revision: number;
}
export interface OIDCMappingDraft {
  providerId: string;
  subject: string;
  accountId: string;
  revoke: boolean;
}
export interface OIDCMapping {
  id: string;
  providerId: string;
  issuer: string;
  subject: string;
  accountId: string;
  enabled: boolean;
  revision: number;
}
export interface OIDCConfiguration {
  version: number;
  providers: OIDCProvider[];
  mappings: OIDCMapping[];
  credentialResolverAvailable: boolean;
}
export interface OIDCPlan {
  id: string;
  actor: string;
  operation: "identity.oidc.provider" | "identity.oidc.mapping";
  version: number;
  identityVersion: number;
  oidcVersion: number;
  providerBefore?: OIDCProvider;
  providerAfter?: OIDCProvider;
  mappingBefore?: OIDCMapping;
  mappingAfter?: OIDCMapping;
  expires: string;
  digest: string;
}
export interface OIDCLoginProvider {
  providerID: string;
  issuer: string;
  redirectURI: string;
}
export interface OIDCAuthorization {
  url: string;
  state: string;
  expiresAt: string;
}
export class OIDCInputError extends Error {
  field: string;
  constructor(field: string) {
    super("oidc_invalid");
    this.field = field;
  }
}
const invalid = (field = ""): never => {
  throw new OIDCInputError(field);
};
const object = (v: unknown): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  return v as Record<string, unknown>;
};
const exact = (v: Record<string, unknown>, keys: string[]) => {
  if (Object.keys(v).some((k) => !keys.includes(k))) invalid();
};
const integer = (n: unknown, min = 0): n is number =>
  typeof n === "number" && Number.isSafeInteger(n) && n >= min;
const text = (v: unknown, max: number): v is string =>
  typeof v === "string" &&
  v.length > 0 &&
  v.length <= max &&
  !/[\p{Cc}\p{Cf}]/u.test(v);
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const subject = (v: unknown): v is string =>
  typeof v === "string" && /^[\x21-\x7e]{1,255}$/.test(v);
export const sameOIDC = (a: unknown, b: unknown): boolean =>
  stable(a) === stable(b);
function stable(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
  if (v && typeof v === "object")
    return (
      "{" +
      Object.keys(v)
        .sort()
        .map(
          (k) =>
            JSON.stringify(k) + ":" + stable((v as Record<string, unknown>)[k]),
        )
        .join(",") +
      "}"
    );
  return JSON.stringify(v) ?? "undefined";
}
function endpoint(raw: unknown, field: string, redirect = false): string {
  if (!text(raw, 2048) || raw.trim() !== raw || /[\s%]/u.test(raw))
    return invalid(field);
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return invalid(field);
  }
  if (u.username || u.password || u.search || u.hash) return invalid(field);
  if (u.protocol !== "https:") {
    if (
      !redirect ||
      u.protocol !== "http:" ||
      !u.port ||
      !(
        u.hostname === "[::1]" ||
        /^127\.(?:\d{1,3}\.){2}\d{1,3}$/.test(u.hostname)
      )
    )
      return invalid(field);
  }
  return raw;
}
export function discoveryEndpoint(issuer: string): string {
  return issuer.replace(/\/$/, "") + "/.well-known/openid-configuration";
}
export function canonicalOIDCIP(raw: string): string {
  if (raw !== raw.trim() || !raw || raw.includes("%")) return invalid("pins");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(raw)) {
    const octets = raw.split(".").map(Number);
    if (
      octets.some((n) => n > 255) ||
      octets.join(".") !== raw ||
      raw === "0.0.0.0" ||
      (octets[0]! >= 224 && octets[0]! <= 239)
    )
      return invalid("pins");
    return raw;
  }
  let ip: string;
  try {
    ip = new URL(`http://[${raw}]/`).hostname.slice(1, -1);
  } catch {
    return invalid("pins");
  }
  const value = nativeIPv6(ip);
  if (value === undefined || value === 0n || value >> 120n === 255n)
    return invalid("pins");
  return ip;
}
export function oidcPinLines(raw: string): string[] {
  const rows = raw
    .split(/[\n,]+/)
    .map((v) => v.trim())
    .filter(Boolean)
    .map(canonicalOIDCIP);
  if (rows.length < 1 || rows.length > 8 || new Set(rows).size !== rows.length)
    return invalid("pins");
  return rows;
}
function parseConfig(value: unknown): OIDCConfig {
  const v = object(value);
  exact(v, [
    "providerID",
    "issuer",
    "clientID",
    "redirectURI",
    "authorizationEndpoint",
    "tokenEndpoint",
    "jwksURI",
    "algorithms",
    "clientAuth",
    "requireResponseIssuer",
  ]);
  if (
    typeof v.providerID !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v.providerID)
  )
    return invalid("providerID");
  if (!text(v.clientID, 512)) return invalid("clientID");
  if (
    !Array.isArray(v.algorithms) ||
    v.algorithms.length < 1 ||
    v.algorithms.length > 3 ||
    v.algorithms.some((a) => !["RS256", "ES256", "EdDSA"].includes(a)) ||
    new Set(v.algorithms).size !== v.algorithms.length
  )
    return invalid("algorithms");
  if (
    !["none", "client_secret_basic"].includes(v.clientAuth as string) ||
    typeof v.requireResponseIssuer !== "boolean"
  )
    return invalid("clientAuth");
  return {
    providerID: v.providerID,
    issuer: endpoint(v.issuer, "issuer"),
    clientID: v.clientID,
    redirectURI: endpoint(v.redirectURI, "redirectURI", true),
    authorizationEndpoint: endpoint(
      v.authorizationEndpoint,
      "authorizationEndpoint",
    ),
    tokenEndpoint: endpoint(v.tokenEndpoint, "tokenEndpoint"),
    jwksURI: endpoint(v.jwksURI, "jwksURI"),
    algorithms: [...v.algorithms] as string[],
    clientAuth: v.clientAuth as OIDCConfig["clientAuth"],
    requireResponseIssuer: v.requireResponseIssuer,
  };
}
function parseDraft(value: unknown): OIDCProviderDraft {
  const v = object(value),
    config = parseConfig(v.config);
  if (typeof v.enabled !== "boolean") return invalid("enabled");
  const raw = object(v.pins),
    pins: Record<string, string[]> = {};
  const endpoints = [
    discoveryEndpoint(config.issuer),
    config.tokenEndpoint,
    config.jwksURI,
  ];
  const hosts = new Map<string, string[]>();
  if (
    Object.keys(raw).some((k) => !endpoints.includes(k)) ||
    Object.keys(raw).length !== new Set(endpoints).size
  )
    return invalid("pins");
  for (const url of endpoints) {
    const values = raw[url];
    if (
      !Array.isArray(values) ||
      values.length < 1 ||
      values.length > 8 ||
      values.some((ip) => typeof ip !== "string")
    )
      return invalid("pins");
    const ips = values.map((ip) => canonicalOIDCIP(ip as string));
    if (new Set(ips).size !== ips.length) return invalid("pins");
    pins[url] = ips;
    const host = new URL(url).host,
      old = hosts.get(host);
    if (old && !sameOIDC(old, ips)) return invalid("pins");
    hosts.set(host, ips);
  }
  return { config, pins, enabled: v.enabled };
}
function parseProvider(value: unknown): OIDCProvider {
  const v = object(value);
  exact(v, ["config", "pins", "enabled", "revision"]);
  if (!integer(v.revision, 1)) return invalid();
  return { ...parseDraft(v), revision: v.revision };
}
function parseMapping(value: unknown): OIDCMapping {
  const v = object(value);
  exact(v, [
    "id",
    "providerId",
    "issuer",
    "subject",
    "accountId",
    "enabled",
    "revision",
  ]);
  if (
    !hex(v.id, 48) ||
    typeof v.providerId !== "string" ||
    !subject(v.subject) ||
    !hex(v.accountId, 64) ||
    typeof v.enabled !== "boolean" ||
    !integer(v.revision, 1)
  )
    return invalid();
  return {
    id: v.id,
    providerId: v.providerId,
    issuer: endpoint(v.issuer, "issuer"),
    subject: v.subject,
    accountId: v.accountId,
    enabled: v.enabled,
    revision: v.revision,
  };
}
export function parseOIDCConfiguration(value: unknown): OIDCConfiguration {
  const v = object(value);
  exact(v, ["version", "providers", "mappings", "credentialResolverAvailable"]);
  if (
    !integer(v.version) ||
    !Array.isArray(v.providers) ||
    v.providers.length > 16 ||
    !Array.isArray(v.mappings) ||
    v.mappings.length > 256 ||
    typeof v.credentialResolverAvailable !== "boolean"
  )
    return invalid();
  const providers = v.providers.map(parseProvider),
    mappings = v.mappings.map(parseMapping);
  if (
    new Set(providers.map((p) => p.config.providerID)).size !==
      providers.length ||
    new Set(mappings.map((m) => m.id)).size !== mappings.length ||
    new Set(mappings.map((m) => m.providerId + "\0" + m.subject)).size !==
      mappings.length
  )
    return invalid();
  for (const p of providers) if (p.revision > v.version) return invalid();
  for (const m of mappings) {
    const p = providers.find((p) => p.config.providerID === m.providerId);
    if (!p || m.issuer !== p.config.issuer || m.revision > v.version)
      return invalid();
  }
  return {
    version: v.version,
    providers,
    mappings,
    credentialResolverAvailable: v.credentialResolverAvailable,
  };
}
function password(value: string) {
  if (!value || new TextEncoder().encode(value).length > 1024)
    throw new Error("profile_password_required");
  return value;
}
export function providerPayload(
  draft: OIDCProviderDraft,
  currentPassword: string,
) {
  return { ...parseDraft(draft), currentPassword: password(currentPassword) };
}
export function mappingPayload(
  draft: OIDCMappingDraft,
  currentPassword: string,
  providers: Pick<OIDCProvider, "config">[],
  accounts: Pick<ProfileAccount, "id" | "disabled" | "deleted">[],
) {
  if (
    !providers.some((p) => p.config.providerID === draft.providerId) ||
    !subject(draft.subject) ||
    typeof draft.revoke !== "boolean"
  )
    return invalid("subject");
  if (
    !draft.revoke &&
    !accounts.some((a) => a.id === draft.accountId && !a.disabled && !a.deleted)
  )
    return invalid("accountId");
  if (draft.revoke && draft.accountId !== "" && !hex(draft.accountId, 64))
    return invalid("accountId");
  return { ...draft, currentPassword: password(currentPassword) };
}
export function parseOIDCPlan(
  value: unknown,
  draft: OIDCProviderDraft | OIDCMappingDraft,
  kind: "provider" | "mapping",
  snapshot: OIDCConfiguration,
  version: number,
  identityVersion: number,
): OIDCPlan {
  const v = object(value);
  exact(v, [
    "id",
    "actor",
    "operation",
    "version",
    "identityVersion",
    "oidcVersion",
    "providerBefore",
    "providerAfter",
    "mappingBefore",
    "mappingAfter",
    "expires",
    "digest",
  ]);
  if (
    !hex(v.id, 48) ||
    !hex(v.actor, 64) ||
    !hex(v.digest, 64) ||
    v.version !== version ||
    v.identityVersion !== identityVersion ||
    v.oidcVersion !== snapshot.version ||
    typeof v.expires !== "string" ||
    !Number.isFinite(Date.parse(v.expires)) ||
    Date.parse(v.expires) <= Date.now()
  )
    return invalid();
  const base = {
    id: v.id,
    actor: v.actor,
    version,
    identityVersion,
    oidcVersion: snapshot.version,
    expires: v.expires,
    digest: v.digest,
  };
  if (kind === "provider") {
    if (
      v.operation !== "identity.oidc.provider" ||
      v.mappingBefore !== undefined ||
      v.mappingAfter !== undefined
    )
      return invalid();
    const d = parseDraft(draft),
      after = parseProvider(v.providerAfter),
      before =
        v.providerBefore === undefined
          ? undefined
          : parseProvider(v.providerBefore),
      expected = snapshot.providers.find(
        (p) => p.config.providerID === d.config.providerID,
      );
    if (
      !sameOIDC(before, expected) ||
      !sameOIDC(after, { ...d, revision: snapshot.version + 1 })
    )
      return invalid();
    return {
      ...base,
      operation: v.operation,
      providerBefore: before,
      providerAfter: after,
    };
  }
  if (
    v.operation !== "identity.oidc.mapping" ||
    v.providerBefore !== undefined ||
    v.providerAfter !== undefined
  )
    return invalid();
  const d = draft as OIDCMappingDraft,
    after = parseMapping(v.mappingAfter),
    before =
      v.mappingBefore === undefined ? undefined : parseMapping(v.mappingBefore),
    expected = snapshot.mappings.find(
      (m) => m.providerId === d.providerId && m.subject === d.subject,
    ),
    provider = snapshot.providers.find(
      (p) => p.config.providerID === d.providerId,
    );
  if (
    !provider ||
    !sameOIDC(before, expected) ||
    after.providerId !== d.providerId ||
    after.issuer !== provider.config.issuer ||
    after.subject !== d.subject ||
    after.revision !== snapshot.version + 1 ||
    after.enabled === d.revoke ||
    after.accountId !== (d.revoke ? expected?.accountId : d.accountId) ||
    (expected && after.id !== expected.id)
  )
    return invalid();
  return {
    ...base,
    operation: v.operation,
    mappingBefore: before,
    mappingAfter: after,
  };
}
export function parseOIDCLoginProviders(value: unknown): OIDCLoginProvider[] {
  if (!Array.isArray(value) || value.length > 16) return invalid();
  const providers = value.map((item) => {
    const v = object(item);
    exact(v, ["providerID", "issuer", "redirectURI"]);
    if (
      typeof v.providerID !== "string" ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v.providerID)
    )
      return invalid();
    return {
      providerID: v.providerID,
      issuer: endpoint(v.issuer, "issuer"),
      redirectURI: endpoint(v.redirectURI, "redirectURI", true),
    };
  });
  if (new Set(providers.map((p) => p.providerID)).size !== providers.length)
    return invalid();
  return providers;
}
export function parseOIDCAuthorization(
  value: unknown,
  provider: OIDCLoginProvider,
): OIDCAuthorization {
  const v = object(value);
  exact(v, ["url", "state", "expiresAt"]);
  if (
    typeof v.url !== "string" ||
    v.url.length > 16384 ||
    typeof v.state !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(v.state) ||
    typeof v.expiresAt !== "string" ||
    !Number.isFinite(Date.parse(v.expiresAt)) ||
    Date.parse(v.expiresAt) <= Date.now()
  )
    return invalid();
  let u: URL;
  try {
    u = new URL(v.url);
  } catch {
    return invalid();
  }
  if (u.protocol !== "https:" || u.username || u.password || u.hash)
    return invalid();
  const q = u.searchParams,
    allowed = [
      "response_type",
      "client_id",
      "redirect_uri",
      "scope",
      "state",
      "nonce",
      "code_challenge",
      "code_challenge_method",
    ];
  q.forEach((_value, key) => {
    if (!allowed.includes(key) || q.getAll(key).length !== 1) invalid();
  });
  if (
    q.get("response_type") !== "code" ||
    q.get("scope") !== "openid" ||
    q.get("state") !== v.state ||
    q.get("redirect_uri") !== provider.redirectURI ||
    !q.get("client_id") ||
    q.get("code_challenge_method") !== "S256" ||
    !/^[A-Za-z0-9_-]{43}$/.test(q.get("nonce") ?? "") ||
    !/^[A-Za-z0-9_-]{43}$/.test(q.get("code_challenge") ?? "")
  )
    return invalid();
  return { url: v.url, state: v.state, expiresAt: v.expiresAt };
}
export function oidcJobOutcome(
  plan: OIDCPlan,
  value: unknown,
  publicActor = false,
): "succeeded" | "failed" | "unknown" {
  const v = oidcReceiptJob(value, publicActor);
  if (
    !v ||
    v.planId !== plan.id ||
    (!publicActor && v.actor !== plan.actor) ||
    v.operation !== plan.operation ||
    v.digest !== plan.digest ||
    v.version !== plan.version
  )
    return "unknown";
  return v.status === "succeeded" ? "succeeded" : "unknown";
}
export function sameOIDCContext(
  a: OIDCSessionContext,
  b: OIDCSessionContext,
): boolean {
  return (
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion
  );
}

// Closed public OIDC job shape, shared by direct response and later readback.
export function oidcReceiptJob(
  value: unknown,
  publicActor = false,
): import("./receipt-proof.ts").ReceiptJob | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  const required = [
    "id",
    "planId",
    "actor",
    "digest",
    "operation",
    "version",
    "at",
    "status",
  ];
  if (
    !required.every((k) => Object.hasOwn(v, k)) ||
    Object.keys(v).some((k) => !required.includes(k) && k !== "code") ||
    !hex(v.id, 48) ||
    !hex(v.planId, 48) ||
    (publicActor
      ? typeof v.actor !== "string" || !/^actor-[a-f0-9]{24}$/.test(v.actor)
      : !hex(v.actor, 64)) ||
    !hex(v.digest, 64) ||
    !integer(v.version) ||
    !["identity.oidc.provider", "identity.oidc.mapping"].includes(
      v.operation as string,
    ) ||
    typeof v.at !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(
      v.at,
    ) ||
    !Number.isFinite(Date.parse(v.at)) ||
    !["succeeded", "unknown"].includes(v.status as string) ||
    (v.status === "succeeded"
      ? Object.hasOwn(v, "code")
      : !["persistence_uncertain", "interrupted"].includes(v.code as string))
  )
    return null;
  return { ...v } as unknown as import("./receipt-proof.ts").ReceiptJob;
}

// Errors emitted before any OIDC state commit in ExecuteOIDCChange. Missing or
// consumed plans and generic/transport errors are not terminal receipt proof.
export function oidcDefiniteRejection(code: string): boolean {
  return [
    "invalid_key",
    "approval_binding",
    "approval_expired",
    "identity_conflict",
    "config_conflict",
    "oidc_conflict",
    "capacity",
    "cancelled",
    "forbidden",
    "unauthorized",
    "enrollment_required",
  ].includes(code);
}
