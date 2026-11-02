export interface BackendDNSPolicy {
  family?: "ipv4" | "ipv6" | "dual";
  preferIPv6?: boolean;
  cnameChain?: string[];
  resolver: string;
  addresses: string[];
}
export interface BackendDNSObservation {
  selectedAddress?: string;
  cnameChain?: string[];
  addresses: string[];
  ttlSeconds: number;
  checkedAt: string;
  expiresAt: string;
}
import { authenticationRequest } from "./auth-transport.ts";
export interface NetworkPolicy {
  targetIPv6CIDR?: string;
  mode: "private-v1";
  sourceCIDRs: string[];
  targetCIDR: string;
  httpAuthority?: string;
}
export interface STUNConfig {
  server: string;
  timeoutMs: number;
  attempts: number;
}
export interface DDNSConfig {
  provider: "fixture-v1";
  endpoint: string;
  domain: string;
  ipv4: string;
  ipv6: string;
  ttl: number;
}
export interface HTTPResponseHeader {
  name: string;
  value: string;
}
export interface HTTPCORSPolicy {
  exposeHeaders?: string[];
  origins: string[];
  methods: string[];
  requestHeaders?: string[];
}
export interface HTTPPlaintextPolicy {
  mode: "inherit" | "deny" | "redirect";
  query: "" | "preserve" | "drop";
}
export interface Spec {
  backendDNS?: BackendDNSPolicy;
  httpPlaintext?: HTTPPlaintextPolicy;
  frontendProtocol?: "https";
  httpCORS?: HTTPCORSPolicy;
  httpResponseHeaders?: HTTPResponseHeader[];
  httpAction?: "proxy" | "redirect";
  httpRedirectURL?: string;
  httpRedirectStatus?: number;
  httpRedirectQuery?: "drop" | "preserve";
  httpHost?: string;
  httpPreserveHost?: boolean;
  httpForwardHeaders?: "strip" | "socket-v1";
  httpPathPrefix?: string;
  httpStripPrefix?: boolean;
  network?: NetworkPolicy;
  ddns?: DDNSConfig;
  stun?: STUNConfig;
  certificatePEM?: string;
  certificateSHA256?: string;
  ipdbPriority?: number;
  database?: IPDatabase;
  kind?:
    | "tcp"
    | "http"
    | "static"
    | "udp"
    | "ipdb"
    | "certificate"
    | "ddns"
    | "stun";
  udpIdleSeconds?: number;
  udpMaxSessions?: number;
  site?: string;
  siteDigest?: string;
  upstreamScheme?: "http" | "https";
  tlsRootPEM?: string;
  tlsServerName?: string;
  webSocket?: boolean;
  webSocketMaxSeconds?: number;
  name: string;
  listen: string;
  target: string;
  enabled: boolean;
}
export interface Plan {
  backendDNS?: BackendDNSObservation;
  httpDomainMode?: "canonical" | "legacy-retained";
  operation?: string;
  restoreVersion?: number;
  id: string;
  actor: string;
  version: number;
  before: Spec | null;
  after: Spec;
  expires: string;
  digest: string;
  cancelled: boolean;
}
export interface Job {
  service?: string;
  stun?: {
    scope: "loopback-only";
    server: string;
    mapped: string;
    observedAt: string;
    elapsedMs: number;
    attempts: number;
    fingerprint: "valid" | "absent";
  };
  operation?: string;
  restoreVersion?: number;
  planId: string;
  id: string;
  actor: string;
  digest: string;
  status: string;
  version: number;
  at: string;
  code?: string;
}
export interface State {
  httpDiagnostics?: Record<
    string,
    {
      backendDNS?: { code: string; observation?: BackendDNSObservation };
      requests: number;
      responses: number;
      rejected: number;
      failures: number;
      code: string;
      status?: number;
      at?: string;
    }
  >;
  privateNetworkBlocked?: boolean;
  canConfigurePrivateNetwork?: boolean;
  canConfigureBackendDNS?: boolean;
  identityVersion?: number;
  canEditProfile?: boolean;
  canManageAccounts?: boolean;
  canManageAccessLog?: boolean;
  canManageSchedules?: boolean;
  canWrite?: boolean;
  sessionStamp?: string;
  ownerStamp?: string;
  writeBlocked: boolean;
  snapshots: { version: number; services: Spec[] }[];
  schema: number;
  version: number;
  appliedVersion: number;
  services: Spec[];
  jobs: Job[];
  audit: {
    jobId: string;
    actor: string;
    action: string;
    digest: string;
    status: string;
    at: string;
  }[];
  runtime: Record<string, string>;
}
export class APIError extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}
let expectedSessionStamp = "";
export function setExpectedSession(stamp: string) {
  if (stamp !== "" && !/^[a-f0-9]{64}$/.test(stamp))
    throw new Error("session_state_invalid");
  expectedSessionStamp = stamp;
}
function trackedHeaders(path = ""): Record<string, string> {
  return expectedSessionStamp &&
    !["login", "logout", "auth/mode"].includes(path)
    ? { "X-Happy-Session": expectedSessionStamp }
    : {};
}
export function authenticationTransaction<T>(
  action: () => Promise<T>,
  current: () => boolean = () => true,
): Promise<T> {
  return authenticationRequest(
    typeof navigator === "undefined" ? undefined : navigator.locks,
    action,
    current,
  );
}
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const r = await fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      headers: {
        ...trackedHeaders(path),
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    const v = await r.json();
    if (!r.ok) throw new APIError(v.code ?? "request_failed");
    return v as T;
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("connection_unknown");
  } finally {
    clearTimeout(timeout);
  }
}

export interface AuditQuery {
  cursor?: string;
  limit?: number;
  service?: string;
  action?: string;
  status?: string;
  from?: string;
  until?: string;
}
export interface AuditEntry {
  id: string;
  jobId: string;
  actor: string;
  service: string;
  action: string;
  status: string;
  at: string;
}
export interface AuditPage {
  cursor: string;
  entries: AuditEntry[];
  nextCursor?: string;
  snapshotAt: string;
}
export interface AuditArtifact {
  filename: string;
  content: string;
}

export async function exportAudit(
  query: AuditQuery,
  locale: string,
): Promise<AuditArtifact> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch("/api/audit/export", {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: { ...trackedHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ query, locale }),
      signal: controller.signal,
    });
    if (!response.ok) {
      const problem = await response.json();
      throw new APIError(problem.code ?? "audit_request_failed");
    }
    const disposition = response.headers.get("Content-Disposition") ?? "";
    const filename = /filename="(happy-audit-\d{8}T\d{6}\.md)"/.exec(
      disposition,
    )?.[1];
    if (
      !filename ||
      !response.headers.get("Content-Type")?.startsWith("text/markdown") ||
      !response.body
    )
      throw new APIError("audit_request_failed");
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let size = 0,
      content = "";
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.length;
      if (size > 65536) {
        await reader.cancel();
        throw new APIError("audit_export_limit");
      }
      content += decoder.decode(part.value, { stream: true });
    }
    content += decoder.decode();
    return { filename, content };
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("audit_request_failed");
  } finally {
    clearTimeout(timer);
  }
}

export interface IPDatabase {
  format: string;
  family: number;
  sha256: string;
  bytes: number;
  source: string;
  license: string;
}
export interface IPDBLookup {
  name: string;
  address: string;
  region: string;
  version: number;
  database: IPDatabase;
}

export interface IPDBStep {
  name: string;
  priority: number;
  status: "empty" | "matched" | "skipped_disabled";
  sha256: string;
}
export interface IPDBResolution {
  address: string;
  version: number;
  matched: boolean;
  name?: string;
  region?: string;
  database?: IPDatabase;
  steps: IPDBStep[];
}

export interface CertificateInfo {
  sha256: string;
  subject: string;
  issuer: string;
  serial: string;
  dnsNames: string[];
  ipAddresses: string[];
  signatureAlgorithm: string;
  publicKeyAlgorithm: string;
  isCA: boolean;
  notBefore: string;
  notAfter: string;
  timeStatus: "valid" | "expired" | "not_yet_valid";
}
export interface CertificateReport {
  inputFormat?: "der";
  inputSHA256?: string;
  sha256: string;
  observedAt: string;
  certificates: CertificateInfo[];
  hostnameStatus: "matched" | "mismatch" | "not_checked";
  chainStatus: "linked" | "incomplete" | "self_signed";
  currentlyValid: boolean;
  trust: "not_checked";
  revocation: "not_checked";
  keyPossession: "not_checked";
  deployment: "not_configured";
}
export interface CertificateInventoryReport {
  name: string;
  version: number;
  enabled: boolean;
  report: CertificateReport;
}

export interface CertificateArtifact {
  filename: string;
  content: string;
  sha256: string;
  version: number;
}
async function certificateResponseBytes(response: Response, limit: number) {
  if (!response.body) throw new APIError("certificate_export_failed");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.length;
      if (total > limit) {
        await reader.cancel();
        throw new APIError("certificate_export_failed");
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const data = new Uint8Array(total);
  let offset = 0;
  for (const part of chunks) {
    data.set(part, offset);
    offset += part.length;
  }
  return data;
}
export async function exportCertificate(
  name: string,
  version: number,
  sha256: string,
): Promise<CertificateArtifact> {
  const controller = new AbortController(),
    timer = setTimeout(() => controller.abort(), 8000);
  try {
    if (
      !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name) ||
      !Number.isSafeInteger(version) ||
      version < 1 ||
      !/^[0-9a-f]{64}$/.test(sha256)
    )
      throw new APIError("certificate_export_failed");
    const response = await fetch("/api/certificates/export", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { ...trackedHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ name, version, sha256 }),
      signal: controller.signal,
    });
    if (!response.ok) {
      const bytes = await certificateResponseBytes(response, 4096);
      const problem = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
      throw new APIError(
        typeof problem.code === "string" && problem.code.length < 100
          ? problem.code
          : "certificate_export_failed",
      );
    }
    const filename = `happy-public-${name}-v${version}-${sha256.slice(0, 12)}.pem`;
    if (
      response.headers.get("Content-Type")?.split(";")[0].trim() !==
        "application/x-pem-file" ||
      response.headers.get("Content-Disposition") !==
        `attachment; filename="${filename}"` ||
      response.headers.get("X-Happy-SHA256") !== sha256 ||
      response.headers.get("X-Happy-Config-Version") !== String(version)
    )
      throw new APIError("certificate_export_failed");
    const data = await certificateResponseBytes(response, 65536);
    const digest = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", data)),
    )
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    if (digest !== sha256) throw new APIError("certificate_export_failed");
    return {
      filename,
      content: new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      }).decode(data),
      sha256,
      version,
    };
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("certificate_export_failed");
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}
