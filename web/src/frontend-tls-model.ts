import { boundDomainInput, domainPatternASCII } from "./domain-name.ts";
import type { Job, Plan, Spec } from "./api.ts";
export interface FrontendTLSCertificateReview {
  certificate: string;
  fingerprint: string;
  hosts: string[];
}
export interface FrontendTLSCertificateDraft {
  certificate: string;
  materialId?: string;
  hosts: string[];
}
export interface FrontendTLSRouteReview {
  service: string;
  host: string;
  prefix: string;
  enabled: boolean;
  plaintext: "deny" | "allow" | "redirect";
  previousPlaintext: "deny" | "allow" | "redirect";
  query: "preserve" | "drop";
}
export interface FrontendTLSReview {
  redirectHosts?: string[];
  previousRedirectHosts?: string[];
  routes?: FrontendTLSRouteReview[];
  httpHosts?: string[];
  previousHTTPHosts?: string[];
  certificates?: FrontendTLSCertificateReview[];
  previousCertificates?: FrontendTLSCertificateReview[];
  previousCertificate: string;
  previousFingerprint: string;
  previousMode: string;
  listen: string;
  certificate: string;
  fingerprint: string;
  hosts: string[];
  services: string[];
  enabled: boolean;
  lock: boolean;
  materialLifetime: "process-only";
}
export interface FrontendTLSPlan extends Plan {
  tls: FrontendTLSReview;
}
export interface FrontendTLSDraft {
  redirectHosts?: string[];
  httpHosts?: string[];
  certificates?: FrontendTLSCertificateDraft[];
  listen: string;
  certificate: string;
  materialId?: string;
  enabled: boolean;
  lock: boolean;
  version: number;
}
export interface FrontendPairRenewal {
  listen: string;
  hosts: string[];
  binding: string;
  revision: number;
  enabled: boolean;
  phase:
    | "paused"
    | "scheduled"
    | "completed"
    | "stopped"
    | "profile_changed"
    | "unknown";
  activeLeafSHA256: string;
  grantExpires?: string;
  grantExpired?: boolean;
  grantExtendable?: boolean;
  grantReview?: {
    token: string;
    current: string;
    proposed: string;
    confirmationUntil: string;
    activeLeafSHA256: string;
  };
  mappingDirectory?: string;
  mappingEditable?: boolean;
  mappingPhase?: "paused" | "pending" | "current" | "refused" | "unknown";
  handoff?: {
    label: string;
    service: string;
    renewals?: 2;
    phase:
      | "paused"
      | "pending"
      | "live"
      | "refused"
      | "unconfirmed"
      | "waiting-link"
      | "catch-up-blocked"
      | "catch-up-expired"
      | "dispatch-unknown"
      | "predecessor-unconfirmed"
      | "revoked";
  };
}
// Only non-secret evidence needed to compare a later renewal status.
export type FrontendGrantReadback = {
  binding: string;
  revision: number;
  activeLeafSHA256: string;
  current: string;
  proposed: string;
};

export interface FrontendTLSState {
  pairRenewal?: FrontendPairRenewal;
  canManage: boolean;
  privateKeyMaxBytes: number;
  version: number;
  mode: "short-term-sealed-memory";
  items: FrontendTLSItem[];
}
export interface FrontendTLSItem {
  fileSource?: string;
  fileSlots?: {
    host: string;
    hosts: string[];
    fileSource?: string;
    automatic?: boolean;
    automaticPaused?: boolean;
  }[];
  fileAutomatic?: boolean;
  fileAutomaticPaused?: boolean;
  manualEligible?: boolean;
  manualRetained?: boolean;
  redirectHosts?: string[];
  httpHosts?: string[];
  certificates?: FrontendTLSCertificateReview[];
  listen: string;
  certificate: string;
  fingerprint: string;
  revision: number;
  hosts: string[];
  materialAvailable: boolean;
  enabled: boolean;
  status: string;
}
export interface FrontendTLSRecovery {
  plan: FrontendTLSPlan;
  key: string;
  jobId: string;
}
function copyPlan(p: FrontendTLSPlan): FrontendTLSPlan {
  // Only public review evidence is retained. No Spec/PEM or material reference enters recovery.
  return {
    id: p.id,
    actor: p.actor,
    version: p.version,
    before: null,
    after: {
      name: p.after.name,
      listen: p.after.listen,
      target: "",
      enabled: p.after.enabled,
    },
    expires: p.expires,
    digest: p.digest,
    cancelled: p.cancelled,
    operation: p.operation,
    tls: {
      redirectHosts: [...(p.tls.redirectHosts ?? [])],
      previousRedirectHosts: [...(p.tls.previousRedirectHosts ?? [])],
      routes: p.tls.routes?.map((r) => ({
        service: r.service,
        host: r.host,
        prefix: r.prefix,
        enabled: r.enabled,
        plaintext: r.plaintext,
        previousPlaintext: r.previousPlaintext,
        query: r.query,
      })),
      httpHosts: [...(p.tls.httpHosts ?? [])],
      previousHTTPHosts: [...(p.tls.previousHTTPHosts ?? [])],
      certificates: p.tls.certificates?.map((c) => ({
        certificate: c.certificate,
        fingerprint: c.fingerprint,
        hosts: [...c.hosts],
      })),
      previousCertificates: p.tls.previousCertificates?.map((c) => ({
        certificate: c.certificate,
        fingerprint: c.fingerprint,
        hosts: [...c.hosts],
      })),
      previousCertificate: p.tls.previousCertificate,
      previousFingerprint: p.tls.previousFingerprint,
      previousMode: p.tls.previousMode,
      listen: p.tls.listen,
      certificate: p.tls.certificate,
      fingerprint: p.tls.fingerprint,
      hosts: [...p.tls.hosts],
      services: [...p.tls.services],
      enabled: p.tls.enabled,
      lock: p.tls.lock,
      materialLifetime: p.tls.materialLifetime,
    },
  };
}
export class FrontendTLSApproval {
  plan: FrontendTLSPlan | null = null;
  key = "";
  jobId = "";
  unknown = false;
  review(p: FrontendTLSPlan, key: string, expected?: FrontendTLSDraft) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (
      !p.id ||
      !key ||
      p.id.length > 128 ||
      key.length > 128 ||
      p.operation !== "http.frontend_tls" ||
      !Number.isSafeInteger(p.version) ||
      p.version < 0 ||
      !Number.isFinite(Date.parse(p.expires)) ||
      !/^[a-f0-9]{64}$/.test(p.digest) ||
      p.cancelled ||
      !p.tls ||
      p.tls.materialLifetime !== "process-only" ||
      !Array.isArray(p.tls.hosts) ||
      !Array.isArray(p.tls.services) ||
      p.tls.hosts.some((h) => typeof h !== "string") ||
      p.tls.services.some((s) => typeof s !== "string")
    )
      throw new Error("approval_binding");
    if (
      expected &&
      (p.version !== expected.version ||
        p.tls.listen !== expected.listen ||
        p.tls.enabled !== expected.enabled ||
        p.tls.lock !== expected.lock ||
        (expected.certificate && p.tls.certificate !== expected.certificate))
    )
      throw new Error("approval_binding");
    if (p.tls.certificates && !validFrontendReviews(p.tls.certificates))
      throw new Error("approval_binding");
    if (
      p.tls.previousCertificates &&
      !validFrontendReviews(p.tls.previousCertificates)
    )
      throw new Error("approval_binding");
    if (expected?.certificates) {
      const shape = (rows: { certificate: string; hosts: string[] }[]) =>
        JSON.stringify(
          rows
            .map((c) => ({
              certificate: c.certificate,
              hosts: [...c.hosts].sort(),
            }))
            .sort((a, b) => a.certificate.localeCompare(b.certificate)),
        );
      if (
        !p.tls.certificates ||
        shape(p.tls.certificates) !== shape(expected.certificates)
      )
        throw new Error("approval_binding");
    }
    const validHTTP = (list: string[] | undefined) =>
      list === undefined ||
      (Array.isArray(list) &&
        list.length <= 128 &&
        new Set(list).size === list.length &&
        list.every((h) => {
          if (typeof h !== "string") return false;
          if (h.startsWith("*.")) {
            try {
              return domainPatternASCII(h) === h;
            } catch {
              return false;
            }
          }
          return /^[a-z0-9][a-z0-9.-]{0,252}$/.test(h);
        }));
    if (
      !validHTTP(p.tls.httpHosts) ||
      !validHTTP(p.tls.previousHTTPHosts) ||
      (p.tls.httpHosts ?? []).some((h) => !p.tls.hosts.includes(h))
    )
      throw new Error("approval_binding");
    if (
      expected?.enabled &&
      expected.httpHosts !== undefined &&
      JSON.stringify([...(p.tls.httpHosts ?? [])].sort()) !==
        JSON.stringify([...expected.httpHosts].sort())
    )
      throw new Error("approval_binding");
    if (
      !validHTTP(p.tls.redirectHosts) ||
      !validHTTP(p.tls.previousRedirectHosts) ||
      (p.tls.redirectHosts ?? []).some(
        (h) => !p.tls.hosts.includes(h) || (p.tls.httpHosts ?? []).includes(h),
      ) ||
      (p.tls.httpHosts?.length ?? 0) + (p.tls.redirectHosts?.length ?? 0) > 128
    )
      throw new Error("approval_binding");
    if (
      expected?.enabled &&
      expected.redirectHosts !== undefined &&
      JSON.stringify([...(p.tls.redirectHosts ?? [])].sort()) !==
        JSON.stringify([...expected.redirectHosts].sort())
    )
      throw new Error("approval_binding");
    if (p.tls.routes !== undefined) {
      const routes = p.tls.routes;
      if (
        !Array.isArray(routes) ||
        routes.length > 128 ||
        routes.length !== p.tls.services.length ||
        new Set(routes.map((r) => r.service)).size !== routes.length ||
        routes.some(
          (r) =>
            !p.tls.services.includes(r.service) ||
            typeof r.host !== "string" ||
            r.host.length > 260 ||
            typeof r.prefix !== "string" ||
            r.prefix.length > 256 ||
            typeof r.enabled !== "boolean" ||
            !["deny", "allow", "redirect"].includes(r.plaintext) ||
            !["deny", "allow", "redirect"].includes(r.previousPlaintext) ||
            !["preserve", "drop"].includes(r.query),
        )
      )
        throw new Error("approval_binding");
    }
    this.plan = copyPlan(p);
    this.key = key;
    this.jobId = "";
  }
  execution(now = Date.now()) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (!this.plan || Date.parse(this.plan.expires) <= now)
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key, confirm: true };
  }
  submit() {
    if (!this.plan || this.unknown) throw new Error("outcome_unknown");
    this.unknown = true;
  }
  recovery(): FrontendTLSRecovery | null {
    return this.plan
      ? { plan: copyPlan(this.plan), key: this.key, jobId: this.jobId }
      : null;
  }
  restore(e: FrontendTLSRecovery) {
    this.review(e.plan, e.key);
    this.jobId = e.jobId;
    this.unknown = true;
  }
  resolve(j: Job) {
    const p = this.plan;
    if (
      !p ||
      !j.id?.trim() ||
      (this.jobId && this.jobId !== j.id) ||
      j.planId !== p.id ||
      j.operation !== "http.frontend_tls" ||
      j.digest !== p.digest ||
      j.service !== (p.after.name || undefined) ||
      j.version !== p.version + 1 ||
      !["succeeded", "failed"].includes(j.status)
    )
      return false;
    this.clear();
    return true;
  }
  clear() {
    this.plan = null;
    this.key = this.jobId = "";
    this.unknown = false;
  }
}
export function listenerGroups(services: Spec[]) {
  const groups = new Map<string, string[]>();
  for (const s of services) {
    if (s.kind !== "http" && s.kind !== "static") continue;
    const names = groups.get(s.listen) ?? [];
    names.push(s.name);
    groups.set(s.listen, names);
  }
  return [...groups].map(([listen, services]) => ({ listen, services }));
}

function validFrontendReviews(rows: FrontendTLSCertificateReview[]) {
  return (
    Array.isArray(rows) &&
    rows.length <= 16 &&
    rows.every(
      (c) =>
        typeof c.certificate === "string" &&
        /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(c.certificate) &&
        /^[a-f0-9]{64}$/.test(c.fingerprint) &&
        Array.isArray(c.hosts) &&
        c.hosts.length > 0 &&
        c.hosts.length <= 128 &&
        c.hosts.every((h) => typeof h === "string" && h.length <= 253),
    )
  );
}
export function frontendListenerHosts(services: Spec[], listen: string) {
  return [
    ...new Set(
      services
        .filter(
          (s) =>
            (s.kind === "http" || s.kind === "static") && s.listen === listen,
        )
        .map((s) =>
          (s.httpHost ?? "").slice(0, (s.httpHost ?? "").lastIndexOf(":")),
        ),
    ),
  ]
    .filter(Boolean)
    .sort();
}
export function frontendTLSSetEntries(
  rows: { certificate: string; hosts: string }[],
  services: Spec[],
  listen: string,
): FrontendTLSCertificateDraft[] {
  const allowed = new Set(frontendListenerHosts(services, listen)),
    seen = new Set<string>(),
    certs = new Set<string>();
  if (!rows.length || rows.length > 16)
    throw new Error("frontendTLSSetInvalid");
  const out = rows.map((row) => {
    const hosts = row.hosts
      .split(/[\s,]+/)
      .filter(Boolean)
      .map((h) => boundDomainInput(h, allowed));
    if (
      !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(row.certificate) ||
      certs.has(row.certificate) ||
      !hosts.length
    )
      throw new Error("frontendTLSSetInvalid");
    certs.add(row.certificate);
    for (const host of hosts) {
      if (!allowed.has(host) || seen.has(host))
        throw new Error("frontendTLSSetInvalid");
      seen.add(host);
    }
    return { certificate: row.certificate, hosts: [...hosts].sort() };
  });
  if (seen.size !== allowed.size || !allowed.size)
    throw new Error("frontendTLSSetInvalid");
  return out;
}

export function frontendHTTPHosts(
  text: string,
  services: Spec[],
  listen: string,
): string[] {
  const allowed = new Set(frontendListenerHosts(services, listen)),
    hosts = text
      .split(/[\s,]+/)
      .filter(Boolean)
      .map((h) => boundDomainInput(h, allowed));
  if (
    !hosts.length ||
    hosts.length > 128 ||
    new Set(hosts).size !== hosts.length ||
    hosts.some((h) => !allowed.has(h))
  )
    throw new Error("frontendTLSHTTPInvalid");
  return hosts.sort();
}

// Request spelling is intentionally separate from the advisory expected review.
// Go must see the original token, especially when browser IDNA tables differ or
// an existing literal legacy host is allowed only by an exact-token exception.
export function frontendTLSRawDomainDraft(
  expected: FrontendTLSDraft,
  raw: { httpHosts: string; redirectHosts: string; certificates: string[] },
): FrontendTLSDraft {
  const tokens = (text: string) => text.split(/[\s,]+/).filter(Boolean);
  return {
    ...expected,
    ...(expected.enabled && expected.httpHosts !== undefined
      ? { httpHosts: expected.httpHosts.length ? tokens(raw.httpHosts) : [] }
      : {}),
    ...(expected.enabled && expected.redirectHosts !== undefined
      ? {
          redirectHosts: expected.redirectHosts.length
            ? tokens(raw.redirectHosts)
            : [],
        }
      : {}),
    ...(expected.certificates
      ? {
          certificates: expected.certificates.map((entry, index) => ({
            ...entry,
            hosts: tokens(raw.certificates[index] ?? ""),
          })),
        }
      : {}),
  };
}
