import { ApiError, request, download } from "../../../app/api";
import {
  parseServicePlan,
  serviceProblem,
  type ServicePlan,
} from "../../services/model";
import type { StoredSpec } from "../../services/model";

/**
 * The public-certificate inventory: certificate-kind services hold one PEM
 * chain each, deployed to the front end by enabling them. Import inspects
 * the material first; the server computes the fingerprint on preview.
 */

export interface CertificateEntry {
  name: string;
  enabled: boolean;
  /** The stored fingerprint of the deployed chain, hex. */
  sha256: string;
  spec: StoredSpec;
}

/** The certificate-kind services, as the list shows them. */
export function certificates(state: {
  services: StoredSpec[];
}): CertificateEntry[] {
  return state.services
    .filter((spec) => spec.kind === "certificate")
    .map((spec) => {
      const sha256 = spec.certificateSHA256;
      if (typeof spec.name !== "string" || typeof sha256 !== "string")
        throw new Error("certificate_invalid");
      return {
        name: spec.name,
        enabled: spec.enabled === true,
        sha256,
        spec,
      };
    });
}

// ---- inspecting material -----------------------------------------------------

export interface ChainCertificate {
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
  /** valid | not_yet_valid | expired */
  timeStatus: string;
}

export interface CertificateReport {
  inputFormat?: string;
  inputSHA256?: string;
  sha256: string;
  observedAt: string;
  certificates: ChainCertificate[];
  /** not_checked | matched | mismatch */
  hostnameStatus: string;
  /** incomplete | linked | self_signed */
  chainStatus: string;
  currentlyValid: boolean;
  renewalWindow?: { startsAt: string; status: string };
}

const isText = (value: unknown): value is string => typeof value === "string";
const isTextList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(isText);

function parseChainCertificate(value: unknown): ChainCertificate {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).sha256) ||
    !isText((value as Record<string, unknown>).subject) ||
    !isText((value as Record<string, unknown>).issuer) ||
    !isText((value as Record<string, unknown>).serial) ||
    !isText((value as Record<string, unknown>).signatureAlgorithm) ||
    !isText((value as Record<string, unknown>).publicKeyAlgorithm) ||
    !isText((value as Record<string, unknown>).notBefore) ||
    !isText((value as Record<string, unknown>).notAfter) ||
    !isText((value as Record<string, unknown>).timeStatus) ||
    !isTextList((value as Record<string, unknown>).dnsNames) ||
    !isTextList((value as Record<string, unknown>).ipAddresses)
  ) {
    throw new Error("certificate_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    sha256: v.sha256 as string,
    subject: v.subject as string,
    issuer: v.issuer as string,
    serial: v.serial as string,
    dnsNames: v.dnsNames as string[],
    ipAddresses: v.ipAddresses as string[],
    signatureAlgorithm: v.signatureAlgorithm as string,
    publicKeyAlgorithm: v.publicKeyAlgorithm as string,
    isCA: v.isCA === true,
    notBefore: v.notBefore as string,
    notAfter: v.notAfter as string,
    timeStatus: v.timeStatus as string,
  };
}

export function parseCertificateReport(value: unknown): CertificateReport {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).sha256) ||
    !isText((value as Record<string, unknown>).observedAt) ||
    !Array.isArray((value as Record<string, unknown>).certificates) ||
    !isText((value as Record<string, unknown>).hostnameStatus) ||
    !isText((value as Record<string, unknown>).chainStatus) ||
    typeof (value as Record<string, unknown>).currentlyValid !== "boolean"
  ) {
    throw new Error("certificate_invalid");
  }
  const v = value as Record<string, unknown>;
  const renewal = v.renewalWindow;
  return {
    inputFormat: isText(v.inputFormat) ? v.inputFormat : undefined,
    inputSHA256: isText(v.inputSHA256) ? v.inputSHA256 : undefined,
    sha256: v.sha256 as string,
    observedAt: v.observedAt as string,
    certificates: (v.certificates as unknown[]).map(parseChainCertificate),
    hostnameStatus: v.hostnameStatus as string,
    chainStatus: v.chainStatus as string,
    currentlyValid: v.currentlyValid as boolean,
    renewalWindow:
      typeof renewal === "object" &&
      renewal !== null &&
      isText((renewal as Record<string, unknown>).startsAt) &&
      isText((renewal as Record<string, unknown>).status)
        ? {
            startsAt: (renewal as Record<string, string>).startsAt,
            status: (renewal as Record<string, string>).status,
          }
        : undefined,
  };
}

/** Asks what a pasted chain is, before it is stored anywhere. */
export function inspectCertificate(input: {
  pem?: string;
  der?: string;
  hostname?: string;
}): Promise<CertificateReport> {
  return request<unknown>("/api/certificates/inspect", {
    method: "POST",
    body: {
      ...(input.pem !== undefined ? { pem: input.pem } : {}),
      ...(input.der !== undefined ? { der: input.der } : {}),
      ...(input.hostname ? { hostname: input.hostname } : {}),
    },
  }).then(parseCertificateReport);
}

/** Asks the server to store the material as one certificate service. */
export function previewCertificate(input: {
  name: string;
  pem?: string;
  der?: string;
  enabled: boolean;
}): Promise<ServicePlan> {
  return request("/api/certificates/preview", {
    method: "POST",
    body: {
      name: input.name,
      ...(input.pem !== undefined ? { pem: input.pem } : {}),
      ...(input.der !== undefined ? { der: input.der } : {}),
      enabled: input.enabled,
    },
  }).then(parseServicePlan);
}

/** Downloads the deployed chain as a PEM attachment. */
export function exportCertificate(entry: {
  name: string;
  sha256: string;
  version: number;
}): Promise<{ filename: string; content: string }> {
  return download("/api/certificates/export", {
    name: entry.name,
    version: entry.version,
    sha256: entry.sha256,
  });
}

/** What a refused certificate action says, in the interface's own words. */
export interface CertificateHistoryEntry {
  version: number;
}

interface StateSnapshot {
  version: number;
  services: { name?: unknown; kind?: unknown; certificatePEM?: unknown }[];
}

/** Every past configuration version that carried exactly this certificate. */
export function certificateHistory(
  state: { version: number; snapshots?: StateSnapshot[] },
  name: string,
): CertificateHistoryEntry[] {
  if (typeof state.version !== "number") return [];
  const versions = new Map<number, number>();
  for (const snapshot of state.snapshots ?? []) {
    if (
      typeof snapshot.version !== "number" ||
      snapshot.version < 0 ||
      snapshot.version >= state.version
    )
      continue;
    let match: number | null = null;
    let extra = false;
    for (const spec of snapshot.services) {
      if (spec.name !== name || spec.kind !== "certificate") continue;
      if (typeof spec.certificatePEM !== "string" || !spec.certificatePEM) {
        extra = true;
        continue;
      }
      if (match !== null) extra = true;
      else match = snapshot.version;
    }
    if (match !== null && !extra && !versions.has(match))
      versions.set(match, match);
  }
  return [...versions.values()]
    .sort((a, b) => b - a)
    .map((version) => ({ version }));
}

export function fetchState(): Promise<{
  version: number;
  snapshots: StateSnapshot[];
}> {
  return request<unknown>("/api/state").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      version: typeof v.version === "number" ? v.version : 0,
      snapshots: Array.isArray(v.snapshots)
        ? (v.snapshots as StateSnapshot[])
        : [],
    };
  });
}

/** Asks what restoring one historical version would change. */
export function previewRestore(
  name: string,
  version: number,
): Promise<ServicePlan> {
  return request("/api/certificates/restore-preview", {
    method: "POST",
    body: { name, version },
  }).then(parseServicePlan);
}

export function certificateProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "certificate_busy":
      return "common.error.busy";
    case "certificate_limit":
      return "sites.certificates.error.limit";
    case "certificate_invalid":
      return "sites.certificates.error.invalid";
    case "certificate_chain":
      return "sites.certificates.error.chain";
    case "certificate_hostname":
      return "sites.certificates.error.hostname";
    case "certificate_unavailable":
      return "sites.certificates.error.unavailable";
    case "certificate_history_missing":
      return "sites.certificates.error.history_missing";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return serviceProblem(error);
}
