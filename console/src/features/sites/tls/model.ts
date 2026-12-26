import { ApiError, executionKey, request } from "../../../app/api";

/**
 * HTTPS management: the listeners' TLS, the device gate that guards them, and
 * the certificate custody behind them. Every change answers the whole new
 * state, so the page always shows what the instance holds.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface FrontendTLSListener {
  listen: string;
  certificate: string;
  fingerprint: string;
  status: string;
  revision: number;
  hosts: string[];
  enabled: boolean;
  materialAvailable: boolean;
  httpHosts: string[];
  redirectHosts: string[];
  manualEligible?: boolean;
  manualRetained?: boolean;
  fileSource?: string;
  fileAutomatic?: boolean;
  fileAutomaticPaused?: boolean;
}

export interface PairRenewalStatus {
  listen: string;
  hosts: string[];
  binding: string;
  revision: number;
  enabled: boolean;
  phase: string;
  activeLeafSHA256: string;
  grantExpired?: boolean;
  grantExtendable?: boolean;
}

export interface FrontendTLSState {
  canManage: boolean;
  version: number;
  mode: string;
  items: FrontendTLSListener[];
  pairRenewal?: PairRenewalStatus;
}

export function fetchTLSState(): Promise<FrontendTLSState> {
  return request<unknown>("/api/http/tls").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (typeof v.canManage !== "boolean" || !Array.isArray(v.items))
      throw new Error("frontend_tls_invalid");
    const pairRenewal = v.pairRenewal as Record<string, unknown> | undefined;
    return {
      canManage: v.canManage,
      version: isCount(v.version) ? v.version : 0,
      mode: isText(v.mode) ? v.mode : "",
      items: (v.items as Record<string, unknown>[]).map((item) => ({
        listen: isText(item.listen) ? item.listen : "",
        certificate: isText(item.certificate) ? item.certificate : "",
        fingerprint: isText(item.fingerprint) ? item.fingerprint : "",
        status: isText(item.status) ? item.status : "",
        revision: isCount(item.revision) ? item.revision : 0,
        hosts: Array.isArray(item.hosts) ? (item.hosts as string[]) : [],
        enabled: item.enabled === true,
        materialAvailable: item.materialAvailable === true,
        httpHosts: Array.isArray(item.httpHosts)
          ? (item.httpHosts as string[])
          : [],
        redirectHosts: Array.isArray(item.redirectHosts)
          ? (item.redirectHosts as string[])
          : [],
        manualEligible: item.manualEligible === true,
        manualRetained: item.manualRetained === true,
        fileSource: isText(item.fileSource) ? item.fileSource : undefined,
        fileAutomatic: item.fileAutomatic === true,
        fileAutomaticPaused: item.fileAutomaticPaused === true,
      })),
      pairRenewal:
        pairRenewal && isText(pairRenewal.listen)
          ? {
              listen: pairRenewal.listen,
              hosts: Array.isArray(pairRenewal.hosts)
                ? (pairRenewal.hosts as string[])
                : [],
              binding: isText(pairRenewal.binding) ? pairRenewal.binding : "",
              revision: isCount(pairRenewal.revision)
                ? pairRenewal.revision
                : 0,
              enabled: pairRenewal.enabled === true,
              phase: isText(pairRenewal.phase) ? pairRenewal.phase : "",
              activeLeafSHA256: isText(pairRenewal.activeLeafSHA256)
                ? pairRenewal.activeLeafSHA256
                : "",
              grantExpired: pairRenewal.grantExpired === true,
              grantExtendable: pairRenewal.grantExtendable === true,
            }
          : undefined,
    };
  });
}

// ---- the device gate ------------------------------------------------------------

export interface DeviceInfo {
  id: string;
  label: string;
  expires: string;
  revoked: boolean;
  ca?: string;
}

export interface DeviceSite {
  host: string;
  listen: string;
  deviceIds: string[];
}

export interface DeviceGateView {
  revision: number;
  host?: string;
  listen?: string;
  devices: DeviceInfo[];
  sites?: DeviceSite[];
  ca?: { fingerprint: string; expires?: string };
}

export interface DeviceCommand {
  action: string;
  revision: number;
  confirm?: boolean;
  label?: string;
  password?: string;
  id?: string;
  host?: string;
  listen?: string;
  deviceIds?: string[];
  certPEM?: string;
  keyPEM?: string;
  caFingerprint?: string;
  caPassword?: string;
}

export interface DeviceReply {
  state: DeviceGateView;
  pfx?: string;
  caReview?: { fingerprint: string; expires?: string };
}

function parseDeviceGate(value: unknown): DeviceGateView {
  const v = (value ?? {}) as Record<string, unknown>;
  if (!isCount(v.revision) || !Array.isArray(v.devices))
    throw new Error("frontend_device_state_invalid");
  const ca = v.ca as Record<string, unknown> | null | undefined;
  return {
    revision: v.revision,
    host: isText(v.host) ? v.host : undefined,
    listen: isText(v.listen) ? v.listen : undefined,
    devices: (v.devices as Record<string, unknown>[]).map((d) => ({
      id: isText(d.id) ? d.id : "",
      label: isText(d.label) ? d.label : "",
      expires: isText(d.expires) ? d.expires : "",
      revoked: d.revoked === true,
      ca: isText(d.ca) ? d.ca : undefined,
    })),
    sites: Array.isArray(v.sites)
      ? (v.sites as Record<string, unknown>[]).map((s) => ({
          host: isText(s.host) ? s.host : "",
          listen: isText(s.listen) ? s.listen : "",
          deviceIds: Array.isArray(s.deviceIds)
            ? (s.deviceIds as string[])
            : [],
        }))
      : undefined,
    ca:
      ca && isText(ca.fingerprint)
        ? {
            fingerprint: ca.fingerprint,
            expires: isText(ca.expires) ? ca.expires : undefined,
          }
        : undefined,
  };
}

export function fetchDeviceGate(): Promise<DeviceGateView> {
  return request<unknown>("/api/http/tls/device-gate").then(parseDeviceGate);
}

/** Sends one gate command; the answer carries the whole new state. */
export function sendDeviceCommand(cmd: DeviceCommand): Promise<DeviceReply> {
  return request<unknown>("/api/http/tls/device-gate", {
    method: "POST",
    body: cmd,
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    const out: DeviceReply = { state: parseDeviceGate(v.state) };
    if (isText(v.pfx)) out.pfx = v.pfx;
    const review = v.caReview as Record<string, unknown> | undefined;
    if (review && isText(review.fingerprint))
      out.caReview = {
        fingerprint: review.fingerprint,
        expires: isText(review.expires) ? review.expires : undefined,
      };
    return out;
  });
}

// ---- the per-listener certificate custody ----------------------------------------

export interface FileSourceReply {
  state?: unknown;
}

/** Turns a listener's certificate file watching on or off. */
export function sendFileSource(input: {
  listen: string;
  host: string;
  source: string;
  action: string;
  automatic?: boolean;
  review?: string;
  confirm?: boolean;
  version: number;
}): Promise<unknown> {
  return request<unknown>("/api/http/tls/file-source", {
    method: "POST",
    body: {
      listen: input.listen,
      host: input.host,
      source: input.source,
      action: input.action,
      ...(input.automatic !== undefined ? { automatic: input.automatic } : {}),
      ...(input.review ? { review: input.review } : {}),
      ...(input.confirm ? { confirm: true } : {}),
      version: input.version,
    },
  });
}

export interface CustodyReply {
  state?: unknown;
}

/** Stages, installs or removes a hand-held key for one listener. */
export function sendManualCustody(input: {
  action: string;
  listen?: string;
  version?: number;
  review?: string;
  confirm?: boolean;
  keyPEM?: string;
}): Promise<unknown> {
  return request<unknown>("/api/http/tls/manual-custody", {
    method: "POST",
    body: {
      action: input.action,
      ...(input.listen ? { listen: input.listen } : {}),
      ...(input.version !== undefined ? { version: input.version } : {}),
      ...(input.review ? { review: input.review } : {}),
      ...(input.confirm ? { confirm: true } : {}),
      ...(input.keyPEM ? { keyPEM: input.keyPEM } : {}),
    },
  });
}

// ---- enabling TLS on a listener ---------------------------------------------------

export interface TLSPlan {
  id: string;
  digest?: string;
}

/** Asks what enabling or re-pointing one listener would change. The hosts
 * are bare domain names — the instance computes them from the services. */
export function previewTLS(draft: {
  listen: string;
  certificate: string;
  materialId?: string;
  httpHosts?: string[];
  redirectHosts?: string[];
  enabled: boolean;
  lock?: boolean;
  version: number;
}): Promise<TLSPlan> {
  return request<unknown>("/api/http/tls/preview", {
    method: "POST",
    body: {
      listen: draft.listen,
      certificate: draft.certificate,
      ...(draft.materialId ? { materialId: draft.materialId } : {}),
      ...(draft.httpHosts ? { httpHosts: draft.httpHosts } : {}),
      ...(draft.redirectHosts ? { redirectHosts: draft.redirectHosts } : {}),
      enabled: draft.enabled,
      lock: draft.lock === true,
      version: draft.version,
    },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("frontend_tls_invalid");
    return {
      id: v.id,
      digest: isText(v.digest) ? v.digest : undefined,
    };
  });
}

/** Stages one certificate service's private key for the TLS listener. */
export function stageTLSMaterial(input: {
  certificate: string;
  version: number;
  keyPEM: string;
}): Promise<{ id: string }> {
  return request<unknown>("/api/http/tls/material", {
    method: "POST",
    body: input,
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("frontend_tls_invalid");
    return { id: v.id };
  });
}

export function executeTLS(planId: string): Promise<unknown> {
  return request<unknown>("/api/http/tls/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  });
}

export function cancelTLS(planId: string): Promise<void> {
  return request("/api/http/tls/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused HTTPS change says, in the interface's own words. */
export function tlsProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "frontend_tls_busy":
      return "common.error.busy";
    case "frontend_tls_invalid":
    case "invalid_input":
      return "sites.tls.error.invalid";
    case "frontend_tls_certificate_unavailable":
      return "sites.tls.error.certificate";
    case "frontend_tls_material_invalid":
      return "sites.tls.error.material";
    case "frontend_device_state_invalid":
      return "sites.tls.error.invalid";
    case "frontend_tls_file_source_refused":
      return "sites.tls.error.file_source";
    case "recovery_required":
      return "services.error.unavailable";
    case "confirmation_required":
    case "config_conflict":
    case "frontend_tls_revision_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}

// ---- the pair and its custody ----------------------------------------------------
//
// A managed receiver takes its certificate from a sender over its own
// pairing; a sender holds the pair's root and hands enrollments out. Both
// run only where the instance keeps its own certificate store; everywhere
// else they answer an honest phase and the page says so.

export type ManagedSide =
  "managed-receiver" | "frontend-receiver" | "managed-sender";

export interface ManagedTLSStatus {
  phase: string;
  revision: number;
  service: string;
  endpoint: string;
  peerFingerprint: string;
  expires: string;
}

function parseManagedStatus(value: unknown): ManagedTLSStatus {
  const v = record(value);
  if (!isText(v.phase)) throw new Error("frontend_tls_invalid");
  return {
    phase: v.phase,
    revision: isCount(v.revision) ? v.revision : 0,
    service: isText(v.service) ? v.service : "",
    endpoint: isText(v.endpoint) ? v.endpoint : "",
    peerFingerprint: isText(v.senderFingerprint ?? v.receiverFingerprint)
      ? ((v.senderFingerprint ?? v.receiverFingerprint) as string)
      : "",
    expires: isText(v.expires) ? v.expires : "",
  };
}

/** Asks one side of the pair how it stands. */
export function fetchManagedTLS(which: ManagedSide): Promise<ManagedTLSStatus> {
  return request<unknown>(`/api/http/tls/${which}`).then(parseManagedStatus);
}

export interface ManagedTLSInput {
  action: string;
  revision?: number;
  confirm?: boolean;
  review?: string;
  endpoint?: string;
  label?: string;
  senderCA?: string;
  senderCertificate?: string;
  invitation?: string;
}

export interface ManagedTLSReply {
  status: ManagedTLSStatus;
  /** The staged change's token, before it is enabled. */
  review: string;
  /** The enrollment an export hands out; shown once. */
  enrollment: string;
}

/** Stages, enables, revokes or exports on one side of the pair. */
export function manageManagedTLS(
  which: ManagedSide,
  input: ManagedTLSInput,
): Promise<ManagedTLSReply> {
  return request<unknown>(`/api/http/tls/${which}`, {
    method: "POST",
    body: input,
  }).then((value) => {
    const v = record(value);
    return {
      status: parseManagedStatus(v.status ?? {}),
      review: isText(v.review) ? v.review : "",
      enrollment: isText(v.enrollment) ? v.enrollment : "",
    };
  });
}

export interface ComposePairReview {
  token: string;
  listen: string;
  hosts: string[];
  leafSHA256: string;
  directory: string;
  caAddress: string;
  dnsAddress: string;
  transportRootSHA256: string;
  issuerRootSHA256: string;
  expires: string;
}

export interface ComposePairSetup {
  phase: string;
  review?: ComposePairReview;
}

/** Asks how the compose pair's renewal stands, before anything runs. */
export function fetchComposePair(): Promise<ComposePairSetup> {
  return request<unknown>("/api/http/tls/compose-pair-setup").then((value) => {
    const v = record(value);
    if (!isText(v.phase)) throw new Error("frontend_tls_invalid");
    const review = record(v.review);
    return {
      phase: v.phase,
      ...(v.review
        ? {
            review: {
              token: isText(review.token) ? review.token : "",
              listen: isText(review.listen) ? review.listen : "",
              hosts: Array.isArray(review.hosts)
                ? (review.hosts as unknown[]).filter(isText)
                : [],
              leafSHA256: isText(review.leafSHA256) ? review.leafSHA256 : "",
              directory: isText(review.directory) ? review.directory : "",
              caAddress: isText(review.caAddress) ? review.caAddress : "",
              dnsAddress: isText(review.dnsAddress) ? review.dnsAddress : "",
              transportRootSHA256: isText(review.transportRootSHA256)
                ? review.transportRootSHA256
                : "",
              issuerRootSHA256: isText(review.issuerRootSHA256)
                ? review.issuerRootSHA256
                : "",
              expires: isText(review.expires) ? review.expires : "",
            },
          }
        : {}),
    };
  });
}

export interface ComposePairInput {
  action: string;
  confirm?: boolean;
  listen?: string;
  apex?: string;
  child?: string;
  issuerSubnet?: string;
  accountURL?: string;
  renewalDays?: number;
  profileJSON?: string;
  receiverKeyPEM?: string;
  token?: string;
}

/** Previews, installs or cancels the compose pair's renewal. */
export function manageComposePair(
  input: ComposePairInput,
): Promise<ComposePairSetup> {
  return request<unknown>("/api/http/tls/compose-pair-setup", {
    method: "POST",
    body: input,
  }).then((value) => {
    const v = record(value);
    if (!isText(v.phase)) throw new Error("frontend_tls_invalid");
    return { phase: v.phase };
  });
}

export interface PairRenewalCommand {
  binding: string;
  revision: number;
  action:
    | "enable"
    | "pause"
    | "revoke-handoff"
    | "extend-preview"
    | "extend-confirm"
    | "extend-cancel";
  confirm: boolean;
  confirmMapping?: boolean;
  confirmHandoff?: boolean;
  renewalDays?: number;
  review?: string;
}

/** Turns the pair's automatic renewal on, pauses it, or takes the handoff back. */
export function setPairRenewal(
  input: PairRenewalCommand,
): Promise<PairRenewalStatus> {
  return request<unknown>("/api/http/tls/pair-renewal", {
    method: "POST",
    body: input,
  }).then((value) => {
    const v = record(value);
    if (!isText(v.phase) || !isText(v.binding))
      throw new Error("frontend_tls_invalid");
    return {
      listen: isText(v.listen) ? v.listen : "",
      hosts: Array.isArray(v.hosts)
        ? (v.hosts as unknown[]).filter(isText)
        : [],
      binding: v.binding,
      revision: isCount(v.revision) ? v.revision : 0,
      enabled: v.enabled === true,
      phase: v.phase,
      activeLeafSHA256: isText(v.activeLeafSHA256) ? v.activeLeafSHA256 : "",
      ...(v.grantExpired === true ? { grantExpired: true } : {}),
      ...(v.grantExtendable === true ? { grantExtendable: true } : {}),
    };
  });
}

export interface TLSJob {
  id: string;
  status: string;
  code: string;
}

/** Reads a change back by its job, when the answer to confirming it was lost. */
export function tlsReceipt(jobId: string): Promise<TLSJob> {
  return request<unknown>("/api/http/tls/receipt", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    const v = record(value);
    if (!isText(v.id) || !isText(v.status))
      throw new Error("frontend_tls_invalid");
    return {
      id: v.id,
      status: v.status,
      code: isText(v.code) ? v.code : "",
    };
  });
}
