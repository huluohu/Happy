import { fileSHA256, type FileItem } from "./file-browser-model.ts";
import {
  createFileTransport,
  createMountedMediaDownload,
  folderDownloadSessionEnded,
} from "./file-browser-api.ts";
import {
  folderID,
  ownedFolderView,
  ownedFolderCreated,
  ownedFolderPayload,
  type FolderCreate,
  type FolderView,
  type FolderMove,
  ownedFolderMovePayload,
  ownedFolderMoved,
  ownedFolderMoveFilePayload,
  ownedFolderRenamePayload,
  ownedFolderRenamed,
  type FolderRename,
  ownedFolderRenameFilePayload,
  type FolderRenameFile,
  type FolderMoveFile,
  ownedFolderItem,
  ownedFolderTrashItem,
  ownedFolderTrashPayload,
  type FolderTrashFile,
  MAX_FOLDER_UPLOAD_BYTES,
  isMountedMedia,
  isSameMountedMediaKind,
  ownedMountedMediaSelection,
  ownedMountedVisibilitySelection,
  ownedMountedTrashItem,
  ownedMountedMediaDestination,
  ownedMountedMediaItem,
} from "./owned-folders-model.ts";
import type { MCPAudit } from "./mcp-model.ts";
// Dedicated closed Cloudflared transport; App owns the per-request auth queue.
// Re-export preserves its typed four-stamp context, dispatch hook and bounds.
export { cloudflaredRequest as cloudflaredManagementRequest } from "./cloudflared-api.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  decodeDeviceContext,
  validateDeviceRequest,
  type DeviceAction,
  type DeviceContext,
} from "./device-identity-model.ts";
import type { ForwardingDiagnostic } from "./forwarding-diagnostics";
export interface HTTPTextResponse {
  version: "constant-v1";
  status: number;
  body: string;
}
import { parseWOLJSON } from "./wol-model.ts";
import {
  parseFileJSON,
  validateFileRecord,
  validFileErrorStatus,
} from "./file-browser-model.ts";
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
  transport?: "udp" | "tcp";
  timeoutMs: number;
  attempts: number;
}
export interface CloudflareDNSConfig {
  provider: "cloudflare-v1";
  credentialRef: string;
  zoneId: string;
  recordId: string;
  recordName: string;
  recordType: "A" | "AAAA";
  content: string;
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
export interface HTTPTransferPolicy {
  version: "bounded-v1";
  totalSeconds: number;
  uploadSeconds: number;
  responseHeaderSeconds: number;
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
export interface BackendTarget {
  target: string;
  backendDNS?: BackendDNSPolicy;
  tlsServerName?: string;
}
export interface BackendPoolPolicy {
  mode: "primary" | "priority" | "round-robin";
  healthPath: string;
  intervalSeconds: number;
  timeoutMillis: number;
  targets: BackendTarget[];
}
export interface BusinessAuthPolicy {
  version: "rebuild-v1";
  mode: "basic" | "session";
  excludedPaths?: string[];
}
export interface BusinessAuthStage {
  id: string;
  expires: string;
}
export interface StaticSitePolicy {
  version: "rebuild-v1";
  indexFiles?: string[];
  notFoundFile?: string;
  spaFallback?: string;
  directoryListing?: boolean;
  cacheMode: "revalidate" | "no-store";
}
export interface WOLConfig {
  group?: string;
  mac: string;
  interfaceName: string;
  sourceIPv4: string;
  subnetCIDR: string;
  mode: "unicast" | "directed-broadcast";
  destinationIPv4: string;
  port: number;
}
export interface WOLTarget {
  config: WOLConfig;
  interfaceIndex: number;
  payloadBytes: 102;
  datagrams: 1;
}
export interface WOLFrontier {
  ordinal: number;
  unknownCount: number;
  unknownDigest: string;
  latestUnknownJobId: string;
}
export interface WOLReview {
  target: WOLTarget;
  frontier: WOLFrontier;
  unknownAcknowledged: boolean;
}
export interface WOLIntent {
  review: WOLReview;
  ordinal: number;
}
export interface WOLInterface {
  index: number;
  name: string;
  sourceIPv4: string;
  subnetCIDR: string;
  canUnicast: boolean;
  canBroadcast: boolean;
}
export interface WOLInterfaceResponse {
  available: boolean;
  reason: string;
  interfaces: WOLInterface[];
}
export interface WOLStage {
  id: string;
  expires: string;
}
export interface WOLReceiptRead {
  job: Job;
  deviceState: "unverified";
  unknownReview?: WOLStage;
}
export interface GRPCServiceRoute {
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
  upstreamCIDR?: string;
  frontendSourceCIDRs?: string[];
  serviceRoutes?: GRPCServiceRoute[];
}
export interface WebDAVPolicy {
  version: "private-dav-v1";
  resourceID: string;
  maxRequestBytes: number;
  requestTimeoutSeconds: number;
}
export interface Spec {
  webdav?: WebDAVPolicy;
  grpc?: GRPCPolicy;
  wol?: WOLConfig;
  httpTransfer?: HTTPTransferPolicy;
  httpAuth?: BusinessAuthPolicy;
  staticPolicy?: StaticSitePolicy;
  backendPool?: BackendPoolPolicy;
  backendDNS?: BackendDNSPolicy;
  httpPlaintext?: HTTPPlaintextPolicy;
  frontendProtocol?: "https";
  httpCORS?: HTTPCORSPolicy;
  httpResponseHeaders?: HTTPResponseHeader[];
  httpAction?: "proxy" | "redirect" | "text";
  httpText?: HTTPTextResponse;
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
  cloudflareDNS?: CloudflareDNSConfig;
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
    | "stun"
    | "wol"
    | "grpc"
    | "webdav";
  tcpMaxConnections?: number;
  tcpIdleSeconds?: number;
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
  identityVersion?: number;
  wol?: WOLReview;
  businessAuthUserCount?: number;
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
  mcpGrant?: MCPAudit;
  wol?: WOLIntent;
  service?: string;
  stun?: {
    scope: "loopback-only";
    transport?: "udp" | "tcp";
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
  forwardingDiagnostics?: Record<string, ForwardingDiagnostic>;
  fileBrowser?: { available: boolean; initialized: boolean; blocked: boolean };
  httpDiagnostics?: Record<
    string,
    {
      backendDNS?: { code: string; observation?: BackendDNSObservation };
      backendPool?: {
        mode: string;
        code: string;
        selected?: number;
        members: {
          target: string;
          code: string;
          status?: number;
          checkedAt?: string;
          expiresAt?: string;
        }[];
      };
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
  canCheckDSM?: boolean;
  canManageMCPGrants?: boolean;
  canReadStorageCapacity?: boolean;
  canProbeGRPCUpstream?: boolean;
  canManageAccessLog?: boolean;
  canManageSchedules?: boolean;
  canManageIcons?: boolean;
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
    mcpGrant?: MCPAudit;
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
// Status is transport-owned metadata, never copied from a JSON error body.
export class ManagementAPIError extends APIError {
  status: number;
  constructor(code: string, status: number) {
    super(code);
    this.status = status;
  }
}
type StrictManagementProfile = {
  kind:
    | "waf"
    | "ftp"
    | "terminal"
    | "deviceIdentity"
    | "docker"
    | "certificateCompare"
    | "authMode"
    | "runningBuild"
    | "frontendGrantRecovery";
  anonymous?: boolean;
  limit: number;
  session: string;
  requestLimit?: number;
  errorLimit?: number;
  validateRequest?: (payload: unknown) => boolean;
};
export type ManagementDispatch = () => boolean | void;
function managementErrorCode(
  value: unknown,
  status: number,
  profile: StrictManagementProfile,
): string {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 1 ||
    !Object.hasOwn(value, "code")
  )
    return "connection_unknown";
  const code = (value as { code?: unknown }).code;
  if (typeof code !== "string") return "connection_unknown";
  const waf: Record<number, readonly string[]> = {
    400: [
      "invalid_input",
      "invalid_key",
      "identity_uninitialized",
      "approval_expired",
      "cancelled",
      "plan_missing",
      "capacity",
      "storage_limit",
      "waf_invalid",
      "waf_protocol_unsupported",
      "waf_restart_locked",
      "waf_missing",
      "waf_revision_missing",
      "waf_canceled",
      "waf_state_invalid",
      "waf_binding_requires_approval",
    ],
    401: ["unauthorized"],
    403: ["forbidden", "approval_binding"],
    404: ["not_found"],
    405: ["method"],
    409: ["config_conflict", "idempotency_conflict", "approval_consumed"],
    415: ["content_type"],
    429: ["rate_limited"],
    503: ["outcome_unknown", "recovery_required"],
  };
  const ftp: Record<number, readonly string[]> = {
    400: [
      "invalid_input",
      "confirmation_required",
      "ftp_invalid",
      "business_auth_invalid",
      "invalid_key",
    ],
    401: ["unauthorized", "closed"],
    403: ["forbidden", "host_denied", "origin_denied"],
    404: ["plan_missing", "not_found"],
    405: ["method"],
    413: ["invalid_input"],
    415: ["content_type"],
    409: [
      "approval_binding",
      "approval_expired",
      "config_conflict",
      "idempotency_conflict",
      "ftp_conflict",
      "ftp_credentials_required",
      "ftp_tls_required",
      "ftp_initialization_unknown",
      "ftp_subject_binding",
      "business_auth_stage_unavailable",
    ],
    429: ["capacity", "ftp_busy", "business_auth_capacity", "password_busy"],
    503: [
      "outcome_unknown",
      "recovery_required",
      "password_policy_unavailable",
      "ftp_unavailable",
    ],
  };
  const terminal: Record<number, readonly string[]> = {
    400: ["terminal_invalid", "invalid_key", "invalid_input"],
    401: ["unauthorized", "closed"],
    403: ["forbidden", "owner_denied", "terminal_transport_denied"],
    404: ["plan_missing", "not_found"],
    405: ["method"],
    415: ["content_type"],
    409: [
      "approval_binding",
      "approval_expired",
      "config_conflict",
      "idempotency_conflict",
      "terminal_ticket_exists",
      "terminal_ticket_invalid",
    ],
    429: ["capacity", "terminal_busy"],
    503: ["outcome_unknown", "recovery_required", "terminal_unavailable"],
  };
  const device: Record<number, readonly string[]> = {
    400: [
      "device_invalid",
      "device_approval_invalid",
      "invalid_key",
      "confirmation_required",
      "passkey_invalid",
    ],
    401: ["unauthorized", "device_request_unavailable"],
    403: ["device_transport_denied", "origin_denied", "host_denied"],
    404: ["device_not_found"],
    405: ["method"],
    409: [
      "outcome_unknown",
      "approval_binding",
      "idempotency_conflict",
      "device_page_conflict",
      "device_conflict",
    ],
    413: ["passkey_invalid"],
    415: ["content_type"],
    416: ["device_range"],
    429: [
      "device_capacity",
      "rate_limited",
      "slow_down",
      "device_busy",
      "intent_capacity",
    ],
    503: [
      "device_unavailable",
      "device_transport_unavailable",
      "intent_key_exhausted",
    ],
  };
  const docker: Record<number, readonly string[]> = {
    400: [
      "docker_invalid",
      "invalid_key",
      "invalid_input",
      "confirmation_required",
    ],
    401: ["unauthorized", "closed"],
    403: ["forbidden", "owner_denied", "docker_transport_denied"],
    404: ["plan_missing", "not_found"],
    405: ["method"],
    409: ["approval_binding", "idempotency_conflict", "docker_conflict"],
    413: ["invalid_input"],
    415: ["content_type"],
    429: ["capacity", "docker_busy"],
    503: [
      "outcome_unknown",
      "recovery_required",
      "docker_recovery_required",
      "docker_unavailable",
    ],
  };
  const certificateCompare: Record<number, readonly string[]> = {
    400: ["invalid_input", "certificate_hostname", "certificate_unavailable"],
    401: ["unauthorized"],
    403: ["forbidden", "origin_denied"],
    404: ["certificate_unavailable", "not_found"],
    503: ["recovery_required"],
  };
  const runningBuild: Record<number, readonly string[]> = {
    400: ["invalid_input"],
    401: ["unauthorized"],
    403: ["forbidden", "origin_denied"],
    405: ["method"],
  };
  if (profile.kind === "authMode") return "login_unavailable";
  if (profile.kind === "frontendGrantRecovery")
    return status === 401 && code === "unauthorized"
      ? code
      : "connection_unknown";
  const family =
    profile.kind === "runningBuild"
      ? runningBuild
      : profile.kind === "certificateCompare"
        ? certificateCompare
        : profile.kind === "waf"
          ? waf
          : profile.kind === "ftp"
            ? ftp
            : profile.kind === "deviceIdentity"
              ? device
              : profile.kind === "docker"
                ? docker
                : terminal;
  return family[status]?.includes(code) ? code : "connection_unknown";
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
/** The shared management session source, evaluated at each dispatch. */
export function managementHeaders(path = ""): Record<string, string> {
  return trackedHeaders(path);
}
// Recognition is for refusal only. Never decode or normalize a path into an
// accepted route, including escaped spellings or an absolute /api/ prefix.
const fileNamespace =
  /(?:^|[/\\]|%(?:25)*(?:2f|5c))[\t\r\n]*(?:f|%(?:25)*(?:66|46))[\t\r\n]*(?:i|%(?:25)*(?:69|49))[\t\r\n]*(?:l|%(?:25)*(?:6c|4c))[\t\r\n]*(?:e|%(?:25)*(?:65|45))[\t\r\n]*(?:s|%(?:25)*(?:73|53))/i;
const fileRequests: Record<string, string | null> = {
  files: null,
  "files/stages": "reserve",
  "files/stages/read": "stageRequest",
  "files/stages/cancel": "stageRequest",
  "files/preview": "mutation",
  "files/cancel": "planRequest",
  "files/execute": "execute",
  "files/receipt": "planRequest",
  "files/initialize/preview": "initialize",
  "files/initialize/execute": "initExecute",
  "files/initialize/cancel": "initPlanRequest",
  "files/initialize/receipt": "initPlanRequest",
};
/** File controllers speak only absolute management paths; api retains one relative grammar. */
export async function fileManagementRequest<T>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  if (!path.startsWith("/api/") || !Object.hasOwn(fileRequests, path.slice(5)))
    throw new APIError("files_invalid");
  return api<T>(path.slice(5), body, signal);
}
// Retry only observations, never publication or another unguarded write.
async function retryFolderRead<T>(
  read: () => Promise<T>,
  signal: AbortSignal,
  delays: readonly number[],
  recoverConnection = false,
): Promise<T> {
  for (let i = 0; ; i++) {
    if (signal.aborted) throw new APIError("connection_unknown");
    try {
      return await read();
    } catch (error) {
      if (
        signal.aborted ||
        i >= delays.length ||
        !(error instanceof APIError) ||
        (error.code !== "files_busy" &&
          !(recoverConnection && error.code === "connection_unknown"))
      )
        throw error;
      await new Promise<void>((resolve, reject) => {
        const done = () => {
          signal.removeEventListener("abort", abort);
          resolve();
        };
        const abort = () => {
          clearTimeout(timer);
          signal.removeEventListener("abort", abort);
          reject(new APIError("connection_unknown"));
        };
        const timer = setTimeout(done, delays[i]!);
        signal.addEventListener("abort", abort, { once: true });
        if (signal.aborted) abort();
      });
    }
  }
}
/** The ordinary enrolled volume is distinct from all private proof adapters. */
export async function ownedFoldersList(
  parent: string,
  session: string,
  signal: AbortSignal,
) {
  if (!folderID(parent) || !/^[a-f0-9]{64}$/.test(session))
    throw new APIError("files_invalid");
  let observation: string | undefined;
  const raw = await retryFolderRead(
    () =>
      fileJSON("files/folders?parent=" + parent, undefined, signal, undefined, {
        session,
        ordinary: "list",
        observe: (value) => {
          if (value && /^[a-f0-9]{64}$/.test(value)) observation = value;
        },
      }),
    signal,
    [100, 250],
  );
  const view = ownedFolderView(raw, parent);
  if (observation) view.observation = observation;
  return view;
}
export async function ownedFoldersCreate(
  input: FolderCreate,
  session: string,
  signal: AbortSignal,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderPayload(input);
  const raw = await fileJSON(
    "files/folders/create",
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary: "create",
      moveBody: JSON.stringify(payload),
    },
  );
  return ownedFolderCreated(raw, payload);
}
export async function ownedFoldersMove(
  input: FolderMove,
  name: string,
  session: string,
  signal: AbortSignal,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderMovePayload(input);
  const raw = await fileJSON(
    "files/folders/move",
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary: "move",
      moveBody: JSON.stringify(payload),
    },
  );
  return ownedFolderMoved(raw, payload, name);
}
export async function ownedFoldersMoveFile(
  input: FolderMoveFile,
  current: FileItem,
  session: string,
  signal: AbortSignal,
  mounted?: { from: FolderView; to: FolderView },
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderMoveFilePayload(input);
  const larger = current.bytes > MAX_FOLDER_UPLOAD_BYTES;
  const original = larger
    ? ownedMountedMediaSelection(mounted?.from, payload.from, current)
    : ownedFolderItem(current);
  if (
    larger &&
    (!mounted ||
      mounted.to.current.id === "root" ||
      mounted.to.mountedMedia !== "mounted-media-v1" ||
      mounted.to.current.id !== payload.to ||
      mounted.from.current.revision !== payload.fromRevision ||
      mounted.to.current.revision !== payload.toRevision ||
      mounted.from.version !== payload.version ||
      mounted.to.version !== payload.version ||
      mounted.from.generation !== payload.generation ||
      mounted.to.generation !== payload.generation ||
      mounted.to.items.some((entry) => entry.name === original.name))
  )
    throw new APIError("files_invalid");
  if (
    payload.fileId !== original.id ||
    payload.fileRevision !== original.revision
  )
    throw new APIError("files_invalid");
  const raw = await fileJSON(
    "files/folders/move-file",
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary: "move-file",
      moveBody: JSON.stringify(payload),
    },
  );
  const moved = larger ? ownedMountedMediaItem(raw) : ownedFolderItem(raw);
  if (
    moved.id !== original.id ||
    moved.revision !== original.revision + 1 ||
    moved.name !== original.name ||
    moved.bytes !== original.bytes ||
    moved.sha256 !== original.sha256
  )
    throw new APIError("files_invalid");
  return moved;
}
export async function ownedFoldersRename(
  input: FolderRename,
  session: string,
  signal: AbortSignal,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderRenamePayload(input);
  const raw = await fileJSON(
    "files/folders/rename",
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary: "rename",
      moveBody: JSON.stringify(payload),
    },
  );
  return ownedFolderRenamed(raw, payload);
}
export async function ownedFoldersRenameFile(
  input: FolderRenameFile,
  current: FileItem,
  session: string,
  signal: AbortSignal,
  mountedView?: FolderView,
  reviewLive?: () => boolean,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderRenameFilePayload(input);
  const larger = current.bytes > MAX_FOLDER_UPLOAD_BYTES;
  const original = larger
    ? ownedMountedMediaSelection(mountedView, payload.parent, current)
    : ownedFolderItem(current);
  if (
    larger &&
    (!mountedView ||
      mountedView.current.revision !== payload.parentRevision ||
      mountedView.version !== payload.version ||
      mountedView.generation !== payload.generation ||
      !isSameMountedMediaKind(original, payload.name))
  )
    throw new APIError("files_invalid");
  if (
    payload.fileId !== original.id ||
    payload.fileRevision !== original.revision ||
    payload.name === original.name
  )
    throw new APIError("files_invalid");
  const raw = await fileJSON(
    "files/folders/rename-file",
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary: "rename-file",
      reviewLive: larger ? reviewLive : undefined,
      moveBody: JSON.stringify(payload),
    },
  );
  const renamed = larger ? ownedMountedMediaItem(raw) : ownedFolderItem(raw);
  if (
    renamed.id !== original.id ||
    renamed.revision !== original.revision + 1 ||
    renamed.name !== payload.name ||
    renamed.bytes !== original.bytes ||
    renamed.sha256 !== original.sha256
  )
    throw new APIError("files_invalid");
  return renamed;
}
export async function ownedFoldersSetTrashed(
  input: FolderTrashFile,
  current: FileItem,
  toTrash: boolean,
  session: string,
  signal: AbortSignal,
  mountedView?: FolderView,
  onDispatch?: () => void,
  reviewLive?: () => boolean,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const payload = ownedFolderTrashPayload(input);
  const larger = current.bytes > MAX_FOLDER_UPLOAD_BYTES;
  const original = larger
    ? ownedMountedVisibilitySelection(
        mountedView,
        payload.parent,
        current,
        !toTrash,
      )
    : toTrash
      ? ownedFolderItem(current)
      : ownedFolderTrashItem(current);
  if (
    larger &&
    (!mountedView ||
      mountedView.current.revision !== payload.parentRevision ||
      mountedView.version !== payload.version ||
      mountedView.generation !== payload.generation)
  )
    throw new APIError("files_invalid");
  if (
    payload.fileId !== original.id ||
    payload.fileRevision !== original.revision
  )
    throw new APIError("files_invalid");
  const ordinary = toTrash ? "trash-file" : "restore-file";
  const raw = await fileJSON(
    "files/folders/" + ordinary,
    undefined,
    signal,
    undefined,
    {
      session,
      ordinary,
      moveBody: JSON.stringify(payload),
      onDispatch,
      reviewLive: larger ? reviewLive : undefined,
    },
  );
  const updated = larger
    ? toTrash
      ? ownedMountedTrashItem(raw)
      : ownedMountedMediaItem(raw)
    : toTrash
      ? ownedFolderTrashItem(raw)
      : ownedFolderItem(raw);
  if (
    updated.id !== original.id ||
    updated.revision !== original.revision + 1 ||
    updated.name !== original.name ||
    updated.bytes !== original.bytes ||
    updated.sha256 !== original.sha256
  )
    throw new APIError("files_invalid");
  return updated;
}
const folderUploadChunkBytes = 512 * 1024;
type FolderResumeAction =
  | "start"
  | "continue"
  | "chunk"
  | "status"
  | "finish"
  | "cancel";
type FolderResumeReceipt = {
  id: string;
  offset: number;
  size: number;
  item?: unknown;
};

export type MountedMediaReview = {
  requestedAt: { wall: number; mono: number };
  id: string;
  expires: string;
  proposal: { upload: FolderCreate; bytes: number; sha256: string };
  destination: import("./owned-folders-model.ts").Folder;
};

async function mountedMediaRequest(
  action: "preview" | "write" | "cancel",
  session: string,
  signal: AbortSignal,
  body?: string | File,
  token?: string,
  onDispatch?: () => void,
): Promise<unknown> {
  if (
    !/^[a-f0-9]{64}$/.test(session) ||
    (token !== undefined && !/^[a-f0-9]{32}$/.test(token))
  )
    throw new APIError("files_invalid");
  const path = "files/folders/media-intake/" + action;
  const headers = managementHeaders(path);
  if (headers["X-Happy-Session"] !== session)
    throw new APIError("connection_unknown");
  if (token) headers["X-Happy-Media-Review"] = token;
  if (action === "preview") headers["Content-Type"] = "application/json";
  if (action === "write") headers["Content-Type"] = "application/octet-stream";
  const request = fetch("/api/" + path, {
    method: "POST",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    headers,
    body,
    signal: AbortSignal.any([
      signal,
      AbortSignal.timeout(action === "write" ? 123_000 : 12_000),
    ]),
  });
  if (action === "write") onDispatch?.();
  const response = await request;
  const size = response.headers.get("Content-Length");
  const at = /^\d{1,4}$/.test(size ?? "") ? Number(size) : 0;
  if (
    !response.body ||
    at <= 0 ||
    at > 4096 ||
    !/^application\/json(?:;|$)/.test(
      response.headers.get("Content-Type") ?? "",
    )
  ) {
    void response.body?.cancel().catch(() => {});
    throw new APIError("connection_unknown");
  }
  const stream = response.body.getReader();
  const bytes = new Uint8Array(at);
  let used = 0;
  try {
    while (true) {
      const chunk = await stream.read();
      if (chunk.done) break;
      if (used + chunk.value.byteLength > at)
        throw new APIError("files_invalid");
      bytes.set(chunk.value, used);
      used += chunk.value.byteLength;
    }
  } finally {
    void stream.cancel().catch(() => {});
  }
  if (used !== at) throw new APIError("connection_unknown");
  const raw = parseFileJSON(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    4096,
  );
  if (!response.ok) {
    const code = mediaExact(raw, ["code"]).code;
    if (
      typeof code !== "string" ||
      !validFileErrorStatus(code, response.status)
    )
      throw new APIError("connection_unknown");
    throw new APIError(code);
  }
  if (response.status !== (action === "write" ? 201 : 200))
    throw new APIError("connection_unknown");
  return raw;
}

function mediaExact(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(value, key))
  )
    throw new APIError("files_invalid");
  return value as Record<string, unknown>;
}

export async function previewMountedMedia(
  input: FolderCreate,
  file: File,
  session: string,
  signal: AbortSignal,
): Promise<MountedMediaReview> {
  const upload = ownedFolderPayload(input);
  if (
    upload.parent === "root" ||
    upload.name !== file.name ||
    !isMountedMedia(file.name, file.size)
  )
    throw new APIError("files_invalid");
  // One bounded browser hash before showing review. The write streams the
  // original disk-backed File; the hash array is never used as the body.
  const sha256 = await fileSHA256(new Uint8Array(await file.arrayBuffer()));
  if (signal.aborted) throw new APIError("connection_unknown");
  const proposal = { upload, bytes: file.size, sha256 };
  // Local only: after hashing, before dispatch. Never send these clocks.
  const requestedAt = { wall: Date.now(), mono: performance.now() };
  const raw = mediaExact(
    await mountedMediaRequest(
      "preview",
      session,
      signal,
      JSON.stringify(proposal),
    ),
    ["id", "expires", "proposal", "destination"],
  );
  const server = mediaExact(raw.proposal, ["upload", "bytes", "sha256"]);
  const returned = ownedFolderPayload(server.upload as FolderCreate);
  if (
    typeof raw.id !== "string" ||
    !/^[a-f0-9]{32}$/.test(raw.id) ||
    typeof raw.expires !== "string" ||
    !Number.isFinite(Date.parse(raw.expires)) ||
    server.bytes !== proposal.bytes ||
    server.sha256 !== sha256 ||
    Object.keys(upload).some(
      (k) =>
        upload[k as keyof FolderCreate] !== returned[k as keyof FolderCreate],
    )
  )
    throw new APIError("files_invalid");
  return {
    id: raw.id,
    expires: raw.expires,
    requestedAt,
    proposal,
    destination: ownedMountedMediaDestination(raw.destination, upload),
  };
}

export async function writeMountedMedia(
  review: MountedMediaReview,
  file: File,
  session: string,
  signal: AbortSignal,
  onDispatch?: () => void,
): Promise<FileItem> {
  if (
    review.proposal.bytes !== file.size ||
    review.proposal.upload.name !== file.name ||
    !isMountedMedia(file.name, file.size)
  )
    throw new APIError("files_invalid");
  const item = ownedMountedMediaItem(
    await mountedMediaRequest(
      "write",
      session,
      signal,
      file,
      review.id,
      onDispatch,
    ),
  );
  if (
    item.name !== file.name ||
    item.bytes !== file.size ||
    item.sha256 !== review.proposal.sha256 ||
    item.revision !== 1
  )
    throw new APIError("connection_unknown");
  return item;
}

export async function cancelMountedMedia(
  id: string,
  session: string,
  signal: AbortSignal,
): Promise<void> {
  if (
    mediaExact(
      await mountedMediaRequest("cancel", session, signal, undefined, id),
      ["cancelled"],
    ).cancelled !== true
  )
    throw new APIError("connection_unknown");
}

export type FolderUploadControls = {
  continueInterrupted?: boolean;
  // User intent, separate from the transport lifetime (logout/navigation).
  stop: AbortSignal;
  progress: (confirmed: number, finishing: boolean) => void;
  released: (receipt: Error) => void;
  localReadFailed?: (reason: Error) => void;
  stalledUploadCleared?: (reason: Error) => void;
  active?: () => boolean;
};
export async function ownedFoldersUpload(
  input: FolderCreate,
  file: File,
  session: string,
  signal: AbortSignal,
  controls?: FolderUploadControls,
) {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  const meta = ownedFolderPayload(input);
  if (
    !(file instanceof File) ||
    meta.name !== file.name ||
    file.size > MAX_FOLDER_UPLOAD_BYTES
  )
    throw new APIError("files_invalid");
  // No server operation exists yet. Only this exact local failure can
  // release the picker without reconciling a possibly sent request.
  let hash: string;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (bytes.byteLength !== file.size) throw Error("incomplete_file");
    hash = await fileSHA256(bytes);
  } catch {
    const failure = Error("folder_upload_local_read");
    if (
      !signal.aborted &&
      !controls?.stop.aborted &&
      controls?.active?.() !== false
    )
      controls?.localReadFailed?.(failure);
    throw failure;
  }
  const absolute = AbortSignal.any([signal, AbortSignal.timeout(295_000)]);
  let id = "";
  let finishing = false;
  const stopRequested = new Error("folder_upload_stop");
  let stalled: APIError | undefined;
  let offset = 0;
  function checkpoint() {
    if (controls?.stop.aborted) throw stopRequested;
  }
  function requireActive() {
    if (absolute.aborted || controls?.active?.() === false)
      throw new APIError("connection_unknown");
  }
  const send = async (
    action: FolderResumeAction,
    offset = 0,
    bytes = new Blob(),
  ) => {
    requireActive();
    const identifying = action === "start" || action === "continue";
    const request = {
      action,
      id,
      offset,
      upload: identifying ? meta : null,
      size: identifying ? file.size : 0,
      sha256: identifying ? hash : "",
    };
    const encoded = btoa(
      String.fromCharCode(...new TextEncoder().encode(JSON.stringify(request))),
    )
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
    const raw = await fileJSON<unknown>(
      "files/folders/upload-resume",
      undefined,
      absolute,
      undefined,
      {
        session,
        ordinary: "upload-resume",
        resume: { bytes, encoded, action },
      },
    );
    requireActive();
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw new APIError("files_invalid");
    const r = raw as FolderResumeReceipt;
    const keys = Object.keys(r).sort().join(",");
    if (
      keys !==
        (action === "finish" ? "id,item,offset,size" : "id,offset,size") ||
      !/^[0-9a-f]{32}$/.test(r.id) ||
      typeof r.id !== "string" ||
      (id && r.id !== id) ||
      !Number.isSafeInteger(r.offset) ||
      Object.is(r.offset, -0) ||
      r.offset < 0 ||
      r.offset > file.size ||
      r.size !== file.size
    )
      throw new APIError("files_invalid");
    return r;
  };
  checkpoint();
  const continuing = controls?.continueInterrupted === true;
  let started: FolderResumeReceipt;
  try {
    started = await send(continuing ? "continue" : "start");
  } catch (error) {
    if (
      continuing &&
      error instanceof APIError &&
      (error.code === "files_not_found" || error.code === "files_conflict")
    )
      throw new APIError("folder_upload_no_match");
    throw error;
  }
  requireActive();
  // A continuation is never a new upload or a replay of finish. Reject
  // malformed claims before using the returned ID even for cancellation.
  if (continuing && (started.offset <= 0 || started.offset >= file.size))
    throw new APIError("files_invalid");
  id = started.id;
  try {
    if (!continuing && started.offset !== 0)
      throw new APIError("files_invalid");
    offset = started.offset;
    controls?.progress(offset, false);
    checkpoint();
    while (offset < file.size) {
      const next = Math.min(offset + folderUploadChunkBytes, file.size);
      const chunk = file.slice(offset, next);
      let recovered = false;
      for (;;) {
        try {
          const reply = await send("chunk", offset, chunk);
          if (reply.offset !== next) throw new APIError("files_invalid");
          break;
        } catch (error) {
          if (
            absolute.aborted ||
            !(error instanceof APIError) ||
            (error.code !== "connection_unknown" &&
              !(recovered && error.code === "files_conflict"))
          )
            throw error;
          const observed = await retryFolderRead(
            () => send("status"),
            absolute,
            [200, 750, 2000],
            true,
          );
          if (observed.offset === next) break;
          if (observed.offset !== offset) throw error;
          checkpoint();
          if (recovered) {
            // Both status reads confirmed the same unadvanced offset. Only
            // a matching cancellation below settles this interrupted stage.
            if (error.code === "connection_unknown") stalled = error;
            throw error;
          }
          // This replay is safe only because the exact current offset is a CAS:
          // either the previous identical chunk or this one can advance it once.
          recovered = true;
        }
      }
      offset = next;
      requireActive();
      controls?.progress(offset, false);
      checkpoint();
    }
    finishing = true;
    controls?.progress(offset, true);
    const closed = await send("finish");
    requireActive();
    if (closed.offset !== file.size) throw new APIError("files_invalid");
    const item = ownedFolderItem(closed.item);
    if (
      item.name !== file.name ||
      item.bytes !== file.size ||
      item.revision !== 1 ||
      item.sha256 !== hash
    )
      throw new APIError("files_invalid");
    return item;
  } catch (error) {
    // Only reached after start or a fully reconciled chunk. Do not abort a
    // pending write: the returned offset must match this exact staging ID.
    if (error === stopRequested) {
      const cleared = await send("cancel");
      requireActive();
      if (cleared.offset !== offset) throw new APIError("files_invalid");
      controls?.released(stopRequested);
      throw error;
    }
    // Once finish was dispatched, a lost response does not establish that a write
    // failed. Never replay publication or send cancellation after that boundary.
    if (
      !finishing &&
      !absolute.aborted &&
      !controls?.stop.aborted &&
      !(error instanceof APIError && error.code === "unauthorized")
    ) {
      try {
        const cleared = await send("cancel");
        requireActive();
        if (
          stalled &&
          error === stalled &&
          cleared.offset === offset &&
          !controls?.stop.aborted
        )
          controls?.stalledUploadCleared?.(stalled);
      } catch {
        /* Server expires its bounded buffer. */
      }
    }
    throw error;
  }
}
export function ownedFoldersDownload(
  parent: string,
  file: FileItem,
  session: string,
  signal: AbortSignal,
  mountedView?: FolderView,
) {
  if (!folderID(parent) || !/^[a-f0-9]{64}$/.test(session))
    throw new APIError("files_invalid");
  const headers = () => {
    const current = managementHeaders("files/folders/download");
    if (current["X-Happy-Session"] !== session)
      throw new APIError("connection_unknown");
    return current;
  };
  const refused = (error: unknown): never => {
    if (!signal.aborted && folderDownloadSessionEnded(error))
      throw new ManagementAPIError("unauthorized", 401);
    throw error;
  };
  if (file.bytes > MAX_FOLDER_UPLOAD_BYTES) {
    const item = ownedMountedMediaSelection(mountedView, parent, file);
    return createMountedMediaDownload(
      fileManagementRequest,
      headers,
      parent,
    )(item, signal).catch(refused);
  }
  const item = ownedFolderItem(file);
  return createFileTransport(fileManagementRequest, headers, parent)
    .download(item, signal)
    .catch(refused);
}
/** Dedicated candidate read. Not admitted by generic api() or the legacy file request surface. */
export async function folderReadManagementRequest(
  folder: string,
  session: string,
  signal: AbortSignal,
): Promise<unknown> {
  if (!/^d-[0-9a-f]{32}$/.test(folder) || !/^[a-f0-9]{64}$/.test(session))
    throw new APIError("files_invalid");
  return fileJSON(
    "files/folders?parent=" + encodeURIComponent(folder),
    undefined,
    signal,
    undefined,
    { session },
  );
}
/** Fixed, explicitly adopted candidate capability; never a generic api read. */
export async function folderReadinessProofRequest(
  session: string,
  signal: AbortSignal,
): Promise<unknown> {
  if (!/^[a-f0-9]{64}$/.test(session)) throw new APIError("files_invalid");
  return fileJSON("files/folders/readiness", undefined, signal, undefined, {
    session,
  });
}
export async function folderMoveProofRequest(
  phase: "preview" | "execute",
  value: unknown,
  session: string,
  signal: AbortSignal,
): Promise<unknown> {
  if (
    !/^[a-f0-9]{64}$/.test(session) ||
    value === null ||
    typeof value !== "object"
  )
    throw new APIError("files_invalid");
  const v = value as Record<string, unknown>;
  let payload: object;
  if (phase === "preview") {
    const {
      folder,
      source,
      destination,
      folderRevision,
      sourceRevision,
      destinationRevision,
      generation,
    } = v;
    const dir = (x: unknown) =>
      typeof x === "string" && /^d-[0-9a-f]{32}$/.test(x);
    const parent = (x: unknown) => x === "root" || dir(x);
    if (
      !dir(folder) ||
      !parent(source) ||
      !parent(destination) ||
      source === destination ||
      [folderRevision, sourceRevision, destinationRevision, generation].some(
        (n) => typeof n !== "number" || !Number.isSafeInteger(n) || n < 1,
      )
    )
      throw new APIError("files_invalid");
    // Explicit canonical Go field order. No arbitrary object serialization.
    payload = {
      folder,
      source,
      destination,
      folderRevision,
      sourceRevision,
      destinationRevision,
      generation,
    };
  } else {
    const { planId, reviewDigest, acknowledge } = v;
    if (
      phase !== "execute" ||
      typeof planId !== "string" ||
      !/^p-[0-9a-f]{32}$/.test(planId) ||
      typeof reviewDigest !== "string" ||
      !/^[0-9a-f]{64}$/.test(reviewDigest) ||
      acknowledge !== true
    )
      throw new APIError("files_invalid");
    payload = { planId, reviewDigest, acknowledge: true };
  }
  return fileJSON("files/folders/move/" + phase, undefined, signal, undefined, {
    session,
    moveBody: JSON.stringify(payload),
  });
}
async function fileJSON<T>(
  path: string,
  body: unknown,
  signal?: AbortSignal,
  proof?: "wol-cancel" | "wol-state",
  folderProof?: {
    session: string;
    moveBody?: string;
    observe?: (value: string | null) => void;
    reviewLive?: () => boolean;
    onDispatch?: () => void;
    ordinary?:
      | "list"
      | "create"
      | "move"
      | "move-file"
      | "rename"
      | "rename-file"
      | "trash-file"
      | "restore-file"
      | "upload-resume";
    resume?: { bytes: Blob; encoded: string; action: FolderResumeAction };
  },
): Promise<T> {
  const controller = new AbortController();
  const timeoutMs = folderProof?.resume?.action === "finish" ? 125_000 : 8000;
  const deadline = Date.now() + timeoutMs;
  const monotonicDeadline = performance.now() + timeoutMs;
  const expired = () =>
    Date.now() >= deadline || performance.now() >= monotonicDeadline;
  const held: {
    body: ReadableStream<Uint8Array> | null;
    reader: ReadableStreamDefaultReader<Uint8Array> | null;
  } = { body: null, reader: null };
  let cancelled = false,
    finished = false,
    complete = false;
  const cancelBody = (body: ReadableStream<Uint8Array>) => {
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cleanup must not replace the original transport outcome.
    }
  };
  const cancelOwned = () => {
    if (cancelled || (!held.reader && !held.body)) return;
    cancelled = true;
    if (held.reader) {
      try {
        void held.reader.cancel().catch(() => {});
      } catch {
        // A hostile reader may throw or never settle cancellation.
      }
    } else if (held.body) cancelBody(held.body);
  };
  let cancelWait: ((error: APIError) => void) | undefined;
  const abort = () => {
    controller.abort();
    cancelOwned();
    cancelWait?.(new APIError("connection_unknown"));
  };
  const timeout = setTimeout(abort, timeoutMs);
  signal?.addEventListener("abort", abort, { once: true });
  const check = () => {
    if (signal?.aborted || expired()) abort();
    if (controller.signal.aborted) throw new APIError("connection_unknown");
  };
  const wait = async <V>(pending: Promise<V>): Promise<V> => {
    let cancel: (error: APIError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      cancel = reject;
    });
    // Only the active wait is retained. Racing every read against one shared
    // pending abort Promise would retain a reaction for every completed chunk.
    cancelWait = cancel;
    try {
      if (controller.signal.aborted) cancel(new APIError("connection_unknown"));
      const value = await Promise.race([pending, cancellation]);
      check();
      return value;
    } catch (error) {
      check();
      throw error;
    } finally {
      if (cancelWait === cancel) cancelWait = undefined;
    }
  };
  try {
    check();
    const ordinaryFolder = folderProof?.ordinary;
    const folderRead =
      folderProof !== undefined &&
      !ordinaryFolder &&
      folderProof.moveBody === undefined;
    const folderMove = !ordinaryFolder && folderProof?.moveBody !== undefined;
    if (
      proof ||
      (ordinaryFolder === "upload-resume"
        ? path !== "files/folders/upload-resume" ||
          !folderProof?.resume ||
          folderProof.moveBody !== undefined
        : ordinaryFolder === "create"
          ? path !== "files/folders/create" || !folderProof?.moveBody
          : ordinaryFolder === "move"
            ? path !== "files/folders/move" || !folderProof?.moveBody
            : ordinaryFolder === "move-file"
              ? path !== "files/folders/move-file" || !folderProof?.moveBody
              : ordinaryFolder === "rename" || ordinaryFolder === "rename-file"
                ? path !== "files/folders/" + ordinaryFolder ||
                  !folderProof?.moveBody
                : ordinaryFolder === "trash-file" ||
                    ordinaryFolder === "restore-file"
                  ? path !== "files/folders/" + ordinaryFolder ||
                    !folderProof?.moveBody
                  : ordinaryFolder === "list"
                    ? !/^files\/folders\?parent=(root|d-[0-9a-f]{32})$/.test(
                        path,
                      ) || folderProof?.moveBody !== undefined
                    : folderMove
                      ? !/^files\/folders\/move\/(preview|execute)$/.test(path)
                      : folderRead
                        ? path !== "files/folders/readiness" &&
                          !/^files\/folders\?parent=d-[0-9a-f]{32}$/.test(path)
                        : !Object.hasOwn(fileRequests, path))
    )
      throw new APIError("files_invalid");
    const type = folderProof ? null : fileRequests[path];
    if ((type === null) !== (body === undefined))
      throw new APIError("files_method");
    const resume = folderProof?.resume;
    let serialized: string | Blob | undefined =
      resume?.bytes ?? folderProof?.moveBody;
    if (type !== null) {
      try {
        serialized = JSON.stringify(body);
        if (typeof serialized !== "string") throw Error("files_invalid");
        if (new TextEncoder().encode(serialized).length > 4096)
          throw new APIError("files_size");
        const value = parseFileJSON(serialized, 4096);
        // Check both caller values (e.g. -0) and the actual serialized body.
        await wait(validateFileRecord(type, body, 2));
        await wait(validateFileRecord(type, value, 2));
      } catch (error) {
        if (error instanceof APIError) throw error;
        throw new APIError("files_invalid");
      }
    }
    check();
    const headers = managementHeaders(path);
    if (folderProof && headers["X-Happy-Session"] !== folderProof.session)
      throw new APIError("connection_unknown");
    // A mounted write can outlive its review in the authentication queue.
    // Check before fetch, never while waiting for an already-sent write.
    if (folderProof?.reviewLive && !folderProof.reviewLive())
      throw new APIError("files_conflict");
    const pending = fetch("/api/" + path, {
      method: serialized === undefined ? "GET" : "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: {
        ...headers,
        ...(folderProof && !ordinaryFolder
          ? { "X-Happy-File-Protocol": "3" }
          : {}),
        ...(serialized === undefined
          ? {}
          : resume
            ? {
                "Content-Type": "application/octet-stream",
                "X-Happy-Folder-Resume": resume.encoded,
              }
            : { "Content-Type": "application/json" }),
      },
      body: serialized,
      signal: controller.signal,
    }).then((response) => {
      if (finished || controller.signal.aborted) {
        if (response.body) cancelBody(response.body);
        throw new APIError("connection_unknown");
      }
      held.body = response.body;
      return response;
    });
    if (ordinaryFolder === "trash-file" || ordinaryFolder === "restore-file")
      folderProof?.onDispatch?.();
    const response = await wait(pending);
    if (
      folderProof &&
      !ordinaryFolder &&
      !response.redirected &&
      response.status !== 200
    )
      throw new APIError(
        response.status === 403
          ? "files_forbidden"
          : "files_storage_unavailable",
      );
    const success =
      response.status ===
      (path === "files/stages" ||
      ordinaryFolder === "create" ||
      resume?.action === "start" ||
      resume?.action === "finish"
        ? 201
        : 200);
    if (
      response.redirected ||
      (!success && (response.status < 400 || response.status > 599)) ||
      !/^application\/json(?:;\s*charset=utf-8)?$/i.test(
        response.headers.get("Content-Type") ?? "",
      ) ||
      response.headers.has("Content-Encoding") ||
      response.headers.has("Content-Range")
    )
      throw new APIError("files_invalid");
    check();
    if (!held.body) throw new APIError("files_invalid");
    const reader = held.body.getReader();
    held.reader = reader;
    check();
    const limit = ordinaryFolder
      ? success
        ? 65_536
        : 1024
      : folderMove || path === "files/folders/readiness"
        ? 1024
        : folderRead
          ? 65_536
          : success
            ? 2_097_152
            : 1024;
    // One capped buffer, independent of adversarial tiny/empty chunk count.
    const bytes = new Uint8Array(limit);
    let size = 0;
    for (;;) {
      const part = await wait(reader.read());
      if (part.done) break;
      if (!(part.value instanceof Uint8Array))
        throw new APIError("files_invalid");
      if (part.value.length > limit - size) throw new APIError("files_size");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    let value: unknown;
    try {
      value = parseFileJSON(
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
          bytes.subarray(0, size),
        ),
        limit,
      );
      if (!success) await wait(validateFileRecord("error", value));
    } catch (error) {
      if (error instanceof APIError) throw error;
      throw new APIError("files_invalid");
    }
    check();
    if (!success) {
      const code = (value as { code: string }).code;
      if (!validFileErrorStatus(code, response.status))
        throw new APIError("files_invalid");
      throw new APIError(code);
    }
    if (ordinaryFolder === "list")
      folderProof?.observe?.(
        response.headers.get("X-Happy-Folder-Observation"),
      );
    complete = true;
    // The controller still validates closed DTOs and semantic relationships.
    return value as T;
  } catch (error) {
    if (error instanceof APIError) throw error;
    throw new APIError("connection_unknown");
  } finally {
    finished = true;
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
    if (!complete) cancelOwned();
    controller.abort();
    try {
      held.reader?.releaseLock();
    } catch {
      // Cancellation was requested even if an adversarial pending read persists.
    }
  }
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
/** Ordinary JSON keeps Response.json decoding, without the file/WoL policies. */
async function ordinaryJSON<T>(
  path: string,
  body: unknown,
  signal?: AbortSignal,
  webdavOwner?: string,
  strictProfile?: StrictManagementProfile,
  onDispatch?: ManagementDispatch,
): Promise<T> {
  const strictResponse = !!webdavOwner || !!strictProfile;
  let responseLimit = strictProfile?.limit ?? 131072;
  const controller = new AbortController();
  const deadline = Date.now() + 8000;
  const monotonicDeadline = performance.now() + 8000;
  const expired = () =>
    Date.now() >= deadline || performance.now() >= monotonicDeadline;
  let response: Response | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cancelled = false,
    finished = false,
    complete = false;
  const cancelBody = (body: ReadableStream<Uint8Array>) => {
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cleanup cannot replace or delay the request outcome.
    }
  };
  const cancelOwned = () => {
    if (cancelled || (!reader && !response?.body)) return;
    cancelled = true;
    if (reader) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // A hostile reader can throw, reject or never settle cancellation.
      }
    } else if (response?.body) cancelBody(response.body);
  };
  let cancelWait: ((error: APIError) => void) | undefined;
  const abort = () => {
    controller.abort();
    cancelOwned();
    cancelWait?.(new APIError("connection_unknown"));
  };
  const timeout = setTimeout(abort, 8000);
  signal?.addEventListener("abort", abort, { once: true });
  const check = () => {
    if (signal?.aborted || expired()) abort();
    if (controller.signal.aborted) throw new APIError("connection_unknown");
  };
  const wait = async <V>(pending: Promise<V>): Promise<V> => {
    let cancel: (error: APIError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      cancel = reject;
    });
    // Only the active await owns a cancellation reaction, even for many chunks.
    cancelWait = cancel;
    try {
      if (controller.signal.aborted) cancel(new APIError("connection_unknown"));
      const value = await Promise.race([pending, cancellation]);
      check();
      return value;
    } catch (error) {
      check();
      throw error;
    } finally {
      if (cancelWait === cancel) cancelWait = undefined;
    }
  };
  try {
    check();
    // Snapshot synchronously, before dispatch, without introducing a new policy.
    const serialized = body === undefined ? undefined : JSON.stringify(body);
    check();
    if (strictProfile?.validateRequest) {
      if (
        serialized === undefined ||
        new TextEncoder().encode(serialized).byteLength >
          (strictProfile.requestLimit ?? 4096) ||
        !strictProfile.validateRequest(
          parseFileJSON(serialized, strictProfile.requestLimit ?? 4096),
        )
      )
        throw new APIError(
          strictProfile.kind === "deviceIdentity"
            ? "device_invalid"
            : strictProfile.kind === "docker"
              ? "docker_invalid"
              : "terminal_invalid",
        );
    }
    const renewalGrantConfirm =
      path === "http/tls/pair-renewal" &&
      !!body &&
      typeof body === "object" &&
      Object.keys(body).length === 5 &&
      "action" in body &&
      body.action === "extend-confirm" &&
      "confirm" in body &&
      body.confirm === true &&
      "binding" in body &&
      typeof body.binding === "string" &&
      /^[0-9a-f]{64}$/.test(body.binding) &&
      "review" in body &&
      typeof body.review === "string" &&
      /^[0-9a-f]{48}$/.test(body.review) &&
      "revision" in body &&
      typeof body.revision === "number" &&
      Number.isSafeInteger(body.revision) &&
      body.revision >= 0;
    // Snapshot the owned session/header tuple before the synchronous dispatch
    // hook. A queue/preflight cancellation creates no mutation evidence.
    if (
      strictProfile &&
      (strictProfile.anonymous
        ? !!managementHeaders(path)["X-Happy-Session"]
        : managementHeaders(path)["X-Happy-Session"] !== strictProfile.session)
    )
      throw new APIError("connection_unknown");
    const ownedHeaders = {
      ...(strictProfile?.anonymous ? {} : managementHeaders(path)),
      ...(webdavOwner ? { "X-Happy-Owner": webdavOwner } : {}),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    };
    if (onDispatch?.() === false) {
      complete = true;
      return undefined as T;
    }
    const pending = fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      ...(strictProfile || renewalGrantConfirm
        ? { redirect: "error" as const }
        : {}),
      ...(strictProfile?.kind === "terminal" ||
      strictProfile?.kind === "deviceIdentity" ||
      strictProfile?.kind === "docker" ||
      strictProfile?.kind === "certificateCompare" ||
      strictProfile?.kind === "authMode" ||
      strictProfile?.kind === "runningBuild" ||
      strictProfile?.kind === "frontendGrantRecovery"
        ? { mode: "same-origin" as const }
        : {}),
      ...(strictProfile?.kind === "certificateCompare" ||
      strictProfile?.kind === "authMode" ||
      strictProfile?.kind === "runningBuild" ||
      strictProfile?.kind === "frontendGrantRecovery"
        ? { cache: "no-store" as const }
        : {}),
      headers: ownedHeaders,
      body: serialized,
      signal: controller.signal,
    }).then((value) => {
      if (finished || controller.signal.aborted || expired()) {
        if (value.body) cancelBody(value.body);
        throw new APIError("connection_unknown");
      }
      response = value;
      return value;
    });
    response = await wait(pending);
    const currentRenewalResponse = () =>
      response?.type === "basic" &&
      !response.redirected &&
      typeof location !== "undefined" &&
      location.protocol === "https:" &&
      response.url === location.origin + "/api/" + path &&
      response.headers.get("Cache-Control") === "no-store" &&
      !response.headers.has("Content-Range") &&
      response.headers.get("Content-Type")?.split(";")[0]?.trim() ===
        "application/json" &&
      !!expectedSessionStamp &&
      (ownedHeaders as Record<string, string>)["X-Happy-Session"] ===
        expectedSessionStamp;
    if (
      strictProfile?.kind === "frontendGrantRecovery" &&
      !currentRenewalResponse()
    )
      throw new APIError("connection_unknown");
    if (!response.ok && strictProfile?.errorLimit)
      responseLimit = strictProfile.errorLimit;
    if (
      strictResponse &&
      ((strictProfile && response.redirected) ||
        (response.ok && response.status !== 200) ||
        response.headers.has("Content-Range") ||
        response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
          "application/json")
    )
      throw new APIError("connection_unknown");
    if (response.bodyUsed) throw new APIError("connection_unknown");
    let content = "";
    if (response.body) {
      reader = response.body.getReader();
      // Response.json uses replacement UTF-8 decoding, strips the initial BOM,
      // and JSON.parse (including duplicate keys). Owning the reader lets us
      // cancel a stalled body. Only the opt-in WebDAV contract below tightens
      // MIME, bytes and JSON; unrelated ordinary API semantics remain unchanged.
      const decoder = new TextDecoder(
        "utf-8",
        strictResponse ? { fatal: true, ignoreBOM: true } : undefined,
      );
      let strictBytes = 0;
      const typedArrayName = Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(Uint8Array.prototype),
        Symbol.toStringTag,
      )?.get;
      for (;;) {
        check();
        const part = await wait(reader.read());
        if (part.done) break;
        if (typedArrayName?.call(part.value) !== "Uint8Array")
          throw new APIError("connection_unknown");
        if (
          strictResponse &&
          (strictBytes += part.value.byteLength) > responseLimit
        )
          throw new APIError("connection_unknown");
        content += decoder.decode(part.value, { stream: true });
      }
      content += decoder.decode();
    }
    const value = strictProfile
      ? strictProfile.kind === "deviceIdentity"
        ? parsePasskeyJSON(content, responseLimit)
        : parseFileJSON(content, responseLimit)
      : strictResponse
        ? parseWOLJSON(content, responseLimit)
        : JSON.parse(content);
    check();
    if (!response.ok) {
      if (strictProfile)
        throw new ManagementAPIError(
          managementErrorCode(value, response.status, strictProfile),
          response.status,
        );
      // These exact native grant-confirm refusals occur before Save. A
      // generic upstream code or lost receipt never releases a pending save.
      if (
        renewalGrantConfirm &&
        ["unauthorized", "approval_binding", "config_conflict"].includes(
          value.code,
        )
      ) {
        const status =
          value.code === "unauthorized"
            ? 401
            : value.code === "approval_binding"
              ? 403
              : 409;
        if (
          response.status !== status ||
          !currentRenewalResponse() ||
          Object.keys(value).length !== 1
        )
          throw new APIError("connection_unknown");
        parseFileJSON(content, 128); // Also reject duplicate keys.
        throw new ManagementAPIError(value.code, status);
      }
      // Only the current session's own STUN response can expire its UI.
      // A conflicting upstream code must not discard the pending receipt.
      if (
        /^stun\/probe-(preview|execute|result|cancel)$/.test(path) &&
        value.code === "unauthorized"
      ) {
        if (
          response.status !== 401 ||
          response.type !== "basic" ||
          response.redirected ||
          response.url !== location.origin + "/api/" + path ||
          response.headers.get("Cache-Control") !== "no-store" ||
          response.headers.has("Content-Range") ||
          response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
            "application/json" ||
          Object.keys(value).length !== 1 ||
          !expectedSessionStamp ||
          (ownedHeaders as Record<string, string>)["X-Happy-Session"] !==
            expectedSessionStamp
        )
          throw new APIError("connection_unknown");
        parseWOLJSON(content, 128);
      }
      // The STUN execution route checks cancellation and operationCapacity
      // before admitting a job. Never interpret a generic upstream refusal
      // or a different route's capacity error as proof of non-admission.
      const stunCapacity =
        path === "stun/probe-execute" &&
        (value.code === "capacity" || value.code === "storage_limit");
      if (
        path === "stun/probe-execute" &&
        (value.code === "cancelled" || stunCapacity)
      ) {
        if (
          response.status !== 400 ||
          response.redirected ||
          response.headers.has("Content-Range") ||
          response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
            "application/json" ||
          Object.keys(value).length !== 1 ||
          !expectedSessionStamp ||
          (ownedHeaders as Record<string, string>)["X-Happy-Session"] !==
            expectedSessionStamp
        )
          throw new APIError("connection_unknown");
        parseWOLJSON(content, 128); // Reject duplicate JSON fields as well.
        if (stunCapacity) {
          if (
            response.type !== "basic" ||
            response.url !== location.origin + "/api/stun/probe-execute" ||
            response.headers.get("Cache-Control") !== "no-store"
          )
            throw new APIError("connection_unknown");
          throw new ManagementAPIError(value.code, response.status);
        }
      }
      // A rejected check can expire the active console. A conflicting
      // response, redirect or another session's denial cannot do that.
      if (
        /^ddns\/read-check\/(prepare|enable|status|cancel|discard-review)$/.test(
          path,
        ) &&
        value.code === "unauthorized"
      ) {
        if (
          response.status !== 401 ||
          response.redirected ||
          Object.keys(value).length !== 1
        )
          throw new APIError("connection_unknown");
        if (
          !expectedSessionStamp ||
          (ownedHeaders as Record<string, string>)["X-Happy-Session"] !==
            expectedSessionStamp
        )
          throw new APIError("session_state_invalid");
      }
      throw new APIError(value.code ?? "request_failed");
    }
    complete = true;
    return value as T;
  } catch (error) {
    check();
    if (error instanceof APIError) throw error;
    throw new APIError("connection_unknown");
  } finally {
    finished = true;
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
    if (!complete) abort();
    try {
      reader?.releaseLock();
    } catch {
      // A pending hostile reader cannot delay settlement or replace its error.
    }
  }
}
// A recovery preview can supersede one unresolved grant only when the
// response is a fresh, authenticated readback from this native handler.
export function frontendGrantRecoveryPreview<T>(
  binding: string,
  revision: number,
  renewalDays: number,
): Promise<T> {
  if (
    !expectedSessionStamp ||
    !/^[0-9a-f]{64}$/.test(binding) ||
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    !Number.isSafeInteger(renewalDays) ||
    renewalDays < 1 ||
    renewalDays > 730
  )
    return Promise.reject(new APIError("connection_unknown"));
  return ordinaryJSON<T>(
    "http/tls/pair-renewal",
    {
      action: "extend-preview",
      binding,
      revision,
      renewalDays,
    },
    undefined,
    undefined,
    {
      kind: "frontendGrantRecovery",
      limit: 4096,
      errorLimit: 128,
      session: expectedSessionStamp,
    },
  );
}
/** Exact WebDAV controls reuse the existing deadline/cancellation/session transport. */
export function webdavManagementRequest<T>(
  path: string,
  body: unknown,
  ownerStamp: string,
  signal?: AbortSignal,
): Promise<T> {
  const allowed = [
    "webdav/resources",
    "webdav/initialize/preview",
    "webdav/reader/preview",
    "webdav/reader/execute",
    "webdav/initialize/execute",
    "webdav/initialize/cancel",
    "webdav/initialize/receipt",
  ];
  if (
    !allowed.includes(path) ||
    !/^[a-f0-9]{64}$/.test(ownerStamp) ||
    !managementHeaders(path)["X-Happy-Session"]
  )
    return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON<T>(path, body, signal, ownerStamp);
}
/** Exact WAF controls: no generic namespace, redirect, JSON or session fallback.
 * ownerStamp is a client/live-context guard only, not a server owner header.
 * Existing session authentication and core approval authority remain definitive. */
export function wafManagementRequest<T>(
  path: string,
  body: unknown,
  ownerStamp: string,
  signal?: AbortSignal,
  onDispatch?: ManagementDispatch,
): Promise<T> {
  const read = /^http\/waf\?service=[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(path);
  const post = [
    "http/waf/stage",
    "http/waf/preview",
    "http/waf/execute",
    "http/waf/cancel",
    "http/waf/receipt",
  ].includes(path);
  if (
    (!read && !post) ||
    (read && body !== undefined) ||
    (post &&
      (body === undefined ||
        body === null ||
        typeof body !== "object" ||
        Array.isArray(body)))
  )
    return Promise.reject(new APIError("waf_invalid"));
  if (
    !/^[a-f0-9]{64}$/.test(ownerStamp) ||
    !managementHeaders(path)["X-Happy-Session"]
  )
    return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON<T>(
    path,
    body,
    signal,
    undefined,
    {
      kind: "waf",
      limit: read ? 4 << 20 : 1 << 20,
      session: managementHeaders(path)["X-Happy-Session"]!,
    },
    onDispatch,
  );
}
/** Raw FTP controls: synchronous JSON snapshot, original session/deadline owner, no queue. */
export function ftpManagementRequest(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<unknown> {
  const read = path === "ftp/status";
  const post = [
    "ftp/stage-credentials",
    "ftp/stage-tls",
    "ftp/preview",
    "ftp/stop-preview",
    "ftp/execute",
    "ftp/cancel",
    "ftp/receipt",
    "ftp/account-state",
    "ftp/account-preview",
    "ftp/account-cancel",
    "ftp/account-suspend",
  ].includes(path);
  if (
    (!read && !post) ||
    (read && body !== undefined) ||
    (post && (!body || typeof body !== "object" || Array.isArray(body)))
  )
    return Promise.reject(new APIError("ftp_invalid"));
  const session = managementHeaders(path)["X-Happy-Session"];
  if (!session) return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON(path, body, signal, undefined, {
    kind: "ftp",
    limit: read ? 128 << 10 : 64 << 10,
    session,
  });
}
export interface TerminalAPIContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  configVersion: number;
}
function terminalRequestPayload(action: string, value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>,
    hash = (x: unknown, n: number) =>
      typeof x === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(x),
    uint = (x: unknown) =>
      typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
  const fields: Record<string, string[]> = {
    status: [],
    preview: ["operation", "profile", "sessionId", "version", "rows", "cols"],
    execute: ["planId", "digest", "key", "confirm"],
    cancel: ["planId"],
    receipt: ["planId", "digest"],
    ticket: ["sessionId"],
  };
  const keys = fields[action];
  if (
    !keys ||
    Object.keys(v).length !== keys.length ||
    !keys.every((k) => Object.hasOwn(v, k))
  )
    return false;
  if (action === "status") return true;
  if (action === "preview")
    return (
      uint(v.version) &&
      (v.operation === "terminal.start"
        ? typeof v.profile === "string" &&
          /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v.profile) &&
          v.sessionId === "" &&
          uint(v.rows) &&
          Number(v.rows) >= 2 &&
          Number(v.rows) <= 300 &&
          uint(v.cols) &&
          Number(v.cols) >= 2 &&
          Number(v.cols) <= 500
        : v.operation === "terminal.stop" &&
          v.profile === "" &&
          hash(v.sessionId, 48) &&
          v.rows === 0 &&
          v.cols === 0)
    );
  if (action === "ticket") return hash(v.sessionId, 48);
  if (!hash(v.planId, 48)) return false;
  if (action === "cancel") return true;
  if (!hash(v.digest, 64)) return false;
  return (
    action === "receipt" ||
    (typeof v.key === "string" &&
      /^k-[a-f0-9]{32}$/.test(v.key) &&
      v.confirm === true)
  );
}
/** Raw six-POST terminal transport, with no queue/socket/ticket persistence. */
export function terminalManagementRequest(
  path: string,
  body: unknown,
  context: TerminalAPIContext,
  signal?: AbortSignal,
  onDispatch?: ManagementDispatch,
): Promise<unknown> {
  const m = /^terminal\/(status|preview|execute|cancel|receipt|ticket)$/.exec(
    path,
  );
  if (!m) return Promise.reject(new APIError("terminal_invalid"));
  if (
    !context ||
    typeof context !== "object" ||
    Array.isArray(context) ||
    Object.keys(context).length !== 4 ||
    !["sessionStamp", "ownerStamp", "identityVersion", "configVersion"].every(
      (k) => Object.hasOwn(context, k),
    ) ||
    !/^[a-f0-9]{64}$/.test(context.sessionStamp) ||
    !/^[a-f0-9]{64}$/.test(context.ownerStamp) ||
    !Number.isSafeInteger(context.identityVersion) ||
    context.identityVersion < 1 ||
    !Number.isSafeInteger(context.configVersion) ||
    context.configVersion < 0 ||
    managementHeaders(path)["X-Happy-Session"] !== context.sessionStamp
  )
    return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON(
    path,
    body,
    signal,
    context.ownerStamp,
    {
      kind: "terminal",
      limit: 64 << 10,
      errorLimit: 1024,
      requestLimit: 4096,
      session: context.sessionStamp,
      validateRequest: (v) => terminalRequestPayload(m[1]!, v),
    },
    onDispatch,
  );
}
/** Exact M18 controls only. Anonymous correlation is never management authority. */
export function deviceIdentityRequest(
  action: DeviceAction,
  body: unknown,
  context: DeviceContext | null,
  signal?: AbortSignal,
  onDispatch?: ManagementDispatch,
): Promise<unknown> {
  if (!validateDeviceRequest(action, body))
    return Promise.reject(new APIError("device_invalid"));
  const anonymous = action === "mode" || action.startsWith("request/");
  let owner: string | undefined;
  if (anonymous) {
    if (context !== null || managementHeaders()["X-Happy-Session"])
      return Promise.reject(new APIError("unauthorized"));
  } else {
    try {
      const c = decodeDeviceContext(context);
      if (managementHeaders()["X-Happy-Session"] !== c.sessionStamp)
        return Promise.reject(new APIError("unauthorized"));
      context = c;
      owner = c.ownerStamp;
    } catch {
      return Promise.reject(new APIError("unauthorized"));
    }
  }
  return ordinaryJSON(
    "device-identity/" + action,
    body,
    signal,
    owner,
    {
      kind: "deviceIdentity",
      anonymous,
      session: context?.sessionStamp ?? "",
      limit: 65536,
      errorLimit: 1024,
      requestLimit:
        action === "request/register" || action === "request/prove"
          ? 69632
          : 4096,
      ...(action === "mode"
        ? {}
        : {
            validateRequest: (v: unknown) => validateDeviceRequest(action, v),
          }),
    },
    onDispatch,
  );
}
export type DockerAPIContext = TerminalAPIContext;
function dockerRequestPayload(action: string, value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys =
    action === "status"
      ? []
      : action === "inspect" || action === "stats"
        ? ["target"]
        : action === "preview"
          ? ["operation", "target", "version"]
          : action === "execute"
            ? ["planId", "digest", "key", "confirm"]
            : action === "cancel"
              ? ["planId"]
              : ["planId", "digest"];
  if (
    Object.keys(v).length !== keys.length ||
    keys.some((k) => !Object.hasOwn(v, k))
  )
    return false;
  const target =
    typeof v.target === "string" &&
    /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v.target);
  const hex = (s: unknown, n: number) =>
    typeof s === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(s);
  if (action === "status") return true;
  if (action === "inspect" || action === "stats") return target;
  if (action === "preview")
    return (
      target &&
      (v.operation === "docker.start" || v.operation === "docker.stop") &&
      typeof v.version === "number" &&
      Number.isSafeInteger(v.version) &&
      v.version >= 0 &&
      v.version <= 64
    );
  if (!hex(v.planId, 48)) return false;
  if (action === "cancel") return true;
  if (!hex(v.digest, 64)) return false;
  if (action === "receipt") return true;
  return (
    v.confirm === true &&
    typeof v.key === "string" &&
    /^[a-zA-Z0-9_-]{3,128}$/.test(v.key)
  );
}
/** Raw controlled-Docker transport. No native endpoint or container-ID inputs. */
export function dockerManagementRequest(
  path: string,
  body: unknown,
  context: DockerAPIContext,
  signal?: AbortSignal,
  onDispatch?: ManagementDispatch,
): Promise<unknown> {
  const match =
    /^docker\/(status|inspect|stats|preview|execute|cancel|receipt)$/.exec(
      path,
    );
  if (!match) return Promise.reject(new APIError("docker_invalid"));
  if (
    !context ||
    typeof context !== "object" ||
    Array.isArray(context) ||
    Object.keys(context).length !== 4 ||
    !["sessionStamp", "ownerStamp", "identityVersion", "configVersion"].every(
      (k) => Object.hasOwn(context, k),
    ) ||
    !/^[a-f0-9]{64}$/.test(context.sessionStamp) ||
    !/^[a-f0-9]{64}$/.test(context.ownerStamp) ||
    !Number.isSafeInteger(context.identityVersion) ||
    context.identityVersion < 1 ||
    !Number.isSafeInteger(context.configVersion) ||
    context.configVersion < 0 ||
    managementHeaders(path)["X-Happy-Session"] !== context.sessionStamp
  )
    return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON(
    path,
    body,
    signal,
    context.ownerStamp,
    {
      kind: "docker",
      session: context.sessionStamp,
      limit: match[1] === "status" ? 262144 : 65536,
      errorLimit: 1024,
      requestLimit: 4096,
      validateRequest: (v) => dockerRequestPayload(match[1]!, v),
    },
    onDispatch,
  );
}
export async function api<T>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  proof?: "wol-cancel" | "wol-state",
): Promise<T> {
  // Initial setup and a post-enrollment refresh must see a final, direct
  // mode response before switching the form or offering initialization.
  if (path === "auth/mode" && body === undefined && !proof)
    return ordinaryJSON<T>(path, undefined, signal, undefined, {
      kind: "authMode",
      anonymous: true,
      session: "",
      limit: 512,
    });
  if (fileNamespace.test(path)) return fileJSON<T>(path, body, signal, proof);
  if (!path.startsWith("wol/") && !proof)
    return ordinaryJSON<T>(path, body, signal);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  const abort = () => controller.abort();
  signal?.addEventListener("abort", abort, { once: true });
  try {
    if (signal?.aborted) throw new APIError("connection_unknown");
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
    let v;
    if (path.startsWith("wol/") || proof) {
      try {
        const limit = proof === "wol-state" ? (8 << 20) + 16384 : 16384;
        if (
          proof &&
          ((proof === "wol-cancel" ? path !== "cancel" : path !== "state") ||
            (r.ok && r.status !== 200) ||
            r.headers.has("Content-Range") ||
            r.headers.get("Content-Type")?.split(";")[0]?.trim() !==
              "application/json")
        )
          throw new Error("wol_receipt_invalid");
        const reader = r.body?.getReader();
        if (!reader) throw new Error("wol_receipt_invalid");
        const chunks: Uint8Array[] = [];
        let size = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > limit) {
            await reader.cancel();
            throw new Error("wol_receipt_invalid");
          }
          chunks.push(value);
        }
        const bytes = new Uint8Array(size);
        let offset = 0;
        for (const chunk of chunks) {
          bytes.set(chunk, offset);
          offset += chunk.length;
        }
        v = parseWOLJSON(
          new TextDecoder("utf-8", { fatal: true }).decode(bytes),
          limit,
        );
        if (
          !r.ok &&
          (!v ||
            typeof v !== "object" ||
            Array.isArray(v) ||
            Object.keys(v).length !== 1 ||
            !("code" in v) ||
            typeof v.code !== "string")
        )
          throw new Error("wol_receipt_invalid");
      } catch {
        throw new APIError("wol_receipt_invalid");
      }
    } else v = await r.json();
    if (!r.ok)
      throw new APIError((v as { code?: string }).code ?? "request_failed");
    return v as T;
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("connection_unknown");
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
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
  mcpGrant?: MCPAudit;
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
export type AuditExportFormat = "markdown" | "csv";
export interface AuditArtifact {
  filename: string;
  content: string;
  format: AuditExportFormat;
  contentType: string;
}

export async function exportAudit(
  query: AuditQuery,
  locale: string,
  format: AuditExportFormat = "markdown",
): Promise<AuditArtifact> {
  const controller = new AbortController();
  const deadline = Date.now() + 8000;
  const monotonicDeadline = performance.now() + 8000;
  const expired = () =>
    Date.now() >= deadline || performance.now() >= monotonicDeadline;
  let response: Response | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cancelled = false,
    finished = false,
    complete = false;
  const cancelBody = (body: ReadableStream<Uint8Array>) => {
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cleanup must not replace or delay the original export outcome.
    }
  };
  const cancelOwned = () => {
    if (cancelled || (!reader && !response?.body)) return;
    cancelled = true;
    if (reader) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // Cancellation may throw, reject or never finish.
      }
    } else if (response?.body) cancelBody(response.body);
  };
  let cancelWait: ((error: APIError) => void) | undefined;
  const abort = () => {
    controller.abort();
    cancelOwned();
    cancelWait?.(new APIError("audit_request_failed"));
  };
  const timer = setTimeout(abort, 8000);
  const check = () => {
    if (expired()) abort();
    if (controller.signal.aborted) throw new APIError("audit_request_failed");
  };
  const wait = async <T>(pending: Promise<T>): Promise<T> => {
    let cancel: (error: APIError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      cancel = reject;
    });
    // Retain only the current wait, not one shared pending Promise with a
    // growing collection of reactions from already completed chunk reads.
    cancelWait = cancel;
    try {
      if (controller.signal.aborted)
        cancel(new APIError("audit_request_failed"));
      const value = await Promise.race([pending, cancellation]);
      check();
      return value;
    } catch (error) {
      check();
      throw error;
    } finally {
      if (cancelWait === cancel) cancelWait = undefined;
    }
  };
  const readText = async (
    body: ReadableStream<Uint8Array>,
    limited: boolean,
  ) => {
    const owned = body.getReader();
    reader = owned;
    const decoder = new TextDecoder("utf-8", { fatal: limited });
    // The intrinsic getter reads the cross-realm typed-array brand, ignoring
    // caller-defined constructor and Symbol.toStringTag properties.
    const typedArrayName = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      Symbol.toStringTag,
    )?.get;
    let size = 0,
      content = "";
    for (;;) {
      check();
      const part = await wait(owned.read());
      if (part.done) break;
      if (!limited && typedArrayName?.call(part.value) !== "Uint8Array")
        throw new APIError("audit_request_failed");
      if (limited) {
        size += part.value.length;
        if (size > 65536) throw new APIError("audit_export_limit");
      }
      content += decoder.decode(part.value, { stream: true });
    }
    content += decoder.decode();
    check();
    return content;
  };
  try {
    check();
    const pending = fetch("/api/audit/export", {
      method: "POST",
      credentials: "same-origin",
      redirect: "error",
      headers: { ...trackedHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ query, locale, format }),
      signal: controller.signal,
    }).then((value) => {
      if (finished || controller.signal.aborted || expired()) {
        if (value.body) cancelBody(value.body);
        throw new APIError("audit_request_failed");
      }
      response = value;
      return value;
    });
    response = await wait(pending);
    if (!response.ok) {
      if (!response.body || response.bodyUsed)
        throw new APIError("audit_request_failed");
      // Keep Response.json's replacement UTF-8/BOM and JSON.parse behavior,
      // while owning the reader so a stalled error body can be cancelled.
      const problem = JSON.parse(await readText(response.body, false));
      check();
      throw new APIError(problem.code ?? "audit_request_failed");
    }
    const contentType =
      format === "csv"
        ? "text/csv; charset=utf-8"
        : "text/markdown; charset=utf-8";
    const extension = format === "csv" ? "csv" : "md";
    const disposition = response.headers.get("Content-Disposition") ?? "";
    const match =
      /^attachment; filename="(happy-audit-\d{8}T\d{6}\.(csv|md))"$/.exec(
        disposition,
      );
    const filename = match?.[1];
    if (
      !filename ||
      match?.[2] !== extension ||
      response.headers.get("Content-Type") !== contentType ||
      !response.body
    )
      throw new APIError("audit_request_failed");
    const content = await readText(response.body, true);
    check();
    complete = true;
    return { filename, content, format, contentType };
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("audit_request_failed");
  } finally {
    finished = true;
    clearTimeout(timer);
    if (!complete) abort();
    try {
      reader?.releaseLock();
    } catch {
      // A hostile pending reader must not replace the original outcome.
    }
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
  renewalWindow?: {
    startsAt: string;
    status: "upcoming" | "due" | "expired";
  };
}
export interface CertificateInventoryReport {
  name: string;
  version: number;
  enabled: boolean;
  report: CertificateReport;
}

/** Read a saved local certificate. The optional hostname is checked against its SANs, never used as a URL. */
export function readComparedCertificate(
  name: string,
  session: string,
  signal: AbortSignal,
  hostname = "",
): Promise<unknown> {
  if (
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name) ||
    !/^[a-f0-9]{64}$/.test(session)
  )
    return Promise.reject(new APIError("certificate_unavailable"));
  if (typeof hostname !== "string" || hostname.length > 253)
    return Promise.reject(new APIError("certificate_hostname"));
  return ordinaryJSON(
    "certificates/read",
    { name, hostname },
    signal,
    undefined,
    {
      kind: "certificateCompare",
      limit: 1 << 20,
      errorLimit: 1024,
      session,
    },
  );
}

/** One same-origin, current-session read of the running server's safe build stamp. */
export function readRunningBuild(
  session: string,
  signal: AbortSignal,
): Promise<unknown> {
  if (!/^[a-f0-9]{64}$/.test(session))
    return Promise.reject(new APIError("unauthorized"));
  return ordinaryJSON("management/build", undefined, signal, undefined, {
    kind: "runningBuild",
    limit: 512,
    errorLimit: 512,
    session,
  });
}

export interface CertificateArtifact {
  filename: string;
  content: string;
  sha256: string;
  version: number;
}
export async function exportCertificate(
  name: string,
  version: number,
  sha256: string,
): Promise<CertificateArtifact> {
  const controller = new AbortController();
  const deadline = Date.now() + 8000;
  const monotonicDeadline = performance.now() + 8000;
  const expired = () =>
    Date.now() >= deadline || performance.now() >= monotonicDeadline;
  let response: Response | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let cancelled = false,
    finished = false,
    complete = false;
  const cancelBody = (body: ReadableStream<Uint8Array>) => {
    try {
      void body.cancel().catch(() => {});
    } catch {
      // Cleanup must not replace or delay the chosen export outcome.
    }
  };
  const cancelOwned = () => {
    if (cancelled || (!reader && !response?.body)) return;
    cancelled = true;
    if (reader) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // Cancellation may throw, reject or never finish.
      }
    } else if (response?.body) cancelBody(response.body);
  };
  let cancelWait: ((error: APIError) => void) | undefined;
  const abort = () => {
    controller.abort();
    cancelOwned();
    cancelWait?.(new APIError("certificate_export_failed"));
  };
  const timer = setTimeout(abort, 8000);
  const check = () => {
    if (expired()) abort();
    if (controller.signal.aborted)
      throw new APIError("certificate_export_failed");
  };
  const wait = async <T>(pending: Promise<T>): Promise<T> => {
    let cancel: (error: APIError) => void = () => {};
    const cancellation = new Promise<never>((_, reject) => {
      cancel = reject;
    });
    // Each wait owns its cancellation promise, so completed chunk reads do
    // not accumulate reactions on one shared, still-pending promise.
    cancelWait = cancel;
    try {
      if (controller.signal.aborted)
        cancel(new APIError("certificate_export_failed"));
      const value = await Promise.race([pending, cancellation]);
      check();
      return value;
    } catch (error) {
      check();
      throw error;
    } finally {
      if (cancelWait === cancel) cancelWait = undefined;
    }
  };
  const certificateResponseBytes = async (limit: number) => {
    check();
    if (!response?.body) throw new APIError("certificate_export_failed");
    const owned = response.body.getReader();
    reader = owned;
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      check();
      const part = await wait(owned.read());
      if (part.done) break;
      total += part.value.length;
      if (total > limit) throw new APIError("certificate_export_failed");
      chunks.push(part.value);
    }
    const data = new Uint8Array(total);
    let offset = 0;
    for (const part of chunks) {
      data.set(part, offset);
      offset += part.length;
    }
    check();
    return data;
  };
  try {
    if (
      !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name) ||
      !Number.isSafeInteger(version) ||
      version < 1 ||
      !/^[0-9a-f]{64}$/.test(sha256)
    )
      throw new APIError("certificate_export_failed");
    check();
    const pending = fetch("/api/certificates/export", {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { ...trackedHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ name, version, sha256 }),
      signal: controller.signal,
    }).then((value) => {
      if (finished || controller.signal.aborted || expired()) {
        if (value.body) cancelBody(value.body);
        throw new APIError("certificate_export_failed");
      }
      response = value;
      return value;
    });
    response = await wait(pending);
    check();
    if (!response.ok) {
      const bytes = await certificateResponseBytes(4096);
      const problem = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
      check();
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
    const data = await certificateResponseBytes(65536);
    check();
    const digest = Array.from(
      new Uint8Array(await wait(crypto.subtle.digest("SHA-256", data))),
    )
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    check();
    if (digest !== sha256) throw new APIError("certificate_export_failed");
    const content = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(data);
    check();
    complete = true;
    return {
      filename,
      content,
      sha256,
      version,
    };
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("certificate_export_failed");
  } finally {
    finished = true;
    clearTimeout(timer);
    // The original certificate export aborts even after successful decoding.
    controller.abort();
    if (!complete) cancelOwned();
    try {
      reader?.releaseLock();
    } catch {
      // A throwing release must not replace the first error or success.
    }
  }
}
