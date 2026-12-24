import { ApiError, request } from "../../../app/api";

/**
 * FRP: how this machine takes part in an frp network — as the relay, the
 * connector that feeds it, the visitor that reaches through it, the two
 * named ingress workers, the managed STCP service pair, and the ordinary
 * TCP connectors provisioned alongside them. The management surface speaks
 * for an owner over HTTPS; a plain-HTTP instance refuses all of it.
 */

const peer = (suffix: string) => `/api/frp-peer/${suffix}`;

// ---- the whole peer's status --------------------------------------------------

export interface PeerStatus {
  enabled: boolean;
  /** starting | running | revoked | stopped | probe-match | probe-failed | unknown */
  relay: string;
  connector: string;
  visitor: string;
}

export function parsePeerStatus(value: unknown): PeerStatus {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).enabled !== "boolean" ||
    typeof (value as Record<string, unknown>).relay !== "string" ||
    typeof (value as Record<string, unknown>).connector !== "string" ||
    typeof (value as Record<string, unknown>).visitor !== "string"
  ) {
    throw new Error("frp_peer_status_invalid");
  }
  const v = value as Record<string, string | boolean>;
  return {
    enabled: v.enabled as boolean,
    relay: v.relay as string,
    connector: v.connector as string,
    visitor: v.visitor as string,
  };
}

export function fetchPeerStatus(): Promise<PeerStatus> {
  return request<unknown>(peer("status")).then(parsePeerStatus);
}

// ---- the machine-local supervisor ----------------------------------------------

export interface NativeLocal {
  enabled: boolean;
  running: boolean;
  mode?: string;
  localRelay?: string;
}

export function parseNativeLocal(value: unknown): NativeLocal {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).enabled !== "boolean" ||
    typeof (value as Record<string, unknown>).running !== "boolean"
  ) {
    throw new Error("frp_native_local_invalid");
  }
  const v = value as Record<string, string | boolean>;
  return {
    enabled: v.enabled as boolean,
    running: v.running as boolean,
    mode: typeof v.mode === "string" ? v.mode : undefined,
    localRelay: typeof v.localRelay === "string" ? v.localRelay : undefined,
  };
}

export function fetchNativeLocal(): Promise<NativeLocal> {
  return request<unknown>("/api/frp-local/status").then(parseNativeLocal);
}

// ---- the six managed roles ------------------------------------------------------

/** visitor | visitor-secondary | connector | connector-secondary | relay | relay-secondary */
export type RoleKey =
  | "visitor"
  | "visitorSecondary"
  | "connector"
  | "connectorSecondary"
  | "relay"
  | "relaySecondary";

export const roles: { key: RoleKey; path: string }[] = [
  { key: "relay", path: "relay" },
  { key: "relaySecondary", path: "relay-secondary" },
  { key: "connector", path: "connector" },
  { key: "connectorSecondary", path: "connector-secondary" },
  { key: "visitor", path: "visitor" },
  { key: "visitorSecondary", path: "visitor-secondary" },
];

const rolePath = (key: RoleKey) => roles.find((role) => role.key === key)!.path;

export interface RoleView {
  /** unconfigured | stopped | starting | running | stopping | revoked | failed */
  state: string;
  revision: string;
  /** Receipt only: a GET never proves which request stopped a run. */
  stoppedFromRevision?: string;
  namedTLSHost?: string;
  relayIP?: string;
  relayPort?: number;
  visitorPort?: number;
  targetPort?: number;
  /** A saved relay's exact local bind addresses, or why there are none. */
  bindAddresses?: string[];
  bindAddressUnavailable?: boolean;
  serviceName?: string;
  secondServiceName?: string;
  /** Visitor only: the probe that proves the far side is reachable. */
  probeSHA256?: string;
  readiness?: string;
  readinessValidForMS?: number;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseRoleView(value: unknown): RoleView {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).state) ||
    !isText((value as Record<string, unknown>).revision)
  ) {
    throw new Error("frp_role_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    state: v.state as string,
    revision: v.revision as string,
    stoppedFromRevision: isText(v.stoppedFromRevision)
      ? v.stoppedFromRevision
      : undefined,
    namedTLSHost: isText(v.namedTLSHost) ? v.namedTLSHost : undefined,
    relayIP: isText(v.relayIP) ? v.relayIP : undefined,
    relayPort: isCount(v.relayPort) ? v.relayPort : undefined,
    visitorPort: isCount(v.visitorPort) ? v.visitorPort : undefined,
    targetPort: isCount(v.targetPort) ? v.targetPort : undefined,
    bindAddresses:
      Array.isArray(v.bindAddresses) && v.bindAddresses.every(isText)
        ? (v.bindAddresses as string[])
        : undefined,
    bindAddressUnavailable: v.bindAddressUnavailable === true,
    serviceName: isText(v.serviceName) ? v.serviceName : undefined,
    secondServiceName: isText(v.secondServiceName)
      ? v.secondServiceName
      : undefined,
    probeSHA256: isText(v.probeSHA256) ? v.probeSHA256 : undefined,
    readiness: isText(v.readiness) ? v.readiness : undefined,
    readinessValidForMS: isCount(v.readinessValidForMS)
      ? v.readinessValidForMS
      : undefined,
  };
}

export interface RoleProfile {
  relayIP: string;
  relayPort: number;
  visitorPort?: number;
  targetPort?: number;
  ca: string;
  certificate: string;
  privateKey: string;
  token: string;
  visitorSecret: string;
  serviceName?: string;
  secondServiceName?: string;
  secondServiceSecret?: string;
  probeSHA256?: string;
  namedTLSHost?: string;
}

/**
 * One power action on a role: save keeps a profile (and stays stopped),
 * the others demand the current revision and carry no profile at all.
 */
export function roleCommand(
  key: RoleKey,
  command: {
    action: "save" | "clear" | "start" | "stop" | "revoke";
    revision: string;
    profile?: RoleProfile;
  },
): Promise<RoleView> {
  return request<unknown>(peer(rolePath(key)), {
    method: "POST",
    body: {
      action: command.action,
      revision: command.revision,
      confirm: true,
      ...(command.profile ? { profile: command.profile } : {}),
    },
  }).then(parseRoleView);
}

export function fetchRole(key: RoleKey): Promise<RoleView> {
  return request<unknown>(peer(rolePath(key))).then(parseRoleView);
}

/** What the page keeps per role after asking: a view, or why there is none. */
export interface RoleResult {
  view?: RoleView;
  /** The manager does not exist on this instance. */
  unconfigured?: boolean;
  /** The management surface refuses this instance: plain HTTP, or not an owner. */
  refused?: boolean;
}

/** Asks for all six roles at once; each answers for itself. */
export async function fetchRoles(): Promise<Record<RoleKey, RoleResult>> {
  const answers = await Promise.allSettled(roles.map((r) => fetchRole(r.key)));
  const out = {} as Record<RoleKey, RoleResult>;
  roles.forEach((role, index) => {
    const answer = answers[index];
    if (answer.status === "fulfilled") {
      out[role.key] = { view: answer.value };
    } else {
      const code = answer.reason instanceof ApiError ? answer.reason.code : "";
      out[role.key] =
        code === "frp_visitor_unavailable"
          ? { unconfigured: true }
          : { refused: true };
    }
  });
  return out;
}

// ---- the named ingress pair -----------------------------------------------------

export interface NamedService {
  slot: "a" | "b";
  host: string;
  /** stopped | starting | running | stopping | failed | retired | unavailable */
  state: string;
  revision?: string;
}

export interface NamedPair {
  port: number;
  version: number;
  services: NamedService[];
}

export function parseNamedPair(value: unknown): NamedPair {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).port) ||
    !isCount((value as Record<string, unknown>).version) ||
    !Array.isArray((value as Record<string, unknown>).services)
  ) {
    throw new Error("frp_named_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    port: v.port as number,
    version: v.version as number,
    services: (v.services as unknown[]).map((service) => {
      const s = service as Record<string, unknown>;
      if (
        typeof s !== "object" ||
        s === null ||
        (s.slot !== "a" && s.slot !== "b") ||
        !isText(s.host) ||
        !isText(s.state)
      ) {
        throw new Error("frp_named_invalid");
      }
      return {
        slot: s.slot,
        host: s.host,
        state: s.state,
        revision: isText(s.revision) ? s.revision : undefined,
      };
    }),
  };
}

export function fetchNamedPair(): Promise<NamedPair> {
  return request<unknown>(peer("named-pair")).then(parseNamedPair);
}

/**
 * Start is a direct confirmed call; retiring one slot goes through the
 * server's own preview token, good for a minute and one reader.
 */
export function namedControl(command: {
  action: "start" | "preview-retirement" | "retire";
  slot: "a" | "b";
  version?: number;
  revision?: string;
  preview?: string;
  confirm?: boolean;
}): Promise<Record<string, unknown>> {
  return request<unknown>(peer("named-pair"), {
    method: "POST",
    body: command,
  }).then((value) => {
    if (typeof value !== "object" || value === null)
      throw new Error("frp_named_invalid");
    return value as Record<string, unknown>;
  });
}

// ---- the managed STCP pair -------------------------------------------------------

export interface ManagedSTCP {
  /** new | enrolled | resume | bound | unconfirmed | recorded | retired | stopped | preview | refused */
  status: string;
  preview?: string;
  service?: string;
  otherService?: string;
  digest?: string;
  version?: number;
  port?: number;
}

export function parseManagedSTCP(value: unknown): ManagedSTCP {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).status)
  ) {
    throw new Error("frp_stcp_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    status: v.status as string,
    preview: isText(v.preview) ? v.preview : undefined,
    service: isText(v.service) ? v.service : undefined,
    otherService: isText(v.otherService) ? v.otherService : undefined,
    digest: isText(v.digest) ? v.digest : undefined,
    version: isCount(v.version) ? v.version : undefined,
    port: isCount(v.port) ? v.port : undefined,
  };
}

/** The first-boot preparation: pins, two proxy names and a target. */
export interface STCPPrepare {
  status: string;
  preview?: string;
  first?: string;
  second?: string;
  target?: string;
  port?: number;
  pins?: string[];
  manifest?: string;
  digest?: string;
}

export function parseSTCPPrepare(value: unknown): STCPPrepare {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).status)
  ) {
    throw new Error("frp_stcp_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    status: v.status as string,
    preview: isText(v.preview) ? v.preview : undefined,
    first: isText(v.first) ? v.first : undefined,
    second: isText(v.second) ? v.second : undefined,
    target: isText(v.target) ? v.target : undefined,
    port: isCount(v.port) ? v.port : undefined,
    pins:
      Array.isArray(v.pins) && v.pins.every(isText)
        ? (v.pins as string[])
        : undefined,
    manifest: isText(v.manifest) ? v.manifest : undefined,
    digest: isText(v.digest) ? v.digest : undefined,
  };
}

/**
 * Reads whichever mode this instance is in: an owner ledger (the normal
 * case) or the first-boot preparation. A refusal-bearing GET is possible;
 * the caller decides what a refusal means for the page.
 */
export function fetchManagedSTCP(): Promise<ManagedSTCP | STCPPrepare> {
  return request<unknown>(peer("managed-stcp")).then((value) =>
    typeof value === "object" &&
    value !== null &&
    Array.isArray((value as Record<string, unknown>).pins)
      ? parseSTCPPrepare(value)
      : parseManagedSTCP(value),
  );
}

export function stcpAction(command: {
  action: "enroll" | "start" | "retire";
  preview?: string;
  confirm?: boolean;
}): Promise<ManagedSTCP> {
  return request<unknown>(peer("managed-stcp"), {
    method: "POST",
    body: command,
  }).then(parseManagedSTCP);
}

export function stcpPrepareAction(command: {
  action: "prepare";
  first: string;
  second: string;
  target: string;
  port: number;
  preview?: string;
  confirm?: boolean;
}): Promise<STCPPrepare> {
  return request<unknown>(peer("managed-stcp"), {
    method: "POST",
    body: command,
  }).then(parseSTCPPrepare);
}

// ---- the ordinary TCP connectors --------------------------------------------------

export interface OrdinaryTCP {
  id: string;
  label?: string;
  revision: string;
  /** stopped | starting | running | stopping | revoked | failed */
  state: string;
  relayPort: number;
  targetPort: number;
  /** Receipt only: never trusted from a GET. */
  stoppedFromRevision?: string;
  relayPortObservation?: string;
}

export function parseOrdinaryTCP(value: unknown): OrdinaryTCP {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).revision) ||
    !isText((value as Record<string, unknown>).state) ||
    !isCount((value as Record<string, unknown>).relayPort) ||
    !isCount((value as Record<string, unknown>).targetPort) ||
    // Receipt-only fields never appear on a plain listing.
    "stoppedFromRevision" in value ||
    "actionPlan" in value ||
    "relayPortObservation" in value
  ) {
    throw new Error("frp_ordinary_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    label: isText(v.label) ? v.label : undefined,
    revision: v.revision as string,
    state: v.state as string,
    relayPort: v.relayPort as number,
    targetPort: v.targetPort as number,
  };
}

export function fetchOrdinary(): Promise<OrdinaryTCP[]> {
  return request<unknown>(peer("ordinary-tcp")).then((value) => {
    if (!Array.isArray(value)) throw new Error("frp_ordinary_invalid");
    return value.map(parseOrdinaryTCP);
  });
}

/** Asks what one start or stop would do; the answer binds a one-shot plan. */
export function ordinaryPreview(command: {
  id: string;
  revision: string;
  action: "start" | "stop";
}): Promise<{ id: string; revision: string; action: string; plan: string }> {
  return request<unknown>(peer("ordinary-tcp/preview"), {
    method: "POST",
    body: { ...command, confirm: false },
  }).then((value) => {
    const v = value as Record<string, unknown>;
    if (
      typeof value !== "object" ||
      value === null ||
      !isText(v.id) ||
      !isText(v.revision) ||
      !isText(v.action) ||
      !isText(v.plan)
    ) {
      throw new Error("frp_ordinary_invalid");
    }
    return {
      id: v.id,
      revision: v.revision,
      action: v.action,
      plan: v.plan,
    };
  });
}

/** Commits a reviewed start or stop; the receipt is the row as it is now. */
export function ordinaryExecute(command: {
  id: string;
  revision: string;
  action: "start" | "stop";
  plan: string;
}): Promise<OrdinaryTCP> {
  return request<unknown>(peer("ordinary-tcp"), {
    method: "POST",
    body: { ...command, confirm: true },
  }).then((value) => {
    const v = value as Record<string, unknown>;
    if (
      typeof value !== "object" ||
      value === null ||
      !isText(v.id) ||
      !isText(v.revision) ||
      !isText(v.state) ||
      !isCount(v.relayPort) ||
      !isCount(v.targetPort)
    ) {
      throw new Error("frp_ordinary_invalid");
    }
    return {
      id: v.id as string,
      label: isText(v.label) ? (v.label as string) : undefined,
      revision: v.revision as string,
      state: v.state as string,
      relayPort: v.relayPort as number,
      targetPort: v.targetPort as number,
      stoppedFromRevision: isText(v.stoppedFromRevision)
        ? (v.stoppedFromRevision as string)
        : undefined,
      relayPortObservation: isText(v.relayPortObservation)
        ? (v.relayPortObservation as string)
        : undefined,
    };
  });
}

// ---- which ordinary connectors exist at all ----------------------------------------

export interface OrdinaryGrant {
  id: string;
  relayPort: number;
  targetPort: number;
}

export interface OrdinaryRow {
  id: string;
  grant: string;
  label: string;
  /** Running or on its way: the registry refuses edits until it stops. */
  busy: boolean;
}

export interface OrdinaryConfig {
  available: boolean;
  blocked: boolean;
  revision: string;
  grants: OrdinaryGrant[] | null;
  rows: OrdinaryRow[] | null;
}

export function parseOrdinaryConfig(value: unknown): OrdinaryConfig {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).available !== "boolean" ||
    typeof (value as Record<string, unknown>).blocked !== "boolean" ||
    !isText((value as Record<string, unknown>).revision)
  ) {
    throw new Error("frp_ordinary_config_invalid");
  }
  const v = value as Record<string, unknown>;
  const grant = (raw: unknown): OrdinaryGrant => {
    const g = raw as Record<string, unknown>;
    if (
      typeof g !== "object" ||
      g === null ||
      !isText(g.id) ||
      !isCount(g.relayPort) ||
      !isCount(g.targetPort)
    ) {
      throw new Error("frp_ordinary_config_invalid");
    }
    return { id: g.id, relayPort: g.relayPort, targetPort: g.targetPort };
  };
  const row = (raw: unknown): OrdinaryRow => {
    const r = raw as Record<string, unknown>;
    if (
      typeof r !== "object" ||
      r === null ||
      !isText(r.id) ||
      !isText(r.grant) ||
      !isText(r.label) ||
      typeof r.busy !== "boolean"
    ) {
      throw new Error("frp_ordinary_config_invalid");
    }
    return { id: r.id, grant: r.grant, label: r.label, busy: r.busy };
  };
  return {
    available: v.available as boolean,
    blocked: v.blocked as boolean,
    revision: v.revision as string,
    grants: v.grants === null ? null : (v.grants as unknown[]).map(grant),
    rows: v.rows === null ? null : (v.rows as unknown[]).map(row),
  };
}

export function fetchOrdinaryConfig(): Promise<OrdinaryConfig> {
  return request<unknown>(peer("ordinary-tcp/config")).then(
    parseOrdinaryConfig,
  );
}

/** The registry's plan, bound to its revision, for add, edit and remove. */
export function ordinaryConfigPreview(command: {
  id: string;
  grant: string;
  label: string;
  action: "add" | "edit" | "remove";
  revision: string;
}): Promise<Record<string, unknown>> {
  return request<unknown>(peer("ordinary-tcp/config/preview"), {
    method: "POST",
    body: { ...command, confirm: false },
  }).then((value) => {
    if (typeof value !== "object" || value === null)
      throw new Error("frp_ordinary_config_invalid");
    return value as Record<string, unknown>;
  });
}

export function ordinaryConfigExecute(command: {
  id: string;
  grant: string;
  label: string;
  action: "add" | "edit" | "remove";
  revision: string;
  plan: string;
}): Promise<OrdinaryConfig> {
  return request<unknown>(peer("ordinary-tcp/config"), {
    method: "POST",
    body: { ...command, confirm: true },
  }).then(parseOrdinaryConfig);
}

// ---- what a refusal says -----------------------------------------------------------

/** What a refused FRP action says, in the interface's own words. */
export function frpProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.busy";
    case "unauthorized":
      return "common.error.generic";
    case "frp_visitor_forbidden":
    case "frp_ordinary_forbidden":
    case "frp_peer_status_forbidden":
    case "frp_native_local_forbidden":
      return "network.frp.error.forbidden";
    case "frp_visitor_invalid":
    case "frp_visitor_credentials_invalid":
    case "frp_ordinary_invalid":
    case "frp_ordinary_config_invalid":
    case "frp_peer_status_input":
    case "frp_native_local_input":
      return "network.frp.error.invalid";
    case "frp_visitor_conflict":
      return "network.frp.error.conflict";
    case "frp_visitor_unconfigured":
      return "network.frp.error.unconfigured";
    case "frp_visitor_active":
      return "network.frp.error.active";
    case "frp_visitor_port_in_use":
      return "network.frp.error.port_in_use";
    case "frp_visitor_storage_failed":
      return "network.frp.error.storage_failed";
    case "frp_visitor_retired_key":
      return "network.frp.error.retired_key";
    case "frp_visitor_retirement_limit":
      return "network.frp.error.retirement_limit";
    case "frp_visitor_stop_unconfirmed":
      return "network.frp.error.outcome_unknown";
    case "frp_visitor_unavailable":
    case "frp_ordinary_unavailable":
      return "network.frp.error.unconfigured";
    case "frp_managed_control_refused":
      return "network.frp.error.control_refused";
    case "frp_named_control_refused":
      return "network.frp.error.named_refused";
    case "frp_ordinary_conflict":
      return "network.frp.error.conflict";
    case "frp_ordinary_stop_unconfirmed":
      return "network.frp.error.outcome_unknown";
    case "frp_ordinary_config_conflict":
    case "frp_ordinary_config_unknown":
      return "network.frp.error.conflict";
    case "frp_ordinary_config_unavailable":
      return "network.frp.error.config_unavailable";
    case "frp_native_local_not_enabled":
      return "network.frp.error.native_absent";
  }
  return "common.error.generic";
}

/** A role the manager cannot describe at all: this instance has none. */
export function isUnconfigured(error: unknown): boolean {
  return error instanceof ApiError && error.code === "frp_visitor_unavailable";
}
