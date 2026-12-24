import type { ServicesState, StoredSpec } from "../../services/model";

export type Protocol = "tcp" | "udp";

/** A port forwarding rule: connections arriving at `listen` go on to `target`. */
export interface Forwarding {
  name: string;
  protocol: Protocol;
  /** `host:port`, where the host is 127.0.0.1 or [::1]. */
  listen: string;
  target: string;
  enabled: boolean;
  /** The limits as stored; 0 is the product's default. */
  maxConnections: number;
  idleSeconds: number;
  maxSessions: number;
  /** A private-network policy rides on this rule. This page keeps it and does not edit it. */
  privateNetwork: boolean;
  /** The service as stored, so a change sends back everything this page leaves alone. */
  spec: StoredSpec;
}

/** A service without a kind is a TCP forward from before kinds were written down. */
export function isForwarding(spec: StoredSpec): boolean {
  return (
    spec.kind === undefined ||
    spec.kind === "" ||
    spec.kind === "tcp" ||
    spec.kind === "udp"
  );
}

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const limit = (value: unknown): number => {
  if (value === undefined) return 0;
  if (isCount(value)) return value;
  throw new Error("forwarding_invalid");
};

export function parseForwarding(spec: StoredSpec): Forwarding {
  if (
    !isForwarding(spec) ||
    typeof spec.listen !== "string" ||
    typeof spec.target !== "string" ||
    typeof spec.enabled !== "boolean"
  ) {
    throw new Error("forwarding_invalid");
  }
  const protocol: Protocol = spec.kind === "udp" ? "udp" : "tcp";
  return {
    name: spec.name,
    protocol,
    listen: spec.listen,
    target: spec.target,
    enabled: spec.enabled,
    maxConnections: limit(spec.tcpMaxConnections),
    idleSeconds: limit(
      protocol === "udp" ? spec.udpIdleSeconds : spec.tcpIdleSeconds,
    ),
    maxSessions: limit(spec.udpMaxSessions),
    privateNetwork: spec.network !== undefined && spec.network !== null,
    spec,
  };
}

export function forwardings(state: ServicesState): Forwarding[] {
  return state.services.filter(isForwarding).map(parseForwarding);
}

export interface ForwardingDraft {
  name: string;
  protocol: Protocol;
  listenHost: string;
  listenPort: string;
  targetHost: string;
  targetPort: string;
  enabled: boolean;
  /** The limits as typed; empty keeps the product's default. */
  maxConnections: string;
  idleSeconds: string;
  maxSessions: string;
}

/** What an empty limit field means. */
export const defaultLimits = {
  tcp: { maxConnections: 64, idleSeconds: 60 },
  udp: { idleSeconds: 30, maxSessions: 32 },
};

/** The addresses a rule can listen on and forward to: this machine, either family. */
export const loopbackHosts = ["127.0.0.1", "::1"] as const;

export function newDraft(): ForwardingDraft {
  return {
    name: "",
    protocol: "tcp",
    listenHost: "127.0.0.1",
    listenPort: "",
    targetHost: "127.0.0.1",
    targetPort: "",
    enabled: false,
    maxConnections: "",
    idleSeconds: "",
    maxSessions: "",
  };
}

function split(endpoint: string): { host: string; port: string } {
  const bracketed = /^\[(.*)\]:(\d+)$/.exec(endpoint);
  if (bracketed) return { host: bracketed[1] ?? "", port: bracketed[2] ?? "" };
  const cut = endpoint.lastIndexOf(":");
  return cut < 0
    ? { host: "", port: "" }
    : { host: endpoint.slice(0, cut), port: endpoint.slice(cut + 1) };
}

export function draftOf(rule: Forwarding): ForwardingDraft {
  const listen = split(rule.listen);
  const target = split(rule.target);
  return {
    name: rule.name,
    protocol: rule.protocol,
    listenHost: listen.host,
    listenPort: listen.port,
    targetHost: target.host,
    targetPort: target.port,
    enabled: rule.enabled,
    maxConnections:
      rule.protocol === "tcp" ? String(rule.maxConnections || "") : "",
    idleSeconds: String(rule.idleSeconds || ""),
    maxSessions: rule.protocol === "udp" ? String(rule.maxSessions || "") : "",
  };
}

export type Field =
  | "name"
  | "listenPort"
  | "targetPort"
  | "form"
  | "maxConnections"
  | "idleSeconds"
  | "maxSessions";

/** A reason key under `network.forwarding.problem`, by field. */
export type DraftProblems = Partial<Record<Field, string>>;

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const portOf = (text: string): number | null =>
  /^\d{1,5}$/.test(text) ? Number(text) : null;
const validPort = (port: number | null): port is number =>
  port !== null && port >= 1024 && port <= 65535;
const within = (text: string, low: number, high: number): boolean =>
  text === "" ||
  (/^\d{1,4}$/.test(text) && Number(text) >= low && Number(text) <= high);

/**
 * What the server would refuse, seen before it is asked. `taken` holds the
 * names of the other services, `management` is this console's own address.
 */
export function draftProblems(
  draft: ForwardingDraft,
  taken: readonly string[],
  management: string,
  editing?: string,
): DraftProblems {
  const found: DraftProblems = {};
  if (!namePattern.test(draft.name)) found.name = "name_invalid";
  else if (draft.name !== editing && taken.includes(draft.name))
    found.name = "name_taken";
  const listenPort = portOf(draft.listenPort);
  const targetPort = portOf(draft.targetPort);
  if (!validPort(listenPort)) found.listenPort = "port_invalid";
  if (!validPort(targetPort)) found.targetPort = "port_invalid";
  if (validPort(listenPort) && validPort(targetPort)) {
    if (draft.listenHost === draft.targetHost && listenPort === targetPort) {
      found.form = "same_endpoint";
    } else if (
      [listenPort, targetPort].some(
        (port) => `127.0.0.1:${port}` === management,
      )
    ) {
      found.form = "management_target";
    }
  }
  if (draft.protocol === "tcp") {
    if (!within(draft.maxConnections, 1, 64))
      found.maxConnections = "limit_invalid";
    if (!within(draft.idleSeconds, 1, 300)) found.idleSeconds = "limit_invalid";
  } else {
    if (!within(draft.idleSeconds, 1, 300)) found.idleSeconds = "limit_invalid";
    if (!within(draft.maxSessions, 1, 32)) found.maxSessions = "limit_invalid";
  }
  return found;
}

const endpoint = (host: string, port: string) =>
  host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;

/**
 * The service to send for review: what a rule sets, plus whatever else the
 * stored service carries.
 */
export function payload(
  draft: ForwardingDraft,
  original?: Forwarding,
): StoredSpec {
  const spec: Record<string, unknown> = { ...(original?.spec ?? {}) };
  for (const key of [
    "tcpMaxConnections",
    "tcpIdleSeconds",
    "udpIdleSeconds",
    "udpMaxSessions",
  ]) {
    delete spec[key];
  }
  if (draft.protocol === "tcp") {
    if (draft.maxConnections !== "")
      spec.tcpMaxConnections = Number(draft.maxConnections);
    if (draft.idleSeconds !== "")
      spec.tcpIdleSeconds = Number(draft.idleSeconds);
  } else {
    if (draft.idleSeconds !== "")
      spec.udpIdleSeconds = Number(draft.idleSeconds);
    if (draft.maxSessions !== "")
      spec.udpMaxSessions = Number(draft.maxSessions);
  }
  return Object.assign(spec, {
    kind: draft.protocol,
    name: draft.name,
    listen: endpoint(draft.listenHost, draft.listenPort),
    target: endpoint(draft.targetHost, draft.targetPort),
    enabled: draft.enabled,
  }) as StoredSpec;
}

export type ChangeField =
  | "name"
  | "protocol"
  | "listen"
  | "target"
  | "enabled"
  | "maxConnections"
  | "idleSeconds"
  | "maxSessions";

export interface Change {
  field: ChangeField;
  before: string;
  after: string;
}

/** The limits as the reader sees them: a stored default is its number. */
function shown(rule: Forwarding): Record<ChangeField, string> {
  return {
    name: rule.name,
    protocol: rule.protocol,
    listen: rule.listen,
    target: rule.target,
    enabled: rule.enabled ? "on" : "off",
    maxConnections: String(
      rule.maxConnections || defaultLimits.tcp.maxConnections,
    ),
    idleSeconds: String(
      rule.idleSeconds ||
        (rule.protocol === "udp"
          ? defaultLimits.udp.idleSeconds
          : defaultLimits.tcp.idleSeconds),
    ),
    maxSessions: String(rule.maxSessions || defaultLimits.udp.maxSessions),
  };
}

/** The fields a change alters, in the order the form shows them. */
export function changes(
  before: Forwarding | null,
  after: Forwarding,
): Change[] {
  const was = before ? shown(before) : null;
  const now = shown(after);
  const order: ChangeField[] = [
    "name",
    "protocol",
    "listen",
    "target",
    "enabled",
    "maxConnections",
    "idleSeconds",
    "maxSessions",
  ];
  const fields =
    after.protocol === "tcp"
      ? order.filter((field) => field !== "maxSessions")
      : order.filter((field) => field !== "maxConnections");
  return fields
    .filter((field) => was === null || was[field] !== now[field])
    .map((field) => ({
      field,
      before: was ? was[field] : "",
      after: now[field],
    }));
}
