import type { ServicesState, StoredSpec } from "../../services/model";

export type Protocol = "tcp" | "udp";

/** A port forwarding rule: connections arriving at `listen` go on to `target`. */
export interface Forwarding {
  name: string;
  protocol: Protocol;
  /** `host:port`, where the host is 127.0.0.1, [::1], or a private IPv4. */
  listen: string;
  target: string;
  enabled: boolean;
  /** The limits as stored; 0 is the product's default. */
  maxConnections: number;
  idleSeconds: number;
  maxSessions: number;
  /**
   * The private-network approval this rule carries: who may connect, and the
   * network the target sits in. Null is the plain loopback rule.
   */
  network: { sources: string[]; target: string } | null;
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

/**
 * The private-network approval as stored: a policy the server has already
 * validated, so what survives parsing is what the page shows and sends back.
 */
export function networkOf(spec: StoredSpec): Forwarding["network"] {
  const policy = spec.network;
  if (policy === undefined || policy === null) return null;
  if (
    typeof policy !== "object" ||
    (policy as Record<string, unknown>).mode !== "private-v1"
  ) {
    throw new Error("forwarding_invalid");
  }
  const value = policy as Record<string, unknown>;
  const sources = value.sourceCIDRs;
  if (
    !Array.isArray(sources) ||
    sources.length < 1 ||
    sources.some((s) => typeof s !== "string") ||
    typeof value.targetCIDR !== "string"
  ) {
    throw new Error("forwarding_invalid");
  }
  return {
    sources: sources as string[],
    target: value.targetCIDR,
  };
}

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
    network: networkOf(spec),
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
  /**
   * The private-network approval the form edits: whether the rule listens on
   * the deployment network at all, who may connect, and where the target sits.
   */
  private: boolean;
  /** The source prefixes as typed, separated by commas. */
  sources: string;
  /** The target's network, as one prefix. */
  networkTarget: string;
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
    private: false,
    sources: "",
    networkTarget: "",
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
    private: rule.network !== null,
    sources: rule.network?.sources.join(", ") ?? "",
    networkTarget: rule.network?.target ?? "",
  };
}

export type Field =
  | "name"
  | "listenPort"
  | "targetPort"
  | "listenHost"
  | "targetHost"
  | "sources"
  | "networkTarget"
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

// ---- private networks --------------------------------------------------------

/** Reads a canonical dotted IPv4; leading zeros are not the server's spelling. */
function ipv4Number(text: string): number | undefined {
  const parts = text.split(".");
  if (
    parts.length !== 4 ||
    parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)
  ) {
    return undefined;
  }
  return parts.reduce((a, p) => (a * 256 + Number(p)) >>> 0, 0);
}

const isPrivate = (n: number): boolean =>
  n >>> 24 === 10 || n >>> 20 === 2753 || n >>> 16 === 49320;

/** A private IPv4 host as the server spells it: canonical, wholly RFC1918. */
function privateHost(text: string): number | undefined {
  const n = ipv4Number(text);
  return n !== undefined && isPrivate(n) ? n : undefined;
}

/**
 * A source or target network: a masked canonical RFC1918 prefix, or the
 * loopback exception the server admits alongside them. Same shape, or no.
 */
function privatePrefix(text: string): boolean {
  const [ip, bits, ...extra] = text.split("/");
  const n = ipv4Number(ip ?? "");
  if (extra.length || n === undefined || !/^(0|[1-9]\d?)$/.test(bits ?? ""))
    return false;
  const size = 2 ** (32 - Number(bits));
  if (n % size !== 0) return false;
  return text === "127.0.0.1/32" || (isPrivate(n) && isPrivate(n + size - 1));
}

/** Whether a private host sits inside a private prefix. */
function prefixHolds(prefixText: string, host: string): boolean {
  const [ip, bits] = prefixText.split("/");
  const start = ipv4Number(ip ?? "");
  const address = privateHost(host);
  if (start === undefined || address === undefined) return false;
  const size = 2 ** (32 - Number(bits));
  return address >= start && address < start + size;
}

const sourceList = (text: string): string[] =>
  text.split(",").map((s) => s.trim());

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
  if (draft.private) {
    // On the deployment network both ends are private IPv4 hosts, the
    // sources are named by prefix, and the target sits inside its network.
    if (privateHost(draft.listenHost) === undefined)
      found.listenHost = "private_host_invalid";
    if (privateHost(draft.targetHost) === undefined)
      found.targetHost = "private_host_invalid";
    const sources = sourceList(draft.sources);
    if (
      sources.length < 1 ||
      sources.length > 8 ||
      sources.some((s) => !s || !privatePrefix(s))
    ) {
      found.sources = "sources_invalid";
    } else if (new Set(sources).size !== sources.length) {
      found.sources = "sources_duplicate";
    }
    if (!privatePrefix(draft.networkTarget)) {
      found.networkTarget = "network_target_invalid";
    } else if (
      !found.targetHost &&
      !prefixHolds(draft.networkTarget, draft.targetHost)
    ) {
      found.networkTarget = "network_target_outside";
    }
  } else {
    if (!loopbackHosts.includes(draft.listenHost as "127.0.0.1"))
      found.listenHost = "host_invalid";
    if (!loopbackHosts.includes(draft.targetHost as "127.0.0.1"))
      found.targetHost = "host_invalid";
  }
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
  delete spec.network;
  const withNetwork: Record<string, unknown> = {
    kind: draft.protocol,
    name: draft.name,
    listen: endpoint(draft.listenHost, draft.listenPort),
    target: endpoint(draft.targetHost, draft.targetPort),
    enabled: draft.enabled,
  };
  if (draft.private) {
    withNetwork.network = {
      mode: "private-v1",
      sourceCIDRs: sourceList(draft.sources),
      targetCIDR: draft.networkTarget.trim(),
    };
  }
  return Object.assign(spec, withNetwork) as StoredSpec;
}

export type ChangeField =
  | "name"
  | "protocol"
  | "listen"
  | "target"
  | "network"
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
    network: rule.network
      ? `${rule.network.sources.join(", ")} → ${rule.network.target}`
      : "",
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
    "network",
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
    .filter((field) => {
      // A rule born without a private network has nothing to say about one.
      if (was === null) return field !== "network" || now.network !== "";
      return was[field] !== now[field];
    })
    .map((field) => ({
      field,
      before: was ? was[field] : "",
      after: now[field],
    }));
}
