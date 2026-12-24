import type { ServicesState, StoredSpec } from "../../services/model";

/** A STUN probe configuration: where and how this instance asks for its mapping. */
export interface Stun {
  name: string;
  enabled: boolean;
  transport: "udp" | "tcp";
  server: string;
  timeoutMs: number;
  attempts: number;
  /** The service as stored, so a change sends back everything this page leaves alone. */
  spec: StoredSpec;
}

export function isStun(spec: StoredSpec): boolean {
  return spec.kind === "stun" && !!spec.stun;
}

export function parseStun(spec: StoredSpec): Stun {
  if (spec.kind !== "stun" || typeof spec.enabled !== "boolean")
    throw new Error("stun_invalid");
  const c = spec.stun;
  if (!c || typeof c !== "object") throw new Error("stun_invalid");
  const config = c as Record<string, unknown>;
  if (typeof config.server !== "string") throw new Error("stun_invalid");
  const transport =
    config.transport === undefined || config.transport === "udp"
      ? "udp"
      : config.transport;
  if (transport !== "udp" && transport !== "tcp")
    throw new Error("stun_invalid");
  if (
    typeof config.timeoutMs !== "number" ||
    typeof config.attempts !== "number"
  )
    throw new Error("stun_invalid");
  if (transport === "tcp" && config.attempts !== 1)
    throw new Error("stun_invalid");
  return {
    name: spec.name,
    enabled: spec.enabled,
    transport,
    server: config.server,
    timeoutMs: config.timeoutMs,
    attempts: config.attempts,
    spec,
  };
}

export function stuns(state: ServicesState): Stun[] {
  return state.services.filter(isStun).map(parseStun);
}

export interface StunDraft {
  name: string;
  enabled: boolean;
  host: string;
  port: string;
  transport: "udp" | "tcp";
  timeoutMs: string;
  attempts: string;
}

export function newStun(): StunDraft {
  return {
    name: "",
    enabled: false,
    host: "127.0.0.1",
    port: "",
    transport: "udp",
    timeoutMs: "1500",
    attempts: "1",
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

export function draftOfStun(stun: Stun): StunDraft {
  const { host, port } = split(stun.server);
  return {
    name: stun.name,
    enabled: stun.enabled,
    host,
    port,
    transport: stun.transport,
    timeoutMs: String(stun.timeoutMs),
    attempts: String(stun.attempts),
  };
}

export type Field = "name" | "port" | "timeoutMs" | "attempts";

/** A reason key under `network.stun.problem`, by field. */
export type StunProblems = Partial<Record<Field, string>>;

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const portOf = (text: string): number | null =>
  /^\d{1,5}$/.test(text) ? Number(text) : null;
const validPort = (port: number | null): port is number =>
  port !== null && port >= 1024 && port <= 65535;
const within = (text: string, low: number, high: number): boolean =>
  /^\d{1,5}$/.test(text) && Number(text) >= low && Number(text) <= high;

/**
 * What the server would refuse, seen before it is asked. `taken` holds the
 * names of the other services, `management` is this console's own address:
 * a STUN server must not be the management port itself.
 */
export function draftProblems(
  draft: StunDraft,
  taken: readonly string[],
  management: string,
  editing?: string,
): StunProblems {
  const found: StunProblems = {};
  if (!namePattern.test(draft.name)) found.name = "name_invalid";
  else if (draft.name !== editing && taken.includes(draft.name))
    found.name = "name_taken";
  const port = portOf(draft.port);
  if (!validPort(port)) found.port = "port_invalid";
  else if (`127.0.0.1:${port}` === management) found.port = "management_target";
  if (!within(draft.timeoutMs, 500, 3000)) found.timeoutMs = "timeout_invalid";
  if (draft.transport === "tcp") {
    if (draft.attempts !== "1") found.attempts = "attempts_invalid";
  } else if (!within(draft.attempts, 1, 3)) {
    found.attempts = "attempts_invalid";
  }
  return found;
}

const endpoint = (host: string, port: string) =>
  host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;

/**
 * The service to send for review. An omitted UDP transport keeps its omitted
 * spelling: explicit and absent UDP are both valid but hash differently.
 */
export function payload(draft: StunDraft, original?: Stun): StoredSpec {
  const spec: Record<string, unknown> = { ...(original?.spec ?? {}) };
  delete spec.stun;
  const transport =
    draft.transport === "tcp" ||
    (draft.transport === "udp" &&
      original?.transport === "udp" &&
      original.spec.stun !== undefined &&
      (original.spec.stun as Record<string, unknown>).transport === "udp")
      ? { transport: draft.transport }
      : {};
  return Object.assign(spec, {
    kind: "stun",
    name: draft.name,
    enabled: draft.enabled,
    stun: {
      server: endpoint(draft.host, draft.port),
      timeoutMs: Number(draft.timeoutMs),
      attempts: Number(draft.attempts),
      ...transport,
    },
  }) as StoredSpec;
}

export type ChangeField =
  "name" | "server" | "transport" | "timeoutMs" | "attempts" | "enabled";

export interface Change {
  field: ChangeField;
  before: string;
  after: string;
}

function shown(stun: Stun): Record<ChangeField, string> {
  return {
    name: stun.name,
    server: stun.server,
    transport: stun.transport.toUpperCase(),
    timeoutMs: String(stun.timeoutMs),
    attempts: String(stun.attempts),
    enabled: stun.enabled ? "on" : "off",
  };
}

/** The fields a change alters, in the order the form shows them. */
export function changesOfStuns(before: Stun | null, after: Stun): Change[] {
  const was = before ? shown(before) : null;
  const now = shown(after);
  const order: ChangeField[] = [
    "name",
    "server",
    "transport",
    "timeoutMs",
    "attempts",
    "enabled",
  ];
  return order
    .filter((field) => was === null || was[field] !== now[field])
    .map((field) => ({
      field,
      before: was ? was[field] : "",
      after: now[field],
    }));
}
