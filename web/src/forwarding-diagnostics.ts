import type { Spec } from "./api";
export const tcpCounterKeys = [
  "accepted",
  "connected",
  "active",
  "bytesToTarget",
  "bytesToClient",
  "dialFailures",
  "transferFailures",
  "sourceRejected",
  "localRejected",
  "globalRejected",
] as const;
export const udpCounterKeys = [
  "received",
  "forwarded",
  "replied",
  "active",
  "bytesToTarget",
  "bytesToClient",
  "sourceRejected",
  "oversized",
  "sessionRejected",
  "globalRejected",
  "dialFailures",
  "writeFailures",
  "readFailures",
  "replyFailures",
  "replyOversized",
] as const;
export type TCPCounters = Record<(typeof tcpCounterKeys)[number], number>;
export type UDPCounters = Record<(typeof udpCounterKeys)[number], number>;
export interface ForwardingDiagnostic {
  version: 1;
  protocol: "tcp" | "udp";
  instance: string;
  startedAt: string;
  sampledAt: string;
  code: string;
  at?: string;
  tcp?: TCPCounters;
  udp?: UDPCounters;
}
const codes = [
  "no_traffic",
  "traffic_observed",
  "source_rejected",
  "local_budget_rejected",
  "global_budget_rejected",
  "dial_failed",
  "transfer_failed",
  "datagram_oversized",
  "session_budget_rejected",
  "upstream_write_failed",
  "upstream_read_failed",
  "client_write_failed",
  "reply_oversized",
  "listener_failed",
] as const;
export type ForwardingCode = (typeof codes)[number] | "unknown";
export type StateReadStatus = "idle" | "reading" | "current" | "failed";
export type ForwardingObservation =
  | { state: "unavailable" | "no_instance" }
  | {
      state: "observed" | "no_traffic";
      protocol: "tcp" | "udp";
      instance: string;
      startedAt: string;
      sampledAt: string;
      code: ForwardingCode;
      at?: string;
      counters: TCPCounters | UDPCounters;
    };
function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
// Validate calendar/time and compare full UTC nanoseconds without rounding them.
function timestamp(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(
    value,
  );
  if (!match) return null;
  const milliseconds = Date.parse(match[1] + ".000Z");
  if (
    !Number.isFinite(milliseconds) ||
    new Date(milliseconds).toISOString() !== match[1] + ".000Z"
  )
    return null;
  return match[1] + "." + (match[2] ?? "").padEnd(9, "0");
}
export function forwardingObservation(
  service: Pick<Spec, "name" | "kind">,
  diagnostics: unknown,
): ForwardingObservation {
  const unavailable: ForwardingObservation = { state: "unavailable" };
  const protocol = service.kind ?? "tcp";
  if (!["tcp", "udp"].includes(protocol) || !record(diagnostics))
    return unavailable;
  if (!Object.hasOwn(diagnostics, service.name))
    return { state: "no_instance" };
  const raw = diagnostics[service.name];
  if (
    !record(raw) ||
    raw.version !== 1 ||
    raw.protocol !== protocol ||
    typeof raw.instance !== "string" ||
    !/^[a-f0-9]{48}$/.test(raw.instance) ||
    typeof raw.code !== "string" ||
    Object.hasOwn(raw, protocol === "tcp" ? "udp" : "tcp")
  )
    return unavailable;
  const start = timestamp(raw.startedAt),
    sample = timestamp(raw.sampledAt);
  const event = raw.at === undefined ? undefined : timestamp(raw.at);
  if (
    !start ||
    !sample ||
    sample < start ||
    event === null ||
    (event && (event < start || event > sample))
  )
    return unavailable;
  const source = raw[protocol];
  if (!record(source)) return unavailable;
  const counters: Record<string, number> = {};
  for (const key of protocol === "tcp" ? tcpCounterKeys : udpCounterKeys) {
    const value = source[key];
    if (
      !Object.hasOwn(source, key) ||
      typeof value !== "number" ||
      !Number.isSafeInteger(value) ||
      value < 0
    )
      return unavailable;
    counters[key] = value;
  }
  if (
    raw.code === "no_traffic"
      ? event !== undefined ||
        Object.values(counters).some((value) => value !== 0)
      : event === undefined
  )
    return unavailable;
  const code = codes.includes(raw.code as (typeof codes)[number])
    ? (raw.code as ForwardingCode)
    : "unknown";
  return {
    state: code === "no_traffic" ? "no_traffic" : "observed",
    protocol: protocol as "tcp" | "udp",
    instance: raw.instance,
    startedAt: raw.startedAt as string,
    sampledAt: raw.sampledAt as string,
    code,
    ...(raw.at === undefined ? {} : { at: raw.at as string }),
    counters: counters as TCPCounters | UDPCounters,
  };
}
