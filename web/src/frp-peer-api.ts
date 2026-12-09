import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";

type FRPStatusRoute = "frp-peer/status" | "frp-local/status";
export const frpRoles = ["relay", "connector", "visitor"] as const;
export const frpStates = [
  "unknown",
  "starting",
  "running",
  "probe-match",
  "probe-failed",
  "revoked",
  "stopped",
] as const;
export type Role = (typeof frpRoles)[number];
export type PeerState = (typeof frpStates)[number];
export type FRPPeerStatus =
  | { enabled: false }
  | ({ enabled: true } & Record<Role, PeerState>);
const unavailable = () => Error("frp_peer_status_unavailable");

export function decodeFRPPeerStatus(value: unknown): FRPPeerStatus {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw unavailable();
  const obj = value as Record<string, unknown>;
  if (
    Object.keys(obj).length !== 4 ||
    !Object.hasOwn(obj, "enabled") ||
    frpRoles.some((role) => !Object.hasOwn(obj, role))
  )
    throw unavailable();
  if (obj.enabled === false && frpRoles.every((role) => obj[role] === ""))
    return { enabled: false };
  if (
    obj.enabled !== true ||
    !frpRoles.every((role) => {
      const state = obj[role] as PeerState;
      return (
        frpStates.includes(state) &&
        (role === "visitor" ||
          (state !== "probe-match" && state !== "probe-failed"))
      );
    })
  )
    throw unavailable();
  return {
    enabled: true,
    relay: obj.relay as PeerState,
    connector: obj.connector as PeerState,
    visitor: obj.visitor as PeerState,
  };
}

export type FRPNativeStatus =
  | { enabled: false }
  | {
      enabled: true;
      running: boolean;
      mode: "tcp" | "udp" | "stcp" | "sudp";
      localRelay: string;
    };

export function decodeFRPNativeStatus(value: unknown): FRPNativeStatus {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw unavailable();
  const obj = value as Record<string, unknown>;
  if (!Object.hasOwn(obj, "enabled") || !Object.hasOwn(obj, "running"))
    throw unavailable();
  if (
    Object.keys(obj).length === 2 &&
    obj.enabled === false &&
    obj.running === false
  )
    return { enabled: false };
  if (
    Object.keys(obj).length !== 4 ||
    obj.enabled !== true ||
    typeof obj.running !== "boolean" ||
    !Object.hasOwn(obj, "mode") ||
    !Object.hasOwn(obj, "localRelay") ||
    (obj.mode !== "tcp" &&
      obj.mode !== "udp" &&
      obj.mode !== "stcp" &&
      obj.mode !== "sudp") ||
    typeof obj.localRelay !== "string"
  )
    throw unavailable();
  const port = /^127\.0\.0\.1:([1-9][0-9]{3,4})$/.exec(obj.localRelay)?.[1];
  if (port === undefined || Number(port) < 1024 || Number(port) > 65535)
    throw unavailable();
  return {
    enabled: true,
    running: obj.running,
    mode: obj.mode,
    localRelay: obj.localRelay,
  };
}

export async function readFRPPeerStatus(
  owner: string,
  session: string,
  lifetime: AbortSignal,
): Promise<FRPPeerStatus> {
  return decodeFRPPeerStatus(
    await readFRPStatus("frp-peer/status", owner, session, lifetime),
  );
}

export async function readFRPNativeStatus(
  owner: string,
  session: string,
  lifetime: AbortSignal,
): Promise<FRPNativeStatus> {
  return decodeFRPNativeStatus(
    await readFRPStatus("frp-local/status", owner, session, lifetime),
  );
}

async function readFRPStatus(
  route: FRPStatusRoute,
  owner: string,
  session: string,
  lifetime: AbortSignal,
): Promise<unknown> {
  const headers = managementHeaders(route);
  const stamp = /^[a-f0-9]{64}$/;
  if (
    !stamp.test(owner) ||
    !stamp.test(session) ||
    headers["X-Happy-Session"] !== session
  )
    throw unavailable();
  const end = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    end.signal,
    AbortSignal.timeout(3500),
  ]);
  try {
    signal.throwIfAborted();
    const res = await fetch("/api/" + route, {
      headers: { ...headers, "X-Happy-Owner": owner },
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      signal,
    });
    const bytes = Number(res.headers.get("Content-Length"));
    if (
      res.status !== 200 ||
      !res.body ||
      res.headers.get("Content-Type") !== "application/json" ||
      !Number.isInteger(bytes) ||
      bytes < 1 ||
      bytes > 256
    )
      throw unavailable();
    const reader = res.body.getReader();
    const data = new Uint8Array(bytes);
    let size = 0;
    try {
      for (;;) {
        const chunk = await reader.read();
        signal.throwIfAborted();
        if (chunk.done) break;
        if (chunk.value.length === 0 || chunk.value.length > bytes - size)
          throw unavailable();
        data.set(chunk.value, size);
        size += chunk.value.length;
      }
    } finally {
      if (size !== bytes) void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    if (size !== bytes) throw unavailable();
    return parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(data),
      256,
    );
  } finally {
    end.abort();
  }
}
