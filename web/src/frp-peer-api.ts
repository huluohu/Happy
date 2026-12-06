import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";

const route = "frp-peer/status";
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

export async function readFRPPeerStatus(
  owner: string,
  session: string,
  lifetime: AbortSignal,
): Promise<FRPPeerStatus> {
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
    return decodeFRPPeerStatus(
      parseFileJSON(
        new TextDecoder("utf-8", { fatal: true }).decode(data),
        256,
      ),
    );
  } finally {
    end.abort();
  }
}
