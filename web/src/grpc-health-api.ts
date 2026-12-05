import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { grpcServiceName, type GrpcContext } from "./grpc-model.ts";

const statuses = [
  "serving",
  "not_serving",
  "unknown",
  "unimplemented",
  "unavailable",
] as const;
export type GRPCHealth = (typeof statuses)[number];

export async function checkGRPCUpstream(
  name: string,
  authority: GrpcContext,
  signal: AbortSignal,
  service?: string,
): Promise<GRPCHealth> {
  const path = "grpc/upstream-health";
  const headers = managementHeaders(path);
  if (
    !/^[a-f0-9]{64}$/.test(authority.session) ||
    !/^[a-f0-9]{64}$/.test(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session ||
    !Number.isSafeInteger(authority.version) ||
    authority.version < 0 ||
    (service !== undefined && !grpcServiceName(service))
  ) {
    throw Error("unavailable");
  }
  const lifetime = AbortSignal.any([signal, AbortSignal.timeout(5500)]);
  lifetime.throwIfAborted();
  const response = await fetch("/api/" + path, {
    method: "POST",
    headers: {
      ...headers,
      "X-Happy-Owner": authority.owner,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name,
      version: authority.version,
      ...(service ? { service } : {}),
    }),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    signal: lifetime,
  });
  if (response.status === 401) throw Error("unauthorized");
  if (
    response.status !== 200 ||
    !response.body ||
    response.headers.get("Content-Type") !== "application/json"
  )
    throw Error("unavailable");
  const reader = response.body.getReader(),
    raw = new Uint8Array(512);
  let total = 0,
    ended = false;
  try {
    for (;;) {
      const item = await reader.read();
      lifetime.throwIfAborted();
      if (item.done) {
        ended = true;
        break;
      }
      if (!item.value.length || item.value.length > raw.length - total)
        throw Error("unavailable");
      raw.set(item.value, total);
      total += item.value.length;
    }
  } finally {
    if (!ended) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  const value: unknown = parseFileJSON(
    new TextDecoder("utf-8", { fatal: true }).decode(raw.subarray(0, total)),
    512,
  );
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 1 ||
    !statuses.includes((value as { status: GRPCHealth }).status)
  )
    throw Error("unavailable");
  return (value as { status: GRPCHealth }).status;
}
