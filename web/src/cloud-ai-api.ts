import { managementHeaders } from "./api.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  decodeCloudWire,
  type CloudAct,
  type CloudWire,
} from "./cloud-ai-model.ts";

const wireLimit = 65536;
const actions = [
  "descriptor",
  "preview",
  "execute",
  "result",
  "cancel",
] as const;

export async function cloudAIRequest(
  action: CloudAct,
  body: Record<string, string | boolean> | undefined,
  session: string,
  owner: string,
  signal: AbortSignal,
  beforeDispatch: () => void,
): Promise<CloudWire> {
  if (
    !actions.includes(action) ||
    !/^[a-f0-9]{64}$/.test(session) ||
    !/^[a-f0-9]{64}$/.test(owner)
  )
    throw Error("cloud_unavailable");
  const path = "assistant/cloud/" + action;
  if (managementHeaders(path)["X-Happy-Session"] !== session)
    throw Error("cloud_unavailable");
  const reqSignal = AbortSignal.any([signal, AbortSignal.timeout(8000)]);
  const payload = action === "descriptor" ? undefined : JSON.stringify(body);
  if (payload !== undefined && new TextEncoder().encode(payload).length > 32768)
    throw Error("cloud_unavailable");
  if (reqSignal.aborted) throw Error("cloud_unavailable");
  beforeDispatch();
  const res = await fetch("/api/" + path, {
    method: action === "descriptor" ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Happy-Session": session,
      "X-Happy-Owner": owner,
    },
    body: payload,
    credentials: "same-origin",
    cache: "no-store",
    mode: "same-origin",
    redirect: "error",
    signal: reqSignal,
  });
  if (
    res.redirected ||
    res.status !== (action === "execute" ? 202 : 200) ||
    !res.headers
      .get("Cache-Control")
      ?.split(",")
      .some((v) => v.trim().toLowerCase() === "no-store") ||
    res.headers.get("Content-Type")?.split(";")[0]?.trim() !==
      "application/json" ||
    !res.body
  ) {
    if (res.body) void res.body.cancel().catch(() => {});
    throw Error("cloud_unavailable");
  }
  const reader = res.body.getReader();
  const bytes = new Uint8Array(wireLimit);
  let size = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      if (part.value.length > wireLimit - size)
        throw Error("cloud_unavailable");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    if (reqSignal.aborted) throw Error("cloud_unavailable");
    return decodeCloudWire(
      action,
      parsePasskeyJSON(
        new TextDecoder("utf-8", { fatal: true }).decode(
          bytes.subarray(0, size),
        ),
      ),
    );
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
