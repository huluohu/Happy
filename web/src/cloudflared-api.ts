import { APIError, managementHeaders } from "./api.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  decodeCloudflaredContext,
  validateCloudflaredRequest,
  type CloudflaredAction,
  type CloudflaredContext,
} from "./cloudflared-model.ts";
const statuses: Record<string, number> = {
  unauthorized: 401,
  host_denied: 403,
  origin_denied: 403,
  tls_required: 403,
  cloudflared_forbidden: 403,
  cloudflared_https_required: 403,
  cloudflared_invalid: 400,
  cloudflared_source_invalid: 400,
  confirmation_required: 400,
  cloudflared_method: 405,
  cloudflared_media: 415,
  cloudflared_range: 416,
  cloudflared_size: 413,
  cloudflared_not_found: 404,
  cloudflared_busy: 429,
  cloudflared_limit: 429,
  cloudflared_conflict: 409,
  cloudflared_storage_uncertain: 503,
  cloudflared_validation_unavailable: 503,
  cloudflared_credentials_unavailable: 503,
  cloudflared_cancelled: 503,
  cloudflared_unavailable: 503,
  cloudflared_live_unavailable: 503,
  cloudflared_transport_unavailable: 503,
};
// No internal auth queue: App serializes EACH request and rechecks root context.
// Context/body/headers are snapshotted before the actual-dispatch hook. Nothing
// from a caller's mutable object is read after dispatch to create evidence.
export async function cloudflaredRequest(
  action: CloudflaredAction,
  body: unknown,
  context: CloudflaredContext,
  external?: AbortSignal,
  onDispatch?: () => void,
): Promise<unknown> {
  validateCloudflaredRequest(action, body);
  const c = decodeCloudflaredContext(context),
    tracked = managementHeaders("cloudflared/" + action);
  if (tracked["X-Happy-Session"] !== c.sessionStamp)
    throw new APIError("cloudflared_invalid");
  if (action.startsWith("live/") && globalThis.location?.protocol !== "https:")
    throw new APIError("cloudflared_invalid");
  if (action.endsWith("/execute") && typeof onDispatch !== "function")
    throw new APIError("cloudflared_invalid");
  const serialized = JSON.stringify(body);
  if (new TextEncoder().encode(serialized).length > 4096)
    throw new APIError("cloudflared_invalid");
  validateCloudflaredRequest(action, parsePasskeyJSON(serialized, 4096));
  const headers = {
    "Content-Type": "application/json",
    "X-Happy-Session": c.sessionStamp,
    "X-Happy-Owner": c.ownerStamp,
  };
  const controller = new AbortController();
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined,
    rejectWait: ((e: Error) => void) | undefined,
    responseBody: ReadableStream<Uint8Array> | null = null,
    finished = false;
  const abort = () => {
    controller.abort();
    try {
      if (reader) void reader.cancel().catch(() => {});
      else if (responseBody && !responseBody.locked)
        void responseBody.cancel().catch(() => {});
    } catch {
      /* Cleanup cannot replace the original uncertainty. */
    }
    rejectWait?.(new APIError("connection_unknown"));
  };
  const timer = setTimeout(abort, 8000);
  external?.addEventListener("abort", abort, { once: true });
  async function wait<T>(pending: Promise<T>): Promise<T> {
    let reject!: (e: Error) => void;
    const stopped = new Promise<never>((_, no) => {
      reject = no;
    });
    rejectWait = reject;
    try {
      if (controller.signal.aborted) reject(new APIError("connection_unknown"));
      return await Promise.race([pending, stopped]);
    } finally {
      if (rejectWait === reject) rejectWait = undefined;
    }
  }
  try {
    if (external?.aborted) {
      abort();
      throw new APIError("connection_unknown");
    }
    onDispatch?.();
    const response = await wait(
      fetch("/api/cloudflared/" + action, {
        method: "POST",
        credentials: "same-origin",
        mode: "same-origin",
        redirect: "error",
        headers,
        body: serialized,
        signal: controller.signal,
      }).then((v) => {
        if (finished || controller.signal.aborted) {
          if (v.body) void v.body.cancel().catch(() => {});
          throw new APIError("connection_unknown");
        }
        return v;
      }),
    );
    responseBody = response.body;
    if (
      response.redirected ||
      response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
        "application/json" ||
      response.headers.has("Content-Range") ||
      (response.ok && response.status !== 200) ||
      !response.body
    )
      throw new APIError("cloudflared_invalid");
    reader = response.body.getReader();
    const limit = response.ok ? 32768 : 1024,
      bytes = new Uint8Array(limit);
    let size = 0;
    for (;;) {
      const part = await wait(reader.read());
      if (part.done) break;
      if (
        !(part.value instanceof Uint8Array) ||
        part.value.length === 0 ||
        part.value.length > limit - size
      )
        throw new APIError("cloudflared_invalid");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    let value: unknown;
    try {
      value = parsePasskeyJSON(
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
          bytes.subarray(0, size),
        ),
        limit,
      );
    } catch {
      throw new APIError("cloudflared_invalid");
    } finally {
      bytes.fill(0);
    }
    if (!response.ok) {
      if (
        !value ||
        typeof value !== "object" ||
        Array.isArray(value) ||
        Object.keys(value).length !== 1 ||
        !("code" in value) ||
        typeof value.code !== "string" ||
        statuses[value.code] !== response.status
      )
        throw new APIError("cloudflared_invalid");
      throw new APIError(value.code);
    }
    return value;
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError("connection_unknown");
  } finally {
    finished = true;
    clearTimeout(timer);
    external?.removeEventListener("abort", abort);
    controller.abort();
    try {
      if (reader) void reader.cancel().catch(() => {});
      else if (responseBody && !responseBody.locked)
        void responseBody.cancel().catch(() => {});
    } catch {
      /* Best-effort bounded transport cleanup. */
    }
  }
}
