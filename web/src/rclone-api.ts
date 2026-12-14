import { APIError, managementHeaders, fileManagementRequest } from "./api.ts";
import { fileSHA256 } from "./file-browser-model.ts";
import { parseWOLJSON } from "./wol-model.ts";
import {
  decodeRcloneJob,
  validateRcloneRequest,
  type RcloneAction,
  type RcloneJob,
} from "./rclone-model.ts";
const statuses: Record<string, number> = {
  unauthorized: 401,
  origin_denied: 403,
  host_denied: 403,
  rclone_forbidden: 403,
  rclone_invalid: 400,
  confirmation_required: 400,
  method: 405,
  content_type: 415,
  rclone_not_found: 404,
  rclone_result_unavailable: 404,
  approval_binding: 409,
  approval_consumed: 409,
  idempotency_conflict: 409,
  rclone_conflict: 409,
  rclone_source_changed: 409,
  rclone_source_invalid: 409,
  rclone_not_running: 409,
  rclone_busy: 429,
  rclone_unknown: 503,
  rclone_execution_failed: 503,
  rclone_preview_failed: 503,
  rclone_unavailable: 503,
  rclone_component_changed: 503,
};
const actions = [
  "capability",
  "preview",
  "execute",
  "review-cancel",
  "receipt",
  "progress",
  "cancel",
  "reconcile",
];
// Only ExecuteRcloneCopy's pre-claim source check can issue this refusal
// on execute. A preview error, a thrown APIError, or another request's
// response must not retire the pending copy.
const sourceRefusals = new WeakMap<
  APIError,
  { signal: AbortSignal; body: string }
>();
export function consumeRcloneSourceRefusal(
  error: unknown,
  signal: AbortSignal,
  reviewId: string,
  key: string,
) {
  if (!(error instanceof APIError)) return false;
  const proof = sourceRefusals.get(error);
  sourceRefusals.delete(error);
  return (
    !signal.aborted &&
    proof?.signal === signal &&
    proof.body === JSON.stringify({ reviewId, key, confirm: true })
  );
}

// Shared session header source; fixed actions only. No binary/secret ingress.
export const rcloneRequest = (
  action: RcloneAction,
  body?: unknown,
  external?: AbortSignal,
  onDispatch?: () => void,
): Promise<unknown> => rclonePayloadRequest(action, body, external, onDispatch);

export async function downloadRcloneResult(
  receipt: RcloneJob,
  external: AbortSignal,
): Promise<Blob> {
  const job = decodeRcloneJob(receipt);
  if (job.status !== "succeeded" || !job.rclone.resultVerified) {
    throw new APIError("rclone_result_unavailable");
  }
  const value = await rclonePayloadRequest(
    "download",
    { jobId: job.id },
    external,
    undefined,
    job.rclone.source,
  );
  if (!(value instanceof Blob)) throw new APIError("rclone_invalid");
  return value;
}

async function rclonePayloadRequest(
  action: RcloneAction | "download",
  body?: unknown,
  external?: AbortSignal,
  onDispatch?: () => void,
  expected?: { bytes: number; sha256: string },
): Promise<unknown> {
  if (action === "download" ? !expected : !actions.includes(action))
    throw new APIError("rclone_invalid");
  validateRcloneRequest(action === "download" ? "receipt" : action, body);
  if (action === "execute" && typeof onDispatch !== "function")
    throw new APIError("rclone_invalid");
  const serialized = body === undefined ? undefined : JSON.stringify(body);
  if (serialized && new TextEncoder().encode(serialized).length > 4096)
    throw new APIError("rclone_invalid");
  const controller = new AbortController();
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let rejectWait: ((e: Error) => void) | undefined;
  let finished = false;
  let responseBody: ReadableStream<Uint8Array> | null = null;
  const abort = () => {
    controller.abort();
    try {
      if (reader) void reader.cancel().catch(() => {});
      else if (responseBody && !responseBody.locked)
        void responseBody.cancel().catch(() => {});
    } catch {
      /* cleanup cannot replace the bounded result */
    }
    rejectWait?.(new APIError("connection_unknown"));
  };
  const timer = setTimeout(abort, 8000);
  external?.addEventListener("abort", abort, { once: true });
  async function wait<T>(p: Promise<T>): Promise<T> {
    let reject!: (e: Error) => void;
    const stopped = new Promise<never>((_, no) => {
      reject = no;
    });
    rejectWait = reject;
    try {
      if (controller.signal.aborted) reject(new APIError("connection_unknown"));
      return await Promise.race([p, stopped]);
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
      fetch("/api/rclone/" + action, {
        method: body === undefined ? "GET" : "POST",
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: {
          ...managementHeaders("rclone/" + action),
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        },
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
    const binary = !!expected && response.ok;
    const contentType = binary
      ? "application/octet-stream"
      : "application/json";
    if (
      response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
        contentType ||
      (binary &&
        (response.headers.has("Content-Encoding") ||
          response.headers.get("Content-Length") !==
            String(expected!.bytes))) ||
      response.headers.has("Content-Range") ||
      (response.ok && response.status !== 200) ||
      !response.body
    )
      throw new APIError("rclone_invalid");
    reader = response.body.getReader();
    const limit = binary ? expected!.bytes : response.ok ? 16384 : 1024;
    const bytes = new Uint8Array(limit);
    let size = 0;
    for (;;) {
      const part = await wait(reader.read());
      if (part.done) break;
      if (
        !(part.value instanceof Uint8Array) ||
        part.value.length === 0 ||
        part.value.length > limit - size
      )
        throw new APIError("rclone_invalid");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    if (binary) {
      if (
        size !== expected!.bytes ||
        (await wait(fileSHA256(bytes))) !== expected!.sha256
      )
        throw new APIError("rclone_result_unavailable");
      return new Blob([bytes], { type: contentType });
    }
    const value = parseWOLJSON(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        bytes.subarray(0, size),
      ),
      limit,
    );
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
        throw new APIError("rclone_invalid");
      const refusal = new APIError(value.code);
      if (
        action === "execute" &&
        response.status === 409 &&
        value.code === "rclone_source_changed" &&
        !response.redirected &&
        external &&
        serialized &&
        !controller.signal.aborted
      )
        sourceRefusals.set(refusal, { signal: external, body: serialized });
      throw refusal;
    }
    return value;
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError(
      controller.signal.aborted ? "connection_unknown" : "rclone_invalid",
    );
  } finally {
    finished = true;
    clearTimeout(timer);
    external?.removeEventListener("abort", abort);
    abort();
    if (reader) {
      try {
        reader.releaseLock();
      } catch {
        /* cancellation owns a pending read */
      }
    }
  }
}
// Files use their existing, independently bounded strict transport and session.
export const loadRcloneFiles = (signal?: AbortSignal) =>
  fileManagementRequest<unknown>("/api/files", undefined, signal);
