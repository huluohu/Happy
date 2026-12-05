import { APIError, managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  cloudflareObject,
  cloudflareHex,
  cloudflareVersion,
  cloudflareServiceName,
  decodeCloudflareCapability,
  decodeCloudflareReview,
  decodeCloudflareJob,
} from "./cloudflare-operation-model.ts";
export type CloudflareAction =
  | "descriptor"
  | "preview"
  | "execute"
  | "receipt"
  | "read-current";
export interface CloudflareContext {
  session: string;
  owner: string;
  identityVersion: number;
  configVersion: number;
}
const statuses: Record<string, number> = {};
for (const [status, codes] of Object.entries({
  400: "invalid_input invalid_key cloudflare_dns_invalid cloudflare_dns_receipt_missing cloudflare_dns_readback_unavailable service_missing plan_missing",
  401: "unauthorized",
  403: "forbidden host_denied origin_denied",
  405: "method",
  415: "content_type",
  409: "outcome_unknown approval_binding approval_stale approval_expired approval_consumed config_conflict identity_conflict idempotency_conflict cloudflare_dns_target_conflict cloudflare_dns_unknown_fenced ddns_noop",
  408: "cloudflare_dns_request_expired cancelled canceled deadline_exceeded",
  503: "recovery_required closed cloudflare_dns_unavailable cloudflare_dns_read_failed cloudflare_dns_busy capacity storage_limit write_blocked",
}))
  for (const code of codes.split(" ")) statuses[code] = Number(status);
function invalid(): never {
  throw new APIError("cloudflare_operation_invalid");
}
function decodeContext(value: unknown): CloudflareContext {
  const c = cloudflareObject(value, [
    "session",
    "owner",
    "identityVersion",
    "configVersion",
  ]);
  if (
    !cloudflareHex(c.session, 64) ||
    !cloudflareHex(c.owner, 64) ||
    !cloudflareVersion(c.identityVersion) ||
    !cloudflareVersion(c.configVersion)
  )
    return invalid();
  return { ...c } as unknown as CloudflareContext;
}
function validateRequest(action: CloudflareAction, value: unknown): void {
  if (action === "descriptor") {
    if (value !== undefined) invalid();
    return;
  }
  if (action === "preview") {
    const v = cloudflareObject(value, ["name", "readConsent"]);
    if (!cloudflareServiceName(v.name) || v.readConsent !== true) invalid();
    return;
  }
  if (action === "read-current") {
    const v = cloudflareObject(value, ["jobId", "readConsent"]);
    if (!cloudflareHex(v.jobId, 48) || v.readConsent !== true) invalid();
    return;
  }
  if (action !== "execute" && action !== "receipt") return invalid();
  const v = cloudflareObject(
    value,
    action === "execute" ? ["planId", "key", "confirm"] : ["planId", "key"],
  );
  if (
    !cloudflareHex(v.planId, 48) ||
    typeof v.key !== "string" ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(v.key) ||
    (action === "execute" && v.confirm !== v.planId)
  )
    invalid();
}
function decodeResponse(action: CloudflareAction, value: unknown): unknown {
  if (action === "descriptor") return decodeCloudflareCapability(value);
  if (action === "preview") return decodeCloudflareReview(value);
  if (action === "execute" || action === "receipt") {
    const v = cloudflareObject(value, ["job"]);
    return { job: decodeCloudflareJob(v.job, "receipt") };
  }
  // Read-current must be decoded against the exact retained unknown job by its controller.
  return cloudflareObject(value, [
    "jobId",
    "operationStatus",
    "observedAt",
    "content",
    "matchesTarget",
    "historicalOutcome",
  ]);
}
// No internal auth queue: App serializes EACH request and rechecks root context.
// Context/body/headers are snapshotted before the actual-dispatch hook. Nothing
// from a caller's mutable object is read after dispatch to create evidence.
export async function cloudflareRequest(
  action: CloudflareAction,
  body: unknown,
  context: CloudflareContext,
  external?: AbortSignal,
  onDispatch?: () => void,
): Promise<unknown> {
  validateRequest(action, body);
  const c = decodeContext(context),
    tracked = managementHeaders("ddns/cloudflare/" + action);
  if (tracked["X-Happy-Session"] !== c.session)
    throw new APIError("cloudflare_operation_invalid");
  if (action === "execute" && typeof onDispatch !== "function")
    throw new APIError("cloudflare_operation_invalid");
  const serialized = action === "descriptor" ? undefined : JSON.stringify(body);
  if (new TextEncoder().encode(serialized ?? "").length > 32768)
    throw new APIError("cloudflare_operation_invalid");
  if (serialized !== undefined)
    validateRequest(action, parsePasskeyJSON(serialized, 32768));
  const headers = {
    "Content-Type": "application/json",
    "X-Happy-Session": c.session,
    "X-Happy-Owner": c.owner,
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
      fetch("/api/ddns/cloudflare/" + action, {
        method: action === "descriptor" ? "GET" : "POST",
        cache: "no-store",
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
      !response.headers
        .get("Cache-Control")
        ?.split(",")
        .some((v) => v.trim().toLowerCase() === "no-store") ||
      response.headers.get("Content-Type")?.split(";")[0]?.trim() !==
        "application/json" ||
      response.headers.has("Content-Range") ||
      (response.ok && response.status !== (action === "execute" ? 202 : 200)) ||
      !response.body
    )
      throw new APIError("cloudflare_operation_invalid");
    reader = response.body.getReader();
    const limit = response.ok ? 65536 : 1024,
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
        throw new APIError("cloudflare_operation_invalid");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    let value: unknown;
    try {
      value = parseFileJSON(
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
          bytes.subarray(0, size),
        ),
        limit,
      );
    } catch {
      throw new APIError("cloudflare_operation_invalid");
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
        throw new APIError("cloudflare_operation_invalid");
      throw new APIError(value.code);
    }
    try {
      return decodeResponse(action, value);
    } catch {
      throw new APIError("cloudflare_operation_invalid");
    }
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
