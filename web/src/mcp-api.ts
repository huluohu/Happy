import { APIError, managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  decodeMCPContext,
  validateMCPRequest,
  decodeMCPList,
  decodeMCPPlan,
  decodeMCPReceipt,
  decodeMCPOutcome,
  mcpObject,
  type MCPAction,
  type MCPContext,
} from "./mcp-model.ts";
const statuses: Record<string, number> = {
  invalid_input: 400,
  confirmation_required: 400,
  invalid_key: 400,
  unauthorized: 401,
  mcp_scope_denied: 403,
  forbidden: 403,
  host_denied: 403,
  origin_denied: 403,
  owner_denied: 403,
  plan_missing: 404,
  mcp_receipt_missing: 404,
  mcp_grant_missing: 404,
  approval_binding: 409,
  config_conflict: 409,
  idempotency_conflict: 409,
  mcp_unavailable: 409,
  mcp_capacity: 409,
  mcp_expired: 409,
  mcp_invalidated: 409,
  outcome_unknown: 409,
  audit_unavailable: 409,
  mcp_busy: 429,
  method: 405,
  content_type: 415,
  capacity: 409,
  storage_limit: 409,
};
// No internal auth queue: App serializes EACH request and rechecks root context.
// Context/body/headers are snapshotted before the actual-dispatch hook. Nothing
// from a caller's mutable object is read after dispatch to create evidence.
export async function mcpRequest(
  action: MCPAction,
  body: unknown,
  context: MCPContext,
  external?: AbortSignal,
  onDispatch?: () => void,
): Promise<unknown> {
  validateMCPRequest(action, body);
  const c = decodeMCPContext(context),
    tracked = managementHeaders("mcp/grants/" + action);
  if (tracked["X-Happy-Session"] !== c.session)
    throw new APIError("mcp_invalid_response");
  if (
    (action === "execute" || action === "revoke" || action === "retire") &&
    typeof onDispatch !== "function"
  )
    throw new APIError("mcp_invalid_response");
  const serialized = action === "list" ? undefined : JSON.stringify(body);
  if (new TextEncoder().encode(serialized ?? "").length > 4096)
    throw new APIError("mcp_invalid_response");
  if (serialized !== undefined)
    validateMCPRequest(action, parsePasskeyJSON(serialized, 4096));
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
      fetch("/api/mcp/grants" + (action === "list" ? "" : "/" + action), {
        method: action === "list" ? "GET" : "POST",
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
      (response.ok && response.status !== 200) ||
      !response.body
    )
      throw new APIError("mcp_invalid_response");
    reader = response.body.getReader();
    const limit = response.ok ? (action === "list" ? 786432 : 65536) : 1024,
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
        throw new APIError("mcp_invalid_response");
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
      throw new APIError("mcp_invalid_response");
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
        throw new APIError("mcp_invalid_response");
      throw new APIError(value.code);
    }
    try {
      if (action === "list") return decodeMCPList(value);
      if (action === "preview") return decodeMCPPlan(value);
      if (action === "execute") return decodeMCPOutcome(value);
      if (action === "receipt" || action === "revoke")
        return decodeMCPReceipt(value);
      if (action === "retire") {
        if (mcpObject(value, ["mode"]).mode !== "off") throw Error();
        return { mode: "off" };
      }
      const cancelled = mcpObject(value, ["previewCancelled"]);
      if (cancelled.previewCancelled !== true) throw Error();
      return { previewCancelled: true };
    } catch {
      throw new APIError("mcp_invalid_response");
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
