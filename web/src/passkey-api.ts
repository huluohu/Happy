import { APIError, managementHeaders } from "./api.ts";
import { parsePasskeyJSON } from "./passkey-json.ts";
import {
  validatePasskeyRequest,
  decodePasskeyRecovery,
  passkeyRecoveryKey,
  type PasskeyAction,
  type PasskeyRecovery,
} from "./passkey-model.ts";
type RefusalReason =
  | { readonly code: "approval_binding"; readonly status: 403 }
  | { readonly code: "approval_expired"; readonly status: 400 };
export type PasskeyNotAcceptedProof = Readonly<
  RefusalReason & { kind: "passkey.execute.not-accepted" }
>;
const refusalErrors = new WeakMap<
  object,
  RefusalReason & { planId: string; key: string }
>();
const refusalProofs = new WeakMap<
  object,
  { key: string; jobId: string | null }
>();
// A normal APIError/code string is not evidence. Only the two exact bounded HTTP
// responses below can mint a one-use derivation, bound to this execute request.
export function passkeyNotAcceptedProof(
  error: unknown,
  expected: PasskeyRecovery,
  executionKey: string,
): PasskeyNotAcceptedProof | null {
  if (!error || typeof error !== "object") return null;
  const reason = refusalErrors.get(error);
  if (
    !reason ||
    reason.planId !== expected.planId ||
    reason.key !== executionKey
  )
    return null;
  let e: PasskeyRecovery;
  try {
    e = decodePasskeyRecovery(expected);
  } catch {
    return null;
  }
  const proof = Object.freeze({
    kind: "passkey.execute.not-accepted" as const,
    code: reason.code,
    status: reason.status,
  }) as PasskeyNotAcceptedProof;
  refusalProofs.set(proof, { key: passkeyRecoveryKey(e), jobId: e.jobId });
  refusalErrors.delete(error);
  return proof;
}
// Keep this opaque proof object in memory only. Cloning/serializing loses trust.
export function verifyPasskeyNotAcceptedProof(
  proof: unknown,
  expected: PasskeyRecovery,
): proof is PasskeyNotAcceptedProof {
  if (!proof || typeof proof !== "object") return false;
  const saved = refusalProofs.get(proof);
  if (!saved) return false;
  try {
    const e = decodePasskeyRecovery(expected);
    return saved.key === passkeyRecoveryKey(e) && saved.jobId === e.jobId;
  } catch {
    return false;
  }
}

const statuses: Record<string, number> = {
  unauthorized: 401,
  passkey_transport_denied: 403,
  origin_denied: 403,
  host_denied: 403,
  passkey_invalid: 400,
  method: 405,
  content_type: 415,
  confirmation_required: 400,
  rate_limited: 429,
  passkey_busy: 429,
  passkey_unavailable: 400,
  passkey_proof_invalid: 400,
  passkey_state_invalid: 400,
  passkey_missing: 400,
  passkey_config_invalid: 400,
  approval_binding: 403,
  approval_consumed: 409,
  approval_expired: 400,
  plan_missing: 400,
  invalid_key: 400,
  idempotency_conflict: 409,
  config_conflict: 409,
  identity_conflict: 409,
  capacity: 400,
  intent_capacity: 429,
  intent_invalid: 400,
  intent_unavailable: 400,
  intent_key_exhausted: 503,
  reauth_failed: 400,
  outcome_unknown: 503,
  password_busy: 429,
  closed: 400,
  recovery_required: 503,
  session_capacity: 429,
  session_unavailable: 503,
  not_found: 404,
};
const actions = [
  "mode",
  "devices",
  "login-begin",
  "login-finish",
  "login-cancel",
  "enroll-begin",
  "enroll-preview",
  "enroll-cancel",
  "delete-preview",
  "execute",
  "cancel",
  "receipt",
];
// Fixed same-origin actions; root owns the auth queue. RP/origin are never inputs.
export async function passkeyRequest(
  action: PasskeyAction,
  body?: unknown,
  external?: AbortSignal,
  onDispatch?: () => void,
): Promise<unknown> {
  if (!actions.includes(action)) throw new APIError("passkey_invalid");
  validatePasskeyRequest(action, body);
  if (
    (action === "execute" || action === "login-finish") &&
    typeof onDispatch !== "function"
  )
    throw new APIError("passkey_invalid");
  const serialized = body === undefined ? undefined : JSON.stringify(body);
  if (serialized && new TextEncoder().encode(serialized).length > 69632)
    throw new APIError("passkey_invalid");
  // Bind refusal evidence to the exact wire JSON, never the caller-owned object.
  // The dispatch hook and awaited network response may run after that object changes.
  const executePayload =
    action === "execute"
      ? (JSON.parse(serialized!) as {
          planId: string;
          key: string;
          confirm: true;
        })
      : undefined;
  if (action === "execute") validatePasskeyRequest("execute", executePayload);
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
    // Capture the originating session before publishing dispatch evidence.
    // The synchronous hook may update root state; it must not switch headers.
    const headers = {
      ...managementHeaders("passkey/" + action),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    };
    onDispatch?.();
    const response = await wait(
      fetch("/api/passkey/" + action, {
        method: body === undefined ? "GET" : "POST",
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
      throw new APIError("passkey_invalid");
    reader = response.body.getReader();
    const limit = response.ok ? 65536 : 1024;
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
        throw new APIError("passkey_invalid");
      bytes.set(part.value, size);
      size += part.value.length;
    }
    const value = parsePasskeyJSON(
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
        throw new APIError("passkey_invalid");
      const error = new APIError(value.code);
      if (executePayload) {
        const payload = executePayload;
        if (response.status === 403 && value.code === "approval_binding")
          refusalErrors.set(error, {
            planId: payload.planId,
            key: payload.key,
            code: "approval_binding",
            status: 403,
          });
        else if (response.status === 400 && value.code === "approval_expired")
          refusalErrors.set(error, {
            planId: payload.planId,
            key: payload.key,
            code: "approval_expired",
            status: 400,
          });
      }
      throw error;
    }
    return value;
  } catch (e) {
    if (e instanceof APIError) throw e;
    throw new APIError(
      controller.signal.aborted ? "connection_unknown" : "passkey_invalid",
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
