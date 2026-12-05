import {
  decodeBase64URL,
  encodeBase64URL,
  passkeyInvalid,
  passkeyObject,
} from "./passkey-codec.ts";
import {
  decodePasskeyRegistration,
  decodePasskeyAssertion,
  validatePasskeyProof,
  type PasskeyBrowserAdapter,
  type PasskeyProof,
} from "./passkey-model.ts";
import { parseWOLJSON } from "./wol-model.ts";
export { decodeBase64URL, encodeBase64URL } from "./passkey-codec.ts";
export interface PasskeyBrowserBridge {
  readonly origin: string;
  readonly secureContext: boolean;
  readonly topLevel: boolean;
  create: (options: CredentialCreationOptions) => Promise<unknown>;
  get: (options: CredentialRequestOptions) => Promise<unknown>;
}
function unavailable(): never {
  throw Error("passkey_browser_unavailable");
}
function buffer(value: unknown, min: number, max: number): ArrayBuffer {
  if (
    !(value instanceof ArrayBuffer) ||
    value.byteLength < min ||
    value.byteLength > max
  )
    return passkeyInvalid();
  return value.slice(0);
}
function nativeError(e: unknown): Error {
  if (
    e instanceof Error &&
    [
      "passkey_invalid",
      "passkey_browser_unavailable",
      "passkey_browser_cancelled",
    ].includes(e.message)
  )
    return e;
  const name = e && typeof e === "object" && "name" in e ? String(e.name) : "";
  return Error(
    name === "AbortError" || name === "NotAllowedError"
      ? "passkey_browser_cancelled"
      : name === "NotSupportedError"
        ? "passkey_browser_unavailable"
        : "passkey_browser_failed",
  );
}
function collected(
  raw: ArrayBuffer,
  kind: "create" | "get",
  challenge: string,
  origin: string,
) {
  const value = parseWOLJSON(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      new Uint8Array(raw),
    ),
    4096,
  );
  if (!value || typeof value !== "object" || Array.isArray(value))
    return passkeyInvalid();
  const c = value as Record<string, unknown>;
  if (
    c.type !== `webauthn.${kind}` ||
    c.challenge !== challenge ||
    c.origin !== origin ||
    ("crossOrigin" in c && c.crossOrigin !== false) ||
    "topOrigin" in c
  )
    return passkeyInvalid();
}
function serialize(
  value: unknown,
  kind: "create" | "get",
  challenge: string,
  origin: string,
): PasskeyProof {
  if (!value || typeof value !== "object") return passkeyInvalid();
  const v = value as Record<string, unknown>;
  if (
    v.type !== "public-key" ||
    typeof v.id !== "string" ||
    !v.response ||
    typeof v.response !== "object" ||
    typeof v.getClientExtensionResults !== "function"
  )
    return passkeyInvalid();
  const id = encodeBase64URL(buffer(v.rawId, 1, 1024));
  if (id !== v.id) return passkeyInvalid();
  passkeyObject(v.getClientExtensionResults.call(value), []);
  const r = v.response as Record<string, unknown>,
    cd = buffer(r.clientDataJSON, 1, 4096);
  collected(cd, kind, challenge, origin);
  const proof: PasskeyProof = {
    type: "public-key",
    id,
    rawId: id,
    clientExtensionResults: {},
    response: { clientDataJSON: encodeBase64URL(cd) },
  };
  if (
    v.authenticatorAttachment !== undefined &&
    v.authenticatorAttachment !== null
  ) {
    if (
      v.authenticatorAttachment !== "platform" &&
      v.authenticatorAttachment !== "cross-platform"
    )
      return passkeyInvalid();
    proof.authenticatorAttachment = v.authenticatorAttachment;
  }
  if (kind === "create") {
    proof.response.attestationObject = encodeBase64URL(
      buffer(r.attestationObject, 1, 32768),
    );
    if (typeof r.getTransports === "function")
      proof.response.transports = r.getTransports.call(v.response);
  } else {
    proof.response.authenticatorData = encodeBase64URL(
      buffer(r.authenticatorData, 1, 2048),
    );
    proof.response.signature = encodeBase64URL(buffer(r.signature, 1, 2048));
    if (r.userHandle !== undefined && r.userHandle !== null) {
      const handle = buffer(r.userHandle, 0, 64);
      if (handle.byteLength)
        proof.response.userHandle = encodeBase64URL(handle);
    }
  }
  return validatePasskeyProof(proof, kind);
}
// This adapter only converts browser evidence. It cannot authenticate an account;
// the original server verifies cryptography and owns credential/session storage.
export function createPasskeyBrowser(
  bridge: PasskeyBrowserBridge,
): PasskeyBrowserAdapter {
  const origin = bridge.origin;
  function current() {
    if (!bridge.secureContext || !bridge.topLevel || bridge.origin !== origin)
      unavailable();
  }
  async function run(
    kind: "create" | "get",
    value: unknown,
    external?: AbortSignal,
  ): Promise<PasskeyProof> {
    let controller: AbortController | undefined,
      timer: ReturnType<typeof setTimeout> | undefined;
    let rejectAbort: ((reason: Error) => void) | undefined;
    const abort = () => {
      controller?.abort();
      rejectAbort?.(Error("passkey_browser_cancelled"));
    };
    try {
      current();
      if (external?.aborted) throw Error("passkey_browser_cancelled");
      const creation =
          kind === "create" ? decodePasskeyRegistration(value, origin) : null,
        assertion =
          kind === "get" ? decodePasskeyAssertion(value, origin) : null;
      controller = new AbortController();
      external?.addEventListener("abort", abort, { once: true });
      const cancelled = new Promise<never>((_, reject) => {
        rejectAbort = reject;
      });
      timer = setTimeout(abort, 110000);
      const pending = creation
        ? bridge.create({
            publicKey: {
              ...creation.options.publicKey,
              challenge: decodeBase64URL(
                creation.options.publicKey.challenge,
                16,
                64,
              ).buffer,
              user: {
                ...creation.options.publicKey.user,
                id: decodeBase64URL(creation.options.publicKey.user.id, 16, 64)
                  .buffer,
              },
              excludeCredentials:
                creation.options.publicKey.excludeCredentials?.map((d) => ({
                  ...d,
                  id: decodeBase64URL(d.id, 1, 1024).buffer,
                })),
            },
            signal: controller.signal,
          })
        : bridge.get({
            publicKey: {
              ...assertion!.options.publicKey,
              challenge: decodeBase64URL(
                assertion!.options.publicKey.challenge,
                16,
                64,
              ).buffer,
              allowCredentials:
                assertion!.options.publicKey.allowCredentials.map((d) => ({
                  ...d,
                  id: decodeBase64URL(d.id, 1, 1024).buffer,
                })),
            },
            signal: controller.signal,
          });
      const result = await Promise.race([pending, cancelled]);
      current();
      if (controller.signal.aborted || external?.aborted)
        throw Error("passkey_browser_cancelled");
      const challenge =
          creation?.options.publicKey.challenge ??
          assertion!.options.publicKey.challenge,
        proof = serialize(result, kind, challenge, origin);
      if (
        assertion &&
        !assertion.options.publicKey.allowCredentials.some(
          (d) => d.id === proof.id,
        )
      )
        return passkeyInvalid();
      if (
        creation?.options.publicKey.excludeCredentials?.some(
          (d) => d.id === proof.id,
        )
      )
        return passkeyInvalid();
      return proof;
    } catch (e) {
      throw nativeError(e);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      external?.removeEventListener("abort", abort);
      controller?.abort();
    }
  }
  return {
    create: (v, s) => run("create", v, s),
    get: (v, s) => run("get", v, s),
  };
}
export function browserPasskeys(): PasskeyBrowserAdapter {
  if (
    typeof window === "undefined" ||
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.create !== "function" ||
    typeof navigator.credentials.get !== "function"
  )
    unavailable();
  return createPasskeyBrowser({
    get origin() {
      return window.location.origin;
    },
    get secureContext() {
      return window.isSecureContext;
    },
    get topLevel() {
      return window.self === window.top;
    },
    create: (o) => navigator.credentials.create(o),
    get: (o) => navigator.credentials.get(o),
  });
}
