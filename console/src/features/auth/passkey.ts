import { ApiError, request } from "../../app/api";
import type { Message } from "./model";
import {
  assertionJSON,
  ceremonyAborted,
  requestOptions,
  theCredential,
  webAuthnSupported,
  type AuthenticationResponse,
} from "./webauthn";

/**
 * Signing in with a passkey this browser holds for the account. The server
 * offers the attempt to one sign-in intent, the browser proves possession,
 * and the server opens the session.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** Whether sign-in with a passkey is on offer here: on this instance, in this browser. */
export async function passkeySignInOffered(): Promise<boolean> {
  if (!webAuthnSupported()) return false;
  return request<unknown>("/api/passkey/mode").then(
    (value) => record(value).available === true,
  );
}

export async function signInWithPasskey(username: string): Promise<void> {
  if (!webAuthnSupported()) throw new Error("passkey_unsupported");
  const begun = record(
    await request<unknown>("/api/passkey/login-begin", {
      method: "POST",
      body: { username },
    }),
  );
  if (!isText(begun.id)) throw new Error("passkey_invalid");
  const attemptId = begun.id;
  const abandon = () =>
    request("/api/passkey/login-cancel", {
      method: "POST",
      body: { attemptId },
    }).catch(() => undefined);
  let response: AuthenticationResponse;
  try {
    response = assertionJSON(
      theCredential(
        await navigator.credentials.get({
          publicKey: requestOptions(record(begun.options).publicKey),
        }),
      ),
    );
  } catch (error) {
    // The attempt belongs to this sign-in intent; leave none of it behind.
    await abandon();
    throw error;
  }
  await request("/api/passkey/login-finish", {
    method: "POST",
    body: { attemptId, response },
  });
}

export function passkeySignInProblem(error: unknown): Message {
  if (ceremonyAborted(error)) return { key: "auth.login.passkey.cancelled" };
  if (!(error instanceof ApiError)) return { key: "common.error.generic" };
  switch (error.code) {
    case "network_error":
      return { key: "common.error.network" };
    case "rate_limited":
      return { key: "common.error.rate_limited" };
    case "passkey_busy":
      return { key: "common.error.busy" };
    case "passkey_transport_denied":
      return { key: "auth.login.passkey.transport" };
  }
  if (error.status === 401) return { key: "auth.login.error.unauthorized" };
  return { key: "common.error.generic" };
}
