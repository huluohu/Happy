import { ApiError, request } from "../../app/api";
import {
  assertionJSON,
  ceremonyAborted,
  creationOptions,
  registrationJSON,
  requestOptions,
  theCredential,
  webAuthnSupported,
} from "./webauthn";

/**
 * The device's side of cross-device identity. This browser makes itself a
 * key, proves the key is here, and gets a code: the owner types it on a
 * device that is signed in, and this device waits to be told so.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** The two prompts the browser shows, in order. */
export type DeviceStage = "creating" | "proving";

export interface DeviceRequest {
  requestId: string;
  state: string;
  /** The code once the device has its key; absent before. */
  code?: string;
  expires: string;
}

function parseStatus(value: unknown): DeviceRequest {
  const v = record(value);
  if (!isText(v.requestId) || !isText(v.state))
    throw new Error("device_invalid");
  return {
    requestId: v.requestId,
    state: v.state,
    ...(isText(v.code) ? { code: v.code } : {}),
    expires: isText(v.expires) ? v.expires : "",
  };
}

/**
 * Asks for a key, proves it is on this device, and comes back with the code
 * to read out. A request the person leaves is taken back.
 */
export async function requestDeviceIdentity(
  username: string,
  label: string,
  onStage: (stage: DeviceStage) => void,
): Promise<DeviceRequest> {
  if (!webAuthnSupported()) throw new Error("passkey_unsupported");
  const begun = record(
    await request<unknown>("/api/device-identity/request/begin", {
      method: "POST",
      body: { username, label },
    }),
  );
  if (!isText(begun.requestId)) throw new Error("device_invalid");
  const requestId = begun.requestId;
  const abandon = () =>
    request("/api/device-identity/request/cancel", {
      method: "POST",
      body: { requestId },
    }).catch(() => undefined);
  try {
    onStage("creating");
    const made = theCredential(
      await navigator.credentials.create({
        publicKey: creationOptions(
          record(record(begun.registration).options).publicKey,
        ),
      }),
    );
    const registered = record(
      await request<unknown>("/api/device-identity/request/register", {
        method: "POST",
        body: { requestId, response: registrationJSON(made) },
      }),
    );
    onStage("proving");
    const proved = theCredential(
      await navigator.credentials.get({
        publicKey: requestOptions(
          record(record(registered.assertion).options).publicKey,
        ),
      }),
    );
    const status = parseStatus(
      await request<unknown>("/api/device-identity/request/prove", {
        method: "POST",
        body: { requestId, response: assertionJSON(proved) },
      }),
    );
    // Anything but a ready request with its code leaves nothing to wait for.
    if (status.state !== "ready" || !status.code)
      throw new Error("device_invalid");
    return status;
  } catch (error) {
    await abandon();
    throw error;
  }
}

/** How the request stands. Asking too often is the server's answer too: `slow_down`. */
export function readDeviceRequest(requestId: string): Promise<DeviceRequest> {
  return request<unknown>("/api/device-identity/request/status", {
    method: "POST",
    body: { requestId },
  }).then(parseStatus);
}

export function cancelDeviceRequest(requestId: string): Promise<void> {
  return request("/api/device-identity/request/cancel", {
    method: "POST",
    body: { requestId },
  }).then(() => undefined);
}

export function deviceRequestProblem(error: unknown): string {
  if (ceremonyAborted(error)) return "auth.device.error.cancelled";
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.rate_limited";
    case "device_busy":
    case "device_capacity":
      return "common.error.busy";
    case "device_transport_denied":
      return "auth.device.error.transport";
    case "device_unavailable":
      return "auth.device.error.unavailable";
    case "device_request_unavailable":
      return "auth.device.error.request";
    case "device_invalid":
      return "auth.device.error.invalid";
  }
  return "common.error.generic";
}
