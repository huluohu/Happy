import { ApiError, executionKey, request } from "../../../app/api";
import {
  ceremonyAborted,
  creationOptions,
  registrationJSON,
  theCredential,
  webAuthnSupported,
  type RegistrationResponse,
} from "../../auth/webauthn";

/**
 * The account's passkeys. They are listed from the server; one is added by
 * asking the browser's authenticator for a new credential, showing what would
 * be kept, and confirming it; one is removed the same way. Both changes ask
 * for the account's password again.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** The server keeps at most this many passkeys for one account. */
export const passkeyLimit = 8;

/** The server accepts a label of this many characters at most. */
export const passkeyLabelLimit = 64;

export type PasskeyOperation =
  "identity.passkey.enroll" | "identity.passkey.delete";

export interface PasskeyDevice {
  id: string;
  label: string;
  origin: string;
  rpId: string;
  active: boolean;
  backupEligible: boolean;
  backupState: boolean;
  created: string;
  lastUsed: string;
}

export interface PasskeyView {
  available: boolean;
  version: number;
  identityVersion: number;
  origin: string;
  rpId: string;
  devices: PasskeyDevice[];
}

/** What one change would do, as the server describes it. */
export interface PasskeyPlan {
  id: string;
  operation: PasskeyOperation;
  deviceId: string;
  label: string;
  origin: string;
  rpId: string;
  version: number;
  expires: string;
}

export interface PasskeyJob {
  id: string;
  planId: string;
  operation: PasskeyOperation;
  status: string;
  code: string;
}

function parsePlan(value: unknown): PasskeyPlan {
  const v = record(value);
  const operation = v.operation;
  if (
    !isText(v.id) ||
    (operation !== "identity.passkey.enroll" &&
      operation !== "identity.passkey.delete")
  )
    throw new Error("passkey_invalid");
  return {
    id: v.id,
    operation,
    deviceId: isText(v.deviceId) ? v.deviceId : "",
    label: isText(v.label) ? v.label : "",
    origin: isText(v.origin) ? v.origin : "",
    rpId: isText(v.rpId) ? v.rpId : "",
    version: isCount(v.version) ? v.version : 0,
    expires: isText(v.expires) ? v.expires : "",
  };
}

function parseJob(value: unknown): PasskeyJob {
  const v = record(value);
  const operation = v.operation;
  if (
    !isText(v.id) ||
    !isText(v.planId) ||
    !isText(v.status) ||
    (operation !== "identity.passkey.enroll" &&
      operation !== "identity.passkey.delete")
  )
    throw new Error("passkey_invalid");
  return {
    id: v.id,
    planId: v.planId,
    operation,
    status: v.status,
    code: isText(v.code) ? v.code : "",
  };
}

export function fetchPasskeys(): Promise<PasskeyView> {
  return request<unknown>("/api/passkey/devices").then((value) => {
    const v = record(value);
    if (
      !isFlag(v.available) ||
      !isCount(v.version) ||
      !isText(v.origin) ||
      !isText(v.rpId) ||
      !Array.isArray(v.devices)
    )
      throw new Error("passkey_invalid");
    return {
      available: v.available,
      version: v.version,
      identityVersion: isCount(v.identityVersion) ? v.identityVersion : 0,
      origin: v.origin,
      rpId: v.rpId,
      devices: v.devices.map((row) => {
        const d = record(row);
        return {
          id: isText(d.id) ? d.id : "",
          label: isText(d.label) ? d.label : "",
          origin: isText(d.origin) ? d.origin : "",
          rpId: isText(d.rpId) ? d.rpId : "",
          active: d.active === true,
          backupEligible: d.backupEligible === true,
          backupState: d.backupState === true,
          created: isText(d.created) ? d.created : "",
          lastUsed: isText(d.lastUsed) ? d.lastUsed : "",
        };
      }),
    };
  });
}

/**
 * Asks the server for registration options, the browser's authenticator for
 * a credential, and the server again for what it would keep. Nothing is kept
 * until the change is confirmed. An attempt the person leaves is released.
 */
export async function enrollPasskey(
  password: string,
  label: string,
): Promise<PasskeyPlan> {
  if (!webAuthnSupported()) throw new Error("passkey_unsupported");
  const begun = record(
    await request<unknown>("/api/passkey/enroll-begin", {
      method: "POST",
      body: { currentPassword: password, label },
    }),
  );
  if (!isText(begun.id)) throw new Error("passkey_invalid");
  const attemptId = begun.id;
  const abandon = () =>
    request("/api/passkey/enroll-cancel", {
      method: "POST",
      body: { attemptId },
    }).catch(() => undefined);
  let response: RegistrationResponse;
  try {
    response = registrationJSON(
      theCredential(
        await navigator.credentials.create({
          publicKey: creationOptions(record(begun.options).publicKey),
        }),
      ),
    );
  } catch (error) {
    await abandon();
    throw error;
  }
  return previewEnrollment(attemptId, response);
}

export function previewEnrollment(
  attemptId: string,
  response: unknown,
): Promise<PasskeyPlan> {
  return request<unknown>("/api/passkey/enroll-preview", {
    method: "POST",
    body: { attemptId, response },
  }).then(parsePlan);
}

/** Asks what removing one passkey would do. */
export function previewRemoval(
  deviceId: string,
  password: string,
): Promise<PasskeyPlan> {
  return request<unknown>("/api/passkey/delete-preview", {
    method: "POST",
    body: { deviceId, currentPassword: password },
  }).then(parsePlan);
}

/** Keeps or removes the passkey the change describes. */
export function executePasskey(planId: string): Promise<PasskeyJob> {
  return request<unknown>("/api/passkey/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  }).then(parseJob);
}

export function cancelPasskey(planId: string): Promise<void> {
  return request("/api/passkey/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** Reads a change back by its job, when the answer to confirming it was lost. */
export function passkeyReceipt(jobId: string): Promise<PasskeyJob> {
  return request<unknown>("/api/passkey/receipt", {
    method: "POST",
    body: { jobId },
  }).then(parseJob);
}

/** What a refused passkey step says, in the interface's own words. */
export function passkeyProblem(error: unknown): string {
  if (ceremonyAborted(error)) return "system.passkey.error.cancelled";
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
      return "common.error.rate_limited";
    case "passkey_busy":
      return "common.error.busy";
    case "reauth_failed":
      return "system.passkey.error.reauth";
    case "capacity":
      return "system.passkey.error.limit";
    case "passkey_transport_denied":
      return "system.passkey.error.transport";
    case "passkey_missing":
      return "system.passkey.error.notFound";
    case "passkey_unavailable":
      return "system.passkey.error.unavailable";
    case "approval_binding":
      return "system.passkey.error.changed";
    case "config_conflict":
    case "approval_consumed":
      return "services.error.plan_expired";
    case "passkey_invalid":
    case "passkey_proof_invalid":
      return "system.passkey.error.invalid";
  }
  return "common.error.generic";
}
