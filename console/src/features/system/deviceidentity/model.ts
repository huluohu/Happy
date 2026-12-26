import { ApiError, executionKey, request } from "../../../app/api";

/**
 * The owner's side of cross-device identity: the devices allowed to act as
 * this account, each authorized by a code the device shows and a review here,
 * for a limited time, and revoked the same way.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

/** The code leaves out 0, 1, I and O, so it can be read aloud without guessing. */
export const codeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/** The longest a device may be authorized for. */
export const grantMaxHours = 24;

export const grantHours = [1, 6, 12, 24] as const;

export interface DeviceGrant {
  id: string;
  label: string;
  role: string;
  scoped: boolean;
  serviceNames: string[];
  created: string;
  expires: string;
  active: boolean;
  revoked: boolean;
  revokedAt: string;
}

export interface DevicesPage {
  available: boolean;
  version: number;
  devices: DeviceGrant[];
  total: number;
  /** Where the next page starts; absent after the last one. */
  nextOffset?: number;
}

/** Whether this instance authorizes devices at all. */
export function fetchDeviceMode(): Promise<boolean> {
  return request<unknown>("/api/device-identity/mode").then(
    (value) => record(value).available === true,
  );
}

function parseDevice(value: unknown): DeviceGrant {
  const d = record(value);
  return {
    id: isText(d.id) ? d.id : "",
    label: isText(d.label) ? d.label : "",
    role: isText(d.role) ? d.role : "",
    scoped: d.scoped === true,
    serviceNames: Array.isArray(d.serviceNames)
      ? d.serviceNames.filter(isText)
      : [],
    created: isText(d.created) ? d.created : "",
    expires: isText(d.expires) ? d.expires : "",
    active: d.active === true,
    revoked: d.revoked === true,
    revokedAt: isText(d.revokedAt) ? d.revokedAt : "",
  };
}

/** One page of the devices. The first page goes without a version; later ones carry it. */
export function fetchDevices(page?: DevicesPage): Promise<DevicesPage> {
  return request<unknown>("/api/device-identity/devices", {
    method: "POST",
    body: {
      offset: page?.nextOffset ?? 0,
      version: page?.version ?? 0,
    },
  }).then((value) => {
    const v = record(value);
    if (
      typeof v.available !== "boolean" ||
      !isCount(v.version) ||
      !Array.isArray(v.devices)
    )
      throw new Error("device_invalid");
    return {
      available: v.available,
      version: v.version,
      devices: v.devices.map(parseDevice),
      total: isCount(v.total) ? v.total : v.devices.length,
      ...(isCount(v.nextOffset) && v.nextOffset > 0
        ? { nextOffset: v.nextOffset }
        : {}),
    };
  });
}

/**
 * The code as the server spells it: four groups of four, separated by
 * hyphens. Empty when what was typed is not twelve of its symbols.
 */
export function normalizeCode(text: string): string {
  const symbols = text
    .toUpperCase()
    .split("")
    .filter((symbol) => codeAlphabet.includes(symbol));
  if (symbols.length !== 12) return "";
  return [symbols.slice(0, 4), symbols.slice(4, 8), symbols.slice(8)]
    .map((group) => group.join(""))
    .join("-");
}

/** When a device's authorization would end: whole seconds, UTC, as the server reads a time. */
export function grantExpiry(hours: number, now = new Date()): string {
  const at = new Date(now.getTime() + hours * 3_600_000);
  return `${at.toISOString().slice(0, 19)}Z`;
}

export type DeviceOperation =
  "identity.device.approve" | "identity.device.revoke";

/** What authorizing or revoking one device would do, as the server describes it. */
export interface Review {
  id: string;
  operation: DeviceOperation;
  deviceID: string;
  label: string;
  role: string;
  scoped: boolean;
  serviceNames: string[];
  grantExpires: string;
  expires: string;
}

function parseReview(value: unknown): Review {
  const v = record(value);
  const operation = v.operation;
  if (
    !isText(v.id) ||
    (operation !== "identity.device.approve" &&
      operation !== "identity.device.revoke")
  )
    throw new Error("device_invalid");
  return {
    id: v.id,
    operation,
    deviceID: isText(v.deviceID) ? v.deviceID : "",
    label: isText(v.label) ? v.label : "",
    role: isText(v.role) ? v.role : "",
    scoped: v.scoped === true,
    serviceNames: Array.isArray(v.serviceNames)
      ? v.serviceNames.filter(isText)
      : [],
    grantExpires: isText(v.grantExpires) ? v.grantExpires : "",
    expires: isText(v.expires) ? v.expires : "",
  };
}

export interface DeviceJob {
  id: string;
  planId: string;
  operation: DeviceOperation;
  status: string;
  code: string;
}

function parseJob(value: unknown): DeviceJob {
  const v = record(value);
  const operation = v.operation;
  if (
    !isText(v.id) ||
    !isText(v.planId) ||
    !isText(v.status) ||
    (operation !== "identity.device.approve" &&
      operation !== "identity.device.revoke")
  )
    throw new Error("device_invalid");
  return {
    id: v.id,
    planId: v.planId,
    operation,
    status: v.status,
    code: isText(v.code) ? v.code : "",
  };
}

/** Asks what authorizing the device with this code would do. */
export function previewApproval(
  code: string,
  expiresAt: string,
): Promise<Review> {
  return request<unknown>("/api/device-identity/approve/preview", {
    method: "POST",
    body: { code, expiresAt },
  }).then(parseReview);
}

export function previewRevocation(deviceId: string): Promise<Review> {
  return request<unknown>("/api/device-identity/revoke/preview", {
    method: "POST",
    body: { deviceId },
  }).then(parseReview);
}

/** Authorizes or revokes the device the change describes. */
export function executeDevice(planId: string): Promise<DeviceJob> {
  return request<unknown>("/api/device-identity/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  }).then(parseJob);
}

/** Reads a change back by its plan, when the answer to confirming it was lost. */
export function receiptDevice(planId: string): Promise<DeviceJob> {
  return request<unknown>("/api/device-identity/receipt", {
    method: "POST",
    body: { planId },
  }).then(parseJob);
}

export function cancelDevice(planId: string): Promise<void> {
  return request("/api/device-identity/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused step says, in the interface's own words. */
export function deviceProblem(error: unknown): string {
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
      return "system.deviceIdentity.error.transport";
    case "device_unavailable":
      return "system.deviceIdentity.error.unavailable";
    case "device_request_unavailable":
      return "system.deviceIdentity.error.request";
    case "device_approval_invalid":
      return "system.deviceIdentity.error.approval";
    case "config_conflict":
    case "approval_binding":
    case "approval_consumed":
      return "services.error.plan_expired";
    case "device_page_conflict":
      return "system.deviceIdentity.error.changed";
    case "device_invalid":
      return "system.deviceIdentity.error.invalid";
    case "unauthorized":
    case "forbidden":
      return "system.deviceIdentity.error.forbidden";
  }
  return "common.error.generic";
}
