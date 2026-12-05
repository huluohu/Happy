import {
  decodePasskeyRegistration,
  decodePasskeyAssertion,
  validatePasskeyProof,
  type PasskeyRegistration,
  type PasskeyAssertion,
} from "./passkey-model.ts";
import { passkeyObject, passkeyClone, passkeyText } from "./passkey-codec.ts";
export interface DeviceContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  configVersion: number;
}
export type DeviceOperation =
  | "identity.device.approve"
  | "identity.device.revoke";
export type DeviceAction =
  | "mode"
  | "request/begin"
  | "request/register"
  | "request/prove"
  | "request/status"
  | "request/cancel"
  | "approve/preview"
  | "revoke/preview"
  | "execute"
  | "cancel"
  | "receipt"
  | "devices";
export type DeviceTransport = (
  action: DeviceAction,
  body?: unknown,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
export interface DeviceStatus {
  requestId: string;
  state: "pending" | "ready" | "approved" | "cancelled";
  expires: string;
  code?: string;
  keyDigest?: string;
}
export interface DeviceReview {
  id: string;
  operation: DeviceOperation;
  actor: string;
  account: string;
  deviceId: string;
  requestId: string;
  code: string;
  label: string;
  keyDigest: string;
  role: "owner";
  scoped: false;
  serviceNames: string[];
  grantExpires: string;
  version: number;
  identityVersion: number;
  passkeyVersion: number;
  deviceVersion: number;
  expires: string;
  digest: string;
}
export interface DeviceRecord {
  id: string;
  label: string;
  keyDigest: string;
  role: "owner";
  scoped: false;
  serviceNames: string[];
  created: string;
  expires: string;
  active: boolean;
  revoked: boolean;
  revokedAt: string;
}
export interface DevicePage {
  available: boolean;
  version: number;
  devices: DeviceRecord[];
  total: number;
  nextOffset: number;
}
export interface DeviceJob {
  id: string;
  planId: string;
  operation: DeviceOperation;
  actor: string;
  service: string;
  digest: string;
  version: number;
  status: "succeeded" | "unknown";
  at: string;
  code?: "interrupted" | "persistence_uncertain";
}
export interface DeviceEvidence {
  module: "deviceIdentity";
  ownerStamp: string;
  sessionStamp: string;
  identityVersion: number;
  version: number;
  passkeyVersion: number;
  deviceVersion: number;
  operation: DeviceOperation;
  planId: string;
  digest: string;
  deviceId: string;
  keyDigest: string;
  actor: string;
  jobId: string | null;
  at: string | null;
}
export const deviceInvalid = (): never => {
  throw Error("device_response_invalid");
};
function object(v: unknown, keys: string[], optional: string[] = []) {
  try {
    return passkeyObject(v, keys, optional);
  } catch {
    return deviceInvalid();
  }
}
function hex(v: unknown, n = 48): string {
  if (typeof v !== "string" || !new RegExp(`^[a-f0-9]{${n}}$`).test(v))
    return deviceInvalid();
  return v;
}
function integer(v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max)
    return deviceInvalid();
  return v;
}
function bool(v: unknown): boolean {
  if (typeof v !== "boolean") return deviceInvalid();
  return v;
}
function instant(v: unknown, zero = false): string {
  if (
    typeof v !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(v) ||
    !Number.isFinite(Date.parse(v)) ||
    new Date(Date.parse(v)).toISOString().slice(0, 19) !== v.slice(0, 19) ||
    (!zero && v.startsWith("0001-"))
  )
    return deviceInvalid();
  return v;
}
function actor(v: unknown): string {
  if (typeof v !== "string" || !/^actor-[a-f0-9]{24}$/.test(v))
    return deviceInvalid();
  return v;
}
function deviceId(v: unknown): string {
  if (typeof v !== "string" || !/^dev-[a-f0-9]{32}$/.test(v))
    return deviceInvalid();
  return v;
}
export function deviceCode(v: unknown): string {
  if (
    typeof v !== "string" ||
    !/^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}(?:-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}){2}$/.test(
      v,
    )
  )
    return deviceInvalid();
  return v;
}
function label(v: unknown): string {
  if (!passkeyText(v, 1, 64)) return deviceInvalid();
  return v;
}
function owner(v: Record<string, unknown>) {
  if (
    v.role !== "owner" ||
    v.scoped !== false ||
    !Array.isArray(v.serviceNames) ||
    v.serviceNames.length !== 0
  )
    return deviceInvalid();
}
export function decodeDeviceContext(v: unknown): DeviceContext {
  const r = object(v, [
    "sessionStamp",
    "ownerStamp",
    "identityVersion",
    "configVersion",
  ]);
  return {
    sessionStamp: hex(r.sessionStamp, 64),
    ownerStamp: hex(r.ownerStamp, 64),
    identityVersion: integer(r.identityVersion, 1),
    configVersion: integer(r.configVersion),
  };
}
export function sameDeviceContext(a: DeviceContext, b: DeviceContext) {
  return (
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion &&
    a.configVersion === b.configVersion
  );
}
export function decodeDeviceMode(v: unknown) {
  const r = object(v, ["available"]);
  return { available: bool(r.available) };
}
export function decodeDeviceRegistration(
  v: unknown,
  origin: string,
): { requestId: string; registration: PasskeyRegistration; expires: string } {
  const r = object(v, ["requestId", "registration", "expires"]);
  return {
    requestId: hex(r.requestId),
    registration: decodePasskeyRegistration(r.registration, origin),
    expires: instant(r.expires),
  };
}
export function decodeDeviceProofChallenge(
  v: unknown,
  id: string,
  origin: string,
): { requestId: string; assertion: PasskeyAssertion; expires: string } {
  const r = object(v, ["requestId", "assertion", "expires"]);
  if (hex(r.requestId) !== id) return deviceInvalid();
  return {
    requestId: id,
    assertion: decodePasskeyAssertion(r.assertion, origin),
    expires: instant(r.expires),
  };
}
export function decodeDeviceRequestStatus(
  v: unknown,
  id: string,
): DeviceStatus {
  const r = object(
    v,
    ["requestId", "state", "expires"],
    rReady(v) ? ["code", "keyDigest"] : [],
  );
  if (
    hex(r.requestId) !== id ||
    typeof r.state !== "string" ||
    !["pending", "ready", "approved", "cancelled"].includes(r.state)
  )
    return deviceInvalid();
  const value: DeviceStatus = {
    requestId: id,
    state: r.state as DeviceStatus["state"],
    expires: instant(r.expires),
  };
  if (r.state === "ready") {
    value.code = deviceCode(r.code);
    value.keyDigest = hex(r.keyDigest, 64);
  }
  return value;
}
function rReady(v: unknown) {
  return !!v && typeof v === "object" && "state" in v && v.state === "ready";
}
export function decodeDeviceReview(v: unknown, c: DeviceContext): DeviceReview {
  decodeDeviceContext(c);
  const r = object(v, [
    "id",
    "operation",
    "actor",
    "account",
    "deviceId",
    "requestId",
    "code",
    "label",
    "keyDigest",
    "role",
    "scoped",
    "serviceNames",
    "grantExpires",
    "version",
    "identityVersion",
    "passkeyVersion",
    "deviceVersion",
    "expires",
    "digest",
  ]);
  owner(r);
  if (
    (r.operation !== "identity.device.approve" &&
      r.operation !== "identity.device.revoke") ||
    typeof r.account !== "string" ||
    !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(r.account) ||
    integer(r.version) !== c.configVersion ||
    integer(r.identityVersion, 1) !== c.identityVersion
  )
    return deviceInvalid();
  if (r.operation === "identity.device.approve") {
    hex(r.requestId);
    deviceCode(r.code);
  } else if (r.requestId !== "" || r.code !== "") return deviceInvalid();
  hex(r.id);
  actor(r.actor);
  deviceId(r.deviceId);
  label(r.label);
  hex(r.keyDigest, 64);
  instant(r.grantExpires);
  integer(r.passkeyVersion);
  integer(r.deviceVersion);
  instant(r.expires);
  hex(r.digest, 64);
  return passkeyClone(r) as unknown as DeviceReview;
}
function record(v: unknown): DeviceRecord {
  const r = object(v, [
    "id",
    "label",
    "keyDigest",
    "role",
    "scoped",
    "serviceNames",
    "created",
    "expires",
    "active",
    "revoked",
    "revokedAt",
  ]);
  owner(r);
  deviceId(r.id);
  label(r.label);
  hex(r.keyDigest, 64);
  instant(r.created);
  instant(r.expires);
  bool(r.active);
  bool(r.revoked);
  instant(r.revokedAt, true);
  if (
    Date.parse(String(r.expires)) <= Date.parse(String(r.created)) ||
    (r.revoked && (r.active || r.revokedAt === "0001-01-01T00:00:00Z")) ||
    (!r.revoked && r.revokedAt !== "0001-01-01T00:00:00Z") ||
    (r.revoked &&
      Date.parse(String(r.revokedAt)) < Date.parse(String(r.created)))
  )
    return deviceInvalid();
  return passkeyClone(r) as unknown as DeviceRecord;
}
export function decodeDevicePage(
  v: unknown,
  offset: number,
  version: number,
): DevicePage {
  integer(offset, 0, 10000);
  integer(version);
  const r = object(v, [
    "available",
    "version",
    "devices",
    "total",
    "nextOffset",
  ]);
  bool(r.available);
  const current = integer(r.version),
    total = integer(r.total, 0, 10000),
    next = integer(r.nextOffset, 0, 10000);
  if (
    (version !== 0 && current !== version) ||
    (offset !== 0 && version === 0) ||
    !Array.isArray(r.devices) ||
    r.devices.length > 50 ||
    offset > total ||
    r.devices.length !== Math.min(50, total - offset) ||
    next !== (offset + r.devices.length < total ? offset + r.devices.length : 0)
  )
    return deviceInvalid();
  const devices = r.devices.map(record);
  if (new Set(devices.map((d) => d.id)).size !== devices.length)
    return deviceInvalid();
  return {
    available: r.available as boolean,
    version: current,
    devices,
    total,
    nextOffset: next,
  };
}
export function decodeDevicePublicJob(v: unknown): DeviceJob {
  const r = object(
    v,
    [
      "id",
      "planId",
      "operation",
      "actor",
      "service",
      "digest",
      "version",
      "status",
      "at",
    ],
    ["code"],
  );
  hex(r.id);
  hex(r.planId);
  actor(r.actor);
  deviceId(r.service);
  hex(r.digest, 64);
  integer(r.version);
  instant(r.at);
  if (
    (r.operation !== "identity.device.approve" &&
      r.operation !== "identity.device.revoke") ||
    (r.status !== "succeeded" && r.status !== "unknown") ||
    (r.status === "succeeded" && Object.hasOwn(r, "code")) ||
    (r.status === "unknown" &&
      r.code !== "interrupted" &&
      r.code !== "persistence_uncertain")
  )
    return deviceInvalid();
  return passkeyClone(r) as unknown as DeviceJob;
}
export function deviceEvidence(
  r: DeviceReview,
  c: DeviceContext,
): DeviceEvidence {
  r = decodeDeviceReview(r, c);
  return {
    module: "deviceIdentity",
    ownerStamp: c.ownerStamp,
    sessionStamp: c.sessionStamp,
    identityVersion: c.identityVersion,
    version: r.version,
    passkeyVersion: r.passkeyVersion,
    deviceVersion: r.deviceVersion,
    operation: r.operation,
    planId: r.id,
    digest: r.digest,
    deviceId: r.deviceId,
    keyDigest: r.keyDigest,
    actor: r.actor,
    jobId: null,
    at: null,
  };
}
export function decodeDeviceEvidence(v: unknown): DeviceEvidence {
  const r = object(v, [
    "module",
    "ownerStamp",
    "sessionStamp",
    "identityVersion",
    "version",
    "passkeyVersion",
    "deviceVersion",
    "operation",
    "planId",
    "digest",
    "deviceId",
    "keyDigest",
    "actor",
    "jobId",
    "at",
  ]);
  if (
    r.module !== "deviceIdentity" ||
    (r.operation !== "identity.device.approve" &&
      r.operation !== "identity.device.revoke")
  )
    return deviceInvalid();
  hex(r.ownerStamp, 64);
  hex(r.sessionStamp, 64);
  integer(r.identityVersion, 1);
  integer(r.version);
  integer(r.passkeyVersion);
  integer(r.deviceVersion);
  hex(r.planId);
  hex(r.digest, 64);
  deviceId(r.deviceId);
  hex(r.keyDigest, 64);
  actor(r.actor);
  if (r.jobId !== null) hex(r.jobId);
  if (r.at !== null) instant(r.at);
  if ((r.at === null) !== (r.jobId === null)) return deviceInvalid();
  return passkeyClone(r) as unknown as DeviceEvidence;
}
export function deviceEvidenceKey(v: DeviceEvidence): string {
  const e = decodeDeviceEvidence(v);
  return JSON.stringify([
    e.module,
    e.ownerStamp,
    e.sessionStamp,
    e.identityVersion,
    e.version,
    e.passkeyVersion,
    e.deviceVersion,
    e.operation,
    e.planId,
    e.digest,
    e.deviceId,
    e.keyDigest,
    e.actor,
  ]);
}
export function deviceReceiptJob(v: unknown, e: DeviceEvidence): DeviceJob {
  e = decodeDeviceEvidence(e);
  const j = decodeDevicePublicJob(v);
  if (
    j.planId !== e.planId ||
    j.operation !== e.operation ||
    j.digest !== e.digest ||
    j.version !== e.version ||
    j.service !== e.deviceId ||
    j.actor !== e.actor ||
    (e.jobId !== null && j.id !== e.jobId) ||
    (e.at !== null && j.at !== e.at)
  )
    return deviceInvalid();
  return j;
}
export function pinDeviceEvidence(
  e: DeviceEvidence,
  j: unknown,
): DeviceEvidence {
  const job = deviceReceiptJob(j, e);
  return { ...decodeDeviceEvidence(e), jobId: job.id, at: job.at };
}
export function mergeDeviceRecovery(
  existing: DeviceEvidence[],
  incoming: unknown,
): DeviceEvidence[] {
  if (
    !Array.isArray(incoming) ||
    incoming.length > 64 ||
    !Array.isArray(existing) ||
    existing.length > 64
  )
    return deviceInvalid();
  const result: DeviceEvidence[] = [],
    ids = new Map<string, DeviceEvidence>();
  for (const v of [...existing, ...incoming]) {
    const e = decodeDeviceEvidence(v),
      old = ids.get(e.planId);
    if (old) {
      if (
        deviceEvidenceKey(e) !== deviceEvidenceKey(old) ||
        (old.jobId !== null &&
          e.jobId !== null &&
          (old.jobId !== e.jobId || old.at !== e.at))
      )
        return deviceInvalid();
      if (old.jobId === null && e.jobId !== null) {
        const i = result.indexOf(old);
        result[i] = e;
        ids.set(e.planId, e);
      }
    } else {
      ids.set(e.planId, e);
      result.push(e);
    }
  }
  if (result.length > 64) return deviceInvalid();
  return result;
}
export function validateDeviceRequest(
  action: DeviceAction,
  v: unknown,
): boolean {
  try {
    if (action === "mode") return v === undefined;
    if (action === "request/begin") {
      const r = object(v, ["username", "label"]);
      if (
        typeof r.username !== "string" ||
        !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(r.username)
      )
        return false;
      label(r.label);
    } else if (action === "request/register" || action === "request/prove") {
      const r = object(v, ["requestId", "response"]);
      hex(r.requestId);
      validatePasskeyProof(
        r.response,
        action === "request/register" ? "create" : "get",
      );
    } else if (action === "request/status" || action === "request/cancel") {
      const r = object(v, ["requestId"]);
      hex(r.requestId);
    } else if (action === "approve/preview") {
      const r = object(v, ["code", "expiresAt"]);
      deviceCode(r.code);
      instant(r.expiresAt);
    } else if (action === "revoke/preview") {
      const r = object(v, ["deviceId"]);
      deviceId(r.deviceId);
    } else if (action === "execute") {
      const r = object(v, ["planId", "key", "confirm"]);
      hex(r.planId);
      if (
        typeof r.key !== "string" ||
        !/^k-[a-f0-9]{32}$/.test(r.key) ||
        r.confirm !== true
      )
        return false;
    } else if (action === "cancel" || action === "receipt") {
      hex(object(v, ["planId"]).planId);
    } else if (action === "devices") {
      const r = object(v, ["offset", "version"]);
      integer(r.offset, 0, 10000);
      integer(r.version);
    } else return false;
    return true;
  } catch {
    return false;
  }
}
