import {
  decodeBase64URL,
  passkeyClone,
  passkeyHex as hex,
  passkeyInteger as integer,
  passkeyInstant as instant,
  passkeyInvalid as invalid,
  passkeyObject as object,
  passkeyOrigin,
  passkeyText as text,
} from "./passkey-codec.ts";
export type PasskeyAction =
  | "mode"
  | "devices"
  | "login-begin"
  | "login-finish"
  | "login-cancel"
  | "enroll-begin"
  | "enroll-preview"
  | "enroll-cancel"
  | "delete-preview"
  | "execute"
  | "cancel"
  | "receipt";
export type PasskeyTransport = (
  action: PasskeyAction,
  body?: unknown,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
export type PasskeyOperation =
  | "identity.passkey.enroll"
  | "identity.passkey.delete";
export interface PasskeyDescriptor {
  type: "public-key";
  id: string;
  transports?: AuthenticatorTransport[];
}
export interface PasskeyRegistration {
  id: string;
  options: {
    publicKey: {
      rp: { id: string; name: "Happy" };
      user: { id: string; name: string; displayName: string };
      challenge: string;
      pubKeyCredParams: PublicKeyCredentialParameters[];
      timeout: 120000;
      excludeCredentials?: PasskeyDescriptor[];
      authenticatorSelection: {
        residentKey: "required";
        userVerification: "required";
      };
      attestation: "none";
    };
  };
}
export interface PasskeyAssertion {
  id: string;
  options: {
    publicKey: {
      rpId: string;
      challenge: string;
      timeout: 120000;
      allowCredentials: PasskeyDescriptor[];
      userVerification: "required";
    };
  };
}
export interface PasskeyProof {
  type: "public-key";
  id: string;
  rawId: string;
  authenticatorAttachment?: "platform" | "cross-platform";
  clientExtensionResults: Record<string, never>;
  response: {
    clientDataJSON: string;
    attestationObject?: string;
    transports?: AuthenticatorTransport[];
    authenticatorData?: string;
    signature?: string;
    userHandle?: string;
  };
}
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
  available: true;
  version: number;
  identityVersion: number;
  origin: string;
  rpId: string;
  devices: PasskeyDevice[];
}
export interface PasskeyPlan {
  id: string;
  operation: PasskeyOperation;
  actor: string;
  deviceId: string;
  label: string;
  origin: string;
  rpId: string;
  keyDigest: string;
  version: number;
  identityVersion: number;
  passkeyVersion: number;
  expires: string;
  digest: string;
}
export interface PasskeyJob {
  id: string;
  planId: string;
  actor: string;
  operation: PasskeyOperation;
  digest: string;
  version: number;
  at: string;
  status: "succeeded" | "unknown";
  code?: "persistence_uncertain" | "interrupted";
}
export interface PasskeyRecovery {
  module: "passkey";
  planId: string;
  digest: string;
  operation: PasskeyOperation;
  version: number;
  identityVersion: number;
  ownerStamp: string;
  actor: string;
  deviceId: string;
  label: string;
  origin: string;
  rpId: string;
  keyDigest: string;
  passkeyVersion: number;
  jobId: string | null;
}
export type PasskeyBrowserAdapter = {
  create: (value: unknown, signal?: AbortSignal) => Promise<PasskeyProof>;
  get: (value: unknown, signal?: AbortSignal) => Promise<PasskeyProof>;
};
const actor = (v: unknown): v is string =>
  typeof v === "string" && /^actor-[a-f0-9]{24}$/.test(v);
export const PASSKEY_TRANSPORTS = [
  "usb",
  "nfc",
  "ble",
  "internal",
  "hybrid",
  "smart-card",
] as const;
function descriptors(v: unknown): PasskeyDescriptor[] {
  if (!Array.isArray(v) || v.length > 8) return invalid();
  const ids = new Set<string>();
  return v.map((value) => {
    const o = object(value, ["type", "id"], ["transports"]);
    if (o.type !== "public-key") return invalid();
    decodeBase64URL(o.id, 1, 1024);
    if (ids.has(String(o.id))) return invalid();
    ids.add(String(o.id));
    if ("transports" in o) {
      if (
        !Array.isArray(o.transports) ||
        o.transports.length > 8 ||
        new Set(o.transports).size !== o.transports.length ||
        o.transports.some((t) => !PASSKEY_TRANSPORTS.includes(t))
      )
        return invalid();
    }
    return passkeyClone(o) as unknown as PasskeyDescriptor;
  });
}
export function decodePasskeyRegistration(
  value: unknown,
  origin: string,
): PasskeyRegistration {
  const { rpID } = passkeyOrigin(origin),
    o = object(value, ["id", "options"]),
    opts = object(o.options, ["publicKey"]),
    p = object(
      opts.publicKey,
      [
        "rp",
        "user",
        "challenge",
        "pubKeyCredParams",
        "timeout",
        "authenticatorSelection",
        "attestation",
      ],
      ["excludeCredentials"],
    ),
    rp = object(p.rp, ["id", "name"]),
    user = object(p.user, ["id", "name", "displayName"]),
    selection = object(p.authenticatorSelection, [
      "residentKey",
      "userVerification",
    ]);
  if (
    !hex(o.id, 48) ||
    rp.id !== rpID ||
    rp.name !== "Happy" ||
    !text(user.name, 3, 48) ||
    !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(user.name) ||
    !text(user.displayName, 1, 80) ||
    selection.residentKey !== "required" ||
    selection.userVerification !== "required" ||
    p.attestation !== "none" ||
    p.timeout !== 120000 ||
    !Array.isArray(p.pubKeyCredParams) ||
    p.pubKeyCredParams.length < 1 ||
    p.pubKeyCredParams.length > 10
  )
    return invalid();
  decodeBase64URL(user.id, 16, 64);
  decodeBase64URL(p.challenge, 16, 64);
  const algorithms = new Set<number>();
  for (const param of p.pubKeyCredParams) {
    const alg = object(param, ["type", "alg"]);
    if (
      alg.type !== "public-key" ||
      typeof alg.alg !== "number" ||
      ![-7, -35, -36, -257, -258, -259, -37, -38, -39, -8].includes(alg.alg) ||
      algorithms.has(alg.alg)
    )
      return invalid();
    algorithms.add(alg.alg);
  }
  if ("excludeCredentials" in p) descriptors(p.excludeCredentials);
  return passkeyClone(value) as PasskeyRegistration;
}
export function decodePasskeyAssertion(
  value: unknown,
  origin: string,
): PasskeyAssertion {
  const { rpID } = passkeyOrigin(origin),
    o = object(value, ["id", "options"]),
    opts = object(o.options, ["publicKey"]),
    p = object(opts.publicKey, [
      "rpId",
      "challenge",
      "timeout",
      "allowCredentials",
      "userVerification",
    ]);
  if (
    !hex(o.id, 48) ||
    p.rpId !== rpID ||
    p.timeout !== 120000 ||
    p.userVerification !== "required"
  )
    return invalid();
  decodeBase64URL(p.challenge, 16, 64);
  if (descriptors(p.allowCredentials).length < 1) return invalid();
  return passkeyClone(value) as PasskeyAssertion;
}
export function decodePasskeyMode(v: unknown): { available: boolean } {
  const o = object(v, ["available"]);
  if (typeof o.available !== "boolean") return invalid();
  return { available: o.available };
}
export function decodePasskeyView(
  value: unknown,
  expected: { origin: string; identityVersion: number },
): PasskeyView {
  const o = object(value, [
      "available",
      "version",
      "identityVersion",
      "origin",
      "rpId",
      "devices",
    ]),
    where = passkeyOrigin(o.origin);
  if (
    o.available !== true ||
    o.origin !== expected.origin ||
    o.rpId !== where.rpID ||
    o.identityVersion !== expected.identityVersion ||
    !integer(o.identityVersion, 1) ||
    !integer(o.version) ||
    !Array.isArray(o.devices) ||
    o.devices.length > 8
  )
    return invalid();
  const ids = new Set<string>();
  for (const value of o.devices) {
    const d = object(value, [
        "id",
        "label",
        "origin",
        "rpId",
        "active",
        "backupEligible",
        "backupState",
        "created",
        "lastUsed",
      ]),
      bound = passkeyOrigin(d.origin);
    if (
      !hex(d.id, 48) ||
      ids.has(d.id) ||
      !text(d.label, 1, 64) ||
      d.rpId !== bound.rpID ||
      typeof d.active !== "boolean" ||
      typeof d.backupEligible !== "boolean" ||
      typeof d.backupState !== "boolean" ||
      (d.backupState && !d.backupEligible) ||
      !instant(d.created) ||
      !instant(d.lastUsed) ||
      (d.active && (d.origin !== o.origin || d.rpId !== o.rpId))
    )
      return invalid();
    ids.add(d.id);
  }
  return passkeyClone(value) as PasskeyView;
}
export async function decodePasskeyPlan(
  value: unknown,
  expected: {
    operation: PasskeyOperation;
    label: string;
    deviceId?: string;
    origin: string;
    rpId: string;
    version: number;
    identityVersion: number;
    passkeyVersion: number;
  },
): Promise<PasskeyPlan> {
  const o = object(value, [
    "id",
    "operation",
    "actor",
    "deviceId",
    "label",
    "origin",
    "rpId",
    "keyDigest",
    "version",
    "identityVersion",
    "passkeyVersion",
    "expires",
    "digest",
  ]);
  if (
    !hex(o.id, 48) ||
    !actor(o.actor) ||
    !hex(o.deviceId, 48) ||
    !hex(o.keyDigest, 64) ||
    !hex(o.digest, 64) ||
    !instant(o.expires) ||
    Date.parse(o.expires) <= Date.now() ||
    Date.parse(o.expires) > Date.now() + 121000 ||
    o.operation !== expected.operation ||
    o.label !== expected.label ||
    o.origin !== expected.origin ||
    o.rpId !== expected.rpId ||
    o.version !== expected.version ||
    o.identityVersion !== expected.identityVersion ||
    o.passkeyVersion !== expected.passkeyVersion ||
    (expected.deviceId !== undefined && o.deviceId !== expected.deviceId) ||
    !integer(o.version) ||
    !integer(o.identityVersion, 1) ||
    !integer(o.passkeyVersion)
  )
    return invalid();
  passkeyOrigin(o.origin);
  if (!text(o.label, 1, 64)) return invalid();
  return passkeyClone(value) as PasskeyPlan;
}
// The original approval digest binds the PRIVATE account ID. Public Actor is a
// process pseudonym; never recompute or rewrite that opaque core digest.
export function passkeyRecoveryFromPlan(
  p: PasskeyPlan,
  ownerStamp: string,
): PasskeyRecovery {
  if (!hex(ownerStamp, 64)) return invalid();
  return {
    module: "passkey",
    planId: p.id,
    digest: p.digest,
    operation: p.operation,
    version: p.version,
    identityVersion: p.identityVersion,
    ownerStamp,
    actor: p.actor,
    deviceId: p.deviceId,
    label: p.label,
    origin: p.origin,
    rpId: p.rpId,
    keyDigest: p.keyDigest,
    passkeyVersion: p.passkeyVersion,
    jobId: null,
  };
}
export function decodePasskeyRecovery(value: unknown): PasskeyRecovery {
  const o = object(value, [
    "module",
    "planId",
    "digest",
    "operation",
    "version",
    "identityVersion",
    "ownerStamp",
    "actor",
    "deviceId",
    "label",
    "origin",
    "rpId",
    "keyDigest",
    "passkeyVersion",
    "jobId",
  ]);
  if (
    o.module !== "passkey" ||
    !hex(o.planId, 48) ||
    !hex(o.digest, 64) ||
    !["identity.passkey.enroll", "identity.passkey.delete"].includes(
      String(o.operation),
    ) ||
    !integer(o.version) ||
    !integer(o.identityVersion, 1) ||
    !integer(o.passkeyVersion) ||
    !hex(o.ownerStamp, 64) ||
    !actor(o.actor) ||
    !hex(o.deviceId, 48) ||
    !hex(o.keyDigest, 64) ||
    !text(o.label, 1, 64) ||
    (o.jobId !== null && !hex(o.jobId, 48)) ||
    passkeyOrigin(o.origin).rpID !== o.rpId
  )
    return invalid();
  return passkeyClone(value) as PasskeyRecovery;
}
export function decodePasskeyJob(
  value: unknown,
  expected?: PasskeyRecovery,
): PasskeyJob {
  const o = object(
    value,
    ["id", "planId", "actor", "operation", "digest", "version", "at", "status"],
    ["code"],
  );
  if (
    !hex(o.id, 48) ||
    !hex(o.planId, 48) ||
    !actor(o.actor) ||
    !hex(o.digest, 64) ||
    !integer(o.version) ||
    !instant(o.at) ||
    !["identity.passkey.enroll", "identity.passkey.delete"].includes(
      String(o.operation),
    ) ||
    !["succeeded", "unknown"].includes(String(o.status)) ||
    ("code" in o &&
      !["persistence_uncertain", "interrupted"].includes(String(o.code))) ||
    (o.status === "succeeded" && "code" in o) ||
    (o.status === "unknown" && !("code" in o)) ||
    (expected &&
      (o.planId !== expected.planId ||
        o.digest !== expected.digest ||
        o.operation !== expected.operation ||
        o.version !== expected.version ||
        o.actor !== expected.actor ||
        (expected.jobId !== null && o.id !== expected.jobId)))
  )
    return invalid();
  return passkeyClone(value) as PasskeyJob;
}
export function decodePasskeyReceiptJob(
  v: unknown,
  expected?: PasskeyRecovery,
): PasskeyJob | null {
  try {
    return decodePasskeyJob(v, expected);
  } catch {
    return null;
  }
}
export const passkeyReceiptDecoder =
  (expected: PasskeyRecovery) => (v: unknown) =>
    decodePasskeyReceiptJob(v, expected);
export const passkeyRecoveryKey = (e: PasskeyRecovery) =>
  JSON.stringify([
    e.module,
    e.ownerStamp,
    e.planId,
    e.digest,
    e.operation,
    e.version,
    e.identityVersion,
    e.actor,
    e.deviceId,
    e.label,
    e.origin,
    e.rpId,
    e.keyDigest,
    e.passkeyVersion,
  ]);
// Public state can discover ONE strict ID, never settle a receipt or adopt status.
export function discoverPasskeyJob(
  jobs: unknown[],
  e: PasskeyRecovery,
): { jobId: string | null; ambiguous: boolean } {
  const matches = jobs.filter(
    (v) =>
      !!v &&
      typeof v === "object" &&
      !Array.isArray(v) &&
      (v as Record<string, unknown>).planId === e.planId,
  );
  if (matches.length !== 1)
    return { jobId: null, ambiguous: matches.length > 1 };
  const job = decodePasskeyReceiptJob(matches[0], e);
  return { jobId: job?.id ?? null, ambiguous: !job };
}
export function validatePasskeyRequest(
  action: PasskeyAction,
  body?: unknown,
): void {
  if (action === "mode" || action === "devices") {
    if (body !== undefined) return invalid();
    return;
  }
  if (action === "login-begin") {
    const o = object(body, ["username"]);
    if (
      !text(o.username, 3, 48) ||
      !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(o.username)
    )
      return invalid();
    return;
  }
  if (action === "enroll-begin") {
    const o = object(body, ["currentPassword", "label"]);
    if (
      typeof o.currentPassword !== "string" ||
      o.currentPassword.length < 1 ||
      new TextEncoder().encode(o.currentPassword).length > 1024 ||
      /[\uD800-\uDFFF]/u.test(o.currentPassword) ||
      !text(o.label, 1, 64) ||
      !o.label.trim()
    )
      return invalid();
    return;
  }
  if (action === "delete-preview") {
    const o = object(body, ["deviceId", "currentPassword"]);
    if (
      !hex(o.deviceId, 48) ||
      typeof o.currentPassword !== "string" ||
      o.currentPassword.length < 1 ||
      new TextEncoder().encode(o.currentPassword).length > 1024 ||
      /[\uD800-\uDFFF]/u.test(o.currentPassword)
    )
      return invalid();
    return;
  }
  if (action === "login-finish" || action === "enroll-preview") {
    const o = object(body, ["attemptId", "response"]);
    if (!hex(o.attemptId, 48)) return invalid();
    validatePasskeyProof(
      o.response,
      action === "enroll-preview" ? "create" : "get",
    );
    return;
  }
  if (action === "execute") {
    const o = object(body, ["planId", "key", "confirm"]);
    if (
      !hex(o.planId, 48) ||
      typeof o.key !== "string" ||
      !/^k-[a-f0-9]{32}$/.test(o.key) ||
      o.confirm !== true
    )
      return invalid();
    return;
  }
  const key =
    action === "receipt"
      ? "jobId"
      : action === "cancel"
        ? "planId"
        : action === "enroll-cancel" || action === "login-cancel"
          ? "attemptId"
          : invalid();
  const o = object(body, [key]);
  if (!hex(o[key], 48)) return invalid();
}
export function validatePasskeyProof(
  value: unknown,
  kind: "create" | "get",
): PasskeyProof {
  const o = object(
    value,
    ["type", "id", "rawId", "response", "clientExtensionResults"],
    ["authenticatorAttachment"],
  );
  if (
    o.type !== "public-key" ||
    o.id !== o.rawId ||
    ("authenticatorAttachment" in o &&
      !["platform", "cross-platform"].includes(
        String(o.authenticatorAttachment),
      ))
  )
    return invalid();
  decodeBase64URL(o.id, 1, 1024);
  object(o.clientExtensionResults, []);
  const r = object(
    o.response,
    kind === "create"
      ? ["clientDataJSON", "attestationObject"]
      : ["clientDataJSON", "authenticatorData", "signature"],
    kind === "create" ? ["transports"] : ["userHandle"],
  );
  decodeBase64URL(r.clientDataJSON, 1, 4096);
  if (kind === "create") {
    decodeBase64URL(r.attestationObject, 1, 32768);
    if ("transports" in r) {
      descriptors([{ id: o.id, type: "public-key", transports: r.transports }]);
    }
  } else {
    decodeBase64URL(r.authenticatorData, 1, 2048);
    decodeBase64URL(r.signature, 1, 2048);
    if ("userHandle" in r) decodeBase64URL(r.userHandle, 1, 64);
  }
  if (new TextEncoder().encode(JSON.stringify(value)).length > 65536)
    return invalid();
  return passkeyClone(value) as PasskeyProof;
}
