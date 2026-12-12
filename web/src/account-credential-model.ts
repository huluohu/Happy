import { parseManagedAccount, type ProfileAccount } from "./profile-model.ts";
export type CredentialDraft =
  | {
      operation: "create";
      username: string;
      displayName: string;
      role: "owner" | "viewer";
      scoped: boolean;
      serviceNames: string[];
      disabled: boolean;
    }
  | { operation: "password"; targetId: string };
export interface CredentialPlan {
  id: string;
  actor: string;
  operation: "identity.create" | "identity.password";
  version: number;
  identityVersion: number;
  before: ProfileAccount | null;
  after: ProfileAccount;
  passwordPolicy: string;
  digest: string;
  expires: string;
}
const fail = () => new Error("account_credential_failed");
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && v.length === n && /^[a-f0-9]+$/.test(v);
function wellFormed(value: string) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const low = value.charCodeAt(++i);
      if (!(low >= 0xdc00 && low <= 0xdfff)) return false;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}
function password(value: string, admission: boolean) {
  if (
    !value ||
    !wellFormed(value) ||
    new TextEncoder().encode(value).length > 1024
  )
    throw new Error("password_invalid");
  const length = Array.from(value.normalize("NFC")).length;
  if (admission && (length < 15 || length > 128))
    throw new Error("password_invalid");
}
export function credentialPayload(
  draft: CredentialDraft,
  currentPassword: string,
  newPassword: string,
  confirmPassword: string,
  availableServices: string[],
) {
  password(currentPassword, false);
  password(newPassword, true);
  password(confirmPassword, true);
  if (newPassword !== confirmPassword) throw new Error("password_confirmation");
  if (draft.operation === "password") {
    if (!hex(draft.targetId, 64)) throw fail();
    return {
      operation: "password" as const,
      targetId: draft.targetId,
      currentPassword,
      newPassword,
      confirmPassword,
    };
  }
  if (
    !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(draft.username) ||
    !draft.displayName.trim() ||
    Array.from(draft.displayName).length > 80 ||
    /[\p{C}\p{Zl}\p{Zp}]/u.test(draft.displayName) ||
    (draft.role !== "owner" && draft.role !== "viewer") ||
    typeof draft.scoped !== "boolean" ||
    typeof draft.disabled !== "boolean" ||
    draft.serviceNames.length > 128 ||
    new Set(draft.serviceNames).size !== draft.serviceNames.length ||
    (!draft.scoped && draft.serviceNames.length)
  )
    throw new Error("identity_invalid");
  for (const name of draft.serviceNames)
    if (!availableServices.includes(name))
      throw new Error("scope_service_missing");
  return {
    operation: "create" as const,
    username: draft.username,
    displayName: draft.displayName,
    role: draft.role,
    scoped: draft.scoped,
    serviceNames: [...draft.serviceNames],
    disabled: draft.disabled,
    currentPassword,
    newPassword,
    confirmPassword,
  };
}
function emptyBefore(value: unknown) {
  if (!value || typeof value !== "object") return false;
  const a = value as Record<string, unknown>;
  return (
    a.id === "" &&
    a.username === "" &&
    a.displayName === "" &&
    a.role === "" &&
    a.scoped === false &&
    a.disabled === false &&
    a.deleted === false &&
    a.revision === 0 &&
    a.authVersion === 0 &&
    Array.isArray(a.serviceNames) &&
    a.serviceNames.length === 0
  );
}
export function parseCredentialPlan(
  value: unknown,
  draft: CredentialDraft,
  target: ProfileAccount | null,
  version: number,
  identityVersion: number,
  policy: string,
): CredentialPlan {
  const v = value as CredentialPlan;
  if (
    !v ||
    typeof v !== "object" ||
    !hex(v.id, 48) ||
    !hex(v.actor, 64) ||
    !hex(v.digest, 64) ||
    !hex(v.passwordPolicy, 64) ||
    v.passwordPolicy !== policy ||
    v.version !== version ||
    v.identityVersion !== identityVersion ||
    typeof v.expires !== "string" ||
    v.expires.length > 64 ||
    !Number.isFinite(Date.parse(v.expires))
  )
    throw fail();
  const after = parseManagedAccount(v.after, true);
  let before: ProfileAccount | null = null;
  if (draft.operation === "create") {
    if (
      v.operation !== "identity.create" ||
      !emptyBefore(v.before) ||
      after.username !== draft.username ||
      after.displayName !== draft.displayName ||
      after.role !== draft.role ||
      after.scoped !== draft.scoped ||
      after.disabled !== draft.disabled ||
      JSON.stringify(after.serviceNames) !==
        JSON.stringify(draft.serviceNames) ||
      after.revision !== 1 ||
      after.authVersion !== 1
    )
      throw fail();
  } else {
    before = parseManagedAccount(v.before, true);
    if (
      v.operation !== "identity.password" ||
      !target ||
      before.id !== draft.targetId ||
      JSON.stringify(before) !== JSON.stringify(target) ||
      JSON.stringify(after) !==
        JSON.stringify({
          ...before,
          revision: before.revision + 1,
          authVersion: before.authVersion + 1,
        })
    )
      throw fail();
  }
  return {
    id: v.id,
    actor: v.actor,
    operation:
      draft.operation === "create" ? "identity.create" : "identity.password",
    version,
    identityVersion,
    before,
    after,
    passwordPolicy: policy,
    digest: v.digest,
    expires: v.expires,
  };
}

// A credential receipt must describe the reviewed change, not a
// same-ID status from another credential operation or an ambiguous projection.
export function credentialOutcome(
  plan: CredentialPlan,
  jobs: unknown[],
): "succeeded" | "failed" | "unknown" {
  if (
    plan.operation !== "identity.create" &&
    plan.operation !== "identity.password"
  )
    return "unknown";
  const matching = jobs.filter(
    (row) =>
      !!row &&
      typeof row === "object" &&
      (row as { planId?: unknown }).planId === plan.id,
  );
  if (matching.length !== 1) return "unknown";
  const job = matching[0] as {
    id?: unknown;
    operation?: unknown;
    digest?: unknown;
    version?: unknown;
    status?: unknown;
  };
  return hex(job.id, 48) &&
    job.operation === plan.operation &&
    job.digest === plan.digest &&
    job.version === plan.version &&
    (job.status === "succeeded" || job.status === "failed")
    ? job.status
    : "unknown";
}
