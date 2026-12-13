import {
  parseManagedAccount,
  type ProfileAccount,
  type AccountPlan,
} from "./profile-model.ts";
// The three account cancellation routes return precisely {"ok":true}.
// A generic successful HTTP response does not retire the owner's review.
export function confirmsAccountCancellation(reply: unknown): boolean {
  return (
    !!reply &&
    typeof reply === "object" &&
    !Array.isArray(reply) &&
    Object.keys(reply).length === 1 &&
    Object.hasOwn(reply, "ok") &&
    (reply as { ok: unknown }).ok === true
  );
}

export interface AccountsState {
  canWriteCredentials: boolean;
  passwordPolicy?: { fingerprint: string; source: string; license: string };
  accounts: ProfileAccount[];
  identityVersion: number;
}
export type AccessPlan = Omit<AccountPlan, "operation"> & {
  operation: "identity.access";
};
const fail = () => new Error("account_access_failed");
const hex = (v: unknown, n: number): v is string =>
  typeof v === "string" && v.length === n && /^[a-f0-9]+$/.test(v);
export function accessPayload(
  targetId: string,
  role: string,
  disabled: boolean,
  currentPassword: string,
) {
  if (
    !hex(targetId, 64) ||
    (role !== "owner" && role !== "viewer") ||
    typeof disabled !== "boolean"
  )
    throw fail();
  if (
    !currentPassword ||
    new TextEncoder().encode(currentPassword).length > 1024
  )
    throw new Error("profile_password_required");
  return {
    operation: "access" as const,
    targetId,
    role: role as "owner" | "viewer",
    disabled,
    currentPassword,
  };
}
export function parseAccountsState(value: unknown): AccountsState {
  const v = value as AccountsState;
  if (
    !v ||
    typeof v !== "object" ||
    !Number.isSafeInteger(v.identityVersion) ||
    v.identityVersion < 1 ||
    !Array.isArray(v.accounts) ||
    v.accounts.length > 128
  )
    throw fail();
  const accounts = v.accounts.map((a) => parseManagedAccount(a, true));
  if (
    new Set(accounts.map((a) => a.id)).size !== accounts.length ||
    new Set(accounts.map((a) => a.username)).size !== accounts.length
  )
    throw fail();
  const ready = v.canWriteCredentials === true;
  if (
    v.canWriteCredentials !== undefined &&
    typeof v.canWriteCredentials !== "boolean"
  )
    throw fail();
  let policy: AccountsState["passwordPolicy"];
  if (ready) {
    const p = v.passwordPolicy;
    if (
      !p ||
      !hex(p.fingerprint, 64) ||
      ![p.source, p.license].every(
        (label) =>
          typeof label === "string" &&
          !!label.trim() &&
          Array.from(label).length <= 256 &&
          !/[\p{C}\p{Zl}\p{Zp}]/u.test(label),
      )
    )
      throw fail();
    policy = {
      fingerprint: p.fingerprint,
      source: p.source,
      license: p.license,
    };
  }
  return {
    identityVersion: v.identityVersion,
    accounts,
    canWriteCredentials: ready,
    ...(policy ? { passwordPolicy: policy } : {}),
  };
}
export function parseAccessPlan(
  value: unknown,
  before: ProfileAccount,
  role: string,
  disabled: boolean,
  version: number,
  identityVersion: number,
): AccessPlan {
  const v = value as AccessPlan;
  if (
    !v ||
    typeof v !== "object" ||
    !hex(v.id, 48) ||
    !hex(v.actor, 64) ||
    v.operation !== "identity.access" ||
    !hex(v.digest, 64) ||
    typeof v.expires !== "string" ||
    !Number.isFinite(Date.parse(v.expires)) ||
    v.version !== version ||
    v.identityVersion !== identityVersion
  )
    throw fail();
  const actualBefore = parseManagedAccount(v.before, true),
    after = parseManagedAccount(v.after, true);
  if (
    JSON.stringify(actualBefore) !== JSON.stringify(before) ||
    JSON.stringify(after) !==
      JSON.stringify({
        ...before,
        role,
        disabled,
        revision: before.revision + 1,
        authVersion: before.authVersion + 1,
      })
  )
    throw fail();
  return { ...v, before: actualBefore, after };
}

export function accountRoute<T extends string>(
  route: T,
  capabilities: { canManageAccounts?: boolean; canEditProfile?: boolean },
): T | "overview" {
  if (
    ([
      "accounts",
      "auth",
      "dlna",
      "webdav",
      "rclone",
      "ftp",
      "terminal",
      "identity",
      "docker",
      "cloudflare",
    ].includes(route) &&
      capabilities.canManageAccounts !== true) ||
    ((route === "profile" || route === "sessions" || route === "passkey") &&
      capabilities.canEditProfile !== true)
  )
    return "overview";
  return route;
}

export type ScopePlan = Omit<AccountPlan, "operation"> & {
  operation: "identity.scope";
};
export function scopePayload(
  targetId: string,
  scoped: boolean,
  serviceNames: string[],
  currentPassword: string,
  available: string[],
) {
  accessPayload(targetId, "viewer", false, currentPassword);
  if (
    typeof scoped !== "boolean" ||
    !Array.isArray(serviceNames) ||
    serviceNames.length > 128 ||
    (!scoped && serviceNames.length > 0) ||
    new Set(serviceNames).size !== serviceNames.length ||
    serviceNames.some(
      (n) =>
        !available.includes(n) || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(n),
    )
  )
    throw fail();
  return {
    operation: "scope" as const,
    targetId,
    scoped,
    serviceNames: [...serviceNames],
    currentPassword,
  };
}
export function parseScopePlan(
  value: unknown,
  before: ProfileAccount,
  scoped: boolean,
  serviceNames: string[],
  version: number,
  identityVersion: number,
): ScopePlan {
  const v = value as ScopePlan;
  if (!v || v.operation !== "identity.scope") throw fail();
  // Reuse the exact common plan/version/identity and immutable-field validation.
  const expected = { ...before, scoped, serviceNames: [...serviceNames] };
  const parsed = parseAccessPlan(
    { ...v, operation: "identity.access", before: expected },
    expected,
    before.role,
    before.disabled,
    version,
    identityVersion,
  );
  const actualBefore = parseManagedAccount(v.before, true);
  if (JSON.stringify(actualBefore) !== JSON.stringify(before)) throw fail();
  return { ...parsed, operation: "identity.scope", before: actualBefore };
}

export interface AccessEditReceipt {
  id: string;
  status: "succeeded" | "failed";
}

// Direct replies and the authorized recent-job projection carry the same
// operation, digest and version. The projection pseudonymizes the actor.
export function accessEditReceipt(
  plan: AccessPlan | ScopePlan,
  jobs: unknown[],
): AccessEditReceipt | null {
  const matching = jobs.filter(
    (v) =>
      !!v &&
      typeof v === "object" &&
      (v as { planId?: unknown }).planId === plan.id,
  );
  if (matching.length !== 1) return null;
  const job = matching[0] as {
    id?: unknown;
    status?: unknown;
    operation?: unknown;
    version?: unknown;
    digest?: unknown;
  };
  return hex(job.id, 48) &&
    job.operation === plan.operation &&
    job.version === plan.version &&
    job.digest === plan.digest &&
    (job.status === "succeeded" || job.status === "failed")
    ? { id: job.id, status: job.status }
    : null;
}
