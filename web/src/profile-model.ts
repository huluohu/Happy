import { ReadEpoch } from "./request-gate.ts";
import { resolveOutcome } from "./outcome.ts";
export interface SessionSelection {
  mode: "one" | "others";
  targetId: string;
  ids: string[];
  actorSelected: boolean;
}
export interface ProfileReceipt {
  sessionSelection?: SessionSelection;
  id: string;
  planId: string;
  status: string;
  code?: string;
  at: string;
}
export interface ProfileState {
  username: string;
  displayName: string;
  revision: number;
  identityVersion: number;
  jobs: ProfileReceipt[];
  more: boolean;
}
export interface ProfileAccount {
  id: string;
  username: string;
  displayName: string;
  role: "owner" | "viewer";
  scoped: boolean;
  serviceNames: string[];
  disabled: boolean;
  deleted: false;
  revision: number;
  authVersion: number;
}
export interface AccountPlan {
  id: string;
  actor: string;
  operation: "identity.profile";
  version: number;
  identityVersion: number;
  before: ProfileAccount;
  after: ProfileAccount;
  expires: string;
  digest: string;
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("profile_request_failed");
  return value as Record<string, unknown>;
}
function counter(value: unknown, min = 1): value is number {
  return (
    typeof value === "number" && Number.isSafeInteger(value) && value >= min
  );
}
function textName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    !!value.trim() &&
    Array.from(value).length <= 80 &&
    !/[\p{C}\p{Zl}\p{Zp}]/u.test(value)
  );
}
function username(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9][a-z0-9_-]{2,47}$/.test(value);
}
function hex(value: unknown, length: number): value is string {
  return (
    typeof value === "string" &&
    value.length === length &&
    /^[a-f0-9]+$/.test(value)
  );
}
function date(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 64 &&
    Number.isFinite(Date.parse(value))
  );
}
export function profilePayload(displayName: string, currentPassword: string) {
  if (!textName(displayName)) throw new Error("identity_invalid");
  if (
    !currentPassword ||
    new TextEncoder().encode(currentPassword).length > 1024
  )
    throw new Error("profile_password_required");
  return { operation: "profile" as const, displayName, currentPassword };
}
export function parseProfileState(value: unknown): ProfileState {
  const v = object(value);
  if (
    !username(v.username) ||
    !textName(v.displayName) ||
    !counter(v.revision) ||
    !counter(v.identityVersion) ||
    typeof v.more !== "boolean" ||
    !Array.isArray(v.jobs) ||
    v.jobs.length > 20
  )
    throw new Error("profile_request_failed");
  const jobs = v.jobs.map((item) => {
    const j = object(item);
    if (
      !hex(j.id, 48) ||
      !hex(j.planId, 48) ||
      !["running", "succeeded", "failed", "unknown", "redacted"].includes(
        j.status as string,
      ) ||
      !date(j.at) ||
      (j.code !== undefined &&
        !["", "persistence_uncertain", "interrupted", "redacted"].includes(
          j.code as string,
        ))
    )
      throw new Error("profile_request_failed");
    return {
      id: j.id,
      planId: j.planId,
      status: j.status as string,
      at: j.at,
      ...(typeof j.code === "string" ? { code: j.code } : {}),
    };
  });
  return {
    username: v.username,
    displayName: v.displayName,
    revision: v.revision,
    identityVersion: v.identityVersion,
    jobs,
    more: v.more,
  };
}
export function parseManagedAccount(
  value: unknown,
  allowDisabled = false,
): ProfileAccount {
  const a = object(value);
  if (
    !hex(a.id, 64) ||
    !username(a.username) ||
    !textName(a.displayName) ||
    (a.role !== "owner" && a.role !== "viewer") ||
    typeof a.scoped !== "boolean" ||
    (allowDisabled ? typeof a.disabled !== "boolean" : a.disabled !== false) ||
    a.deleted !== false ||
    !counter(a.revision) ||
    !counter(a.authVersion) ||
    a.authVersion > a.revision ||
    !Array.isArray(a.serviceNames) ||
    a.serviceNames.length > 128 ||
    a.serviceNames.some(
      (n) =>
        typeof n !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(n),
    ) ||
    new Set(a.serviceNames).size !== a.serviceNames.length ||
    (!a.scoped && a.serviceNames.length)
  )
    throw new Error("profile_request_failed");
  return {
    id: a.id,
    username: a.username,
    displayName: a.displayName,
    role: a.role,
    scoped: a.scoped,
    serviceNames: [...a.serviceNames],
    disabled: a.disabled as boolean,
    deleted: false,
    revision: a.revision,
    authVersion: a.authVersion,
  };
}
export function parseProfilePlan(
  value: unknown,
  name: string,
  profile: ProfileState,
  version: number,
  identityVersion: number,
): AccountPlan {
  const v = object(value),
    before = parseManagedAccount(v.before),
    after = parseManagedAccount(v.after);
  if (
    !hex(v.id, 48) ||
    v.actor !== before.id ||
    v.operation !== "identity.profile" ||
    !hex(v.digest, 64) ||
    !date(v.expires) ||
    !counter(v.version, 0) ||
    !counter(v.identityVersion) ||
    v.version !== version ||
    v.identityVersion !== identityVersion ||
    profile.identityVersion !== identityVersion
  )
    throw new Error("identity_conflict");
  if (
    before.username !== profile.username ||
    before.displayName !== profile.displayName ||
    before.revision !== profile.revision ||
    after.displayName !== name ||
    after.revision !== before.revision + 1 ||
    after.id !== before.id ||
    after.username !== before.username ||
    after.role !== before.role ||
    after.scoped !== before.scoped ||
    after.authVersion !== before.authVersion ||
    JSON.stringify(after.serviceNames) !== JSON.stringify(before.serviceNames)
  )
    throw new Error("profile_request_failed");
  return {
    id: v.id,
    actor: before.id,
    operation: "identity.profile",
    version: v.version,
    identityVersion: v.identityVersion,
    before,
    after,
    expires: v.expires,
    digest: v.digest,
  };
}
export interface ProfileTicket {
  generation: number;
  version: number;
  identityVersion: number;
  name: string;
}
export class ProfileGate {
  private epoch = new ReadEpoch();
  begin(version: number, identityVersion: number, name: string): ProfileTicket {
    return { generation: this.epoch.begin(), version, identityVersion, name };
  }
  invalidate() {
    this.epoch.invalidate();
  }
  accepts(
    request: ProfileTicket,
    version: number,
    identityVersion: number,
    name: string,
  ) {
    return (
      this.epoch.accepts(request.generation) &&
      request.version === version &&
      request.identityVersion === identityVersion &&
      request.name === name
    );
  }
}
export function profileOutcome(id: string, value: unknown) {
  if (!value || typeof value !== "object") return "unknown";
  const j = value as { planId?: unknown; status?: unknown };
  return resolveOutcome(id, [
    {
      planId: typeof j.planId === "string" ? j.planId : "",
      status: typeof j.status === "string" ? j.status : "",
    },
  ]);
}
