import { ApiError, request } from "../../app/api";

/** A member of this instance, as the server projects it. */
export interface Member {
  id: string;
  username: string;
  displayName: string;
  role: "owner" | "viewer";
  scoped: boolean;
  serviceNames: string[];
  disabled: boolean;
  revision: number;
}

export interface AccountsState {
  canWriteCredentials: boolean;
  accounts: Member[];
  identityVersion: number;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;
const isText = (value: unknown): value is string => typeof value === "string";
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseMember(value: unknown): Member {
  const invalid = () => new Error("member_invalid");
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isText(value.username) ||
    !isText(value.displayName)
  )
    throw invalid();
  if (
    (value.role !== "owner" && value.role !== "viewer") ||
    !isFlag(value.disabled) ||
    !isFlag(value.scoped)
  )
    throw invalid();
  if (
    !isCount(value.revision) ||
    !Array.isArray(value.serviceNames) ||
    !value.serviceNames.every(isText)
  )
    throw invalid();
  return {
    id: value.id,
    username: value.username,
    displayName: value.displayName,
    role: value.role,
    scoped: value.scoped,
    serviceNames: [...value.serviceNames],
    disabled: value.disabled,
    revision: value.revision,
  };
}

export function parseAccountsState(value: unknown): AccountsState {
  if (
    !isRecord(value) ||
    !isFlag(value.canWriteCredentials) ||
    !Array.isArray(value.accounts) ||
    !isCount(value.identityVersion)
  ) {
    throw new Error("accounts_invalid");
  }
  return {
    canWriteCredentials: value.canWriteCredentials,
    accounts: value.accounts.map(parseMember),
    identityVersion: value.identityVersion,
  };
}

export function fetchAccounts(): Promise<AccountsState> {
  return request<unknown>("/api/account/list").then(parseAccountsState);
}

/** What a reviewed change promises: before and after, bound to a version. */
export interface AccountPlan {
  id: string;
  operation: string;
  identityVersion: number;
}

export function parseAccountPlan(value: unknown): AccountPlan {
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isText(value.operation) ||
    !isCount(value.identityVersion)
  ) {
    throw new Error("account_plan_invalid");
  }
  return {
    id: value.id,
    operation: value.operation,
    identityVersion: value.identityVersion,
  };
}

export interface PlanBody {
  operation: string;
  mode?: string;
  sessionId?: string;
  targetId?: string;
  username?: string;
  displayName?: string;
  role?: string;
  disabled?: boolean;
  scoped?: boolean;
  serviceNames?: string[];
  currentPassword?: string;
  newPassword?: string;
  confirmPassword?: string;
}

/** Asks the server to review a change; the answer is what is committed. */
export function previewAccount(
  family: string,
  body: PlanBody,
): Promise<AccountPlan> {
  return request<unknown>(`/api/account/${family}-preview`, {
    method: "POST",
    body,
  }).then(parseAccountPlan);
}

/** Commits a reviewed plan. The key is the client's own receipt handle. */
export function executeAccount(
  family: string,
  plan: AccountPlan,
): Promise<unknown> {
  return request(`/api/account/${family}-execute`, {
    method: "POST",
    body: { planId: plan.id, key: `${plan.id}-console`, confirm: true },
  });
}

/** Drops a plan that was reviewed but not committed. */
export function cancelAccount(
  family: string,
  planId: string,
): Promise<unknown> {
  return request(`/api/account/${family}-cancel`, {
    method: "POST",
    body: { planId },
  });
}

/** One session of one member, as the server lists it. */
export interface SessionView {
  id: string;
  current: boolean;
  createdAt: string;
  expiresAt: string;
}

export interface SessionSubject {
  account: Member;
  sessions: SessionView[];
  identityVersion: number;
}

function parseSession(value: unknown): SessionView {
  if (
    !isRecord(value) ||
    !isText(value.id) ||
    !isFlag(value.current) ||
    !isText(value.createdAt) ||
    !isText(value.expiresAt)
  ) {
    throw new Error("session_invalid");
  }
  return {
    id: value.id,
    current: value.current,
    createdAt: value.createdAt,
    expiresAt: value.expiresAt,
  };
}

export function parseSessionSubject(value: unknown): SessionSubject {
  if (
    !isRecord(value) ||
    !Array.isArray(value.sessions) ||
    !isCount(value.identityVersion)
  ) {
    throw new Error("sessions_invalid");
  }
  return {
    account: parseMember(value.account),
    sessions: value.sessions.map(parseSession),
    identityVersion: value.identityVersion,
  };
}

export function fetchSessions(memberId: string): Promise<SessionSubject> {
  // The server reads a bare path as the signed-in member's own sessions;
  // a member is named with the accountId query alone.
  const path =
    memberId === ""
      ? "/api/account/sessions"
      : `/api/account/sessions?accountId=${encodeURIComponent(memberId)}`;
  return request<unknown>(path).then(parseSessionSubject);
}

/** The signed-in member's own projection. */
export interface OwnProfile {
  username: string;
  displayName: string;
  revision: number;
}

export function parseOwnProfile(value: unknown): OwnProfile {
  if (
    !isRecord(value) ||
    !isText(value.username) ||
    !isText(value.displayName) ||
    !isCount(value.revision)
  ) {
    throw new Error("profile_invalid");
  }
  return {
    username: value.username,
    displayName: value.displayName,
    revision: value.revision,
  };
}

export function fetchOwnProfile(): Promise<OwnProfile> {
  return request<unknown>("/api/account/profile").then(parseOwnProfile);
}

/** Instance settings, as an owner reads and writes them. */
export interface Settings {
  instanceName: string;
  appearance: {
    theme: "system" | "light" | "dark";
    brand: "jize" | "molin" | "cangqiu" | "yaolu";
  };
  language: string;
  passwordMinLength: number;
}

const themes = ["system", "light", "dark"] as const;
const brands = ["jize", "molin", "cangqiu", "yaolu"] as const;

export function parseSettings(value: unknown): Settings {
  const invalid = () => new Error("settings_invalid");
  if (
    !isRecord(value) ||
    !isText(value.instanceName) ||
    !isText(value.language) ||
    !isCount(value.passwordMinLength)
  )
    throw invalid();
  if (
    !isRecord(value.appearance) ||
    !isText(value.appearance.theme) ||
    !isText(value.appearance.brand)
  )
    throw invalid();
  if (
    !(themes as readonly unknown[]).includes(value.appearance.theme) ||
    !(brands as readonly unknown[]).includes(value.appearance.brand)
  )
    throw invalid();
  return {
    instanceName: value.instanceName,
    appearance: {
      theme: value.appearance.theme as Settings["appearance"]["theme"],
      brand: value.appearance.brand as Settings["appearance"]["brand"],
    },
    language: value.language,
    passwordMinLength: value.passwordMinLength,
  };
}

export function fetchSettings(): Promise<Settings> {
  return request<unknown>("/api/settings").then(parseSettings);
}

export function saveSettings(settings: Settings): Promise<Settings> {
  return request<unknown>("/api/settings", {
    method: "PUT",
    body: settings,
  }).then(parseSettings);
}

/** What a refused account operation says, in the interface's own words. */
export function accountProblem(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "reauth_failed":
        return "accounts.error.reauth_failed";
      case "identity_conflict":
        return "accounts.error.identity_conflict";
      case "username_exists":
        return "accounts.error.username_exists";
      case "identity_unchanged":
        return "accounts.error.identity_unchanged";
      case "identity_invalid":
        return "accounts.error.identity_invalid";
      case "account_missing":
        return "accounts.error.account_missing";
      case "invalid_input":
        return "accounts.error.invalid_input";
      case "password_invalid":
        return "accounts.error.password_invalid";
      case "password_blocked":
        return "accounts.error.password_blocked";
      case "forbidden":
        return "accounts.error.forbidden";
      case "password_busy":
        return "common.error.busy";
    }
  }
  return sharedAccountProblem(error);
}

function sharedAccountProblem(error: unknown): string {
  if (error instanceof ApiError && error.code === "network_error")
    return "common.error.network";
  if (error instanceof ApiError && error.code === "rate_limited")
    return "common.error.rate_limited";
  return "common.error.generic";
}
