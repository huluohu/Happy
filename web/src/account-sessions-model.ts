import {
  parseManagedAccount,
  parseProfileState,
  type ProfileAccount,
  type ProfileReceipt,
  type AccountPlan,
  type SessionSelection,
} from "./profile-model.ts";
import { accessPayload, parseAccessPlan } from "./account-access-model.ts";
export interface SessionsState {
  account: ProfileAccount;
  identityVersion: number;
  sessions: {
    id: string;
    current: boolean;
    createdAt: string;
    expiresAt: string;
  }[];
  jobs: ProfileReceipt[];
  more: boolean;
}
export type SessionMode = "one" | "others" | "all";
export type SessionPlan = Omit<AccountPlan, "operation"> & {
  operation:
    | "identity.sessions.self"
    | "identity.sessions.admin"
    | "identity.sessions.selected.self"
    | "identity.sessions.selected.admin";
  sessionSelection?: SessionSelection;
};
export function parseSessionsState(value: unknown): SessionsState {
  const v = value as SessionsState;
  if (!v || !Array.isArray(v.sessions) || v.sessions.length > 32)
    throw new Error("account_access_failed");
  const account = parseManagedAccount(v.account, true);
  const recent = parseProfileState({
    ...v,
    username: account.username,
    displayName: account.displayName,
    revision: account.revision,
  });
  const sessions = v.sessions.map((s) => {
    if (
      !s ||
      !/^[a-f0-9]{48}$/.test(s.id) ||
      typeof s.current !== "boolean" ||
      typeof s.createdAt !== "string" ||
      typeof s.expiresAt !== "string" ||
      s.createdAt.length > 64 ||
      s.expiresAt.length > 64 ||
      !Number.isFinite(Date.parse(s.createdAt)) ||
      Date.parse(s.expiresAt) - Date.parse(s.createdAt) !== 1800000
    )
      throw new Error("account_access_failed");
    return {
      id: s.id,
      current: s.current,
      createdAt: s.createdAt,
      expiresAt: s.expiresAt,
    };
  });
  if (
    new Set(sessions.map((s) => s.id)).size !== sessions.length ||
    sessions.filter((s) => s.current).length > 1
  )
    throw new Error("account_access_failed");
  return {
    account,
    identityVersion: recent.identityVersion,
    sessions,
    jobs: recent.jobs.map((job, index) => ({
      ...job,
      ...(v.jobs[index].sessionSelection !== undefined
        ? {
            sessionSelection: parseSessionSelection(
              v.jobs[index].sessionSelection,
            ),
          }
        : {}),
    })),
    more: recent.more,
  };
}
export function sessionRevokePayload(
  targetId: string,
  currentPassword: string,
) {
  accessPayload(targetId, "viewer", false, currentPassword);
  return { operation: "sessions" as const, targetId, currentPassword };
}
export function parseSessionPlan(
  value: unknown,
  before: ProfileAccount,
  actorID: string,
  version: number,
  identityVersion: number,
): SessionPlan {
  const v = value as SessionPlan,
    operation =
      before.id === actorID
        ? "identity.sessions.self"
        : "identity.sessions.admin";
  if (!v || v.operation !== operation || v.actor !== actorID)
    throw new Error("account_access_failed");
  return {
    ...parseAccessPlan(
      { ...v, operation: "identity.access" },
      before,
      before.role,
      before.disabled,
      version,
      identityVersion,
    ),
    operation,
  };
}

export function parseSessionSelection(value: unknown): SessionSelection {
  const s = value as SessionSelection;
  if (
    !s ||
    (s.mode !== "one" && s.mode !== "others") ||
    !/^[a-f0-9]{64}$/.test(s.targetId) ||
    !Array.isArray(s.ids) ||
    s.ids.length < 1 ||
    s.ids.length > 31 ||
    s.ids.some((id) => typeof id !== "string" || !/^[a-f0-9]{48}$/.test(id)) ||
    new Set(s.ids).size !== s.ids.length ||
    typeof s.actorSelected !== "boolean" ||
    (s.mode === "one" && s.ids.length !== 1) ||
    (s.mode === "others" && s.actorSelected)
  )
    throw new Error("account_access_failed");
  return {
    mode: s.mode,
    targetId: s.targetId,
    ids: [...s.ids],
    actorSelected: s.actorSelected,
  };
}
export function selectiveSessionPayload(
  targetId: string,
  mode: Exclude<SessionMode, "all">,
  sessionId: string,
  currentPassword: string,
) {
  accessPayload(targetId, "viewer", false, currentPassword);
  if (
    (mode !== "one" && mode !== "others") ||
    (mode === "one" && !/^[a-f0-9]{48}$/.test(sessionId)) ||
    (mode === "others" && sessionId !== "")
  )
    throw new Error("session_selection_conflict");
  return {
    operation: "sessions-selective" as const,
    targetId,
    mode,
    currentPassword,
    ...(mode === "one" ? { sessionId } : {}),
  };
}
export function parseSelectiveSessionPlan(
  value: unknown,
  source: SessionsState,
  actorID: string,
  version: number,
  identityVersion: number,
  mode: Exclude<SessionMode, "all">,
  sessionId: string,
): SessionPlan {
  const v = value as SessionPlan;
  const operation =
    source.account.id === actorID
      ? "identity.sessions.selected.self"
      : "identity.sessions.selected.admin";
  const now = Date.now();
  if (
    !v ||
    v.operation !== operation ||
    v.actor !== actorID ||
    !/^[a-f0-9]{48}$/.test(v.id) ||
    !/^[a-f0-9]{64}$/.test(v.digest) ||
    v.version !== version ||
    v.identityVersion !== identityVersion ||
    source.identityVersion !== identityVersion ||
    typeof v.expires !== "string" ||
    !Number.isFinite(Date.parse(v.expires)) ||
    Date.parse(v.expires) <= now ||
    Date.parse(v.expires) > now + 180000
  )
    throw new Error("account_access_failed");
  const before = parseManagedAccount(v.before, true),
    after = parseManagedAccount(v.after, true),
    selection = parseSessionSelection(v.sessionSelection);
  const current = source.sessions.find((s) => s.current),
    selected = source.sessions.filter((s) =>
      mode === "one" ? s.id === sessionId : !s.current,
    );
  if (
    JSON.stringify(before) !== JSON.stringify(source.account) ||
    JSON.stringify(after) !== JSON.stringify(before) ||
    selection.mode !== mode ||
    selection.targetId !== before.id ||
    (mode === "others" &&
      (before.id !== actorID || !current || sessionId !== "")) ||
    !selected.length ||
    selected.some(
      (s) =>
        Date.parse(s.expiresAt) <= now ||
        Date.parse(v.expires) > Date.parse(s.expiresAt),
    ) ||
    JSON.stringify(selection.ids) !==
      JSON.stringify(selected.map((s) => s.id).sort()) ||
    selection.actorSelected !== selected.some((s) => s.current) ||
    (current && Date.parse(v.expires) > Date.parse(current.expiresAt))
  )
    throw new Error("session_selection_conflict");
  return {
    id: v.id,
    actor: v.actor,
    operation,
    version,
    identityVersion,
    before,
    after,
    expires: v.expires,
    digest: v.digest,
    sessionSelection: selection,
  };
}

// Both the native execute job and the account-specific history preserve the
// captured selection. Never infer it from the UI or from a plan ID alone.
export function sessionRevokeOutcome(approval: SessionPlan, jobs: unknown[]) {
  type Receipt = Partial<ProfileReceipt> & {
    operation?: string;
    digest?: string;
    version?: number;
  };
  const matching = jobs.filter(
    (j): j is Receipt =>
      !!j && typeof j === "object" && (j as Receipt).planId === approval.id,
  );
  const job = matching[0];
  if (
    matching.length !== 1 ||
    !job ||
    typeof job.id !== "string" ||
    !/^[a-f0-9]{48}$/.test(job.id) ||
    (job.operation !== undefined && job.operation !== approval.operation) ||
    (job.digest !== undefined && job.digest !== approval.digest) ||
    (job.version !== undefined && job.version !== approval.version)
  )
    return "unknown";
  const expected = approval.sessionSelection;
  if (!!expected !== (job.sessionSelection !== undefined)) return "unknown";
  if (expected) {
    try {
      const seen = parseSessionSelection(job.sessionSelection);
      if (
        seen.mode !== expected.mode ||
        seen.targetId !== expected.targetId ||
        seen.actorSelected !== expected.actorSelected ||
        seen.ids.length !== expected.ids.length ||
        seen.ids.some((id, index) => id !== expected.ids[index])
      )
        return "unknown";
    } catch {
      return "unknown";
    }
  }
  return job.status === "succeeded" || job.status === "failed"
    ? job.status
    : "unknown";
}
