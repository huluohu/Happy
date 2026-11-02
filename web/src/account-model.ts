export interface AccountProfile {
  identity: {
    label: string;
    role: "owner" | "viewer";
    kind: "bootstrap-token" | "local-account";
    username: string;
    scoped: boolean;
  };
  session: { expiresAt: string; stamp: string };
  capabilities: {
    profileEdit: boolean;
    accountsManage: boolean;
    sessionsManage: boolean;
  };
}
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("account_profile_failed");
  return value as Record<string, unknown>;
}
export function parseAccount(value: unknown): AccountProfile {
  const root = record(value),
    identity = record(root.identity),
    session = record(root.session),
    capabilities = record(root.capabilities);
  if (
    typeof identity.label !== "string" ||
    !identity.label.trim() ||
    identity.label.length > 256 ||
    Array.from(identity.label).some(
      (c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127,
    ) ||
    (identity.role !== "owner" && identity.role !== "viewer") ||
    (identity.kind !== "bootstrap-token" &&
      identity.kind !== "local-account") ||
    typeof identity.username !== "string" ||
    typeof identity.scoped !== "boolean" ||
    (identity.kind === "local-account" &&
      !/^[a-z0-9][a-z0-9_-]{2,47}$/.test(identity.username)) ||
    (identity.kind === "bootstrap-token" && identity.username !== "") ||
    typeof session.stamp !== "string" ||
    !/^[a-f0-9]{64}$/.test(session.stamp) ||
    typeof session.expiresAt !== "string" ||
    session.expiresAt.length > 64 ||
    !Number.isFinite(Date.parse(session.expiresAt)) ||
    typeof capabilities.profileEdit !== "boolean" ||
    (identity.kind === "bootstrap-token" && capabilities.profileEdit) ||
    typeof capabilities.accountsManage !== "boolean" ||
    (capabilities.accountsManage &&
      (identity.kind !== "local-account" ||
        identity.role !== "owner" ||
        identity.scoped)) ||
    typeof capabilities.sessionsManage !== "boolean" ||
    (capabilities.sessionsManage && identity.kind !== "local-account")
  )
    throw new Error("account_profile_failed");
  return {
    identity: {
      label: identity.label,
      role: identity.role,
      kind: identity.kind,
      username: identity.username,
      scoped: identity.scoped,
    },
    session: { expiresAt: session.expiresAt, stamp: session.stamp },
    capabilities: {
      profileEdit: capabilities.profileEdit,
      accountsManage: capabilities.accountsManage,
      sessionsManage: capabilities.sessionsManage,
    },
  };
}
export function accountInitial(label: string): string {
  const parts = label.match(/[\p{L}\p{N}]+/gu) ?? [];
  return (
    Array.from(
      parts
        .slice(0, 2)
        .map((p) => Array.from(p)[0])
        .join("")
        .toLocaleUpperCase("en"),
    )
      .slice(0, 2)
      .join("") || "?"
  );
}
export function menuIndex(current: number, count: number, key: string): number {
  if (count < 1) return -1;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  if (key === "ArrowUp")
    return current < 0 ? count - 1 : (current - 1 + count) % count;
  if (key === "ArrowDown") return (current + 1) % count;
  return current;
}

export function accountPosition(
  trigger: { top: number; bottom: number; right: number },
  naturalHeight: number,
  viewport: { width: number; height: number },
) {
  const margin = 12,
    gap = 8,
    width = Math.min(320, viewport.width - margin * 2),
    below = Math.max(0, viewport.height - trigger.bottom - gap - margin),
    above = Math.max(0, trigger.top - gap - margin),
    useBelow = below >= naturalHeight || below >= above;
  const maxHeight = useBelow ? below : above;
  return {
    top: useBelow
      ? trigger.bottom + gap
      : trigger.top - gap - Math.min(naturalHeight, maxHeight),
    right: Math.max(
      margin,
      Math.min(viewport.width - trigger.right, viewport.width - width - margin),
    ),
    maxHeight,
  };
}
