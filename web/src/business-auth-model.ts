import type { BusinessAuthPolicy, Spec } from "./api.ts";
export function businessUsernameValid(value: string): boolean {
  const size = new TextEncoder().encode(value).length;
  return size >= 1 && size <= 64 && !/[:\p{Cc}\p{Cs}]/u.test(value);
}
export function businessAuthError(
  policy: BusinessAuthPolicy | undefined,
  kind: Spec["kind"],
  action?: string,
): string | null {
  if (!policy) return null;
  if (
    !["http", "static", "webdav"].includes(kind ?? "tcp") ||
    (kind === "http" && action === "redirect") ||
    policy.version !== "rebuild-v1" ||
    !["basic", "session"].includes(policy.mode) ||
    (kind === "webdav" && policy.mode !== "basic")
  )
    return "business-auth-mode";
  const paths = policy.excludedPaths ?? [];
  if (
    paths.length > 16 ||
    (kind === "webdav" && paths.length !== 0) ||
    new Set(paths).size !== paths.length ||
    paths.some(
      (p) =>
        p === "/" ||
        !p.startsWith("/") ||
        p.endsWith("/") ||
        /[%\\?#:]/u.test(p) ||
        p.includes("\0") ||
        p.includes("//") ||
        p.split("/").some((v) => [".", "..", ".happy-auth"].includes(v)),
    )
  )
    return "business-auth-excluded";
  return null;
}

export interface BusinessAuthUserDraft {
  key: string;
  username: string;
  password: string;
  show: boolean;
}
export function businessAuthUsersError(
  users: readonly BusinessAuthUserDraft[],
): {
  index: number;
  field: "username" | "password" | "users";
  code: "count" | "username" | "duplicate" | "password";
} | null {
  if (users.length < 1 || users.length > 8)
    return { index: 0, field: "users", code: "count" };
  const seen = new Set<string>();
  for (const [index, user] of users.entries()) {
    if (!businessUsernameValid(user.username))
      return { index, field: "username", code: "username" };
    if (seen.has(user.username))
      return { index, field: "username", code: "duplicate" };
    seen.add(user.username);
    const length = [...user.password.normalize("NFC")].length;
    if (
      /\p{Cs}/u.test(user.password) ||
      length < 15 ||
      length > 128 ||
      new TextEncoder().encode(user.password).length > 1024
    )
      return { index, field: "password", code: "password" };
  }
  return null;
}
