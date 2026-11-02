import type { Spec } from "./api";
type RedirectDraft = Pick<
  Spec,
  | "httpAction"
  | "listen"
  | "target"
  | "httpRedirectURL"
  | "httpRedirectStatus"
  | "httpRedirectQuery"
>;
function canonicalPath(raw: string): boolean {
  try {
    if (/%2f|%5c|%25/i.test(raw)) return false;
    const decoded = decodeURIComponent(raw);
    return (
      decoded.startsWith("/") &&
      !decoded.includes("//") &&
      !/[\\%?#{}\s\p{Cc}]/u.test(decoded) &&
      !decoded.split("/").some((p) => p === "." || p === "..")
    );
  } catch {
    return false;
  }
}
function queryValid(raw: string): boolean {
  if (raw.length > 4096 || /[;\\#\r\n\t]/u.test(raw)) return false;
  try {
    return raw
      .split("&")
      .every(
        (part) =>
          !/[\p{Cc}]/u.test(decodeURIComponent(part.replace(/\+/g, " "))),
      );
  } catch {
    return false;
  }
}
type PathMode = "fixed" | "PATH" | "path";
function pathPattern(
  raw: string,
): { masked: string; mode: PathMode; prefix: string; query: string } | null {
  const split = raw.indexOf("?");
  const path = split < 0 ? raw : raw.slice(0, split),
    query = split < 0 ? "" : raw.slice(split);
  const tokens = raw.match(/\{PATH\}|\{path\}/g) ?? [];
  let mode: PathMode = "fixed",
    prefix = path,
    masked = raw;
  if (tokens.length) {
    if (tokens.length !== 1) return null;
    const token = tokens[0]!;
    if (!path.endsWith(token)) return null;
    mode = token === "{PATH}" ? "PATH" : "path";
    prefix = path.slice(0, -token.length);
    if (
      (mode === "PATH" && !prefix.endsWith("/")) ||
      (mode === "path" && prefix.endsWith("/"))
    )
      return null;
    masked =
      prefix +
      (mode === "PATH" ? "happy-request-path" : "/happy-request-path") +
      query;
  }
  if (/[{}]/.test(masked)) return null;
  return { masked, mode, prefix, query };
}
export function redirectPathMode(raw: string): PathMode {
  return pathPattern(raw)?.mode ?? "fixed";
}
export function withRedirectPathMode(raw: string, mode: PathMode): string {
  const parsed = pathPattern(raw);
  if (!parsed) return raw;
  const authority = /^https?:\/\/([^/]+)\//.exec(parsed.masked)?.[1];
  if (!authority) return raw;
  if (
    redirectPolicyError({
      httpAction: "redirect",
      listen: "127.0.0.1:0",
      target: authority,
      httpRedirectURL: raw,
      httpRedirectStatus: 302,
      httpRedirectQuery: "drop",
    }) !== null
  )
    return raw;
  if (mode === "fixed")
    return (
      (/^https?:\/\/[^/]+\//.test(parsed.prefix)
        ? parsed.prefix
        : parsed.prefix + "/") + parsed.query
    );
  const base = parsed.prefix.replace(/\/$/, "");
  return base + (mode === "PATH" ? "/{PATH}" : "{path}") + parsed.query;
}
export function redirectPolicyError(
  draft: RedirectDraft,
  managementHost?: string,
): "http-redirect-url" | "http-redirect-status" | "http-redirect-query" | null {
  if (draft.httpAction !== "redirect") return null;
  if (![301, 302, 303, 307, 308].includes(draft.httpRedirectStatus ?? 0))
    return "http-redirect-status";
  if (
    draft.httpRedirectQuery !== "drop" &&
    draft.httpRedirectQuery !== "preserve"
  )
    return "http-redirect-query";
  const raw = draft.httpRedirectURL ?? "";
  if (!raw || raw.length > 2048 || /[^\x21-\x7e]|[\\#]/u.test(raw))
    return "http-redirect-url";
  const pattern = pathPattern(raw);
  if (!pattern) return "http-redirect-url";
  const match = /^(https?):\/\/([^/]+)(\/[^?]*)(?:\?(.*))?$/.exec(
    pattern.masked,
  );
  if (
    !match ||
    match[2] !== draft.target ||
    !canonicalPath(match[3]!) ||
    !queryValid(match[4] ?? "") ||
    (match[4] !== undefined && match[4] === "")
  )
    return "http-redirect-url";
  const endpoint = /^(\d+)\.(\d+)\.(\d+)\.(\d+):([1-9]\d{0,4})$/.exec(
    match[2]!,
  );
  if (
    !endpoint ||
    endpoint
      .slice(1, 5)
      .some((p) => String(Number(p)) !== p || Number(p) > 255) ||
    Number(endpoint[5]) > 65535 ||
    (Number(endpoint[5]) < 1024 && ![80, 443].includes(Number(endpoint[5])))
  )
    return "http-redirect-url";
  const host = endpoint.slice(1, 5).join(".");
  if (
    managementHost?.toLowerCase() === host ||
    draft.listen.split(":").at(-1) === endpoint[5]
  )
    return "http-redirect-url";
  if (draft.httpRedirectQuery === "preserve" && match[4])
    return "http-redirect-query";
  return null;
}
