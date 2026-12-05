import { isHTTPProxy, isHTTPTextAction } from "./service-http-model.ts";
import type { Spec } from "./api";
const reserved =
  /^(?:x-happy|x-forwarded|x-original|x-rewrite|x-real-ip|x-client-ip|x-auth|x-api-key|x-csrf|x-xsrf|x-accel|x-sendfile|x-reproxy|x-xss-protection|x-cookie|x-set-cookie|x-content-length|x-content-encoding|x-host|x-url|x-redirect)/;
const standard: Record<string, readonly string[]> = {
  "x-content-type-options": ["nosniff"],
  "x-frame-options": ["DENY", "SAMEORIGIN"],
  "referrer-policy": [
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
  ],
};
export function responseHeaderError(draft: Spec): string | null {
  if (!isHTTPProxy(draft) && !isHTTPTextAction(draft)) return null;
  const rows = draft.httpResponseHeaders ?? [];
  if (rows.length > 8) return "response-header-add";
  const seen = new Set<string>();
  let total = 0;
  for (const [i, row] of rows.entries()) {
    const name = row.name.toLowerCase();
    if (
      Array.from(row.name).some((c) => c.charCodeAt(0) > 127) ||
      row.name.length > 64 ||
      seen.has(name) ||
      !(
        Object.hasOwn(standard, name) ||
        (/^x-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(name) && !reserved.test(name))
      )
    )
      return `response-header-name-${i}`;
    seen.add(name);
    total += row.name.length + row.value.length + 4;
    if (
      row.value.length > 1024 ||
      row.value !== row.value.trim() ||
      !/^[\x20-\x7e]*$/.test(row.value) ||
      (standard[name] && !standard[name].includes(row.value)) ||
      total > 4096
    )
      return `response-header-value-${i}`;
  }
  return null;
}

// One reserved-family owner for public fixed response and CORS request fields.
export function publicCORSRequestHeader(name: string): boolean {
  if (name.length > 64 || Array.from(name).some((c) => c.charCodeAt(0) > 127))
    return false;
  const n = name.toLowerCase();
  return (
    n === "content-type" ||
    (!Object.hasOwn(standard, n) &&
      /^x-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(n) &&
      !reserved.test(n))
  );
}

export function publicCORSExposeHeader(name: string): boolean {
  if (
    name.length === 0 ||
    name.length > 64 ||
    Array.from(name).some((c) => c.charCodeAt(0) > 127)
  )
    return false;
  const n = name.toLowerCase();
  if (
    ["etag", "content-disposition", "content-range", "accept-ranges"].includes(
      n,
    )
  )
    return true;
  return (
    n.startsWith("x-") &&
    publicCORSRequestHeader(name) &&
    !/^x-(?:key|token|secret|session|credential)/.test(n) &&
    !n
      .slice(2)
      .split("-")
      .some((part) =>
        [
          "key",
          "keys",
          "token",
          "tokens",
          "secret",
          "secrets",
          "session",
          "sessions",
          "sessionid",
          "credential",
          "credentials",
          "password",
          "passwords",
          "passwd",
          "pwd",
          "cookie",
          "cookies",
          "auth",
          "authorization",
          "authentication",
          "apikey",
          "accesstoken",
          "refreshtoken",
          "clientsecret",
          "privatekey",
          "bearer",
          "bearertoken",
          "authtoken",
          "signature",
          "signatures",
          "nonce",
          "csrf",
          "xsrf",
        ].includes(part),
      )
  );
}
