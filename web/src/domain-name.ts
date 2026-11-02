// Advisory WHATWG conversion only. Server IDNA profile and approval own authority.
// Never use this estimate as permission or silently replace an entered draft.
export function domainASCII(value: string): string {
  const fail = () => {
    throw new Error("invalid_http_host_policy");
  };
  if (!value || new TextEncoder().encode(value).length > 1024) return fail();
  const input = value.endsWith(".") ? value.slice(0, -1) : value;
  if (
    input.normalize("NFKC") !== input.normalize("NFC") ||
    /[^\p{L}\p{M}\p{N}.-]/u.test(input)
  )
    return fail();
  let host: string;
  try {
    host = new URL("https://" + input).hostname.toLowerCase();
  } catch {
    return fail();
  }
  const labels = host.split(".");
  if (
    host.length > 253 ||
    labels.length < 2 ||
    host.endsWith(".localhost") ||
    /^[\d.]+$/.test(host) ||
    labels.some(
      (label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
    )
  )
    return fail();
  return host;
}
// Advisory expression conversion; public/private suffix and certificate scope
// remain authoritative server checks. Concrete domainASCII never accepts '*'.
export function domainPatternASCII(value: string): string {
  if (!value.includes("*")) return domainASCII(value);
  if (!value.startsWith("*.") || value.split("*").length !== 2)
    throw new Error("invalid_http_host_policy");
  const pattern = "*." + domainASCII(value.slice(2));
  if (pattern.length > 253) throw new Error("invalid_http_host_policy");
  return pattern;
}
export function domainAuthorityASCII(value: string): string {
  const parts = value.split(":");
  const port = parts[1] ?? "";
  if (
    parts.length !== 2 ||
    !/^[1-9]\d{3,4}$/.test(port) ||
    Number(port) < 1024 ||
    Number(port) > 65535
  )
    throw new Error("invalid_http_host_policy");
  return domainPatternASCII(parts[0] ?? "") + ":" + port;
}
// Exact existing legacy token only, never a newly inferred alias or wildcard.
export function boundDomainInput(value: string, allowed: Set<string>): string {
  try {
    return domainPatternASCII(value);
  } catch {
    if (allowed.has(value) && /^[a-z0-9.-]+$/.test(value)) return value;
    throw new Error("invalid_http_host_policy");
  }
}
