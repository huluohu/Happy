import type { Spec } from "./api";
import { domainAuthorityASCII } from "./domain-name.ts";
export function httpPathValid(prefix: string, strip: boolean): boolean {
  if (!prefix) return !strip;
  return (
    new TextEncoder().encode(prefix).length <= 256 &&
    prefix.startsWith("/") &&
    (prefix === "/" || !prefix.endsWith("/")) &&
    !prefix.includes("//") &&
    !/[\\%?#\s\p{Cc}\p{Cs}]/u.test(prefix) &&
    !prefix.split("/").some((p) => p === "." || p === "..")
  );
}
export function diagnosticMessage(code: string) {
  switch (code) {
    case "backend_pool_unavailable":
      return "proxyPoolUnavailable";
    case "backend_pool_stopped":
      return "proxyPoolStopped";
    case "backend_dns_requires_stop":
    case "http_transfer_policy_invalid":
    case "http_transfer_unavailable":
    case "http_transfer_total_timeout":
    case "http_transfer_upload_timeout":
    case "http_transfer_incomplete_upload":
    case "http_transfer_completion_unverified":
      return code;
    case "cors_preflight":
      return "corsPreflight";
    case "cors_request_denied":
      return "corsRejected";
    case "redirect_response":
      return "redirectResponse";
    case "invalid_redirect_query":
    case "redirect_credentials_denied":
    case "redirect_location_too_large":
    case "redirect_body_denied":
    case "redirect_method_denied":
      return "redirectRejected";
    case "host_not_matched":
      return "proxyHostRejected";
    case "no_traffic":
      return "proxyNoTraffic";
    case "upstream_response":
      return "proxyResponse";
    case "upstream_http_error":
      return "proxyHTTPError";
    case "upstream_tls_failed":
      return "proxyTLSFailure";
    case "upstream_timeout":
      return "proxyTimeout";
    case "upstream_unavailable":
      return "proxyUnavailable";
    case "path_not_matched":
      return "proxyPathMiss";
    case "invalid_proxy_path":
      return "proxyPathRejected";
    case "plaintext_not_approved":
    case "wss_required":
    case "connect_unavailable":
    case "invalid_proxy_request":
    case "upgrade_unavailable":
    case "websocket_origin_denied":
    case "invalid_websocket_handshake":
      return "proxyRequestRejected";
    default:
      return "proxyObservationUnknown";
  }
}

export function httpHostValid(value: string, listen: string): boolean {
  if (!value) return true;
  try {
    const authority = domainAuthorityASCII(value);
    return (
      authority.slice(authority.lastIndexOf(":")) ===
        listen.slice(listen.lastIndexOf(":")) && listen.split(":").length === 2
    );
  } catch {
    return legacyHTTPHostValid(value, listen);
  }
}
function legacyHTTPHostValid(value: string, listen: string): boolean {
  if (!value) return true;
  const parts = value.split(":"),
    endpoint = listen.split(":");
  const host = parts[0] ?? "",
    port = parts[1] ?? "";
  if (
    parts.length !== 2 ||
    endpoint.length !== 2 ||
    !host ||
    host.length > 253 ||
    host !== host.toLowerCase() ||
    host.endsWith(".localhost") ||
    port !== endpoint[1] ||
    !/^[1-9]\d{3,4}$/.test(port) ||
    Number(port) < 1024 ||
    Number(port) > 65535 ||
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)
  )
    return false;
  const labels = host.split(".");
  return (
    labels.length >= 2 &&
    labels.every((label) =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
    )
  );
}

export function isHTTPProxy(spec: Pick<Spec, "kind" | "httpAction">): boolean {
  return spec.kind === "http" && (spec.httpAction ?? "proxy") === "proxy";
}
export function isHTTPTextAction(
  spec: Pick<Spec, "kind" | "httpAction">,
): boolean {
  return spec.kind === "http" && spec.httpAction === "text";
}
