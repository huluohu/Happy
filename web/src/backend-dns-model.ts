import { isHTTPProxy } from "./service-http-model.ts";
import { ipv6Prefix } from "./backend-address.ts";
import type { Spec } from "./api.ts";
import { domainASCII } from "./domain-name.ts";
import {
  backendResolverValid,
  backendTargetInCIDR,
  type NetworkDraft,
} from "./service-network-model.ts";

export function backendDNSError(
  draft: Spec,
  network: NetworkDraft,
): string | null {
  if (!isHTTPProxy(draft) || !draft.backendDNS) return null;
  const family = draft.backendDNS.family ?? "ipv4";
  if (
    !["ipv4", "ipv6", "dual"].includes(family) ||
    (draft.backendDNS.preferIPv6 && family !== "dual")
  )
    return "backend-dns-family";
  const [name, port, ...extra] = draft.target.split(":");
  try {
    if (extra.length || !name || !domainASCII(name)) return "target";
  } catch {
    return "target";
  }
  const n = Number(port);
  if (
    !/^[1-9]\d{0,4}$/.test(port ?? "") ||
    n > 65535 ||
    (n < 1024 && ![80, 443].includes(n))
  )
    return "target";
  if (!backendResolverValid(draft.backendDNS.resolver, network.enabled))
    return "backend-dns-resolver";
  if (draft.upstreamScheme === "https" && draft.tlsServerName)
    return "tls-name";
  return null;
}
// Only a placeholder for EXISTING network-form shape validation. Never sent,
// stored, displayed as resolution, or used for approval/dialing.
export function backendDNSValidationTarget(
  draft: Spec,
  network: NetworkDraft,
): string {
  if (!isHTTPProxy(draft) || !draft.backendDNS) return draft.target;
  const family = draft.backendDNS.family ?? "ipv4",
    v6 =
      family === "ipv6" || (family === "dual" && draft.backendDNS.preferIPv6);
  const address = network.enabled
    ? (v6 && family === "dual" ? network.target6 : network.target).split("/")[0]
    : v6
      ? "::1"
      : "127.0.0.1";
  const range = v6 && family === "dual" ? network.target6 : network.target;
  const host =
    v6 && network.enabled && !ipv6Prefix(range)
      ? "::1"
      : address || (v6 ? "::1" : "127.0.0.1");
  const port = draft.target.split(":")[1] ?? "";
  const placeholder = (host.includes(":") ? `[${host}]` : host) + ":" + port;
  // A private DNS name may resolve to a different host on this very port.
  // Validate the *shape* against the next address of a multi-address IPv4
  // prefix if its base is the listener. With dual DNS, even a sole IPv4
  // collision need not rule out an AAAA-only answer. The server still checks
  // every resolved address against the listener and the configured ranges.
  if (!v6 && placeholder === draft.listen) {
    if (network.enabled) {
      const next =
        host.replace(/\d+$/, (last) => String(Number(last) + 1)) + ":" + port;
      if (backendTargetInCIDR(next, range)) return next;
    }
    if (family === "dual") {
      if (!network.enabled) return `[::1]:${port}`;
      if (ipv6Prefix(network.target6))
        return `[${network.target6.split("/")[0]}]:${port}`;
    }
  }
  return placeholder;
}
export function backendDNSMessage(code: string) {
  switch (code) {
    case "backend_dns_invalid":
    case "backend_dns_address_denied":
    case "backend_dns_unavailable":
    case "backend_dns_negative_unverified":
    case "backend_dns_changed":
    case "backend_dns_expired":
    case "backend_dns_pending":
    case "backend_dns_checked":
    case "backend_dns_owner_required":
    case "backend_dns_busy":
    case "backend_dns_requires_stop":
      return code;
    default:
      return "backend_dns_unavailable";
  }
}
