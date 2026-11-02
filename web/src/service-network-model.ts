import { ipv6Endpoint, ipv6Prefix, localIPv6 } from "./backend-address.ts";
import type { BackendDNSPolicy, NetworkPolicy, Spec } from "./api";
export interface NetworkDraft {
  enabled: boolean;
  sources: string;
  target: string;
  target6: string;
  authority: string;
}
export function networkDraft(policy?: NetworkPolicy): NetworkDraft {
  return {
    enabled: !!policy,
    sources: policy?.sourceCIDRs.join(", ") ?? "",
    target: policy?.targetCIDR ?? "",
    target6: policy?.targetIPv6CIDR ?? "",
    authority: policy?.httpAuthority ?? "",
  };
}
export function networkPolicy(
  d: NetworkDraft,
  kind: Spec["kind"],
  httpHost = "",
  backendDNS?: BackendDNSPolicy,
): NetworkPolicy | undefined {
  if (!d.enabled || !["tcp", "http", "udp"].includes(kind ?? "tcp"))
    return undefined;
  return {
    mode: "private-v1",
    sourceCIDRs: d.sources.split(",").map((s) => s.trim()),
    targetCIDR: d.target,
    ...(kind === "http" && backendDNS?.family === "dual" && d.target6
      ? { targetIPv6CIDR: d.target6 }
      : {}),
    httpAuthority:
      kind === "http" && !httpHost && d.authority ? d.authority : undefined,
  };
}
function ipv4(s: string): number | undefined {
  const parts = s.split(".");
  if (
    parts.length !== 4 ||
    parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)
  )
    return;
  return parts.reduce((a, p) => a * 256 + Number(p), 0) >>> 0;
}
function privateIP(n: number): boolean {
  return (
    n >>> 24 === 10 || n >>> 20 === 172 * 16 + 1 || n >>> 16 === 192 * 256 + 168
  );
}
function prefix(s: string): [number, number] | undefined {
  const [ip, bits, ...extra] = s.split("/");
  const n = ipv4(ip ?? "");
  const b = Number(bits);
  if (
    extra.length ||
    n === undefined ||
    !/^(0|[1-9]\d?)$/.test(bits ?? "") ||
    b > 32
  )
    return;
  const size = 2 ** (32 - b);
  if (n % size !== 0) return;
  if (s === "127.0.0.1/32" || (privateIP(n) && privateIP(n + size - 1)))
    return [n, size];
}
function endpoint(
  s: string,
  standardHTTP = false,
  dns = false,
): [number, number] | undefined {
  const [ip, port, ...extra] = s.split(":");
  const n = ipv4(ip ?? "");
  const p = Number(port);
  if (
    extra.length ||
    n === undefined ||
    !/^[1-9]\d{0,4}$/.test(port ?? "") ||
    (p < 1024 &&
      !(standardHTTP && [80, 443].includes(p)) &&
      !(dns && p === 53)) ||
    p > 65535
  )
    return;
  return [n, p];
}
export function loopbackEndpointsValid(
  kind: Spec["kind"],
  listen: string,
  target: string,
): boolean {
  const l = endpoint(listen),
    t = endpoint(target, kind === "http");
  return (
    !!l &&
    l[0] === 2130706433 &&
    (kind === "static" ||
      (!!t && t[0] === 2130706433 && listen !== target) ||
      (kind === "http" && ipv6Endpoint(target, true)?.[0] === 1n))
  );
}
export function networkValid(
  d: NetworkDraft,
  kind: Spec["kind"],
  listen: string,
  target: string,
  httpHost = "",
  backendDNS?: BackendDNSPolicy,
): boolean {
  return (
    networkValidation(d, kind, listen, target, httpHost, backendDNS) === null
  );
}
export function networkValidation(
  d: NetworkDraft,
  kind: Spec["kind"],
  listen: string,
  target: string,
  httpHost = "",
  backendDNS?: BackendDNSPolicy,
): string | null {
  const p = networkPolicy(d, kind, httpHost, backendDNS);
  if (!p) return "network-mode";
  const l = endpoint(listen),
    t = endpoint(target, kind === "http"),
    range = prefix(p.targetCIDR);
  if (!l || !privateIP(l[0])) return "listen";
  const t6 = kind === "http" ? ipv6Endpoint(target, true) : undefined;
  if (
    (!t && !t6) ||
    (t && !(privateIP(t[0]) || t[0] === 2130706433)) ||
    (t6 && !localIPv6(t6[0])) ||
    listen === target
  )
    return "target";
  if (
    p.sourceCIDRs.length > 8 ||
    new Set(p.sourceCIDRs).size !== p.sourceCIDRs.length ||
    p.sourceCIDRs.some((s) => !prefix(s))
  )
    return "network-sources";
  const dual = kind === "http" && backendDNS?.family === "dual",
    range6 = ipv6Prefix(dual ? (p.targetIPv6CIDR ?? "") : p.targetCIDR);
  if (dual && !range) return "network-target";
  if (dual && !range6) return "network-target6";
  if (t && (!range || t[0] < range[0] || t[0] >= range[0] + range[1]))
    return "network-target";
  if (t6 && (!range6 || t6[0] < range6[0] || t6[0] >= range6[0] + range6[1]))
    return dual ? "network-target6" : "network-target";
  if (p.httpAuthority) {
    const a = endpoint(p.httpAuthority);
    if (!a || a[1] !== l[1] || !(privateIP(a[0]) || a[0] === 2130706433))
      return "network-authority";
  }
  return null;
}

export function backendResolverValid(
  raw: string,
  privateNetwork: boolean,
): boolean {
  const a = endpoint(raw, false, true);
  const a6 = ipv6Endpoint(raw, false, true);
  return (
    (!!a && (a[0] === 2130706433 || (privateNetwork && privateIP(a[0])))) ||
    (!!a6 && (a6[0] === 1n || (privateNetwork && localIPv6(a6[0]))))
  );
}
