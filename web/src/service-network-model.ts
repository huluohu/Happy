import { isHTTPTextAction } from "./service-http-model.ts";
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
  action?: Spec["httpAction"],
): NetworkPolicy | undefined {
  if (!d.enabled || !["tcp", "http", "udp", "static"].includes(kind ?? "tcp"))
    return undefined;
  return {
    mode: "private-v1",
    sourceCIDRs: d.sources.split(",").map((s) => s.trim()),
    targetCIDR:
      kind === "static" || isHTTPTextAction({ kind, httpAction: action })
        ? ""
        : d.target,
    ...(kind === "http" &&
    !isHTTPTextAction({ kind, httpAction: action }) &&
    backendDNS?.family === "dual" &&
    d.target6
      ? { targetIPv6CIDR: d.target6 }
      : {}),
    httpAuthority:
      (kind === "http" || kind === "static") && !httpHost && d.authority
        ? d.authority
        : undefined,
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
// Display only. Each prefix is a half-open range of socket source IPs.
// Count the union, not a sum: ranges can overlap or be split differently.
function sourceSize(ranges: [number, number][]) {
  let end = 0,
    total = 0;
  for (const [start, length] of ranges.slice().sort((a, b) => a[0] - b[0])) {
    total += Math.max(0, start + length - Math.max(end, start));
    end = Math.max(end, start + length);
  }
  return total;
}
function sourceRanges(s: Spec) {
  const p = s.network;
  if (
    p?.mode !== "private-v1" ||
    !Array.isArray(p.sourceCIDRs) ||
    p.sourceCIDRs.length < 1 ||
    p.sourceCIDRs.length > 8
  )
    return;
  const ranges: [number, number][] = [];
  for (const source of p.sourceCIDRs) {
    const range = typeof source === "string" && prefix(source);
    if (!range) return;
    ranges.push(range);
  }
  return ranges;
}
export function additionalSourceIPs(before: Spec | null, after: Spec) {
  if (
    !after.enabled ||
    !["tcp", "udp", "http", "static"].includes(after.kind ?? "tcp")
  )
    return;
  const next = sourceRanges(after);
  if (!next) return;
  // Compare this rule only, not other rules sharing a socket. A new endpoint
  // or a previously disabled rule has no prior active configuration there.
  const listenerKind = (spec: Spec) =>
    spec.kind === "static" ? "http" : (spec.kind ?? "tcp");
  if (
    !before?.enabled ||
    !before.network ||
    before.listen !== after.listen ||
    listenerKind(before) !== listenerKind(after)
  )
    return sourceSize(next);
  const prior = sourceRanges(before);
  if (prior) return sourceSize([...prior, ...next]) - sourceSize(prior);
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
// Numeric containment only: no listen/source validation, DNS or draft changes.
export function backendTargetInCIDR(raw: string, cidr: string): boolean {
  const a = endpoint(raw, true),
    a6 = ipv6Endpoint(raw, true),
    range = prefix(cidr),
    range6 = ipv6Prefix(cidr);
  return (
    (!!a && !!range && a[0] >= range[0] && a[0] < range[0] + range[1]) ||
    (!!a6 && !!range6 && a6[0] >= range6[0] && a6[0] < range6[0] + range6[1])
  );
}
export function loopbackEndpointsValid(
  kind: Spec["kind"],
  listen: string,
  target: string,
  action?: Spec["httpAction"],
): boolean {
  if (kind === undefined || kind === "tcp" || kind === "udp") {
    const local = (raw: string) =>
      endpoint(raw)?.[0] === 2130706433 || ipv6Endpoint(raw)?.[0] === 1n;
    return local(listen) && local(target) && listen !== target;
  }
  const l = endpoint(listen),
    t = endpoint(target, kind === "http");
  return (
    !!l &&
    l[0] === 2130706433 &&
    (kind === "static" ||
      isHTTPTextAction({ kind, httpAction: action }) ||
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
  action?: Spec["httpAction"],
): boolean {
  return (
    networkValidation(d, kind, listen, target, httpHost, backendDNS, action) ===
    null
  );
}
export function networkValidation(
  d: NetworkDraft,
  kind: Spec["kind"],
  listen: string,
  target: string,
  httpHost = "",
  backendDNS?: BackendDNSPolicy,
  action?: Spec["httpAction"],
): string | null {
  const p = networkPolicy(d, kind, httpHost, backendDNS, action);
  if (!p) return "network-mode";
  const targetless =
    kind === "static" || isHTTPTextAction({ kind, httpAction: action });
  const l = endpoint(listen),
    t = targetless ? undefined : endpoint(target, kind === "http"),
    range = prefix(p.targetCIDR);
  if (!l || !privateIP(l[0])) return "listen";
  const t6 =
    kind === "http" && !targetless ? ipv6Endpoint(target, true) : undefined;
  if (
    !targetless &&
    ((!t && !t6) ||
      (t && !(privateIP(t[0]) || t[0] === 2130706433)) ||
      (t6 && !localIPv6(t6[0])) ||
      listen === target)
  )
    return "target";
  if (
    p.sourceCIDRs.length < 1 ||
    p.sourceCIDRs.length > 8 ||
    new Set(p.sourceCIDRs).size !== p.sourceCIDRs.length ||
    p.sourceCIDRs.some((s) => !prefix(s))
  )
    return "network-sources";
  const dual =
      kind === "http" &&
      !isHTTPTextAction({ kind, httpAction: action }) &&
      backendDNS?.family === "dual",
    range6 = ipv6Prefix(dual ? (p.targetIPv6CIDR ?? "") : p.targetCIDR);
  if (dual && !range) return "network-target";
  if (dual && !range6) return "network-target6";
  if (!targetless && t && !backendTargetInCIDR(target, p.targetCIDR))
    return "network-target";
  if (
    t6 &&
    !backendTargetInCIDR(target, dual ? (p.targetIPv6CIDR ?? "") : p.targetCIDR)
  )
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

// Shares the existing literal parser and private/loopback address profile.
export function backendTargetValid(
  raw: string,
  privateNetwork: boolean,
): boolean {
  const a = endpoint(raw, true),
    a6 = ipv6Endpoint(raw, true);
  return (
    (!!a && (a[0] === 2130706433 || (privateNetwork && privateIP(a[0])))) ||
    (!!a6 && (a6[0] === 1n || (privateNetwork && localIPv6(a6[0]))))
  );
}
