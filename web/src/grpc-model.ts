import { domainASCII } from "./domain-name.ts";
import { backendTargetInCIDR } from "./service-network-model.ts";
import type { GRPCPolicy, GRPCServiceRoute, Plan, Spec } from "./api.ts";
import type { ServiceReceipt } from "./service-receipt.ts";
export type GrpcSpec = Spec & { kind: "grpc"; grpc: GRPCPolicy };
export interface GrpcDraft extends GRPCPolicy {
  name: string;
  listen: string;
  target: string;
  enabled: boolean;
  primaryService: string;
  upstreamCIDR: string;
  frontendSourceCIDRs: string[];
  serviceRoutes: GRPCServiceRoute[];
  // Existing transport fields are preserved read-only by this editor. Changing
  // the certificate or binding belongs to the original frontend TLS workflow.
  frontendProtocol: "" | "https";
  httpHost: string;
}
export interface GrpcRecovery {
  configuration: ServiceReceipt;
}
export interface GrpcContext {
  session: string;
  owner: string;
  identity: number;
  version: number;
  active: boolean;
  current: boolean;
  allowed: boolean;
  blocked: boolean;
}
export const grpcCopy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
export function grpcDraft(source?: GrpcSpec): GrpcDraft {
  return {
    name: source?.name ?? "",
    listen: source?.listen ?? "127.0.0.1:23001",
    target: source?.target ?? "127.0.0.1:23002",
    enabled: source?.enabled ?? false,
    frontendProtocol: source?.frontendProtocol ?? "",
    httpHost: source?.httpHost ?? "",
    version: source?.grpc.version ?? "loopback-h2-v1",
    upstreamCIDR: source?.grpc.upstreamCIDR ?? "",
    frontendSourceCIDRs: [...(source?.grpc.frontendSourceCIDRs ?? [])],
    maxRPCSeconds: source?.grpc.maxRPCSeconds ?? 60,
    maxConcurrentRPCs: source?.grpc.maxConcurrentRPCs ?? 8,
    serverName: source?.grpc.serverName ?? "",
    rootPEM: source?.grpc.rootPEM ?? "",
    primaryService: source?.grpc.primaryService ?? "",
    serviceRoutes: grpcCopy(source?.grpc.serviceRoutes ?? []),
  };
}
// Copy only the decoded public backend policy. The current service identity
// and its frontend listener/certificate relationship never enter the draft.
export function grpcCopyDraft(value: unknown): GrpcDraft | null {
  const current = decodeGrpcSpec(value);
  if (!current) return null;
  return {
    ...grpcDraft(current),
    name: "",
    listen: "",
    enabled: false,
    frontendProtocol: "",
    httpHost: "",
    frontendSourceCIDRs: [],
  };
}
const integer = (n: unknown, max: number) =>
  Number.isSafeInteger(n) && Number(n) >= 1 && Number(n) <= max;
const port = (s: unknown) =>
  typeof s === "string" &&
  /^127\.0\.0\.1:[1-9]\d{3,4}$/.test(s) &&
  Number(s.split(":")[1]) >= 1024 &&
  Number(s.split(":")[1]) <= 65535;
function tlsAuthority(host: unknown, listen: string) {
  if (typeof host !== "string") return false;
  const parts = host.split(":");
  if (
    parts.length !== 2 ||
    parts[1] !== listen.split(":")[1] ||
    !/^[a-z0-9.-]+$/.test(parts[0] ?? "")
  )
    return false;
  try {
    return domainASCII(parts[0]!) === parts[0];
  } catch {
    return false;
  }
}
function pem(s: unknown) {
  if (typeof s !== "string" || new TextEncoder().encode(s).length > 16384)
    return false;
  if (!s) return true;
  const blocks = s.match(
    /-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g,
  );
  return (
    !!blocks &&
    blocks.length <= 8 &&
    s
      .replace(
        /-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g,
        "",
      )
      .trim() === ""
  );
}
function tlsName(name: unknown): name is string {
  return (
    typeof name === "string" &&
    name.length <= 253 &&
    name === name.trim() &&
    name
      .split(".")
      .every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))
  );
}
export function grpcServiceName(name: unknown): name is string {
  return (
    typeof name === "string" &&
    name.length <= 160 &&
    name === name.trim() &&
    /^([A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*$/.test(name)
  );
}
function upstreamRange(raw: unknown): raw is string {
  if (
    typeof raw !== "string" ||
    raw !== raw.trim() ||
    !/^(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(raw)
  )
    return false;
  const [ip, bits] = raw.split("/");
  return (
    /^(?:2[4-9]|3[0-2])$/.test(bits ?? "") &&
    backendTargetInCIDR(ip + ":1024", raw)
  );
}
function grpcScopedTarget(raw: unknown, cidr: string): raw is string {
  if (port(raw)) return true;
  return (
    !!cidr &&
    typeof raw === "string" &&
    raw === raw.trim() &&
    /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[1-9][0-9]{3,4}$/.test(raw) &&
    Number(raw.split(":")[1]) >= 1024 &&
    backendTargetInCIDR(raw, cidr)
  );
}
export function grpcField(d: GrpcDraft): keyof GrpcDraft | null {
  if (
    typeof d.name !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name)
  )
    return "name";
  if (
    !Array.isArray(d.frontendSourceCIDRs) ||
    d.frontendSourceCIDRs.length > 8 ||
    new Set(d.frontendSourceCIDRs).size !== d.frontendSourceCIDRs.length ||
    !d.frontendSourceCIDRs.every(upstreamRange)
  )
    return "frontendSourceCIDRs";
  const privateFrontend = d.frontendSourceCIDRs.length > 0;
  if (privateFrontend) {
    if (typeof d.listen !== "string") return "listen";
    const cidr = d.listen.split(":")[0] + "/32";
    if (!upstreamRange(cidr) || !grpcScopedTarget(d.listen, cidr))
      return "listen";
    if (d.frontendProtocol !== "https") return "frontendProtocol";
  } else if (!port(d.listen)) return "listen";
  const privateMode = d.version === "private-upstream-h2-v1";
  if (!privateMode && d.version !== "loopback-h2-v1") return "version";
  const cidr = d.upstreamCIDR;
  if (privateMode ? !upstreamRange(cidr) : cidr !== "") return "upstreamCIDR";
  if (!grpcScopedTarget(d.target, cidr) || d.target === d.listen)
    return "target";
  if (!integer(d.maxRPCSeconds, 300)) return "maxRPCSeconds";
  if (!integer(d.maxConcurrentRPCs, 16)) return "maxConcurrentRPCs";
  if (!tlsName(d.serverName)) return "serverName";
  if (!pem(d.rootPEM === undefined ? "" : d.rootPEM)) return "rootPEM";
  if (!Array.isArray(d.serviceRoutes) || d.serviceRoutes.length > 8)
    return "serviceRoutes";
  if (
    d.serviceRoutes.length
      ? !grpcServiceName(d.primaryService)
      : d.primaryService !== ""
  )
    return "primaryService";
  const names = new Set([d.primaryService]);
  const targets = new Set([d.listen, d.target]);
  const bytes = new TextEncoder();
  let budget = bytes.encode(d.rootPEM ?? "").length;
  let usesPrivate = !port(d.target);
  for (const r of d.serviceRoutes) {
    if (
      !object(r, ["service", "target", "serverName"], ["rootPEM"]) ||
      !grpcServiceName(r.service) ||
      !grpcScopedTarget(r.target, cidr) ||
      !tlsName(r.serverName) ||
      (Object.hasOwn(r, "rootPEM") && !pem(r.rootPEM)) ||
      names.has(r.service) ||
      targets.has(r.target)
    )
      return "serviceRoutes";
    budget += bytes.encode(r.rootPEM ?? "").length;
    if (budget > 32768) return "serviceRoutes";
    names.add(r.service);
    targets.add(r.target);
    usesPrivate ||= !port(r.target);
  }
  if (usesPrivate !== privateMode) return "upstreamCIDR";
  if (typeof d.enabled !== "boolean") return "enabled";
  if (d.frontendProtocol === "") {
    if (d.httpHost !== "") return "httpHost";
  } else if (d.frontendProtocol !== "https") return "frontendProtocol";
  else if (!tlsAuthority(d.httpHost, d.listen)) return "httpHost";
  return null;
}
export function grpcPayload(d: GrpcDraft): GrpcSpec {
  if (grpcField(d)) throw Error("grpc_policy_invalid");
  return {
    kind: "grpc",
    name: d.name,
    listen: d.listen,
    target: d.target,
    enabled: d.enabled,
    ...(d.frontendProtocol === "https"
      ? { frontendProtocol: "https" as const, httpHost: d.httpHost }
      : {}),
    grpc: {
      version: d.version,
      ...(d.frontendSourceCIDRs.length
        ? { frontendSourceCIDRs: [...d.frontendSourceCIDRs] }
        : {}),
      ...(d.version === "private-upstream-h2-v1"
        ? { upstreamCIDR: d.upstreamCIDR }
        : {}),
      maxRPCSeconds: d.maxRPCSeconds,
      maxConcurrentRPCs: d.maxConcurrentRPCs,
      serverName: d.serverName,
      ...(d.rootPEM ? { rootPEM: d.rootPEM } : {}),
      ...(d.serviceRoutes.length
        ? {
            primaryService: d.primaryService,
            serviceRoutes: d.serviceRoutes.map(
              ({ service, target, serverName, rootPEM }) => ({
                service,
                target,
                serverName,
                ...(rootPEM ? { rootPEM } : {}),
              }),
            ),
          }
        : {}),
    },
  };
}
function object(
  v: unknown,
  required: string[],
  optional: string[] = [],
): v is Record<string, unknown> {
  return (
    !!v &&
    typeof v === "object" &&
    !Array.isArray(v) &&
    required.every((k) => Object.hasOwn(v, k)) &&
    Object.keys(v).every((k) => required.includes(k) || optional.includes(k))
  );
}
export function decodeGrpcSpec(v: unknown): GrpcSpec | null {
  if (
    !object(
      v,
      ["name", "kind", "listen", "target", "enabled", "grpc"],
      ["frontendProtocol", "httpHost"],
    ) ||
    ((Object.hasOwn(v, "frontendProtocol") || Object.hasOwn(v, "httpHost")) &&
      (v.frontendProtocol !== "https" ||
        !tlsAuthority(v.httpHost, String(v.listen)))) ||
    v.kind !== "grpc" ||
    !object(
      v.grpc,
      ["version", "maxRPCSeconds", "maxConcurrentRPCs", "serverName"],
      [
        "rootPEM",
        "primaryService",
        "serviceRoutes",
        "upstreamCIDR",
        "frontendSourceCIDRs",
      ],
    ) ||
    (Object.hasOwn(v.grpc, "rootPEM") && typeof v.grpc.rootPEM !== "string") ||
    (Object.hasOwn(v.grpc, "frontendSourceCIDRs") &&
      (!Array.isArray(v.grpc.frontendSourceCIDRs) ||
        !v.grpc.frontendSourceCIDRs.length)) ||
    Object.hasOwn(v.grpc, "upstreamCIDR") !==
      (v.grpc.version === "private-upstream-h2-v1") ||
    Object.hasOwn(v.grpc, "primaryService") !==
      Object.hasOwn(v.grpc, "serviceRoutes") ||
    (Object.hasOwn(v.grpc, "serviceRoutes") &&
      (!Array.isArray(v.grpc.serviceRoutes) || !v.grpc.serviceRoutes.length))
  )
    return null;
  const s = v as unknown as GrpcSpec;
  return grpcField({
    name: s.name,
    listen: s.listen,
    target: s.target,
    enabled: s.enabled,
    frontendProtocol: s.frontendProtocol ?? "",
    httpHost: s.httpHost ?? "",
    ...s.grpc,
    primaryService: s.grpc.primaryService ?? "",
    upstreamCIDR: s.grpc.upstreamCIDR ?? "",
    frontendSourceCIDRs: s.grpc.frontendSourceCIDRs ?? [],
    serviceRoutes: s.grpc.serviceRoutes ?? [],
  }) === null
    ? grpcCopy(s)
    : null;
}
function touches(v: unknown): boolean {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  return Object.entries(v).some(
    ([k, x]) =>
      k.toLowerCase() === "grpc" ||
      (k.toLowerCase() === "kind" &&
        typeof x === "string" &&
        x.toLowerCase() === "grpc"),
  );
}
export function assertGrpcStateBoundary(value: unknown): void {
  if (!value || typeof value !== "object") return;
  const v = value as { services?: unknown; snapshots?: unknown };
  const check = (xs: unknown) => {
    if (Array.isArray(xs))
      for (const s of xs)
        if (touches(s) && !decodeGrpcSpec(s))
          throw Error("grpc_policy_invalid");
  };
  check(v.services);
  if (Array.isArray(v.snapshots))
    for (const snapshot of v.snapshots) check(snapshot?.services);
}
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const x = a as Record<string, unknown>,
    y = b as Record<string, unknown>;
  return (
    Object.keys(x).length === Object.keys(y).length &&
    Object.keys(x).every((k) => Object.hasOwn(y, k) && same(x[k], y[k]))
  );
}
export function sameGrpcSource(original: GrpcSpec, row: unknown) {
  return same(original, decodeGrpcSpec(row));
}
export function decodeGrpcPlan(
  value: unknown,
  request: GrpcSpec,
  currentSource: GrpcSpec | undefined,
  version: number,
  identity: number,
): Plan | null {
  if (
    !object(
      value,
      [
        "id",
        "digest",
        "actor",
        "version",
        "identityVersion",
        "before",
        "after",
        "expires",
        "cancelled",
      ],
      ["operation", "restoreVersion"],
    )
  )
    return null;
  const p = value as unknown as Plan;
  const after = decodeGrpcSpec(p.after),
    before = p.before === null ? null : decodeGrpcSpec(p.before);
  if (
    typeof p.id !== "string" ||
    !/^[a-f0-9]{48}$/.test(p.id) ||
    typeof p.digest !== "string" ||
    !/^[a-f0-9]{64}$/.test(p.digest) ||
    p.cancelled !== false ||
    typeof p.expires !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      p.expires,
    ) ||
    !Number.isFinite(Date.parse(p.expires)) ||
    Date.parse(p.expires) <= Date.now() ||
    p.version !== version ||
    p.identityVersion !== identity ||
    (p.operation !== undefined && p.operation !== "") ||
    (p.restoreVersion !== undefined && p.restoreVersion !== 0) ||
    !after ||
    !same(after, request) ||
    (currentSource
      ? !before || !same(before, currentSource)
      : p.before !== null)
  )
    return null;
  return grpcCopy(p);
}
export function grpcContextSame(a: GrpcContext, b: GrpcContext) {
  return (
    a.session === b.session &&
    a.owner === b.owner &&
    a.identity === b.identity &&
    a.version === b.version &&
    b.active &&
    b.current &&
    b.allowed &&
    !b.blocked
  );
}
