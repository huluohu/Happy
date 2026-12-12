import { isHTTPProxy } from "./service-http-model.ts";
import type { Spec } from "./api.ts";
import { visibleControlDisclosure } from "./http-text-model.ts";
import { pageSlice } from "./navigation-model.ts";
export interface ServiceInventoryFilter {
  query: string;
  includeSecondary?: boolean;
  kind: "all" | "tcp" | "udp" | "http" | "static";
  enabled: "all" | "enabled" | "disabled";
}
export function matchingServices(
  services: Spec[],
  filter: ServiceInventoryFilter,
): Spec[] {
  const query = filter.query.trim().toLowerCase();
  return services.filter((service) => {
    const kind = service.kind ?? "tcp";
    return (
      ["tcp", "udp", "http", "static"].includes(kind) &&
      (filter.kind === "all" || kind === filter.kind) &&
      (filter.enabled === "all" ||
        service.enabled === (filter.enabled === "enabled")) &&
      (!query ||
        [
          service.name,
          service.listen,
          service.target,
          service.site,
          service.httpHost,
          service.httpPathPrefix,
        ].some((value) => value?.toLowerCase().includes(query)) ||
        (filter.includeSecondary === true &&
          isHTTPProxy(service) &&
          Array.isArray(service.backendPool?.targets) &&
          service.backendPool.targets.some(
            (member) =>
              typeof member?.target === "string" &&
              member.target.toLowerCase().includes(query),
          )))
    );
  });
}
export function serviceInventory(
  services: Spec[],
  filter: ServiceInventoryFilter,
  page: number,
) {
  return pageSlice(matchingServices(services, filter), page, 10);
}

type PublicShape = { [key: string]: true | PublicShape };
const fields = (...keys: string[]): PublicShape =>
  Object.fromEntries(keys.map((key) => [key, true]));
const dns = fields(
  "family",
  "preferIPv6",
  "cnameChain",
  "resolver",
  "addresses",
);
// This is a read-only projection of the existing public Spec, not a new write DTO.
// Unknown fields at every depth are omitted; no credential values are accepted.
const publicShape: PublicShape = {
  ...fields(
    "kind",
    "name",
    "listen",
    "target",
    "enabled",
    "tcpMaxConnections",
    "tcpIdleSeconds",
    "udpIdleSeconds",
    "udpMaxSessions",
    "site",
    "siteDigest",
    "upstreamScheme",
    "tlsRootPEM",
    "tlsServerName",
    "webSocket",
    "webSocketMaxSeconds",
    "frontendProtocol",
    "httpAction",
    "httpRedirectURL",
    "httpRedirectStatus",
    "httpRedirectQuery",
    "httpHost",
    "httpPreserveHost",
    "httpForwardHeaders",
    "httpPathPrefix",
    "httpStripPrefix",
  ),
  network: fields(
    "mode",
    "sourceCIDRs",
    "targetCIDR",
    "targetIPv6CIDR",
    "httpAuthority",
  ),
  httpAuth: fields("version", "mode", "excludedPaths"),
  staticPolicy: fields(
    "version",
    "indexFiles",
    "notFoundFile",
    "spaFallback",
    "directoryListing",
    "cacheMode",
  ),
  backendDNS: dns,
  backendPool: {
    ...fields("mode", "healthPath", "intervalSeconds", "timeoutMillis"),
    targets: { ...fields("target", "tlsServerName"), backendDNS: dns },
  },
  httpPlaintext: fields("mode", "query"),
  httpCORS: fields("origins", "methods", "requestHeaders", "exposeHeaders"),
  httpResponseHeaders: fields("name", "value"),
  httpText: fields("version", "status", "body"),
  httpTransfer: fields(
    "version",
    "totalSeconds",
    "uploadSeconds",
    "responseHeaderSeconds",
  ),
};
function project(value: unknown, shape: true | PublicShape): unknown {
  if (Array.isArray(value)) return value.map((item) => project(item, shape));
  if (shape === true)
    return value === null ||
      ["string", "number", "boolean"].includes(typeof value)
      ? value
      : undefined;
  if (!value || typeof value !== "object") return undefined;
  return Object.fromEntries(
    Object.entries(shape)
      .filter(([key]) => Object.hasOwn(value, key))
      .map(([key, child]) => [
        key,
        project((value as Record<string, unknown>)[key], child),
      ]),
  );
}
export function serviceConfiguration(spec: Spec): string {
  return visibleControlDisclosure(
    JSON.stringify(project(spec, publicShape), null, 2),
  );
}

/** Compare only fields visible in the ordinary service inventory, not whole
 * spec/body/headers/certificates/credentials or uncatalogued data. */
export function historyComparisonFields(spec: Spec) {
  const kind = spec.kind ?? "tcp";
  if (
    !["tcp", "udp", "http", "static"].includes(kind) ||
    Object.hasOwn(spec, "grpc")
  )
    return null;
  const endpoint = (value: unknown) =>
    typeof value === "string" && /^[A-Za-z0-9._:[\]%-]{1,160}$/.test(value)
      ? value
      : "";
  return {
    kind,
    listen: endpoint(spec.listen),
    target: endpoint(spec.target),
    enabled: spec.enabled === true,
  };
}
