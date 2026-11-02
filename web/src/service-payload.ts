import { copyCORS, corsPolicy, type CORSDraft } from "./service-cors.ts";
import type { Spec } from "./api";
import { networkPolicy, type NetworkDraft } from "./service-network-model.ts";

// One default/replacement owner for initial, logout and cross-service loads.
// The separately detached NetworkDraft owns network editing, never this object.
export function serviceDraft(source?: Spec, mode?: "copy"): Spec {
  return {
    httpAction: "proxy",
    httpRedirectURL: "",
    httpRedirectStatus: 302,
    httpRedirectQuery: "drop",
    httpHost: "",
    httpPreserveHost: false,
    httpForwardHeaders: "strip",
    httpPathPrefix: "",
    httpStripPrefix: false,
    udpIdleSeconds: 30,
    udpMaxSessions: 32,
    site: "",
    name: "",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: true,
    upstreamScheme: "http",
    tlsRootPEM: "",
    tlsServerName: "",
    webSocket: false,
    webSocketMaxSeconds: 600,
    ...source,
    backendDNS: source?.backendDNS
      ? {
          ...source.backendDNS,
          addresses: [...source.backendDNS.addresses],
          ...(source.backendDNS.cnameChain
            ? { cnameChain: [...source.backendDNS.cnameChain] }
            : {}),
        }
      : undefined,
    httpPlaintext: source?.httpPlaintext
      ? { ...source.httpPlaintext }
      : undefined,
    httpCORS: copyCORS(source?.httpCORS),
    httpResponseHeaders:
      source?.httpResponseHeaders?.map((row) => ({ ...row })) ?? [],
    network: undefined,
    kind: source?.kind ?? "tcp",
    ...(mode === "copy" ? { name: "", enabled: false } : {}),
  };
}
export function replaceServiceDraft(draft: Spec, source?: Spec): void {
  const next = serviceDraft(source);
  for (const key of Object.keys(draft)) Reflect.deleteProperty(draft, key);
  Object.assign(draft, next);
}

// Keep form drafts intact while approval binds only the selected protocol policy.
export function servicePayload(
  draft: Spec,
  network?: NetworkDraft,
  cors?: CORSDraft,
): Spec {
  const http = draft.kind === "http";
  const redirect = http && draft.httpAction === "redirect";
  const tls = http && !redirect && draft.upstreamScheme === "https";
  const ws = http && !redirect && !!draft.webSocket;
  return {
    ...draft,
    backendDNS:
      http && !redirect && draft.backendDNS
        ? {
            resolver: draft.backendDNS.resolver,
            addresses: [],
            ...(draft.backendDNS.family && draft.backendDNS.family !== "ipv4"
              ? { family: draft.backendDNS.family }
              : {}),
            ...(draft.backendDNS.family === "dual"
              ? { preferIPv6: !!draft.backendDNS.preferIPv6 }
              : {}),
          }
        : undefined,
    frontendProtocol: http ? draft.frontendProtocol : undefined,
    httpPlaintext:
      http && draft.httpPlaintext
        ? {
            ...draft.httpPlaintext,
            query:
              draft.httpPlaintext.mode === "deny"
                ? ""
                : draft.httpPlaintext.query,
          }
        : undefined,
    httpCORS:
      http && !redirect
        ? cors
          ? corsPolicy(cors)
          : copyCORS(draft.httpCORS)
        : undefined,
    httpResponseHeaders:
      http && !redirect
        ? draft.httpResponseHeaders?.map((row) => ({ ...row }))
        : undefined,
    httpAction: http ? (draft.httpAction ?? "proxy") : undefined,
    httpRedirectURL: redirect ? draft.httpRedirectURL : undefined,
    httpRedirectStatus: redirect ? draft.httpRedirectStatus : undefined,
    httpRedirectQuery: redirect ? draft.httpRedirectQuery : undefined,
    httpHost: http ? draft.httpHost : undefined,
    httpPreserveHost: http ? !redirect && !!draft.httpPreserveHost : undefined,
    httpForwardHeaders: http
      ? redirect
        ? "strip"
        : (draft.httpForwardHeaders ?? "strip")
      : undefined,
    httpPathPrefix: http ? draft.httpPathPrefix : undefined,
    httpStripPrefix: http ? !redirect && !!draft.httpStripPrefix : undefined,
    network: network
      ? networkPolicy(
          network,
          draft.kind,
          http ? draft.httpHost : undefined,
          draft.backendDNS,
        )
      : undefined,
    udpIdleSeconds:
      draft.kind === "udp" ? (draft.udpIdleSeconds ?? 30) : undefined,
    udpMaxSessions:
      draft.kind === "udp" ? (draft.udpMaxSessions ?? 32) : undefined,
    target: draft.kind === "static" ? "" : draft.target,
    site: draft.kind === "static" ? draft.site : undefined,
    siteDigest: undefined,
    upstreamScheme:
      http && !redirect ? (draft.upstreamScheme ?? "http") : undefined,
    tlsRootPEM: tls ? draft.tlsRootPEM : undefined,
    tlsServerName: tls ? draft.tlsServerName : undefined,
    webSocket: ws,
    webSocketMaxSeconds: ws ? (draft.webSocketMaxSeconds ?? 600) : 0,
  };
}
