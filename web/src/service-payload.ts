import { ordinaryTCP, tcpResourceEffective } from "./tcp-resource-model.ts";
import { isHTTPProxy, isHTTPTextAction } from "./service-http-model.ts";
import {
  textDraft,
  textPolicy,
  type HTTPTextDraft,
} from "./http-text-model.ts";
import {
  transferPolicy,
  type HTTPTransferDraft,
} from "./http-transfer-model.ts";
import { copyCORS, corsPolicy, type CORSDraft } from "./service-cors.ts";
import { copyBackendPool, backendPoolPayload } from "./backend-pool-model.ts";
import type { Spec } from "./api";
import { networkPolicy, type NetworkDraft } from "./service-network-model.ts";

// One default/replacement owner for initial, logout and cross-service loads.
// The separately detached NetworkDraft owns network editing, never this object.
export function serviceDraft(source?: Spec, mode?: "copy"): Spec {
  if (source && (source.kind === "webdav" || Object.hasOwn(source, "webdav")))
    throw Error("webdav_dedicated_editor_required");
  if (source && (source.kind === "grpc" || Object.hasOwn(source, "grpc")))
    throw new Error("grpc_dedicated_editor_required");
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
    enabled: false,
    upstreamScheme: "http",
    tlsRootPEM: "",
    tlsServerName: "",
    webSocket: false,
    webSocketMaxSeconds: 600,
    ...source,
    httpAuth: source?.httpAuth
      ? {
          ...source.httpAuth,
          excludedPaths: source.httpAuth.excludedPaths
            ? [...source.httpAuth.excludedPaths]
            : undefined,
        }
      : undefined,
    staticPolicy: source?.staticPolicy
      ? {
          ...source.staticPolicy,
          indexFiles: source.staticPolicy.indexFiles
            ? [...source.staticPolicy.indexFiles]
            : undefined,
        }
      : undefined,
    backendPool: copyBackendPool(source?.backendPool),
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
    httpText: source?.httpText ? { ...source.httpText } : undefined,
    httpTransfer: source?.httpTransfer ? { ...source.httpTransfer } : undefined,
    httpResponseHeaders:
      source?.httpResponseHeaders?.map((row) => ({ ...row })) ?? [],
    network: undefined,
    kind: source?.kind ?? "tcp",
    tcpMaxConnections: tcpResourceEffective(source ?? {}).maxConnections,
    tcpIdleSeconds: tcpResourceEffective(source ?? {}).idleSeconds,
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
  transfer?: HTTPTransferDraft,
  text?: HTTPTextDraft,
): Spec {
  if (draft.kind === "webdav" || Object.hasOwn(draft, "webdav"))
    throw Error("webdav_dedicated_editor_required");
  if (draft.kind === "grpc" || Object.hasOwn(draft, "grpc"))
    throw new Error("grpc_dedicated_editor_required");
  const http = draft.kind === "http";
  const frontend = http || draft.kind === "static";
  const redirect = http && draft.httpAction === "redirect";
  const proxy = isHTTPProxy(draft);
  const textAction = isHTTPTextAction(draft);
  const selectedText = textAction
    ? textPolicy(text ?? textDraft(draft.httpText, true))
    : undefined;
  if (textAction && (!selectedText || (!text && !draft.httpText)))
    throw new Error("http_text_policy_invalid");
  const tls = proxy && draft.upstreamScheme === "https";
  const ws = proxy && !!draft.webSocket;
  return {
    ...draft,
    tcpMaxConnections:
      ordinaryTCP(draft) &&
      draft.tcpMaxConnections !== 64 &&
      draft.tcpMaxConnections !== 0
        ? draft.tcpMaxConnections
        : undefined,
    tcpIdleSeconds:
      ordinaryTCP(draft) &&
      draft.tcpIdleSeconds !== 60 &&
      draft.tcpIdleSeconds !== 0
        ? draft.tcpIdleSeconds
        : undefined,
    httpAuth:
      frontend && draft.httpAuth
        ? {
            ...draft.httpAuth,
            excludedPaths: draft.httpAuth.excludedPaths
              ? [...draft.httpAuth.excludedPaths]
              : undefined,
          }
        : undefined,
    staticPolicy:
      draft.kind === "static" && draft.staticPolicy
        ? {
            ...draft.staticPolicy,
            indexFiles: draft.staticPolicy.indexFiles
              ? [...draft.staticPolicy.indexFiles]
              : undefined,
          }
        : undefined,
    backendPool: proxy ? backendPoolPayload(draft.backendPool, tls) : undefined,
    backendDNS:
      proxy && draft.backendDNS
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
    frontendProtocol: frontend ? draft.frontendProtocol : undefined,
    httpPlaintext:
      frontend && draft.httpPlaintext
        ? {
            ...draft.httpPlaintext,
            query:
              draft.httpPlaintext.mode === "deny"
                ? ""
                : draft.httpPlaintext.query,
          }
        : undefined,
    httpTransfer: proxy
      ? transfer
        ? transferPolicy(transfer)
        : draft.httpTransfer
          ? { ...draft.httpTransfer }
          : undefined
      : undefined,
    httpCORS: proxy
      ? cors
        ? corsPolicy(cors)
        : copyCORS(draft.httpCORS)
      : undefined,
    httpResponseHeaders:
      proxy || textAction
        ? draft.httpResponseHeaders?.map((row) => ({ ...row }))
        : undefined,
    httpText: selectedText,
    httpAction: http ? (draft.httpAction ?? "proxy") : undefined,
    httpRedirectURL: redirect ? draft.httpRedirectURL : undefined,
    httpRedirectStatus: redirect ? draft.httpRedirectStatus : undefined,
    httpRedirectQuery: redirect ? draft.httpRedirectQuery : undefined,
    httpHost: frontend ? draft.httpHost : undefined,
    httpPreserveHost: http ? proxy && !!draft.httpPreserveHost : undefined,
    httpForwardHeaders: http
      ? proxy
        ? (draft.httpForwardHeaders ?? "strip")
        : "strip"
      : undefined,
    httpPathPrefix: frontend ? draft.httpPathPrefix : undefined,
    httpStripPrefix: frontend
      ? (draft.kind === "static" || proxy) && !!draft.httpStripPrefix
      : undefined,
    network: network
      ? networkPolicy(
          network,
          draft.kind,
          frontend ? draft.httpHost : undefined,
          proxy ? draft.backendDNS : undefined,
          draft.httpAction,
        )
      : undefined,
    udpIdleSeconds:
      draft.kind === "udp" ? (draft.udpIdleSeconds ?? 30) : undefined,
    udpMaxSessions:
      draft.kind === "udp" ? (draft.udpMaxSessions ?? 32) : undefined,
    target: draft.kind === "static" || textAction ? "" : draft.target,
    site: draft.kind === "static" ? draft.site : undefined,
    siteDigest: undefined,
    upstreamScheme: proxy ? (draft.upstreamScheme ?? "http") : undefined,
    tlsRootPEM: tls ? draft.tlsRootPEM : undefined,
    tlsServerName: tls ? draft.tlsServerName : undefined,
    webSocket: ws,
    webSocketMaxSeconds: ws ? (draft.webSocketMaxSeconds ?? 600) : 0,
  };
}
