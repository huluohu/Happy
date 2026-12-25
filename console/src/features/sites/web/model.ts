import type { StoredSpec } from "../../services/model";
import type { AdvancedDraft } from "./advanced/model";

/**
 * The Web services: HTTP kinds that answer business hosts — a proxy to an
 * upstream, a redirect, a fixed text reply, or a static site from disk.
 * Fields this page does not edit ride along untouched and are named where
 * they show, so a change here never drops what another page owns.
 */

export type SiteKind = "http" | "static";
export type SiteAction = "proxy" | "redirect" | "text";

export interface WebService {
  name: string;
  kind: SiteKind;
  action: SiteAction;
  listen: string;
  target: string;
  enabled: boolean;
  /** The business host without its port; the payload joins the listen port. */
  httpHost: string;
  preserveHost: boolean;
  forwardHeaders: "strip" | "socket-v1";
  pathPrefix: string;
  stripPrefix: boolean;
  upstreamScheme: "http" | "https";
  tlsServerName: string;
  webSocket: boolean;
  webSocketMaxSeconds: number;
  redirectURL: string;
  redirectStatus: number;
  redirectQuery: "drop" | "preserve";
  textStatus: number;
  textBody: string;
  site: string;
  plaintextMode: "" | "inherit" | "redirect" | "deny";
  plaintextQuery: "preserve" | "drop";
  /** Advanced fields present in the spec that this page leaves alone. */
  advanced: string[];
  spec: StoredSpec;
}

const advancedFields = [
  "httpCORS",
  "httpTransfer",
  "backendPool",
  "backendDNS",
  "httpAuth",
  "network",
  "frontendProtocol",
  "httpResponseHeaders",
  "staticPolicy",
] as const;

export function isWebService(spec: StoredSpec): boolean {
  return spec.kind === "http" || spec.kind === "static";
}

export function parseWebService(spec: StoredSpec): WebService {
  if (
    !isWebService(spec) ||
    typeof spec.listen !== "string" ||
    typeof spec.enabled !== "boolean"
  ) {
    throw new Error("site_invalid");
  }
  const kind = spec.kind as SiteKind;
  const action: SiteAction =
    kind === "static" ? "proxy" : ((spec.httpAction as SiteAction) ?? "proxy");
  const httpHost = typeof spec.httpHost === "string" ? spec.httpHost : "";
  const plaintext = spec.httpPlaintext as Record<string, unknown> | undefined;
  const text = spec.httpText as Record<string, unknown> | undefined;
  return {
    name: spec.name,
    kind,
    action,
    listen: spec.listen,
    target: typeof spec.target === "string" ? spec.target : "",
    enabled: spec.enabled,
    httpHost: httpHost === "" ? "" : (httpHost.split(":")[0] ?? ""),
    preserveHost: spec.httpPreserveHost === true,
    forwardHeaders:
      spec.httpForwardHeaders === "socket-v1" ? "socket-v1" : "strip",
    pathPrefix:
      typeof spec.httpPathPrefix === "string" ? spec.httpPathPrefix : "",
    stripPrefix: spec.httpStripPrefix === true,
    upstreamScheme: spec.upstreamScheme === "https" ? "https" : "http",
    tlsServerName:
      typeof spec.tlsServerName === "string" ? spec.tlsServerName : "",
    webSocket: spec.webSocket === true,
    webSocketMaxSeconds:
      typeof spec.webSocketMaxSeconds === "number"
        ? spec.webSocketMaxSeconds
        : 0,
    redirectURL:
      typeof spec.httpRedirectURL === "string" ? spec.httpRedirectURL : "",
    redirectStatus:
      typeof spec.httpRedirectStatus === "number"
        ? spec.httpRedirectStatus
        : 302,
    redirectQuery: spec.httpRedirectQuery === "preserve" ? "preserve" : "drop",
    textStatus: typeof text?.status === "number" ? text.status : 200,
    textBody: typeof text?.body === "string" ? text.body : "",
    site: typeof spec.site === "string" ? spec.site : "",
    plaintextMode:
      plaintext?.mode === "redirect" || plaintext?.mode === "deny"
        ? plaintext.mode
        : plaintext?.mode === "inherit"
          ? "inherit"
          : "",
    plaintextQuery: plaintext?.query === "drop" ? "drop" : "preserve",
    advanced: advancedFields.filter((field) => spec[field] !== undefined),
    spec,
  };
}

export function webServices(state: { services: StoredSpec[] }): WebService[] {
  return state.services.filter(isWebService).map(parseWebService);
}

// ---- the form ----------------------------------------------------------------

export interface SiteDraft {
  kind: SiteKind;
  name: string;
  listenPort: string;
  enabled: boolean;
  action: SiteAction;
  httpHost: string;
  targetHost: string;
  targetPort: string;
  preserveHost: boolean;
  forwardHeaders: "strip" | "socket-v1";
  pathPrefix: string;
  stripPrefix: boolean;
  upstreamScheme: "http" | "https";
  tlsServerName: string;
  tlsRootPEM: string;
  webSocket: boolean;
  webSocketMaxSeconds: string;
  redirectURL: string;
  redirectStatus: number;
  redirectQuery: "drop" | "preserve";
  textStatus: number;
  textBody: string;
  site: string;
  plaintextMode: "" | "inherit" | "redirect" | "deny";
  plaintextQuery: "preserve" | "drop";
}

export function newSiteDraft(): SiteDraft {
  return {
    kind: "http",
    name: "",
    listenPort: "",
    enabled: false,
    action: "proxy",
    httpHost: "",
    targetHost: "127.0.0.1",
    targetPort: "",
    preserveHost: false,
    forwardHeaders: "strip",
    pathPrefix: "",
    stripPrefix: false,
    upstreamScheme: "http",
    tlsServerName: "",
    tlsRootPEM: "",
    webSocket: false,
    webSocketMaxSeconds: "",
    redirectURL: "",
    redirectStatus: 302,
    redirectQuery: "drop",
    textStatus: 200,
    textBody: "",
    site: "",
    plaintextMode: "",
    plaintextQuery: "preserve",
  };
}

function splitLast(endpoint: string): string[] {
  const cut = endpoint.lastIndexOf(":");
  return cut < 0 ? ["", ""] : [endpoint.slice(0, cut), endpoint.slice(cut + 1)];
}

export function draftOf(site: WebService): SiteDraft {
  const port = site.listen.split(":")[1] ?? "";
  const [targetHost = "127.0.0.1", targetPort = ""] = site.target
    ? splitLast(site.target)
    : ["127.0.0.1", ""];
  return {
    kind: site.kind,
    name: site.name,
    listenPort: port,
    enabled: site.enabled,
    action: site.action,
    httpHost: site.httpHost,
    targetHost,
    targetPort,
    preserveHost: site.preserveHost,
    forwardHeaders: site.forwardHeaders,
    pathPrefix: site.pathPrefix,
    stripPrefix: site.stripPrefix,
    upstreamScheme: site.upstreamScheme,
    tlsServerName: site.tlsServerName,
    tlsRootPEM: "",
    webSocket: site.webSocket,
    webSocketMaxSeconds: site.webSocketMaxSeconds
      ? String(site.webSocketMaxSeconds)
      : "",
    redirectURL: site.redirectURL,
    redirectStatus: site.redirectStatus,
    redirectQuery: site.redirectQuery,
    textStatus: site.textStatus,
    textBody: site.textBody,
    site: site.site,
    plaintextMode: site.plaintextMode,
    plaintextQuery: site.plaintextQuery,
  };
}

// ---- validation, mirrored on the server's own rules ----------------------------

export type Field =
  | "name"
  | "listenPort"
  | "httpHost"
  | "targetPort"
  | "pathPrefix"
  | "redirectURL"
  | "textBody"
  | "site"
  | "tlsServerName"
  | "wsSeconds"
  | "plaintext"
  | "form";

export type DraftProblems = Partial<Record<Field, string>>;

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const portOf = (text: string): number | null =>
  /^\d{1,5}$/.test(text) ? Number(text) : null;
const validPort = (port: number | null): port is number =>
  port !== null && port >= 1024 && port <= 65535;
const redirectStatuses = [301, 302, 303, 307, 308];
const textStatuses = [200, 400, 403, 404, 410, 429, 500, 502, 503, 504];
const byteLength = (text: string) => new TextEncoder().encode(text).length;

/** A business host as the server spells it: lowercase labels, or `*.` + one. */
export function validBusinessHost(host: string): boolean {
  if (!host || host.length > 253 || host !== host.toLowerCase()) return false;
  if (host.endsWith(".localhost")) return false;
  if (host.startsWith("*.")) {
    const suffix = host.slice(2);
    return validBusinessHost(suffix) && suffix.includes(".");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith("-") &&
      !label.endsWith("-") &&
      /^[a-z0-9-]+$/.test(label),
  );
}

export function validPathPrefix(prefix: string): boolean {
  if (prefix === "") return true;
  if (byteLength(prefix) > 256 || !prefix.startsWith("/")) return false;
  if (prefix.includes("//") || /[\s\\%?#]/.test(prefix)) return false;
  const segments = prefix.split("/").slice(1);
  if (segments.some((s) => s === "." || s === "..")) return false;
  if (prefix.length > 1 && prefix.endsWith("/")) return false;
  return true;
}

export function validRedirectURL(
  url: string,
  targetHost: string,
  targetPort: string,
  query: "drop" | "preserve",
): boolean {
  if (!url || url.length > 2048) return false;
  for (const c of url) {
    const code = c.charCodeAt(0);
    if (code < 33 || code > 126 || c === "\\" || c === "#") return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (
    !parsed.pathname ||
    parsed.pathname === "/" ||
    parsed.pathname.includes("{}")
  )
    return false;
  if (query === "preserve" && parsed.search !== "") return false;
  // The server compares the URL's authority with the target literally, so the
  // URL carries the port the target has.
  return targetPort !== "" && parsed.host === `${targetHost}:${targetPort}`;
}

/**
 * What the server would refuse, seen before it is asked. `taken` holds the
 * names of the other services, `management` is this console's own address.
 */
export function draftProblems(
  draft: SiteDraft,
  taken: readonly string[],
  management: string,
  editing?: string,
): DraftProblems {
  const found: DraftProblems = {};
  if (!namePattern.test(draft.name)) found.name = "name_invalid";
  else if (draft.name !== editing && taken.includes(draft.name))
    found.name = "name_taken";
  const listenPort = portOf(draft.listenPort);
  if (!validPort(listenPort)) found.listenPort = "port_invalid";
  const targetPort = portOf(draft.targetPort);
  const proxy = draft.kind === "http" && draft.action === "proxy";
  const redirect = draft.kind === "http" && draft.action === "redirect";
  const text = draft.kind === "http" && draft.action === "text";

  if (draft.httpHost && (!listenPort || !validBusinessHost(draft.httpHost))) {
    found.httpHost = "host_invalid";
  }
  if (proxy && !validPort(targetPort)) found.targetPort = "port_invalid";
  if (validPort(listenPort) && `127.0.0.1:${listenPort}` === management) {
    found.listenPort = "management_listen";
  }
  if (validPort(targetPort) && `127.0.0.1:${targetPort}` === management) {
    found.targetPort = "management_target";
  }
  if (redirect && listenPort && targetPort && listenPort === targetPort) {
    found.targetPort = "redirect_loop";
  }
  if (
    redirect &&
    !validRedirectURL(
      draft.redirectURL,
      draft.targetHost,
      draft.targetPort,
      draft.redirectQuery,
    )
  ) {
    found.redirectURL = "redirect_invalid";
  }
  if (redirect && !redirectStatuses.includes(draft.redirectStatus)) {
    found.redirectURL = "redirect_invalid";
  }
  if (text && !textStatuses.includes(draft.textStatus)) {
    found.textBody = "text_invalid";
  }
  if (text && byteLength(draft.textBody) > 8192) {
    found.textBody = "text_invalid";
  }
  if (proxy && draft.tlsServerName.length > 253) {
    found.tlsServerName = "server_name_invalid";
  }
  if (proxy && draft.webSocket) {
    const seconds = Number(draft.webSocketMaxSeconds);
    if (
      !/^\d{1,4}$/.test(draft.webSocketMaxSeconds) ||
      seconds < 1 ||
      seconds > 3600
    ) {
      found.wsSeconds = "ws_invalid";
    }
  }
  if (!validPathPrefix(draft.pathPrefix)) found.pathPrefix = "prefix_invalid";
  return found;
}

const endpoint = (host: string, port: string) =>
  host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;

/**
 * The service to send for review: what the form sets, the fields that must
 * be absent per shape taken away, and everything else carried untouched.
 */
export function payload(
  draft: SiteDraft,
  original?: WebService,
  advanced?: AdvancedDraft,
): StoredSpec {
  const spec: Record<string, unknown> = { ...(original?.spec ?? {}) };
  const proxy = draft.kind === "http" && draft.action === "proxy";
  const redirect = draft.kind === "http" && draft.action === "redirect";
  const text = draft.kind === "http" && draft.action === "text";
  const tls = proxy && draft.upstreamScheme === "https";
  const ws = proxy && draft.webSocket;

  const next: Record<string, unknown> = {
    kind: draft.kind,
    name: draft.name,
    listen: endpoint("127.0.0.1", draft.listenPort),
    enabled: draft.enabled,
    target:
      draft.kind === "static" || text
        ? ""
        : endpoint(draft.targetHost, draft.targetPort),
    ...(draft.httpHost
      ? { httpHost: `${draft.httpHost}:${draft.listenPort}` }
      : { httpHost: "" }),
    httpPathPrefix: draft.pathPrefix,
    httpStripPrefix:
      draft.kind === "static" || proxy ? draft.stripPrefix : false,
  };
  if (draft.kind === "http") {
    next.httpAction = draft.action;
    next.httpForwardHeaders = proxy ? draft.forwardHeaders : "strip";
    if (proxy) {
      next.httpPreserveHost = draft.preserveHost;
      next.upstreamScheme = draft.upstreamScheme;
      next.webSocket = ws;
      next.webSocketMaxSeconds = ws ? Number(draft.webSocketMaxSeconds) : 0;
      if (tls) {
        next.tlsRootPEM = draft.tlsRootPEM;
        next.tlsServerName = draft.tlsServerName;
      }
    }
    if (redirect) {
      next.httpRedirectURL = draft.redirectURL;
      next.httpRedirectStatus = draft.redirectStatus;
      next.httpRedirectQuery = draft.redirectQuery;
    }
    if (text) {
      next.httpText = {
        version: "constant-v1",
        status: draft.textStatus,
        body: draft.textBody,
      };
    }
  }
  if (draft.kind === "static") {
    next.site = draft.site;
  }
  if (draft.plaintextMode) {
    next.httpPlaintext = {
      mode: draft.plaintextMode,
      query: draft.plaintextMode === "deny" ? "" : draft.plaintextQuery,
    };
  }

  // Fields the shape forbids leave the payload, so a service can change shape.
  const strip = (...keys: string[]) => {
    for (const key of keys) {
      delete spec[key];
      delete next[key];
    }
  };
  if (!proxy)
    strip(
      "upstreamScheme",
      "tlsRootPEM",
      "tlsServerName",
      "webSocket",
      "webSocketMaxSeconds",
      "httpCORS",
      "httpTransfer",
      "backendPool",
      "backendDNS",
      "httpPreserveHost",
    );
  if (redirect) strip("httpText", "httpResponseHeaders", "httpAuth");
  if (text) strip("httpCORS", "httpTransfer", "backendPool", "backendDNS");
  if (draft.kind === "http") strip("site", "staticPolicy");
  else
    strip(
      "httpAction",
      "httpRedirectURL",
      "httpRedirectStatus",
      "httpRedirectQuery",
      "httpText",
      "webSocket",
      "webSocketMaxSeconds",
      "httpPreserveHost",
      "upstreamScheme",
      "tlsRootPEM",
      "tlsServerName",
    );
  // Advanced fields the page edited override what the shape stripping left.
  if (advanced) {
    for (const [key, value] of Object.entries(advancedPayload(advanced))) {
      const forbidden =
        (!proxy &&
          ["httpCORS", "httpTransfer", "backendPool", "backendDNS"].includes(
            key,
          )) ||
        (redirect && key === "httpAuth");
      if (!forbidden) spec[key] = value;
    }
  }
  return Object.assign(spec, next) as StoredSpec;
}

/** Builds the spec's advanced fields from a filled advanced draft. */
export function advancedPayload(
  advanced: AdvancedDraft,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const split = (raw: string) =>
    raw
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  if (advanced.cors.enabled) {
    out.httpCORS = {
      origins: split(advanced.cors.origins),
      methods: advanced.cors.methods,
      ...(advanced.cors.requestHeaders
        ? { requestHeaders: split(advanced.cors.requestHeaders) }
        : {}),
      ...(advanced.cors.exposeHeaders
        ? { exposeHeaders: split(advanced.cors.exposeHeaders) }
        : {}),
    };
  }
  if (advanced.transfer.totalSeconds) {
    out.httpTransfer = {
      version: "bounded-v1",
      totalSeconds: Number(advanced.transfer.totalSeconds),
      uploadSeconds: Number(advanced.transfer.uploadSeconds),
      responseHeaderSeconds: Number(advanced.transfer.responseHeaderSeconds),
    };
  }
  if (advanced.pool.enabled) {
    const targets = advanced.pool.targets
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((target) => ({ target }));
    out.backendPool = {
      mode: advanced.pool.mode,
      healthPath: advanced.pool.healthPath,
      intervalSeconds: Number(advanced.pool.intervalSeconds),
      timeoutMillis: Number(advanced.pool.timeoutMillis),
      targets,
    };
  }
  if (advanced.dns.resolver) {
    out.backendDNS = {
      ...(advanced.dns.family ? { family: advanced.dns.family } : {}),
      ...(advanced.dns.family === "dual"
        ? { preferIPv6: advanced.dns.preferIPv6 }
        : {}),
      resolver: advanced.dns.resolver,
      addresses: [],
    };
  }
  if (advanced.auth.enabled) {
    out.httpAuth = {
      version: "rebuild-v1",
      mode: advanced.auth.mode,
      excludedPaths: advanced.auth.excludedPaths
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
    };
  }
  return out;
}

/** The fields a change alters, in the order the form shows them. */
export type ChangeField =
  | "name"
  | "kind"
  | "listen"
  | "target"
  | "action"
  | "httpHost"
  | "pathPrefix"
  | "upstreamTLS"
  | "webSocket"
  | "redirect"
  | "text"
  | "site"
  | "plaintext"
  | "enabled";

export interface SiteChange {
  field: ChangeField;
  before: string;
  after: string;
}

function shown(site: WebService): Record<ChangeField, string> {
  return {
    name: site.name,
    kind: site.kind === "http" ? site.action : "static",
    listen: site.listen,
    target: site.target || (site.kind === "static" ? site.site : ""),
    action: site.kind === "http" ? site.action : "",
    httpHost: site.httpHost,
    pathPrefix: site.pathPrefix || "",
    upstreamTLS:
      site.upstreamScheme === "https"
        ? `https · ${site.tlsServerName || "?"}`
        : "http",
    webSocket: site.webSocket ? String(site.webSocketMaxSeconds) : "",
    redirect: site.action === "redirect" ? site.redirectURL : "",
    text: site.action === "text" ? `${site.textStatus} · ${site.textBody}` : "",
    site: site.kind === "static" ? site.site : "",
    plaintext: site.plaintextMode || "",
    enabled: site.enabled ? "on" : "off",
  };
}

export function changes(
  before: WebService | null,
  after: WebService,
): SiteChange[] {
  const was = before ? shown(before) : null;
  const now = shown(after);
  const order: ChangeField[] = [
    "name",
    "kind",
    "listen",
    "target",
    "action",
    "httpHost",
    "pathPrefix",
    "upstreamTLS",
    "webSocket",
    "redirect",
    "text",
    "site",
    "plaintext",
    "enabled",
  ];
  const fields = order.filter(
    (field) =>
      (after.kind === "http" ||
        !["action", "upstreamTLS", "webSocket", "redirect", "text"].includes(
          field,
        )) &&
      (after.kind === "static" || field !== "site"),
  );
  return fields
    .filter((field) => {
      if (was === null) {
        // A service born now says nothing about what it does not use.
        if (field === "kind") return false;
        if (field === "upstreamTLS" && after.upstreamScheme === "http")
          return false;
        if (field === "webSocket" && !after.webSocket) return false;
        if (field === "plaintext" && !after.plaintextMode) return false;
        if (
          now[field] === "" &&
          ![
            "name",
            "listen",
            "target",
            "action",
            "httpHost",
            "site",
            "enabled",
          ].includes(field)
        ) {
          return false;
        }
        return true;
      }
      return was[field] !== now[field];
    })
    .map((field) => ({
      field,
      before: was ? was[field] : "",
      after: now[field],
    }));
}
