import type { Spec } from "./api.ts";
import type { FrontendTLSState } from "./frontend-tls-model.ts";
import {
  locales,
  themes,
  safeName,
  type Locale,
  type Preferences,
} from "./preferences.ts";
export type ServiceIntent = {
  kind: "service.set-enabled";
  name: string;
  enabled: boolean;
};
export type TCPIdleIntent = {
  kind: "service.set-tcp-idle";
  name: string;
  seconds: number;
};
export type AssistantServiceMutation = ServiceIntent | TCPIdleIntent;
export type PreferenceIntent =
  | { kind: "preferences.set-name"; name: string }
  | { kind: "preferences.set-candidate"; candidate: Preferences["candidate"] }
  | { kind: "preferences.set-theme"; theme: Preferences["theme"] };
export type ServiceStatusIntent = { kind: "service.status"; name: string };
export type AssistantIntent =
  | AssistantServiceMutation
  | ServiceStatusIntent
  | PreferenceIntent;
export type CommandResult =
  | { kind: "intent"; intent: AssistantIntent }
  | { kind: "unavailable" }
  | { kind: "unsupported" };
// Discoverable exact templates, not a natural-language or model-output executor.
const templates: Record<
  Locale,
  {
    enable: string;
    disable: string;
    status: string;
    idle: string;
    name: string;
    candidate: string;
    theme: string;
  }
> = {
  "zh-Hans": {
    enable: "启用服务 ",
    disable: "停用服务 ",
    status: "查询服务状态 ",
    idle: "设置 TCP 空闲超时 ",
    name: "设置助手名字为 ",
    candidate: "设置瑞兽为 ",
    theme: "设置主题为 ",
  },
  "zh-Hant": {
    enable: "啟用服務 ",
    disable: "停用服務 ",
    status: "查詢服務狀態 ",
    idle: "設定 TCP 閒置逾時 ",
    name: "設定助手名字為 ",
    candidate: "設定瑞獸為 ",
    theme: "設定主題為 ",
  },
  "lzh-Hant": {
    enable: "啟用服務 ",
    disable: "停用服務 ",
    status: "察服務之態 ",
    idle: "定 TCP 閒時之限 ",
    name: "命助手名為 ",
    candidate: "擇瑞獸為 ",
    theme: "擇主題為 ",
  },
  en: {
    enable: "Enable service ",
    disable: "Disable service ",
    status: "Show service status ",
    idle: "Set TCP idle timeout ",
    name: "Set assistant name to ",
    candidate: "Set mascot to ",
    theme: "Set theme to ",
  },
  fr: {
    enable: "Activer le service ",
    disable: "Désactiver le service ",
    status: "Afficher l’état du service ",
    idle: "Fixer le délai TCP ",
    name: "Nommer l’assistant ",
    candidate: "Choisir la mascotte ",
    theme: "Choisir le thème ",
  },
  eo: {
    enable: "Ebligi servon ",
    disable: "Malebligi servon ",
    status: "Montri staton de servo ",
    idle: "Agordi TCP-neaktivecon ",
    name: "Nomu la asistanton ",
    candidate: "Elektu maskoton ",
    theme: "Elektu etoson ",
  },
};
const unsupported = (): CommandResult => ({ kind: "unsupported" });
const invalid = (): never => {
  throw Error("assistant_intent_invalid");
};
function record(v: unknown, keys: string[]): v is Record<string, unknown> {
  return (
    !!v &&
    typeof v === "object" &&
    !Array.isArray(v) &&
    Object.keys(v).length === keys.length &&
    keys.every((k) => Object.hasOwn(v, k))
  );
}
const serviceName = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(v);
function preferenceIntent(v: unknown): PreferenceIntent {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const r = v as Record<string, unknown>;
  if (
    r.kind === "preferences.set-name" &&
    record(r, ["kind", "name"]) &&
    typeof r.name === "string" &&
    r.name.length <= 4000
  )
    return { kind: r.kind, name: r.name };
  if (
    r.kind === "preferences.set-candidate" &&
    record(r, ["kind", "candidate"]) &&
    (r.candidate === "qilin" || r.candidate === "baize")
  )
    return { kind: r.kind, candidate: r.candidate };
  if (
    r.kind === "preferences.set-theme" &&
    record(r, ["kind", "theme"]) &&
    typeof r.theme === "string" &&
    themes.includes(r.theme as Preferences["theme"])
  )
    return { kind: r.kind, theme: r.theme as Preferences["theme"] };
  return invalid();
}
function validServiceIntent(v: unknown): v is ServiceIntent {
  return (
    record(v, ["kind", "name", "enabled"]) &&
    v.kind === "service.set-enabled" &&
    serviceName(v.name) &&
    typeof v.enabled === "boolean"
  );
}
function validTCPIdleIntent(v: unknown): v is TCPIdleIntent {
  return (
    record(v, ["kind", "name", "seconds"]) &&
    v.kind === "service.set-tcp-idle" &&
    serviceName(v.name) &&
    typeof v.seconds === "number" &&
    Number.isSafeInteger(v.seconds) &&
    v.seconds >= 1 &&
    v.seconds <= 300
  );
}
function validServiceStatusIntent(v: unknown): v is ServiceStatusIntent {
  return (
    record(v, ["kind", "name"]) &&
    v.kind === "service.status" &&
    serviceName(v.name)
  );
}
export type AssistantServiceStatus = {
  name: string;
  enabled: boolean;
  listener?: "listening" | "stopped" | "unconfirmed" | "unavailable";
};
export function resolveAssistantServiceStatus(
  intent: unknown,
  authorizedServices: readonly Spec[],
  observation?: {
    version: number;
    appliedVersion: number;
    writeBlocked: boolean;
    runtime: unknown;
  },
): AssistantServiceStatus | null {
  if (!validServiceStatusIntent(intent) || !Array.isArray(authorizedServices))
    return null;
  const matches = authorizedServices.filter((s) => s?.name === intent.name);
  const entry = matches[0];
  if (matches.length !== 1 || !entry || typeof entry.enabled !== "boolean")
    return null;
  const answer: AssistantServiceStatus = {
    name: entry.name,
    enabled: entry.enabled,
  };
  if (
    !observation ||
    (entry.kind !== undefined &&
      entry.kind !== "tcp" &&
      entry.kind !== "udp" &&
      entry.kind !== "http")
  )
    return answer;
  const { version, appliedVersion, writeBlocked, runtime } = observation;
  const observed =
    writeBlocked === false &&
    Number.isSafeInteger(version) &&
    version > 0 &&
    Number.isSafeInteger(appliedVersion) &&
    appliedVersion >= 0 &&
    appliedVersion <= version &&
    runtime &&
    typeof runtime === "object" &&
    !Array.isArray(runtime) &&
    Object.hasOwn(runtime, entry.name)
      ? (runtime as Record<string, unknown>)[entry.name]
      : null;
  // AppliedVersion is global and the runtime row carries a name, not an
  // applied spec digest. In particular a raw "failed" on Version/0 cannot
  // establish failure of this exact configuration.
  answer.listener =
    version !== appliedVersion &&
    (observed === "listening" ||
      observed === "stopped" ||
      observed === "failed")
      ? "unconfirmed"
      : observed === "listening" || observed === "stopped"
        ? observed
        : "unavailable";
  return answer;
}
export function assistantCommandText(
  locale: Locale,
  intent: AssistantIntent,
): string {
  if (!locales.includes(locale)) return invalid();
  const t = templates[locale];
  if (validServiceIntent(intent))
    return (intent.enabled ? t.enable : t.disable) + intent.name;
  if (validServiceStatusIntent(intent)) return t.status + intent.name;
  if (validTCPIdleIntent(intent))
    return t.idle + intent.name + " " + intent.seconds;
  const p = preferenceIntent(intent);
  return p.kind === "preferences.set-name"
    ? t.name + p.name
    : p.kind === "preferences.set-candidate"
      ? t.candidate + p.candidate
      : t.theme + p.theme;
}
export function parseAssistantCommand(
  value: unknown,
  locale: Locale,
): CommandResult {
  if (
    !locales.includes(locale) ||
    !record(value, ["source", "text"]) ||
    value.source !== "user" ||
    typeof value.text !== "string" ||
    value.text.length > 4000
  )
    return unsupported();
  const text = value.text,
    t = templates[locale];
  if (text.startsWith(t.idle)) {
    const command = /^([A-Za-z0-9][A-Za-z0-9_-]{0,47}) ([1-9][0-9]{0,2})$/.exec(
      text.slice(t.idle.length),
    );
    const intent = {
      kind: "service.set-tcp-idle" as const,
      name: command?.[1],
      seconds: Number(command?.[2]),
    };
    return command?.[0] === text.slice(t.idle.length) &&
      validTCPIdleIntent(intent)
      ? { kind: "intent", intent }
      : { kind: "unavailable" };
  }
  if (text.startsWith(t.status)) {
    const name = text.slice(t.status.length);
    return serviceName(name)
      ? { kind: "intent", intent: { kind: "service.status", name } }
      : unsupported();
  }
  // No trimming of a name payload: safeName owns control filtering and codepoint
  // truncation, and the review must show its actual final value including spaces.
  for (const [prefix, enabled] of [
    [t.enable, true],
    [t.disable, false],
  ] as const)
    if (text.startsWith(prefix)) {
      const name = text.slice(prefix.length);
      return serviceName(name)
        ? {
            kind: "intent",
            intent: { kind: "service.set-enabled", name, enabled },
          }
        : unsupported();
    }
  if (text.startsWith(t.name))
    return {
      kind: "intent",
      intent: { kind: "preferences.set-name", name: text.slice(t.name.length) },
    };
  if (text.startsWith(t.candidate)) {
    const candidate = text.slice(t.candidate.length);
    return candidate === "qilin" || candidate === "baize"
      ? {
          kind: "intent",
          intent: { kind: "preferences.set-candidate", candidate },
        }
      : unsupported();
  }
  if (text.startsWith(t.theme)) {
    const theme = text.slice(t.theme.length);
    return themes.includes(theme as Preferences["theme"])
      ? {
          kind: "intent",
          intent: {
            kind: "preferences.set-theme",
            theme: theme as Preferences["theme"],
          },
        }
      : unsupported();
  }
  return unsupported();
}
// The assistant only stops an existing simple, loopback HTTP route. An
// exact host with no overlapping rule prevents the stopped request from
// silently falling through to another upstream.
function exactHost(authority: string | undefined, port: string): boolean {
  if (!authority?.endsWith(":" + port)) return false;
  const host = authority.slice(0, -port.length - 1);
  return (
    host.length <= 253 &&
    host.includes(".") &&
    !host.endsWith(".localhost") &&
    host
      .split(".")
      .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  );
}
function localProxy(source: Spec, services: readonly Spec[]): boolean {
  const listen = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(source.listen);
  if (
    !listen ||
    Number(listen[1]) > 65535 ||
    !/^127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(source.target) ||
    Number(source.target.split(":")[1]) > 65535 ||
    (source.httpAction !== undefined && source.httpAction !== "proxy") ||
    (source.upstreamScheme !== undefined && source.upstreamScheme !== "http") ||
    (source.frontendProtocol !== undefined &&
      source.frontendProtocol !== "https") ||
    source.httpPlaintext ||
    (source.httpAuth !== undefined &&
      !(
        source.frontendProtocol === "https" &&
        source.httpAuth?.version === "rebuild-v1" &&
        (source.httpAuth.mode === "session" ||
          source.httpAuth.mode === "basic") &&
        (source.httpAuth.excludedPaths === undefined ||
          (Array.isArray(source.httpAuth.excludedPaths) &&
            source.httpAuth.excludedPaths.length === 0))
      )) ||
    source.network ||
    source.backendPool ||
    source.backendDNS ||
    (source.webSocket &&
      (source.frontendProtocol !== "https" ||
        !Number.isSafeInteger(source.webSocketMaxSeconds) ||
        source.webSocketMaxSeconds! < 1 ||
        source.webSocketMaxSeconds! > 3600))
  )
    return false;
  const port = listen[1]!;
  return (
    exactHost(source.httpHost, port) &&
    services.every(
      (other) =>
        other === source ||
        !other.listen?.endsWith(":" + port) ||
        (other.listen === source.listen &&
          (other.kind === "http" || other.kind === "static") &&
          exactHost(other.httpHost, port) &&
          other.httpHost !== source.httpHost &&
          !other.network?.httpAuthority),
    )
  );
}
// A secure co-listener, its current approved exact SNI map and at least
// one running sibling are prerequisites. A protected rule is not the TLS
// listener: this scope never creates, unlocks, replaces, or downgrades it.
export function assistantHTTPSProof(
  loaded: FrontendTLSState,
  source: Spec,
  services: readonly Spec[],
  version: number,
): string | null {
  if (
    source.frontendProtocol !== "https" ||
    !localProxy(source, services) ||
    loaded?.canManage !== true ||
    loaded.mode !== "short-term-sealed-memory" ||
    loaded.version !== version ||
    !Array.isArray(loaded.items)
  )
    return null;
  const matches = loaded.items.filter((item) => item?.listen === source.listen);
  const item = matches[0];
  if (
    matches.length !== 1 ||
    !item ||
    item.enabled !== true ||
    item.materialAvailable !== true ||
    item.status !== "active" ||
    !Number.isSafeInteger(item.revision) ||
    item.revision < 1 ||
    item.revision > version ||
    !Array.isArray(item.httpHosts) ||
    item.httpHosts.length !== 0 ||
    !Array.isArray(item.redirectHosts) ||
    item.redirectHosts.length !== 0 ||
    !Array.isArray(item.hosts) ||
    !Array.isArray(item.certificates) ||
    !item.certificates.length
  )
    return null;
  const siblings = services.filter(
    (row) => row.name !== source.name && row.listen === source.listen,
  );
  if (
    !siblings.some((row) => row.enabled) ||
    siblings.some(
      (row) => row.frontendProtocol !== "https" || row.httpPlaintext != null,
    )
  )
    return null;
  const hostOf = (spec: Spec) => spec.httpHost?.split(":")[0];
  const approved = new Map<string, string>();
  const port = source.listen.split(":")[1]!;
  for (const cert of item.certificates) {
    if (
      !cert ||
      typeof cert.certificate !== "string" ||
      !/^[a-f0-9]{64}$/.test(cert.fingerprint) ||
      !Array.isArray(cert.hosts) ||
      !cert.hosts.length
    )
      return null;
    for (const host of cert.hosts) {
      if (
        typeof host !== "string" ||
        !exactHost(host + ":" + port, port) ||
        approved.has(host)
      )
        return null;
      approved.set(host, cert.certificate + ":" + cert.fingerprint);
    }
  }
  const names = [...approved.keys()].sort();
  if (
    JSON.stringify(names) !== JSON.stringify([...item.hosts].sort()) ||
    [source, ...siblings].some((row) => !approved.has(hostOf(row) ?? ""))
  )
    return null;
  return JSON.stringify([
    item.listen,
    item.revision,
    names.map((name) => [name, approved.get(name)]),
  ]);
}
export function assistantServiceSelectable(
  source: Spec,
  services: readonly Spec[],
  localOwner: boolean,
): boolean {
  return (
    typeof source.enabled === "boolean" &&
    serviceName(source.name) &&
    (source.kind === undefined ||
      source.kind === "tcp" ||
      source.kind === "udp" ||
      (source.kind === "http" &&
        localOwner &&
        source.enabled &&
        localProxy(source, services)))
  );
}
const loopbackTCPAddress = (value: string) => {
  const port = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(value);
  return !!port && port[0] === value && Number(port[1]) <= 65535;
};
export function assistantTCPIdleAllowed(source: Spec): boolean {
  return (
    source.kind === "tcp" &&
    source.enabled === false &&
    serviceName(source.name) &&
    loopbackTCPAddress(source.listen) &&
    loopbackTCPAddress(source.target) &&
    source.listen !== source.target &&
    (source.tcpMaxConnections === undefined ||
      (Number.isSafeInteger(source.tcpMaxConnections) &&
        source.tcpMaxConnections >= 0 &&
        source.tcpMaxConnections <= 64)) &&
    (source.tcpIdleSeconds === undefined ||
      (Number.isSafeInteger(source.tcpIdleSeconds) &&
        source.tcpIdleSeconds >= 0 &&
        source.tcpIdleSeconds <= 300)) &&
    Object.keys(source).every((field) =>
      [
        "kind",
        "name",
        "enabled",
        "listen",
        "target",
        "tcpMaxConnections",
        "tcpIdleSeconds",
      ].includes(field),
    )
  );
}

export function assistantServiceInverse(
  intent: AssistantServiceMutation,
  before: Spec,
): AssistantServiceMutation {
  return intent.kind === "service.set-tcp-idle"
    ? { ...intent, seconds: before.tcpIdleSeconds || 60 }
    : { ...intent, enabled: before.enabled };
}

export interface LocalProxyAuthority {
  owner: boolean;
  restore?: boolean;
}
export type ServiceResolution =
  | { kind: "unavailable" }
  | { kind: "unchanged"; service: Spec }
  | { kind: "change"; before: Spec; after: Spec; enabled: boolean };
export function resolveAssistantService(
  intent: unknown,
  authorizedServices: readonly Spec[],
  proxy?: LocalProxyAuthority,
): ServiceResolution {
  if (
    (!validServiceIntent(intent) && !validTCPIdleIntent(intent)) ||
    !Array.isArray(authorizedServices)
  )
    return { kind: "unavailable" };
  const matches = authorizedServices.filter((s) => s && s.name === intent.name);
  if (matches.length !== 1) return { kind: "unavailable" };
  const source = matches[0]!;
  if (validTCPIdleIntent(intent)) {
    if (proxy?.owner !== true || !assistantTCPIdleAllowed(source))
      return { kind: "unavailable" };
    const before: Spec = { ...source };
    if ((before.tcpIdleSeconds || 60) === intent.seconds)
      return { kind: "unchanged", service: before };
    // Existing native TCP defaults are equivalent to explicit 60s. Sending
    // only a closed plain Spec avoids serializing unrelated editor defaults.
    return {
      kind: "change",
      before,
      after: { ...before, tcpIdleSeconds: intent.seconds },
      enabled: false,
    };
  }
  if (
    typeof source.enabled !== "boolean" ||
    !(
      source.kind === undefined ||
      source.kind === "tcp" ||
      source.kind === "udp" ||
      (source.kind === "http" &&
        proxy?.owner === true &&
        (!intent.enabled || proxy.restore === true) &&
        localProxy(source, authorizedServices))
    )
  )
    return { kind: "unavailable" };
  // Input is the currently authorized public full Spec, not a model summary.
  // JSON detachment also works for Vue proxies; structuredClone does not.
  const before: Spec = JSON.parse(JSON.stringify(source));
  if (before.enabled === intent.enabled)
    return { kind: "unchanged", service: before };
  const after: Spec = JSON.parse(JSON.stringify(before));
  after.enabled = intent.enabled;
  return { kind: "change", before, after, enabled: intent.enabled };
}
const preferenceKeys = [
  "theme",
  "locale",
  "orb",
  "candidate",
  "name",
  "edge",
  "y",
];
function checkedPreferences(v: unknown): Preferences {
  if (
    !record(v, preferenceKeys) ||
    !themes.includes(v.theme as Preferences["theme"]) ||
    !locales.includes(v.locale as Locale) ||
    typeof v.orb !== "boolean" ||
    (v.candidate !== "qilin" && v.candidate !== "baize") ||
    typeof v.name !== "string" ||
    safeName(v.name) !== v.name ||
    (v.edge !== "left" && v.edge !== "right") ||
    typeof v.y !== "number" ||
    !Number.isFinite(v.y)
  )
    return invalid();
  return {
    theme: v.theme as Preferences["theme"],
    locale: v.locale as Locale,
    orb: v.orb,
    candidate: v.candidate,
    name: v.name,
    edge: v.edge,
    y: v.y,
  };
}
export interface PreferencePreview {
  intent: PreferenceIntent;
  before: Preferences;
  after: Preferences;
  revision: number;
  changed: boolean;
  normalized: boolean;
}
export function previewAssistantPreference(
  value: unknown,
  current: Preferences,
  revision: number,
): PreferencePreview {
  if (!Number.isSafeInteger(revision) || revision < 0) return invalid();
  const input = preferenceIntent(value),
    before = checkedPreferences(current),
    after = { ...before };
  let normalized = false;
  let intent = input;
  if (input.kind === "preferences.set-name") {
    const name = safeName(input.name);
    normalized = name !== input.name;
    intent = { kind: input.kind, name };
    after.name = name;
  } else if (input.kind === "preferences.set-theme") after.theme = input.theme;
  else after.candidate = input.candidate;
  return Object.freeze({
    intent: Object.freeze(intent),
    before: Object.freeze(before),
    after: Object.freeze(after),
    revision,
    changed: JSON.stringify(before) !== JSON.stringify(after),
    normalized,
  });
}
export function preferencePreviewCurrent(
  preview: PreferencePreview,
  current: Preferences,
  revision: number,
): boolean {
  try {
    return (
      preview.revision === revision &&
      JSON.stringify(preview.before) ===
        JSON.stringify(checkedPreferences(current))
    );
  } catch {
    return false;
  }
}

export type AssistantReversiblePreferenceChange = (
  | { field: "theme"; from: Preferences["theme"]; to: Preferences["theme"] }
  | {
      field: "candidate";
      from: Preferences["candidate"];
      to: Preferences["candidate"];
    }
) & { persisted: string; revision: number; reversible: boolean };

export function assistantPreferenceInverse(
  change: AssistantReversiblePreferenceChange,
  current: Preferences,
  revision: number,
): PreferencePreview | null {
  if (
    !change.reversible ||
    change.revision !== revision ||
    current[change.field] !== change.to ||
    JSON.stringify(current) !== change.persisted
  )
    return null;
  try {
    return previewAssistantPreference(
      change.field === "theme"
        ? { kind: "preferences.set-theme", theme: change.from }
        : { kind: "preferences.set-candidate", candidate: change.from },
      current,
      revision,
    );
  } catch {
    return null;
  }
}

function canonicalReviewedService(raw: unknown): string {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return invalid();
  const s: Record<string, unknown> = JSON.parse(JSON.stringify(raw));
  if (s.kind === undefined) s.kind = "tcp";
  if (s.kind === "tcp") {
    if (s.tcpMaxConnections === undefined || s.tcpMaxConnections === 0)
      s.tcpMaxConnections = 64;
    if (s.tcpIdleSeconds === undefined || s.tcpIdleSeconds === 0)
      s.tcpIdleSeconds = 60;
  } else if (s.kind === "udp") {
    if (s.udpIdleSeconds === undefined || s.udpIdleSeconds === 0)
      s.udpIdleSeconds = 30;
    if (s.udpMaxSessions === undefined || s.udpMaxSessions === 0)
      s.udpMaxSessions = 32;
  } else if (s.kind === "http") {
    s.httpAction ??= "proxy";
    s.upstreamScheme ??= "http";
    s.httpForwardHeaders ??= "strip";
  } else return invalid();
  const ordered = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(ordered);
    if (v && typeof v === "object")
      return Object.fromEntries(
        Object.entries(v)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([k, value]) => [k, ordered(value)]),
      );
    return v;
  };
  return JSON.stringify(ordered(s));
}

export function assistantSameApprovedTCPIdle(a: Spec, b: Spec): boolean {
  return (
    assistantTCPIdleAllowed(a) &&
    assistantTCPIdleAllowed(b) &&
    canonicalReviewedService(a) === canonicalReviewedService(b)
  );
}

// Closed single service review plus intent binding. This intentionally does not
// widen the generic editor, replace its session gate or infer server execution.
export function assistantServiceReviewMatches(
  review: unknown,
  intent: AssistantServiceMutation,
  current: Spec,
  version: number,
  identityVersion: number,
  proxy?: LocalProxyAuthority,
): boolean {
  try {
    if (!review || typeof review !== "object" || Array.isArray(review))
      return false;
    const p = review as Record<string, unknown>;
    const required = [
      "id",
      "actor",
      "version",
      "before",
      "after",
      "expires",
      "digest",
      "cancelled",
    ];
    const allowed = [
      ...required,
      "identityVersion",
      "operation",
      "restoreVersion",
      ...(current.kind === "http" ? ["httpDomainMode"] : []),
    ];
    if (
      !required.every((k) => Object.hasOwn(p, k)) ||
      Object.keys(p).some((k) => !allowed.includes(k)) ||
      typeof p.id !== "string" ||
      !/^[a-f0-9]{48}$/.test(p.id) ||
      typeof p.digest !== "string" ||
      !/^[a-f0-9]{64}$/.test(p.digest) ||
      typeof p.actor !== "string" ||
      !p.actor ||
      p.actor.length > 256 ||
      /[\p{Cc}\p{Cf}]/u.test(p.actor) ||
      typeof p.expires !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
        p.expires,
      ) ||
      !Number.isFinite(Date.parse(p.expires))
    )
      return false;
    const resolved = resolveAssistantService(intent, [current], proxy);
    if (
      resolved.kind !== "change" ||
      !Number.isSafeInteger(version) ||
      version < 0 ||
      !Number.isSafeInteger(identityVersion) ||
      identityVersion < 0 ||
      p.version !== version ||
      (Object.hasOwn(p, "identityVersion")
        ? p.identityVersion !== identityVersion
        : identityVersion !== 0) ||
      p.cancelled !== false ||
      (current.kind === "http" && p.httpDomainMode !== "canonical") ||
      (Object.hasOwn(p, "operation") && p.operation !== "") ||
      (Object.hasOwn(p, "restoreVersion") && p.restoreVersion !== 0)
    )
      return false;
    return (
      canonicalReviewedService(p.before) ===
        canonicalReviewedService(resolved.before) &&
      canonicalReviewedService(p.after) ===
        canonicalReviewedService(resolved.after)
    );
  } catch {
    return false;
  }
}
