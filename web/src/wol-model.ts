import { assertMCPStateBoundary } from "./mcp-model.ts";
import { installedReceiptJob } from "./typed-job-boundary.ts";
import { fileBrowserCapability } from "./login-model.ts";
import type {
  Job,
  Plan,
  Spec,
  State,
  WOLConfig,
  WOLInterfaceResponse,
  WOLReview,
  WOLReceiptRead,
  WOLStage,
} from "./api.ts";
import type { MessageKey } from "./locales.ts";
const detach = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const id = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{48}$/.test(s);
const hash = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const integer = (n: unknown, min: number, max: number): n is number =>
  Number.isSafeInteger(n) && Number(n) >= min && Number(n) <= max;
const instant = (s: unknown): s is string =>
  typeof s === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) &&
  Number.isFinite(Date.parse(s));
function object(
  x: unknown,
  required: string[],
  optional: string[] = [],
): x is Record<string, unknown> {
  return (
    !!x &&
    typeof x === "object" &&
    !Array.isArray(x) &&
    required.every((k) => Object.hasOwn(x, k)) &&
    Object.keys(x).every((k) => required.includes(k) || optional.includes(k))
  );
}
const configKeys = [
  "mac",
  "interfaceName",
  "sourceIPv4",
  "subnetCIDR",
  "mode",
  "destinationIPv4",
  "port",
];
export interface WOLDraft extends WOLConfig {
  name: string;
  enabled: boolean;
}
export function wolDraft(): WOLDraft {
  return {
    name: "",
    enabled: false,
    group: "",
    mac: "",
    interfaceName: "",
    sourceIPv4: "",
    subnetCIDR: "",
    mode: "unicast",
    destinationIPv4: "",
    port: 9,
  };
}
export function wolMAC(raw: string) {
  if (
    !/^(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}$|^(?:[\da-fA-F]{2}-){5}[\da-fA-F]{2}$/.test(
      raw,
    )
  )
    return null;
  const mac = raw.toLowerCase().replaceAll("-", ":");
  return mac !== "00:00:00:00:00:00" &&
    (parseInt(mac.slice(0, 2), 16) & 1) === 0
    ? mac
    : null;
}
function ipv4(s: unknown): number | null {
  if (
    typeof s !== "string" ||
    !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(s)
  )
    return null;
  const b = s.split(".").map(Number);
  return b.every((n) => n <= 255) ? b.reduce((a, n) => a * 256 + n, 0) : null;
}
function subnet(s: string) {
  const m = /^(.+)\/(0|[1-9]\d?)$/.exec(s);
  if (!m) return null;
  const base = ipv4(m[1]);
  const bits = Number(m[2]);
  if (base === null || bits > 32) return null;
  const size = 2 ** (32 - bits),
    end = base + size - 1;
  if (base % size !== 0) return null;
  const privateRange = [
    [0x0a000000, 0x0affffff],
    [0xac100000, 0xac1fffff],
    [0xc0a80000, 0xc0a8ffff],
  ].some(([a, b]) => base >= a! && end <= b!);
  return privateRange ? { base, end, bits } : null;
}
function validWOLGroup(group: unknown): group is string {
  return (
    typeof group === "string" &&
    group.length <= 64 &&
    group.trim() === group &&
    group.normalize("NFC") === group &&
    /^[\p{L}\p{N}][\p{L}\p{N} _-]{0,31}$/u.test(group)
  );
}

export function wolField(d: WOLDraft): keyof WOLDraft | null {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name)) return "name";
  if (d.group !== undefined && d.group !== "" && !validWOLGroup(d.group))
    return "group";
  if (typeof d.mac !== "string" || !wolMAC(d.mac)) return "mac";
  if (
    typeof d.interfaceName !== "string" ||
    new TextEncoder().encode(d.interfaceName).length < 1 ||
    new TextEncoder().encode(d.interfaceName).length > 63 ||
    /[\p{Cc}]/u.test(d.interfaceName) ||
    /[\uD800-\uDFFF]/u.test(d.interfaceName)
  )
    return "interfaceName";
  if (typeof d.subnetCIDR !== "string") return "subnetCIDR";
  const net = subnet(d.subnetCIDR);
  if (!net) return "subnetCIDR";
  const source = ipv4(d.sourceIPv4);
  if (
    source === null ||
    source < net.base ||
    source > net.end ||
    (net.bits <= 30 && (source === net.base || source === net.end))
  )
    return "sourceIPv4";
  if (d.mode !== "unicast" && d.mode !== "directed-broadcast") return "mode";
  const dest = ipv4(d.destinationIPv4);
  if (
    dest === null ||
    dest < net.base ||
    dest > net.end ||
    dest === source ||
    (d.mode === "directed-broadcast"
      ? net.bits > 30 || dest !== net.end
      : net.bits <= 30 && (dest === net.base || dest === net.end))
  )
    return "destinationIPv4";
  if (d.port !== 7 && d.port !== 9) return "port";
  return null;
}
export function wolPayload(d: WOLDraft): Spec {
  if (wolField(d)) throw new Error("wol_invalid");
  const wol = Object.fromEntries(
    configKeys.map((k) => [k, d[k as keyof WOLDraft]]),
  ) as unknown as WOLConfig;
  wol.mac = wolMAC(d.mac)!;
  if (d.group) wol.group = d.group;
  return { kind: "wol", name: d.name, enabled: d.enabled, wol } as Spec;
}
function validConfig(c: unknown): c is WOLConfig {
  return (
    object(c, configKeys, ["group"]) &&
    (!Object.hasOwn(c, "group") || validWOLGroup(c.group)) &&
    wolField({ ...c, name: "valid", enabled: true } as WOLDraft) === null &&
    wolMAC(c.mac as string) === c.mac
  );
}
function validSpec(s: unknown): s is Spec {
  return (
    object(s, ["kind", "name", "enabled", "wol"], ["listen", "target"]) &&
    s.kind === "wol" &&
    typeof s.enabled === "boolean" &&
    typeof s.name === "string" &&
    /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(s.name) &&
    (!Object.hasOwn(s, "listen") || s.listen === "") &&
    (!Object.hasOwn(s, "target") || s.target === "") &&
    validConfig(s.wol)
  );
}
export function validWOLReview(r: unknown): r is WOLReview {
  if (
    !object(r, ["target", "frontier", "unknownAcknowledged"]) ||
    typeof r.unknownAcknowledged !== "boolean"
  )
    return false;
  const t = r.target,
    f = r.frontier;
  return (
    object(t, ["config", "interfaceIndex", "payloadBytes", "datagrams"]) &&
    validConfig(t.config) &&
    integer(t.interfaceIndex, 1, 2147483647) &&
    t.payloadBytes === 102 &&
    t.datagrams === 1 &&
    object(f, [
      "ordinal",
      "unknownCount",
      "unknownDigest",
      "latestUnknownJobId",
    ]) &&
    integer(f.ordinal, 0, 9999) &&
    integer(f.unknownCount, 0, 10000) &&
    f.unknownCount <= f.ordinal &&
    hash(f.unknownDigest) &&
    (f.unknownCount === 0
      ? f.latestUnknownJobId === ""
      : id(f.latestUnknownJobId)) &&
    r.unknownAcknowledged === f.unknownCount > 0
  );
}
function equal(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const ka = Object.keys(a),
    kb = Object.keys(b);
  return (
    ka.length === kb.length &&
    ka.every(
      (k) =>
        Object.hasOwn(b, k) &&
        equal(
          (a as Record<string, unknown>)[k],
          (b as Record<string, unknown>)[k],
        ),
    )
  );
}
export function sameWOLConfiguration(
  actual: unknown,
  expected: unknown,
): boolean {
  return (
    validSpec(actual) &&
    validSpec(expected) &&
    actual.name === expected.name &&
    actual.enabled === expected.enabled &&
    equal(actual.wol, expected.wol)
  );
}
export interface WOLReadContext {
  planId: string;
  service: string;
  version: number;
  digest: string;
  review: WOLReview;
  jobId: string;
  at: string;
}
export function wolReadContext(
  p: Plan,
  currentIdentityVersion: unknown,
): WOLReadContext | null {
  return object(p, [
    "id",
    "actor",
    "operation",
    "version",
    "before",
    "after",
    "expires",
    "digest",
    "cancelled",
    "wol",
    "identityVersion",
  ]) &&
    integer(currentIdentityVersion, 1, Number.MAX_SAFE_INTEGER) &&
    integer(p.identityVersion, 1, Number.MAX_SAFE_INTEGER) &&
    p.identityVersion === currentIdentityVersion &&
    id(p.id) &&
    typeof p.actor === "string" &&
    p.operation === "wol.send" &&
    integer(p.version, 0, Number.MAX_SAFE_INTEGER) &&
    hash(p.digest) &&
    p.cancelled === false &&
    instant(p.expires) &&
    validSpec(p.before) &&
    validSpec(p.after) &&
    equal(p.before, p.after) &&
    validWOLReview(p.wol) &&
    equal(p.after.wol, p.wol.target.config)
    ? {
        planId: p.id,
        service: p.after.name,
        version: p.version,
        digest: p.digest,
        review: detach(p.wol),
        jobId: "",
        at: "",
      }
    : null;
}
export const wolNotSentCodes = [
  "wol_cancelled",
  "wol_deadline",
  "wol_prepare_failed",
  "wol_interface_changed",
  "wol_authority_changed",
  "wol_config_changed",
  "wol_approval_expired",
  "wol_frontier_conflict",
  "wol_network_blocked",
  "wol_platform_unsupported",
] as const;
export const wolCodes = [
  "wol_invalid",
  "wol_limit",
  "wol_duplicate_mac",
  "wol_disabled",
  "wol_owner_required",
  "wol_network_blocked",
  "wol_unavailable",
  "wol_frontier_conflict",
  "wol_ack_required",
  "wol_ack_stale",
  "wol_ack_expired",
  "wol_interface_changed",
  "wol_busy",
  "wol_stage_capacity",
  "wol_platform_unsupported",
  "wol_interface_unavailable",
  "wol_interface_limit",
  "wol_receipt_invalid",
  ...wolNotSentCodes,
  "wol_send_unknown",
  "wol_socket_accepted",
  "interrupted",
  "persistence_uncertain",
  "recovery_required",
  "outcome_unknown",
] as const;
export function wolError(code: string): MessageKey {
  if (code === "interrupted" || code === "outcome_unknown") return "wolUnknown";
  if (code === "persistence_uncertain" || code === "recovery_required")
    return "wolPersistence";
  return (wolCodes as readonly string[]).includes(code)
    ? (code as MessageKey)
    : "wol_request_failed";
}
export function wolReceiptJob(c: WOLReadContext, j: unknown): Job | null {
  if (
    !object(
      j,
      [
        "id",
        "planId",
        "operation",
        "service",
        "actor",
        "digest",
        "status",
        "version",
        "at",
        "wol",
      ],
      ["code"],
    ) ||
    !id(j.id) ||
    !instant(j.at) ||
    typeof j.actor !== "string" ||
    (Object.hasOwn(j, "code") && typeof j.code !== "string") ||
    j.planId !== c.planId ||
    j.operation !== "wol.send" ||
    j.service !== c.service ||
    j.version !== c.version ||
    j.digest !== c.digest ||
    (c.jobId && j.id !== c.jobId) ||
    (c.at && j.at !== c.at) ||
    !object(j.wol, ["review", "ordinal"]) ||
    j.wol.ordinal !== c.review.frontier.ordinal + 1 ||
    !equal(j.wol.review, c.review)
  )
    return null;
  const code = j.code ?? "";
  const valid =
    j.status === "running"
      ? code === ""
      : j.status === "succeeded"
        ? code === "wol_socket_accepted"
        : j.status === "failed"
          ? (wolNotSentCodes as readonly unknown[]).includes(code)
          : j.status === "unknown"
            ? [
                "wol_send_unknown",
                "interrupted",
                "persistence_uncertain",
              ].includes(String(code))
            : false;
  return valid ? (j as unknown as Job) : null;
}
export function wolDiscover(c: WOLReadContext, jobs: Job[]): Job | null {
  const found = jobs.filter(
    (j) => j.planId === c.planId && j.operation === "wol.send",
  );
  return found.length === 1 ? wolReceiptJob(c, found[0]) : null;
}
export function wolHistoricalContext(j: Job): WOLReadContext | null {
  if (
    !j.wol ||
    !validWOLReview(j.wol.review) ||
    !id(j.planId) ||
    !hash(j.digest) ||
    !integer(j.version, 0, Number.MAX_SAFE_INTEGER) ||
    typeof j.service !== "string"
  )
    return null;
  const c = {
    planId: j.planId,
    service: j.service,
    version: j.version,
    digest: j.digest,
    review: detach(j.wol.review),
    jobId: j.id,
    at: j.at,
  };
  return wolReceiptJob(c, j) ? c : null;
}
export function wolStage(s: unknown, now = Date.now()): s is WOLStage {
  return (
    object(s, ["id", "expires"]) &&
    id(s.id) &&
    instant(s.expires) &&
    Date.parse(s.expires) > now
  );
}
export function wolReceipt(
  c: WOLReadContext,
  r: unknown,
): WOLReceiptRead | null {
  return object(r, ["job", "deviceState"], ["unknownReview"]) &&
    r.deviceState === "unverified" &&
    wolReceiptJob(c, r.job) &&
    (!Object.hasOwn(r, "unknownReview") ||
      ((r.job as Job).status === "unknown" && wolStage(r.unknownReview)))
    ? (r as unknown as WOLReceiptRead)
    : null;
}
export function wolInterfaces(r: unknown): WOLInterfaceResponse | null {
  const reasons = [
    "platform_unsupported",
    "network_policy_blocked",
    "interface_unavailable",
    "interface_limit",
    "no_suitable_interface",
  ];
  if (
    !object(r, ["available", "reason", "interfaces"]) ||
    typeof r.available !== "boolean" ||
    typeof r.reason !== "string" ||
    !Array.isArray(r.interfaces)
  )
    return null;
  if (!r.available)
    return reasons.includes(r.reason) && r.interfaces.length === 0
      ? (r as unknown as WOLInterfaceResponse)
      : null;
  if (r.reason !== "" || !r.interfaces.length || r.interfaces.length > 64)
    return null;
  let previous: {
    index: number;
    source: number;
    bits: number;
    name: string;
  } | null = null;
  for (const row of r.interfaces) {
    if (
      !object(row, [
        "index",
        "name",
        "sourceIPv4",
        "subnetCIDR",
        "canUnicast",
        "canBroadcast",
      ]) ||
      !integer(row.index, 1, 2147483647) ||
      typeof row.name !== "string" ||
      typeof row.sourceIPv4 !== "string" ||
      typeof row.subnetCIDR !== "string" ||
      typeof row.canUnicast !== "boolean" ||
      typeof row.canBroadcast !== "boolean" ||
      (!row.canUnicast && !row.canBroadcast)
    )
      return null;
    const net = subnet(row.subnetCIDR),
      source = ipv4(row.sourceIPv4),
      bytes = new TextEncoder().encode(row.name).length;
    if (
      !net ||
      source === null ||
      bytes < 1 ||
      bytes > 63 ||
      /[\p{Cc}\uD800-\uDFFF]/u.test(row.name) ||
      source < net.base ||
      source > net.end ||
      (net.bits <= 30 && (source === net.base || source === net.end)) ||
      (row.canBroadcast && net.bits > 30) ||
      (row.canUnicast && net.bits === 32)
    )
      return null;
    const current = {
      index: row.index,
      source,
      bits: net.bits,
      name: row.name,
    };
    if (previous) {
      const cmp =
        current.index - previous.index ||
        current.source - previous.source ||
        current.bits - previous.bits ||
        byteOrder(current.name, previous.name);
      if (cmp <= 0) return null;
    }
    previous = current;
  }
  return r as unknown as WOLInterfaceResponse;
}
export class WOLApproval {
  plan: Plan | null = null;
  context: WOLReadContext | null = null;
  private key = "";
  submitted = false;
  review(p: Plan, key: string, currentIdentityVersion: unknown) {
    const c = wolReadContext(p, currentIdentityVersion);
    if (!c) throw new Error("wol_receipt_invalid");
    this.plan = detach(p);
    this.context = c;
    this.key = key;
    this.submitted = false;
  }
  execution(now = Date.now()) {
    if (!this.plan || this.submitted) throw new Error("outcome_unknown");
    if (Date.parse(this.plan.expires) <= now) throw new Error("plan_expired");
    this.submitted = true;
    const body = {
      planId: this.plan.id,
      key: this.key,
      confirm: true as const,
    };
    this.key = "";
    return body;
  }
  recovery() {
    return this.submitted && this.context ? detach(this.context) : null;
  }
  restore(c: WOLReadContext) {
    this.clear();
    this.context = detach(c);
    this.submitted = true;
  }
  accept(j: Job) {
    if (!this.context) return false;
    const read = wolReceiptJob(this.context, j);
    if (!read) return false;
    this.context.jobId = read.id;
    this.context.at = read.at;
    return true;
  }
  clear() {
    this.plan = null;
    this.context = null;
    this.key = "";
    this.submitted = false;
  }
}
export interface WOLRecovery {
  send: WOLReadContext | null;
  configuration: import("./service-receipt.ts").ServiceReceipt | null;
}

function byteOrder(a: string, b: string) {
  const aa = new TextEncoder().encode(a),
    bb = new TextEncoder().encode(b);
  for (let i = 0; i < Math.min(aa.length, bb.length); i++) {
    if (aa[i] !== bb[i]) return aa[i]! - bb[i]!;
  }
  return aa.length - bb.length;
}
// Only the new WoL response family opts into this closed JSON grammar.
export function parseWOLJSON(raw: string, limit = 16384): unknown {
  if (new TextEncoder().encode(raw).length > limit)
    throw new Error("wol_receipt_invalid");
  const parsed: unknown = JSON.parse(raw);
  let i = 0;
  const whitespace = () => {
    while (/[\t\n\r ]/.test(raw[i] ?? "!")) i++;
  };
  const string = () => {
    const start = i++;
    while (i < raw.length) {
      const c = raw[i++]!;
      if (c === "\\") {
        i++;
        continue;
      }
      if (c === '"') {
        const value = JSON.parse(raw.slice(start, i)) as string;
        if (/[\uD800-\uDFFF]/u.test(value))
          throw new Error("wol_receipt_invalid");
        return value;
      }
    }
    throw new Error("wol_receipt_invalid");
  };
  const value = () => {
    whitespace();
    const c = raw[i];
    if (c === '"') {
      string();
      return;
    }
    if (c === "{") {
      i++;
      whitespace();
      const keys = new Set<string>();
      if (raw[i] === "}") {
        i++;
        return;
      }
      for (;;) {
        whitespace();
        if (raw[i] !== '"') throw new Error("wol_receipt_invalid");
        const k = string();
        if (keys.has(k)) throw new Error("wol_receipt_invalid");
        keys.add(k);
        whitespace();
        if (raw[i++] !== ":") throw new Error("wol_receipt_invalid");
        value();
        whitespace();
        const next = raw[i++];
        if (next === "}") return;
        if (next !== ",") throw new Error("wol_receipt_invalid");
      }
    }
    if (c === "[") {
      i++;
      whitespace();
      if (raw[i] === "]") {
        i++;
        return;
      }
      for (;;) {
        value();
        whitespace();
        const next = raw[i++];
        if (next === "]") return;
        if (next !== ",") throw new Error("wol_receipt_invalid");
      }
    }
    const start = i;
    while (i < raw.length && !/[\t\n\r ,}\]]/.test(raw[i]!)) i++;
    const token = raw.slice(start, i);
    if (i === start || !/^(?:true|false|0|[1-9][0-9]*)$/.test(token))
      throw new Error("wol_receipt_invalid");
  };
  value();
  whitespace();
  if (i !== raw.length) throw new Error("wol_receipt_invalid");
  return parsed;
}

// Live-only proof authority. Never saved in owner recovery or reconstructed
// from an old receipt: a new session may inspect, but cannot cancel that plan.
export interface WOLCancellationOwner {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
}
export function wolCancellationOwner(s: State): WOLCancellationOwner | null {
  return hash(s.sessionStamp) &&
    hash(s.ownerStamp) &&
    integer(s.identityVersion, 1, Number.MAX_SAFE_INTEGER) &&
    s.canManageAccounts === true &&
    s.canWrite === true &&
    s.writeBlocked === false
    ? {
        sessionStamp: s.sessionStamp,
        ownerStamp: s.ownerStamp,
        identityVersion: s.identityVersion,
      }
    : null;
}
export function wolSameCancellationOwner(
  owner: WOLCancellationOwner,
  s: State,
): boolean {
  const current = wolCancellationOwner(s);
  return !!current && equal(owner, current);
}
export function wolCancelled(value: unknown): boolean {
  return object(value, ["status"]) && value.status === "cancelled";
}

// /api/state has no pagination and unrestricted owners receive all retained
// jobs. Admit only its complete unfenced envelope, never a partial history list.
// Null means invalid evidence; [] means absence AFTER trusted Plan cancellation.
export function wolCancellationJobs(
  c: WOLReadContext,
  owner: WOLCancellationOwner,
  value: unknown,
  known: Job[],
): Job[] | null {
  const capabilities = [
    "canWrite",
    "canEditProfile",
    "canManageIcons",
    "canManageSchedules",
    "canManageAccessLog",
    "canManageAccounts",
    "canConfigurePrivateNetwork",
    "canConfigureBackendDNS",
    "privateNetworkBlocked",
  ];
  if (
    !object(
      value,
      [
        "writeBlocked",
        "snapshots",
        "schema",
        "version",
        "appliedVersion",
        "services",
        "jobs",
        "audit",
        "runtime",
        "sessionStamp",
        "ownerStamp",
        "identityVersion",
        ...capabilities,
      ],
      [
        "httpDiagnostics",
        "forwardingDiagnostics",
        "fileBrowser",
        "canReadStorageCapacity",
        "canProbeGRPCUpstream",
        "canManageMCPGrants",
      ],
    ) ||
    !capabilities.every((k) => typeof value[k] === "boolean") ||
    (Object.hasOwn(value, "canReadStorageCapacity") &&
      typeof value.canReadStorageCapacity !== "boolean") ||
    (Object.hasOwn(value, "canProbeGRPCUpstream") &&
      typeof value.canProbeGRPCUpstream !== "boolean") ||
    (([34, 35, 36].includes(value.schema as number) ||
      Object.hasOwn(value, "canManageMCPGrants")) &&
      typeof value.canManageMCPGrants !== "boolean") ||
    !integer(value.schema, 3, 36) ||
    ![
      3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
      26, 27, 28, 31, 32, 33, 34, 35, 36,
    ].includes(value.schema) ||
    (([19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36].includes(
      value.schema,
    ) ||
      Object.hasOwn(value, "fileBrowser")) &&
      !fileBrowserCapability(value.fileBrowser, value.schema)) ||
    !integer(value.version, c.version, Number.MAX_SAFE_INTEGER) ||
    !integer(value.appliedVersion, 0, Number.MAX_SAFE_INTEGER) ||
    !Array.isArray(value.services) ||
    value.services.length > 128 ||
    !value.services.every(
      (s) =>
        !!s &&
        typeof s === "object" &&
        !Array.isArray(s) &&
        typeof s.name === "string" &&
        // Existing TCP specs omit kind. This default cannot hide WoL data.
        (typeof s.kind === "string" ||
          (!Object.hasOwn(s, "kind") && !Object.hasOwn(s, "wol"))) &&
        typeof s.enabled === "boolean",
    ) ||
    !Array.isArray(value.snapshots) ||
    value.snapshots.length > 128 ||
    !value.snapshots.every(
      (s) =>
        object(s, ["version", "services"]) &&
        integer(s.version, 0, Number.MAX_SAFE_INTEGER) &&
        Array.isArray(s.services),
    ) ||
    !Array.isArray(value.audit) ||
    value.audit.length !== 0 ||
    !value.runtime ||
    typeof value.runtime !== "object" ||
    Array.isArray(value.runtime) ||
    !Object.values(value.runtime).every((v) => typeof v === "string") ||
    ["httpDiagnostics", "forwardingDiagnostics"].some(
      (key) =>
        Object.hasOwn(value, key) &&
        (!value[key] ||
          typeof value[key] !== "object" ||
          Array.isArray(value[key])),
    ) ||
    !Array.isArray(value.jobs) ||
    value.jobs.length > 10000 ||
    !wolSameCancellationOwner(owner, value as unknown as State)
  )
    return null;
  try {
    assertMCPStateBoundary(value);
  } catch {
    return null;
  }
  const jobs = value.jobs as Job[];
  const seen = new Set<string>();
  for (const j of jobs) {
    const typed = installedReceiptJob(j);
    if (typed !== undefined) {
      if (!typed || seen.has(typed.id) || typed.version > value.version)
        return null;
      seen.add(typed.id);
      continue;
    }
    if (
      !j ||
      typeof j !== "object" ||
      Array.isArray(j) ||
      !object(
        j,
        ["id", "planId", "actor", "digest", "status", "version", "at"],
        [
          "operation",
          "service",
          "restoreVersion",
          "stun",
          "wol",
          "sessionSelection",
          "code",
        ],
      ) ||
      !id(j.id) ||
      seen.has(j.id) ||
      !id(j.planId) ||
      typeof j.actor !== "string" ||
      typeof j.digest !== "string" ||
      typeof j.status !== "string" ||
      !integer(j.version, 0, Number.MAX_SAFE_INTEGER) ||
      // Inherited non-WoL jobs serialize time.Time with its offset. The strict
      // UTC requirement still applies to wol.send via wolHistoricalContext.
      typeof j.at !== "string" ||
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(
        j.at,
      ) ||
      !Number.isFinite(Date.parse(j.at)) ||
      (j.operation !== undefined && typeof j.operation !== "string") ||
      ((j.operation === "wol.send" || j.wol !== undefined) &&
        !wolHistoricalContext(j))
    )
      return null;
    seen.add(j.id);
  }
  const matching = jobs.filter((j) => j.planId === c.planId);
  const previous = known.filter((j) => j.planId === c.planId);
  // Contradictory retained history is not absence; never replace sealed metadata.
  if (
    (previous.length && !wolDiscover(c, previous)) ||
    (previous.length && !matching.length) ||
    (matching.length && !wolDiscover(c, matching))
  )
    return null;
  return jobs;
}
