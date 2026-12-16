import type { MessageKey } from "./locales.ts";
export interface ScheduleSpec {
  name: string;
  type: "service_status";
  service: string;
  enabled: boolean;
  timing: {
    mode: "interval" | "daily" | "cron";
    zone: string;
    everySeconds?: number;
    at?: string;
    expression?: string;
  };
  until: string;
}
export interface SchedulePlan {
  id: string;
  version: number;
  configVersion: number;
  before: ScheduleSpec | null;
  after: ScheduleSpec;
  expires: string;
  nextAt?: string;
  estimatedRuns?: string[];
}
export interface ScheduleReceipt {
  id: string;
  planId: string;
  status: "succeeded" | "unknown";
  version: number;
}
export interface ScheduleSaveRecovery {
  operation?: never;
  plan: SchedulePlan;
  key: string;
}
export interface ScheduleList {
  version: number;
  status: "ready" | "blocked";
  items: {
    spec: ScheduleSpec;
    instanceId?: string;
    revision: number;
    nextAt?: string;
    condition: "disabled" | "scheduled" | "running" | "blocked";
    code?: string;
  }[];
  runs: {
    id: string;
    instanceId?: string;
    name: string;
    service: string;
    dueAt: string;
    startedAt?: string;
    finishedAt?: string;
    status:
      | "running"
      | "succeeded"
      | "skipped"
      | "cancelled"
      | "unknown"
      | "blocked";
    code?: string;
    result?: { runtime: string; configVersion: number; observedAt: string };
  }[];
}
export function expiryLocal(value: string) {
  const d = new Date(value);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
export function scheduleDraft(now = Date.now()) {
  return {
    name: "",
    service: "",
    enabled: false,
    mode: "interval" as "interval" | "daily" | "cron",
    zone: "UTC",
    everySeconds: 60,
    at: "09:00",
    expression: "*/5 9-17 * * 1-5",
    until: expiryLocal(new Date(now + 86400000).toISOString()),
    untilInstant: null as string | null,
  };
}
export type ScheduleDraft = ReturnType<typeof scheduleDraft>;
// Keep the stored RFC3339 instant until the expiry control itself is edited.
// Device-local minute display cannot encode sub-minute precision or a fold offset.
export function editScheduleExpiry(d: ScheduleDraft, value: string) {
  d.until = value;
  d.untilInstant = null;
}
function draftExpiry(d: ScheduleDraft) {
  return d.untilInstant && d.until === expiryLocal(d.untilInstant)
    ? d.untilInstant
    : new Date(d.until).toISOString();
}
// Syntax/calendar feedback only. The server owns timezone/DST and nextAt.
export function canonicalCron(input: string): string | null {
  if (
    typeof input !== "string" ||
    !input.length ||
    input.length > 128 ||
    /[^0-9 *,/-]/.test(input)
  )
    return null;
  const parts = input.trim().split(/ +/);
  if (parts.length !== 5) return null;
  const bounds = [
    [0, 59],
    [0, 23],
    [1, 31],
    [1, 12],
    [0, 7],
  ] as const;
  const fields: Set<number>[] = [];
  const number = (value: string, low: number, high: number) => {
    if (!/^(0|[1-9][0-9]?)$/.test(value)) return null;
    const n = Number(value);
    return n >= low && n <= high ? n : null;
  };
  for (let i = 0; i < 5; i++) {
    const part = parts[i]!,
      [min, max] = bounds[i]!,
      terms = part.split(","),
      values = new Set<number>();
    if (terms.length > 32 || (terms.length > 1 && part.includes("*")))
      return null;
    for (const term of terms) {
      const sections = term.split("/");
      if (sections.length > 2) return null;
      const base = sections[0]!,
        step =
          sections.length === 2 ? number(sections[1]!, 1, max - min + 1) : 1;
      if (
        step === null ||
        (sections.length === 2 && base !== "*" && !base.includes("-"))
      )
        return null;
      let low: number | null = min,
        high: number | null = max;
      if (base !== "*") {
        const span = base.split("-");
        if (span.length > 2) return null;
        low = number(span[0]!, min, max);
        high = span.length === 2 ? number(span[1]!, min, max) : low;
      }
      if (low === null || high === null || high < low) return null;
      for (let n = low; n <= high; n += step) values.add(n);
    }
    fields.push(values);
  }
  // Restricted DOM/DOW use OR; wildcard day fields use AND.
  if (parts[2]!.startsWith("*") || parts[4]!.startsWith("*")) {
    const days = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (
      !days.some(
        (last, m) =>
          fields[3]!.has(m + 1) && [...fields[2]!].some((d) => d <= last),
      )
    )
      return null;
  }
  return parts.join(" ");
}
export function scheduleField(
  d: ScheduleDraft,
  now = Date.now(),
): keyof ScheduleDraft | null {
  const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
  if (!identifier.test(d.name)) return "name";
  if (!identifier.test(d.service)) return "service";
  if (
    d.zone === "Local" ||
    !d.zone ||
    d.zone.length > 64 ||
    /^[+-]/.test(d.zone)
  )
    return "zone";
  try {
    new Intl.DateTimeFormat("en", { timeZone: d.zone }).format(0);
  } catch {
    return "zone";
  }
  if (d.mode === "interval") {
    if (
      !Number.isInteger(d.everySeconds) ||
      d.everySeconds < 10 ||
      d.everySeconds > 86400
    )
      return "everySeconds";
  } else if (d.mode === "cron") {
    if (canonicalCron(d.expression) === null) return "expression";
  } else if (d.mode !== "daily" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(d.at))
    return "at";
  const retainedUntil =
    d.untilInstant && d.until === expiryLocal(d.untilInstant)
      ? d.untilInstant
      : null;
  const until = Date.parse(retainedUntil ?? d.until);
  if (
    !Number.isFinite(until) ||
    // A datetime-local input can contain a skipped wall minute. Date.parse
    // advances it through a DST gap; don't send that different expiry.
    (!retainedUntil && expiryLocal(d.until) !== d.until.slice(0, 16)) ||
    until > now + 7 * 86400000 ||
    (d.enabled && until <= now)
  )
    return "until";
  if (d.enabled && d.mode === "interval") {
    const firstRun = now + d.everySeconds * 1000;
    // Date.parse drops digits after milliseconds, but a retained RFC3339Nano
    // instant can still be strictly later within that same millisecond.
    const fraction = retainedUntil?.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1];
    if (
      until < firstRun ||
      (until === firstRun && !/[1-9]/.test(fraction?.slice(3, 9) ?? ""))
    )
      return "until";
  }
  return null;
}
export function scheduleSpec(d: ScheduleDraft, now = Date.now()): ScheduleSpec {
  if (scheduleField(d, now)) throw new Error("invalid_schedule");
  return {
    name: d.name,
    type: "service_status",
    service: d.service,
    enabled: d.enabled,
    timing:
      d.mode === "interval"
        ? { mode: d.mode, zone: d.zone, everySeconds: d.everySeconds }
        : d.mode === "cron"
          ? {
              mode: d.mode,
              zone: d.zone,
              expression: canonicalCron(d.expression)!,
            }
          : { mode: d.mode, zone: d.zone, at: d.at },
    until: draftExpiry(d),
  };
}
export function loadSchedule(spec: ScheduleSpec): ScheduleDraft {
  return {
    ...scheduleDraft(),
    name: spec.name,
    service: spec.service,
    enabled: spec.enabled,
    mode: spec.timing.mode,
    zone: spec.timing.zone,
    everySeconds: spec.timing.everySeconds ?? 60,
    at: spec.timing.at ?? "09:00",
    expression: spec.timing.expression ?? "",
    until: expiryLocal(spec.until),
    untilInstant: spec.until,
  };
}
function validSpec(s: ScheduleSpec) {
  if (
    !s ||
    s.type !== "service_status" ||
    typeof s.enabled !== "boolean" ||
    typeof s.until !== "string" ||
    s.until.length > 40 ||
    !/^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(s.until) ||
    !Number.isFinite(Date.parse(s.until)) ||
    !s.timing
  )
    return false;
  const d = loadSchedule(s);
  const field = scheduleField(d, Date.parse(s.until));
  if (field && field !== "until") return false;
  return s.timing.mode === "cron"
    ? typeof s.timing.expression === "string" &&
        s.timing.at === undefined &&
        s.timing.everySeconds === undefined
    : s.timing.expression === undefined &&
        (s.timing.mode === "interval"
          ? s.timing.at === undefined
          : s.timing.everySeconds === undefined);
}
const copySpec = (s: ScheduleSpec): ScheduleSpec => ({
  name: s.name,
  type: s.type,
  service: s.service,
  enabled: s.enabled,
  until: s.until,
  timing:
    s.timing.mode === "interval"
      ? {
          mode: s.timing.mode,
          zone: s.timing.zone,
          everySeconds: s.timing.everySeconds,
        }
      : s.timing.mode === "cron"
        ? {
            mode: s.timing.mode,
            zone: s.timing.zone,
            expression: s.timing.expression,
          }
        : { mode: s.timing.mode, zone: s.timing.zone, at: s.timing.at },
});
const clone = (p: SchedulePlan): SchedulePlan => ({
  id: p.id,
  version: p.version,
  configVersion: p.configVersion,
  expires: p.expires,
  ...(p.nextAt ? { nextAt: p.nextAt } : {}),
  before: p.before ? copySpec(p.before) : null,
  after: copySpec(p.after),
});
export function sameSchedule(
  a: ScheduleSpec | null,
  b: ScheduleSpec | null,
): boolean {
  // Date.parse normalizes calendar/offset differences but drops sub-millisecond digits.
  const remainder = (until: string) =>
    (until.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] ?? "")
      .slice(3, 9)
      .padEnd(6, "0");
  return a === null || b === null
    ? a === b
    : a.name === b.name &&
        a.type === b.type &&
        a.service === b.service &&
        a.enabled === b.enabled &&
        Date.parse(a.until) === Date.parse(b.until) &&
        remainder(a.until) === remainder(b.until) &&
        a.timing.mode === b.timing.mode &&
        a.timing.zone === b.timing.zone &&
        a.timing.at === b.timing.at &&
        a.timing.expression === b.timing.expression &&
        a.timing.everySeconds === b.timing.everySeconds;
}
function compareScheduleInstant(a: string, b: string) {
  const fraction = (value: string) =>
    Number(
      (value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] ?? "")
        .padEnd(9, "0")
        .slice(3, 9),
    );
  return Date.parse(a) - Date.parse(b) || fraction(a) - fraction(b);
}

export class ScheduleApproval {
  plan: SchedulePlan | null = null;
  estimatedRuns: string[] = [];
  key = "";
  unknown = false;
  review(
    p: SchedulePlan,
    key: string,
    expected?: {
      version: number;
      configVersion: number;
      spec: ScheduleSpec;
      before: ScheduleSpec | null;
    },
  ) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (
      !validSpec(p.after) ||
      (p.before !== null && !validSpec(p.before)) ||
      (p.nextAt !== undefined &&
        (p.nextAt.length > 40 || !Number.isFinite(Date.parse(p.nextAt)))) ||
      typeof p.id !== "string" ||
      !p.id.trim() ||
      p.id.length > 128 ||
      !key.trim() ||
      key.length > 128 ||
      !Number.isSafeInteger(p.version) ||
      p.version < 0 ||
      !Number.isSafeInteger(p.configVersion) ||
      p.configVersion < 0 ||
      typeof p.expires !== "string" ||
      p.expires.length > 40 ||
      !Number.isFinite(Date.parse(p.expires))
    )
      throw new Error("invalid_schedule");
    if (
      expected &&
      (expected.version !== p.version ||
        expected.configVersion !== p.configVersion ||
        !sameSchedule(expected.spec, p.after) ||
        !sameSchedule(expected.before, p.before))
    )
      throw new Error("approval_binding");
    const estimates = p.estimatedRuns;
    if (
      estimates !== undefined &&
      (!Array.isArray(estimates) ||
        estimates.length < 1 ||
        estimates.length > 3 ||
        !p.after.enabled ||
        estimates[0] !== p.nextAt ||
        !estimates.every(
          (value, i) =>
            instant(value) &&
            compareScheduleInstant(value, p.after.until) < 0 &&
            (i === 0 || compareScheduleInstant(estimates[i - 1], value) < 0),
        ))
    )
      throw new Error("invalid_schedule");
    this.plan = clone(p);
    this.estimatedRuns = estimates ? [...estimates] : [];
    this.key = key;
  }
  execution(now = Date.now()) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (!this.plan || Date.parse(this.plan.expires) <= now)
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key };
  }
  recovery(): ScheduleSaveRecovery | null {
    return this.plan ? { plan: clone(this.plan), key: this.key } : null;
  }
  restore(e: ScheduleSaveRecovery) {
    this.review(e.plan, e.key);
    this.unknown = true;
  }
  resolve(r: ScheduleReceipt) {
    if (
      !this.plan ||
      typeof r.id !== "string" ||
      !r.id.trim() ||
      r.planId !== this.plan.id ||
      r.version !== this.plan.version + 1 ||
      r.status !== "succeeded"
    )
      return false;
    this.clear();
    return true;
  }
  clear() {
    this.plan = null;
    this.estimatedRuns = [];
    this.key = "";
    this.unknown = false;
  }
}

const reasonKeys: Record<string, MessageKey> = {
  missed: "scheduleReasonMissed",
  overlap: "scheduleReasonOverlap",
  capacity: "scheduleReasonCapacity",
  interrupted: "scheduleReasonInterrupted",
  cancelled: "scheduleReasonCancelled",
  timeout: "scheduleReasonTimeout",
  grant_expired: "scheduleReasonGrantExpired",
  authorization_revoked: "scheduleReasonRevoked",
  service_missing: "scheduleReasonServiceMissing",
  storage_failed: "scheduleReasonStorageFailed",
  task_failed: "scheduleReasonTaskFailed",
};
const runtimeKeys: Record<string, MessageKey> = {
  listening: "listening",
  stopped: "stopped",
  ready: "ready",
  failed: "failed",
  ddns_fixture_configured: "ddns_fixture_configured",
  stun_configured: "stun_configured",
  unavailable: "scheduleRuntimeUnavailable",
};
export function scheduleReasonKey(code: string): MessageKey {
  return Object.hasOwn(reasonKeys, code)
    ? reasonKeys[code]!
    : "scheduleReasonUnknown";
}
export function scheduleRuntimeKey(runtime: string): MessageKey {
  return Object.hasOwn(runtimeKeys, runtime)
    ? runtimeKeys[runtime]!
    : "scheduleRuntimeUnavailable";
}

export interface ScheduleRemovalPlan {
  id: string;
  operation: "remove";
  version: number;
  configVersion: number;
  before: ScheduleSpec;
  instanceId: string | null;
  revision: number;
  expires: string;
}
export interface ScheduleRemovalReceipt {
  id: string;
  planId: string;
  operation: "remove";
  name: string;
  instanceId: string | null;
  revision: number;
  status: "succeeded" | "unknown";
  version: number;
}
export interface ScheduleRemovalRecovery {
  operation: "remove";
  plan: ScheduleRemovalPlan;
  key: string;
}
export type ScheduleRecovery = ScheduleSaveRecovery | ScheduleRemovalRecovery;
type RemovalExpected = Pick<
  ScheduleRemovalPlan,
  "version" | "configVersion" | "before" | "instanceId" | "revision"
>;
const object = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
function shape(
  v: unknown,
  required: string[],
  optional: string[] = [],
): v is Record<string, unknown> {
  return (
    object(v) &&
    required.every((k) => Object.hasOwn(v, k)) &&
    Object.keys(v).every((k) => required.includes(k) || optional.includes(k))
  );
}
const safeNumber = (v: unknown, min = 0): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min;
const token = (v: unknown): v is string =>
  typeof v === "string" && !!v.trim() && v.length <= 128;
const instant = (v: unknown): v is string =>
  typeof v === "string" &&
  v.length <= 40 &&
  /^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(v) &&
  Number.isFinite(Date.parse(v));
const instance = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{48}$/.test(v);
function exactSpec(v: unknown, listOnly = false): v is ScheduleSpec {
  if (
    !shape(v, ["name", "type", "service", "enabled", "timing", "until"]) ||
    typeof v.name !== "string" ||
    typeof v.service !== "string" ||
    !object(v.timing) ||
    typeof v.timing.zone !== "string"
  )
    return false;
  const mode = v.timing.mode;
  if (
    !shape(v.timing, [
      "mode",
      "zone",
      mode === "interval"
        ? "everySeconds"
        : mode === "daily"
          ? "at"
          : "expression",
    ])
  )
    return false;
  const spec = v as unknown as ScheduleSpec;
  if (validSpec(spec)) return true;
  // A new IANA zone may be absent from an older browser. Only for list
  // display, validate the remaining fields against a supported zone. Never
  // rewrite the saved zone or relax draft, approval or removal validation.
  return (
    listOnly &&
    v.timing.zone.length <= 64 &&
    /^(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)(?:\/[A-Za-z][A-Za-z0-9_+-]*)+$/.test(
      v.timing.zone,
    ) &&
    validSpec({ ...spec, timing: { ...spec.timing, zone: "UTC" } })
  );
}
function removalPlan(v: unknown): ScheduleRemovalPlan {
  if (
    !shape(v, [
      "id",
      "operation",
      "version",
      "configVersion",
      "before",
      "instanceId",
      "revision",
      "expires",
    ]) ||
    !token(v.id) ||
    v.operation !== "remove" ||
    !safeNumber(v.version) ||
    !safeNumber(v.configVersion) ||
    !safeNumber(v.revision, 1) ||
    v.revision > v.version ||
    !exactSpec(v.before) ||
    v.before.enabled ||
    (v.instanceId !== null && !instance(v.instanceId)) ||
    !instant(v.expires)
  )
    throw new Error("invalid_schedule");
  return {
    id: v.id,
    operation: "remove",
    version: v.version,
    configVersion: v.configVersion,
    before: copySpec(v.before),
    instanceId: v.instanceId as string | null,
    revision: v.revision,
    expires: v.expires,
  };
}
export class ScheduleRemovalApproval {
  plan: ScheduleRemovalPlan | null = null;
  key = "";
  unknown = false;
  review(raw: unknown, key: string, expected?: RemovalExpected) {
    if (this.unknown) throw new Error("outcome_unknown");
    const p = removalPlan(raw);
    if (!token(key)) throw new Error("invalid_key");
    if (
      expected &&
      (expected.version !== p.version ||
        expected.configVersion !== p.configVersion ||
        expected.instanceId !== p.instanceId ||
        expected.revision !== p.revision ||
        !sameSchedule(expected.before, p.before))
    )
      throw new Error("approval_binding");
    this.plan = p;
    this.key = key;
  }
  execution(now = Date.now()) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (!this.plan || Date.parse(this.plan.expires) <= now)
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key };
  }
  recovery(): ScheduleRemovalRecovery | null {
    return this.plan
      ? { operation: "remove", plan: removalPlan(this.plan), key: this.key }
      : null;
  }
  restore(e: ScheduleRemovalRecovery) {
    if (e.operation !== "remove") throw new Error("invalid_schedule");
    this.review(e.plan, e.key);
    this.unknown = true;
  }
  resolve(r: unknown) {
    const p = this.plan;
    if (
      !p ||
      !shape(r, [
        "id",
        "planId",
        "operation",
        "name",
        "instanceId",
        "revision",
        "status",
        "version",
      ]) ||
      !token(r.id) ||
      r.planId !== p.id ||
      r.operation !== "remove" ||
      r.name !== p.before.name ||
      r.instanceId !== p.instanceId ||
      r.revision !== p.revision ||
      r.status !== "succeeded" ||
      !safeNumber(r.version) ||
      r.version !== p.version + 1
    )
      return false;
    this.clear();
    return true;
  }
  clear() {
    this.plan = null;
    this.key = "";
    this.unknown = false;
  }
}
export function scheduleHistoryIdentity(name: string, id?: string) {
  return JSON.stringify([name, id ?? null]);
}
export function decodeScheduleList(raw: unknown): ScheduleList {
  const bad = () => {
    throw new Error("invalid_schedule");
  };
  if (
    !shape(raw, ["version", "status", "items", "runs"]) ||
    !safeNumber(raw.version) ||
    !["ready", "blocked"].includes(raw.status as string) ||
    !Array.isArray(raw.items) ||
    raw.items.length > 32 ||
    !Array.isArray(raw.runs) ||
    raw.runs.length > 128
  )
    return bad();
  for (const i of raw.items) {
    if (
      !shape(
        i,
        ["spec", "revision", "condition"],
        ["nextAt", "code", "instanceId"],
      ) ||
      !exactSpec(i.spec, true) ||
      !safeNumber(i.revision, 1) ||
      i.revision > raw.version ||
      !["disabled", "scheduled", "running", "blocked"].includes(
        i.condition as string,
      ) ||
      (Object.hasOwn(i, "instanceId") && !instance(i.instanceId)) ||
      (Object.hasOwn(i, "nextAt") && !instant(i.nextAt)) ||
      (Object.hasOwn(i, "code") && !token(i.code))
    )
      return bad();
  }
  for (const r of raw.runs) {
    if (
      !shape(
        r,
        ["id", "name", "service", "dueAt", "status"],
        ["startedAt", "finishedAt", "code", "result", "instanceId"],
      ) ||
      !token(r.id) ||
      !token(r.name) ||
      !token(r.service) ||
      !instant(r.dueAt) ||
      ![
        "running",
        "succeeded",
        "skipped",
        "cancelled",
        "unknown",
        "blocked",
      ].includes(r.status as string) ||
      (Object.hasOwn(r, "instanceId") && !instance(r.instanceId)) ||
      (Object.hasOwn(r, "code") && !token(r.code)) ||
      ["startedAt", "finishedAt"].some(
        (k) => Object.hasOwn(r, k) && !instant(r[k]),
      )
    )
      return bad();
    if (
      Object.hasOwn(r, "result") &&
      (!shape(r.result, ["runtime", "configVersion", "observedAt"]) ||
        !token(r.result.runtime) ||
        !safeNumber(r.result.configVersion) ||
        !instant(r.result.observedAt))
    )
      return bad();
  }
  return JSON.parse(JSON.stringify(raw)) as ScheduleList;
}
export function canRemoveSchedule(
  item: ScheduleList["items"][number],
  runs: ScheduleList["runs"],
) {
  return (
    !item.spec.enabled &&
    item.condition === "disabled" &&
    item.nextAt === undefined &&
    !runs.some(
      (r) =>
        scheduleHistoryIdentity(r.name, r.instanceId) ===
          scheduleHistoryIdentity(item.spec.name, item.instanceId) &&
        (r.status === "running" || r.status === "unknown"),
    )
  );
}
