import type { MessageKey } from "./locales.ts";
export interface ScheduleSpec {
  name: string;
  type: "service_status";
  service: string;
  enabled: boolean;
  timing: {
    mode: "interval" | "daily";
    zone: string;
    everySeconds?: number;
    at?: string;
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
}
export interface ScheduleReceipt {
  id: string;
  planId: string;
  status: "succeeded" | "unknown";
  version: number;
}
export interface ScheduleRecovery {
  plan: SchedulePlan;
  key: string;
}
export interface ScheduleList {
  version: number;
  status: "ready" | "blocked";
  items: {
    spec: ScheduleSpec;
    revision: number;
    nextAt?: string;
    condition: "disabled" | "scheduled" | "running" | "blocked";
    code?: string;
  }[];
  runs: {
    id: string;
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
    mode: "interval" as "interval" | "daily",
    zone: "UTC",
    everySeconds: 60,
    at: "09:00",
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
  } else if (d.mode !== "daily" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(d.at))
    return "at";
  const until =
    d.untilInstant && d.until === expiryLocal(d.untilInstant)
      ? Date.parse(d.untilInstant)
      : Date.parse(d.until);
  if (
    !Number.isFinite(until) ||
    until > now + 7 * 86400000 ||
    (d.enabled && until <= now)
  )
    return "until";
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
  return s.timing.mode === "interval"
    ? s.timing.at === undefined
    : s.timing.everySeconds === undefined;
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
  return a === null || b === null
    ? a === b
    : a.name === b.name &&
        a.type === b.type &&
        a.service === b.service &&
        a.enabled === b.enabled &&
        Date.parse(a.until) === Date.parse(b.until) &&
        a.timing.mode === b.timing.mode &&
        a.timing.zone === b.timing.zone &&
        a.timing.at === b.timing.at &&
        a.timing.everySeconds === b.timing.everySeconds;
}
export class ScheduleApproval {
  plan: SchedulePlan | null = null;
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
    this.plan = clone(p);
    this.key = key;
  }
  execution(now = Date.now()) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (!this.plan || Date.parse(this.plan.expires) <= now)
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key };
  }
  recovery(): ScheduleRecovery | null {
    return this.plan ? { plan: clone(this.plan), key: this.key } : null;
  }
  restore(e: ScheduleRecovery) {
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
