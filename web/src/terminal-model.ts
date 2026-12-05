export interface TerminalProfile {
  name: string;
  programSHA256: string;
  binding: string;
}
export interface TerminalSession extends TerminalProfile {
  id: string;
  phase: "starting" | "ready" | "closed";
  runtime:
    | "restart_locked"
    | "closed"
    | "unknown"
    | "different_session"
    | "ready";
}
export interface TerminalStatus {
  available: boolean;
  version: number;
  profiles: TerminalProfile[];
  sessions: TerminalSession[];
  remaining: number;
  isolation: "fixed-profile-service-uid-not-os-sandbox";
}
export interface TerminalDraft {
  operation: "terminal.start" | "terminal.stop";
  profile: string;
  sessionId: string;
  version: number;
  rows: number;
  cols: number;
}
export interface TerminalReview {
  id: string;
  operation: TerminalDraft["operation"];
  sessionId: string;
  profile: TerminalProfile;
  version: number;
  configVersion: number;
  identityVersion: number;
  rows: number;
  cols: number;
  expires: string;
  digest: string;
}
export interface TerminalTicket {
  token: string;
  sessionId: string;
  expires: string;
}
export interface TerminalContext {
  sessionStamp: string;
  ownerStamp: string;
  identityVersion: number;
  configVersion: number;
}
export type TerminalAction =
  | "status"
  | "preview"
  | "execute"
  | "cancel"
  | "receipt"
  | "ticket";
export type TerminalTransport = (
  action: TerminalAction,
  body: unknown,
  context: TerminalContext,
  signal?: AbortSignal,
  onDispatch?: () => void,
) => Promise<unknown>;
function invalid(): never {
  throw new Error("terminal_response_invalid");
}
function object(v: unknown, keys: string[]): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const r = v as Record<string, unknown>;
  if (
    Object.keys(r).length !== keys.length ||
    keys.some((k) => !Object.hasOwn(r, k))
  )
    return invalid();
  return r;
}
function text(v: unknown): string {
  if (typeof v !== "string") return invalid();
  return v;
}
function hex(v: unknown, n: number): string {
  const s = text(v);
  if (s.length !== n || !/^[a-f0-9]+$/.test(s)) return invalid();
  return s;
}
function integer(v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max)
    return invalid();
  return v;
}
function timestamp(v: unknown): string {
  const s = text(v);
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(s) ||
    !Number.isFinite(Date.parse(s))
  )
    return invalid();
  return s;
}
function profile(v: unknown): TerminalProfile {
  const r = object(v, ["name", "programSHA256", "binding"]);
  const name = text(r.name);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(name)) return invalid();
  return {
    name,
    programSHA256: hex(r.programSHA256, 64),
    binding: hex(r.binding, 64),
  };
}
export function decodeTerminalStatus(v: unknown): TerminalStatus {
  const r = object(v, [
    "available",
    "version",
    "profiles",
    "sessions",
    "remaining",
    "isolation",
  ]);
  if (
    typeof r.available !== "boolean" ||
    r.isolation !== "fixed-profile-service-uid-not-os-sandbox" ||
    !Array.isArray(r.profiles) ||
    r.profiles.length > 8 ||
    !Array.isArray(r.sessions) ||
    r.sessions.length > 64
  )
    return invalid();
  const profiles = r.profiles.map(profile);
  if (
    new Set(profiles.map((p) => p.name)).size !== profiles.length ||
    (!r.available && profiles.length)
  )
    return invalid();
  const sessions = r.sessions.map((v) => {
    const s = object(v, [
      "id",
      "profile",
      "programSHA256",
      "binding",
      "phase",
      "runtime",
    ]);
    const p = profile({
      name: s.profile,
      programSHA256: s.programSHA256,
      binding: s.binding,
    });
    if (
      !["starting", "ready", "closed"].includes(text(s.phase)) ||
      ![
        "restart_locked",
        "closed",
        "unknown",
        "different_session",
        "ready",
      ].includes(text(s.runtime))
    )
      return invalid();
    return {
      ...p,
      id: hex(s.id, 48),
      phase: s.phase as TerminalSession["phase"],
      runtime: s.runtime as TerminalSession["runtime"],
    };
  });
  if (new Set(sessions.map((s) => s.id)).size !== sessions.length)
    return invalid();
  return {
    available: r.available,
    version: integer(r.version),
    profiles,
    sessions,
    remaining: integer(r.remaining, 0, 64),
    isolation: r.isolation,
  };
}
export function decodeTerminalReview(v: unknown): TerminalReview {
  const r = object(v, [
    "id",
    "operation",
    "sessionId",
    "profile",
    "version",
    "configVersion",
    "identityVersion",
    "rows",
    "cols",
    "expires",
    "digest",
  ]);
  if (r.operation !== "terminal.start" && r.operation !== "terminal.stop")
    return invalid();
  const start = r.operation === "terminal.start";
  return {
    id: hex(r.id, 48),
    operation: r.operation,
    sessionId: hex(r.sessionId, 48),
    profile: profile(r.profile),
    version: integer(r.version),
    configVersion: integer(r.configVersion),
    identityVersion: integer(r.identityVersion, 1),
    rows: integer(r.rows, start ? 2 : 0, start ? 300 : 0),
    cols: integer(r.cols, start ? 2 : 0, start ? 500 : 0),
    expires: timestamp(r.expires),
    digest: hex(r.digest, 64),
  };
}
export function decodeTerminalTicket(v: unknown): TerminalTicket {
  const r = object(v, ["token", "sessionId", "expires"]);
  return {
    token: hex(r.token, 64),
    sessionId: hex(r.sessionId, 48),
    expires: timestamp(r.expires),
  };
}
export function terminalInputFrame(value: string): Uint8Array {
  const b = new TextEncoder().encode(value);
  if (b.length < 1 || b.length > 4096) return invalid();
  const out = new Uint8Array(b.length + 1);
  out.set(b, 1);
  return out;
}
export function terminalResizeFrame(rows: number, cols: number): Uint8Array {
  integer(rows, 2, 300);
  integer(cols, 2, 500);
  const b = new Uint8Array(5);
  b[0] = 1;
  new DataView(b.buffer).setUint16(1, rows);
  new DataView(b.buffer).setUint16(3, cols);
  return b;
}
export function terminalTicketFrame(token: string): Uint8Array {
  const b = new Uint8Array(65);
  b[0] = 2;
  b.set(new TextEncoder().encode(hex(token, 64)), 1);
  return b;
}
export function sameTerminalContext(
  a: TerminalContext,
  b: TerminalContext,
): boolean {
  return (
    a.sessionStamp === b.sessionStamp &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion &&
    a.configVersion === b.configVersion
  );
}

export interface TerminalJob {
  operation: TerminalDraft["operation"];
  service: string;
  planId: string;
  id: string;
  actor: string;
  digest: string;
  status: "running" | "succeeded" | "failed" | "unknown";
  version: number;
  at: string;
  code?: string;
}
export interface TerminalEvidence {
  module: "terminal";
  ownerStamp: string;
  sessionStamp: string;
  identityVersion: number;
  version: number;
  moduleVersion: number;
  operation: TerminalDraft["operation"];
  planId: string;
  digest: string;
  sessionId: string;
  profile: TerminalProfile;
  jobId: string | null;
  actor: string | null;
  at: string | null;
}
export interface TerminalRecovery {
  receipts: TerminalEvidence[];
}
export function decodeTerminalPublicJob(v: unknown): TerminalJob {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const value = v as Record<string, unknown>;
  const needsCode = value.status === "failed" || value.status === "unknown";
  const r = object(v, [
    "operation",
    "service",
    "planId",
    "id",
    "actor",
    "digest",
    "status",
    "version",
    "at",
    ...(needsCode ? ["code"] : []),
  ]);
  if (
    (r.operation !== "terminal.start" && r.operation !== "terminal.stop") ||
    !/^actor-[a-f0-9]{24}$/.test(text(r.actor)) ||
    !["running", "succeeded", "failed", "unknown"].includes(text(r.status))
  )
    return invalid();
  if (
    (r.status === "failed" && r.code !== "terminal_process_unavailable") ||
    (r.status === "unknown" &&
      !["interrupted", "persistence_uncertain"].includes(text(r.code)))
  )
    return invalid();
  return {
    operation: r.operation,
    service: hex(r.service, 48),
    planId: hex(r.planId, 48),
    id: hex(r.id, 48),
    actor: text(r.actor),
    digest: hex(r.digest, 64),
    status: r.status as TerminalJob["status"],
    version: integer(r.version),
    at: timestamp(r.at),
    ...(needsCode ? { code: text(r.code) } : {}),
  };
}

export function decodeTerminalJob(
  v: unknown,
  review: TerminalReview,
): TerminalJob {
  const j = decodeTerminalPublicJob(v);
  if (
    j.operation !== review.operation ||
    j.service !== review.sessionId ||
    j.planId !== review.id ||
    j.digest !== review.digest ||
    j.version !== review.configVersion
  )
    return invalid();
  return j;
}
export function terminalEvidence(
  review: TerminalReview,
  context: TerminalContext,
): TerminalEvidence {
  return decodeTerminalEvidence({
    module: "terminal",
    ownerStamp: context.ownerStamp,
    sessionStamp: context.sessionStamp,
    identityVersion: context.identityVersion,
    version: review.configVersion,
    moduleVersion: review.version,
    operation: review.operation,
    planId: review.id,
    digest: review.digest,
    sessionId: review.sessionId,
    profile: { ...review.profile },
    jobId: null,
    actor: null,
    at: null,
  });
}
export function decodeTerminalEvidence(v: unknown): TerminalEvidence {
  const r = object(v, [
    "module",
    "ownerStamp",
    "sessionStamp",
    "identityVersion",
    "version",
    "moduleVersion",
    "operation",
    "planId",
    "digest",
    "sessionId",
    "profile",
    "jobId",
    "actor",
    "at",
  ]);
  if (
    r.module !== "terminal" ||
    (r.operation !== "terminal.start" && r.operation !== "terminal.stop")
  )
    return invalid();
  const pinned = r.jobId !== null;
  if (
    pinned
      ? r.actor === null || r.at === null
      : r.actor !== null || r.at !== null
  )
    return invalid();
  if (pinned && !/^actor-[a-f0-9]{24}$/.test(text(r.actor))) return invalid();
  return {
    module: "terminal",
    ownerStamp: hex(r.ownerStamp, 64),
    sessionStamp: hex(r.sessionStamp, 64),
    identityVersion: integer(r.identityVersion, 1),
    version: integer(r.version),
    moduleVersion: integer(r.moduleVersion),
    operation: r.operation,
    planId: hex(r.planId, 48),
    digest: hex(r.digest, 64),
    sessionId: hex(r.sessionId, 48),
    profile: profile(r.profile),
    jobId: pinned ? hex(r.jobId, 48) : null,
    actor: pinned ? text(r.actor) : null,
    at: pinned ? timestamp(r.at) : null,
  };
}
export function terminalEvidenceKey(value: TerminalEvidence): string {
  const e = decodeTerminalEvidence(value);
  return JSON.stringify([
    e.module,
    e.ownerStamp,
    e.sessionStamp,
    e.identityVersion,
    e.version,
    e.moduleVersion,
    e.operation,
    e.planId,
    e.digest,
    e.sessionId,
    e.profile.name,
    e.profile.programSHA256,
    e.profile.binding,
  ]);
}
export function terminalEvidenceSame(
  a: TerminalEvidence,
  b: TerminalEvidence,
): boolean {
  return terminalEvidenceKey(a) === terminalEvidenceKey(b);
}
export function terminalReceiptJob(
  v: unknown,
  e: TerminalEvidence,
): TerminalJob {
  const j = decodeTerminalPublicJob(v);
  decodeTerminalEvidence(e);
  if (
    j.operation !== e.operation ||
    j.planId !== e.planId ||
    j.digest !== e.digest ||
    j.service !== e.sessionId ||
    j.version !== e.version ||
    (e.jobId !== null &&
      (j.id !== e.jobId || j.actor !== e.actor || j.at !== e.at))
  )
    return invalid();
  return j;
}
export function pinTerminalEvidence(
  e: TerminalEvidence,
  j: TerminalJob,
): TerminalEvidence {
  terminalReceiptJob(j, e);
  return decodeTerminalEvidence({
    ...e,
    jobId: j.id,
    actor: j.actor,
    at: j.at,
  });
}
export function mergeTerminalRecovery(
  existing: TerminalEvidence[],
  incoming: unknown,
): TerminalEvidence[] {
  const root = object(incoming, ["receipts"]);
  if (!Array.isArray(root.receipts) || root.receipts.length > 64)
    return invalid();
  const out = existing.map(decodeTerminalEvidence),
    seen = new Set<string>();
  for (const raw of root.receipts) {
    const e = decodeTerminalEvidence(raw),
      key = terminalEvidenceKey(e);
    if (seen.has(key)) return invalid();
    seen.add(key);
    if (
      out.some(
        (x) =>
          x.ownerStamp === e.ownerStamp &&
          x.planId === e.planId &&
          !terminalEvidenceSame(x, e),
      )
    )
      return invalid();
    const index = out.findIndex((x) => terminalEvidenceSame(x, e));
    if (index < 0) {
      out.push(e);
      continue;
    }
    const old = out[index];
    if (
      old.jobId !== null &&
      e.jobId !== null &&
      (old.jobId !== e.jobId || old.actor !== e.actor || old.at !== e.at)
    )
      return invalid();
    if (old.jobId === null && e.jobId !== null) out[index] = e;
  }
  if (out.length > 64) return invalid();
  return out;
}
