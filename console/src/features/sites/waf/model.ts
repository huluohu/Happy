import { ApiError, request } from "../../../app/api";

/**
 * The per-service WAF: one Coraza binding per eligible HTTP service, edited
 * as a typed policy, staged and reviewed before it is bound. The state and
 * its history come from one read; enabling needs a fresh stage, disabling
 * needs only the binding, and a rollback points at a stored revision.
 */

export interface WAFPolicy {
  version: "coraza-typed-v1";
  mode: "detect" | "enforce";
  rules: WAFRule[];
  exceptions: WAFException[];
  maxRequestBytes: number;
  maxResponseBytes: number;
  maxHeaderBytes: number;
  maxConcurrent: number;
  timeoutMillis: number;
}

export interface WAFRule {
  id: number;
  phase: number;
  variable: string;
  operator: string;
  pattern?: string;
}

export interface WAFException {
  method: string;
  path: string;
  ruleIDs: number[];
  reason: string;
}

export interface WAFState {
  service: string;
  version: number;
  enabled: boolean;
  /** unconfigured | disabled | stopped | approval_required | active | recovery_required | restart_locked | unknown | orphan_locked */
  status: string;
  digest: string;
  revision: number;
  restartLocked: boolean;
  ledgerRemaining: number;
  requests: number;
  blocked: number;
  last?: {
    code?: string;
    digest: string;
    mode: string;
    blocked: boolean;
    matches: { ruleID: number; phase: number }[];
    excepted?: number[];
  };
  versions: { revision: number; digest: string }[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseWAFState(value: unknown): WAFState {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).service) ||
    !isCount((value as Record<string, unknown>).version) ||
    typeof (value as Record<string, unknown>).enabled !== "boolean" ||
    !isText((value as Record<string, unknown>).status) ||
    !isCount((value as Record<string, unknown>).revision) ||
    !Array.isArray((value as Record<string, unknown>).versions)
  ) {
    throw new Error("waf_invalid");
  }
  const v = value as Record<string, unknown>;
  const last = v.last;
  return {
    service: v.service as string,
    version: v.version as number,
    enabled: v.enabled as boolean,
    status: v.status as string,
    digest: isText(v.digest) ? v.digest : "",
    revision: v.revision as number,
    restartLocked: v.restartLocked === true,
    ledgerRemaining: isCount(v.ledgerRemaining) ? v.ledgerRemaining : 0,
    requests: isCount(v.requests) ? v.requests : 0,
    blocked: isCount(v.blocked) ? v.blocked : 0,
    last:
      typeof last === "object" && last !== null
        ? {
            code: isText((last as Record<string, unknown>).code)
              ? (last as Record<string, string>).code
              : undefined,
            digest: (last as Record<string, string>).digest ?? "",
            mode: (last as Record<string, string>).mode ?? "",
            blocked: (last as Record<string, unknown>).blocked === true,
            matches: Array.isArray((last as Record<string, unknown>).matches)
              ? ((last as Record<string, unknown>).matches as unknown[]).map(
                  (m) => {
                    const row = m as Record<string, unknown>;
                    return {
                      ruleID: typeof row.ruleID === "number" ? row.ruleID : 0,
                      phase: typeof row.phase === "number" ? row.phase : 0,
                    };
                  },
                )
              : [],
            excepted: Array.isArray((last as Record<string, unknown>).excepted)
              ? ((last as Record<string, unknown>).excepted as number[])
              : undefined,
          }
        : undefined,
    versions: (v.versions as unknown[]).map((entry) => {
      const row = entry as Record<string, unknown>;
      return {
        revision: typeof row.revision === "number" ? row.revision : 0,
        digest: isText(row.digest) ? row.digest : "",
      };
    }),
  };
}

/** Reads one service's WAF state; the query is the only argument. */
export function fetchWAFState(service: string): Promise<WAFState> {
  return request<unknown>(
    `/api/http/waf?service=${encodeURIComponent(service)}`,
  ).then(parseWAFState);
}

/**
 * What this console edits: the whole policy, before it is staged. The
 * defaults are the server's own.
 */
export function emptyPolicy(): WAFPolicy {
  return {
    version: "coraza-typed-v1",
    mode: "detect",
    rules: [],
    exceptions: [],
    maxRequestBytes: 1048576,
    maxResponseBytes: 1048576,
    maxHeaderBytes: 8192,
    maxConcurrent: 8,
    timeoutMillis: 1000,
  };
}

// ---- the policy's own checks, mirrored on the server's matrix -----------------

export const variables = [
  "REQUEST_URI",
  "REQUEST_METHOD",
  "REQUEST_HEADERS",
  "REMOTE_ADDR",
  "ARGS",
  "ARGS_GET",
  "ARGS_POST",
  "REQUEST_BODY",
  "RESPONSE_STATUS",
  "RESPONSE_HEADERS",
  "RESPONSE_BODY",
] as const;

export const operators = [
  "detectSQLi",
  "detectXSS",
  "rx",
  "contains",
  "streq",
  "beginsWith",
  "endsWith",
] as const;

export const methods = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
] as const;

/** The phases a variable may appear in, as the server's matrix allows. */
export function phasesFor(variable: string): number[] {
  switch (variable) {
    case "REQUEST_URI":
    case "REQUEST_METHOD":
    case "REQUEST_HEADERS":
    case "REMOTE_ADDR":
      return [1, 2];
    case "ARGS":
    case "ARGS_GET":
    case "ARGS_POST":
    case "REQUEST_BODY":
      return [2];
    case "RESPONSE_STATUS":
    case "RESPONSE_HEADERS":
      return [3, 4];
    case "RESPONSE_BODY":
      return [4];
  }
  return [];
}

export function ruleProblem(rule: WAFRule): string | null {
  const phases = phasesFor(rule.variable);
  if (!phases.includes(rule.phase)) return "phase";
  if (!isCount(rule.id) || rule.id < 1000 || rule.id > 99999999) return "id";
  switch (rule.operator) {
    case "detectSQLi":
    case "detectXSS":
      if (rule.pattern) return "pattern";
      break;
    case "rx":
      if (!rule.pattern) return "pattern";
      try {
        new RegExp(rule.pattern);
      } catch {
        return "pattern";
      }
      break;
    case "contains":
    case "streq":
    case "beginsWith":
    case "endsWith":
      if (!rule.pattern) return "pattern";
      break;
    default:
      return "operator";
  }
  if (rule.pattern) {
    if (rule.pattern.length > 512) return "pattern";
    if (/["\\%{]/.test(rule.pattern)) return "pattern";
    for (const c of rule.pattern) {
      const code = c.charCodeAt(0);
      if (code < 32 || code > 126) return "pattern";
    }
  }
  return null;
}

export function exceptionProblem(
  exception: WAFException,
  ids: number[],
): string | null {
  if (!(methods as readonly string[]).includes(exception.method))
    return "method";
  if (
    !exception.path.startsWith("/") ||
    exception.path === "/" ||
    exception.path.length > 1024 ||
    /[%?#\\]/.test(exception.path) ||
    exception.path.includes("//") ||
    exception.path.split("/").some((s) => s === "." || s === "..")
  ) {
    return "path";
  }
  if (
    exception.ruleIDs.length < 1 ||
    exception.ruleIDs.length > 16 ||
    !exception.ruleIDs.every((id) => ids.includes(id))
  ) {
    return "ruleIDs";
  }
  if (!exception.reason || exception.reason.length > 256) return "reason";
  return null;
}

const printableBudget = (value: number, low: number, high: number) =>
  Number.isInteger(value) && value >= low && value <= high;

/** Everything the server would refuse, seen before the stage is asked. */
export function policyProblems(policy: WAFPolicy): string[] {
  const found: string[] = [];
  if (policy.mode !== "detect" && policy.mode !== "enforce") found.push("mode");
  if (policy.rules.length < 1 || policy.rules.length > 64) found.push("rules");
  const ids = policy.rules.map((rule) => rule.id);
  if (new Set(ids).size !== ids.length) found.push("rules");
  for (const rule of policy.rules) {
    if (ruleProblem(rule)) {
      found.push("rules");
      break;
    }
  }
  if (policy.exceptions.length > 8) found.push("exceptions");
  const keys = policy.exceptions.map((e) => `${e.method} ${e.path}`);
  if (new Set(keys).size !== keys.length) found.push("exceptions");
  for (const exception of policy.exceptions) {
    if (exceptionProblem(exception, ids)) {
      found.push("exceptions");
      break;
    }
  }
  if (!printableBudget(policy.maxRequestBytes, 1, 1048576))
    found.push("budgets");
  if (!printableBudget(policy.maxResponseBytes, 1, 1048576))
    found.push("budgets");
  if (!printableBudget(policy.maxHeaderBytes, 1024, 32768))
    found.push("budgets");
  if (!printableBudget(policy.maxConcurrent, 1, 16)) found.push("budgets");
  if (!printableBudget(policy.timeoutMillis, 10, 5000)) found.push("budgets");
  return [...new Set(found)];
}

// ---- the flow: stage → preview → execute --------------------------------------

export interface WAFStage {
  id: string;
  service: string;
  version: number;
  expires: string;
}

function parseStage(value: unknown): WAFStage {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isCount((value as Record<string, unknown>).version)
  ) {
    throw new Error("waf_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    service: isText(v.service) ? v.service : "",
    version: v.version as number,
    expires: isText(v.expires) ? v.expires : "",
  };
}

/** Stages a policy for one service; the stage lives two minutes. */
export function stageWAF(
  service: string,
  version: number,
  policy: WAFPolicy,
): Promise<WAFStage> {
  return request<unknown>("/api/http/waf/stage", {
    method: "POST",
    body: { service, version, policy },
  }).then(parseStage);
}

export interface WAFReview {
  restartRestore: boolean;
  service: string;
  enabled: boolean;
  digest: string;
  mode: string;
  rules: number;
  exceptions: number;
  rollbackRevision?: number;
}

export interface WAFPlan {
  id: string;
  expires: string;
  waf?: WAFReview;
}

/**
 * Asks what one change would do: enabling binds the staged policy,
 * disabling needs only the binding, and a rollback points at history.
 */
export function previewWAF(input: {
  service: string;
  version: number;
  enabled: boolean;
  stageId?: string;
  rollbackRevision?: number;
}): Promise<WAFPlan> {
  return request<unknown>("/api/http/waf/preview", {
    method: "POST",
    body: {
      service: input.service,
      version: input.version,
      enabled: input.enabled,
      ...(input.stageId ? { stageId: input.stageId } : {}),
      ...(input.rollbackRevision
        ? { rollbackRevision: input.rollbackRevision }
        : {}),
    },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("waf_invalid");
    }
    const v = value as Record<string, unknown>;
    const waf = v.waf as Record<string, unknown> | undefined;
    return {
      id: v.id as string,
      expires: isText(v.expires) ? (v.expires as string) : "",
      waf:
        typeof waf === "object" && waf !== null
          ? {
              restartRestore: waf.restartRestore === true,
              service: isText(waf.service) ? waf.service : "",
              enabled: waf.enabled === true,
              digest: isText(waf.digest) ? waf.digest : "",
              mode: isText(waf.mode) ? waf.mode : "",
              rules: typeof waf.rules === "number" ? waf.rules : 0,
              exceptions:
                typeof waf.exceptions === "number" ? waf.exceptions : 0,
              rollbackRevision:
                typeof waf.rollbackRevision === "number"
                  ? waf.rollbackRevision
                  : undefined,
            }
          : undefined,
    };
  });
}

/** Commits a reviewed change; the job answers as everywhere else. */
export function executeWAF(planId: string): Promise<unknown> {
  return request("/api/http/waf/execute", {
    method: "POST",
    body: { planId, key: `${planId}-console`, confirm: true },
  });
}

export function cancelWAF(planId: string): Promise<void> {
  return request("/api/http/waf/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused WAF action says, in the interface's own words. */
export function wafProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "waf_missing":
    case "capacity":
    case "waf_state_invalid":
      return "sites.waf.error.unavailable";
    case "waf_invalid":
      return "sites.waf.error.invalid";
    case "waf_protocol_unsupported":
      return "sites.waf.error.unsupported";
    case "waf_restart_locked":
      return "sites.waf.error.restart_locked";
    case "waf_canceled":
      return "sites.waf.error.canceled";
    case "waf_revision_missing":
      return "sites.waf.error.revision_missing";
    case "waf_binding_requires_approval":
      return "sites.waf.error.approval";
    case "approval_binding":
      return "sites.waf.error.approval";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
