export interface AccessPolicy {
  enabled: boolean;
  retentionHours: number;
  maxEntries: number;
}
export interface AccessStatus {
  version: number;
  policy: AccessPolicy;
  status: "ready" | "blocked";
  dropped: number;
  retained: number;
}
export interface AccessPlan {
  id: string;
  version: number;
  configVersion: number;
  before: AccessPolicy;
  after: AccessPolicy;
  expires: string;
}
export interface AccessRecovery {
  plan: AccessPlan;
  key: string;
}
function copyPlan(plan: AccessPlan): AccessPlan {
  return {
    id: plan.id,
    version: plan.version,
    configVersion: plan.configVersion,
    before: {
      enabled: plan.before.enabled,
      retentionHours: plan.before.retentionHours,
      maxEntries: plan.before.maxEntries,
    },
    after: {
      enabled: plan.after.enabled,
      retentionHours: plan.after.retentionHours,
      maxEntries: plan.after.maxEntries,
    },
    expires: plan.expires,
  };
}
export interface AccessReceipt {
  id: string;
  planId: string;
  status: "succeeded" | "unknown";
  version: number;
}
export interface AccessQuery {
  cursor?: string;
  limit?: number;
  service?: string;
  method?: string;
  statusClass?: number;
  from?: string;
  until?: string;
}
export interface AccessPage {
  cursor: string;
  nextCursor?: string;
  snapshotAt: string;
  entries: {
    id: string;
    service: string;
    method: string;
    status: number;
    at: string;
    durationMs: number;
  }[];
}
export class AccessApproval {
  plan: AccessPlan | null = null;
  key = "";
  unknown = false;
  review(
    plan: AccessPlan,
    key: string,
    expected?: {
      version: number;
      configVersion: number;
      policy: AccessPolicy;
      before: AccessPolicy;
    },
  ) {
    if (this.unknown) throw new Error("outcome_unknown");
    for (const p of [plan.before, plan.after])
      if (
        typeof p.enabled !== "boolean" ||
        !Number.isInteger(p.retentionHours) ||
        p.retentionHours < 1 ||
        p.retentionHours > 168 ||
        !Number.isInteger(p.maxEntries) ||
        p.maxEntries < 16 ||
        p.maxEntries > 4096
      )
        throw new Error("access_log_invalid_policy");
    if (
      !plan.id ||
      plan.id.length > 128 ||
      !key ||
      key.length > 128 ||
      !Number.isSafeInteger(plan.version) ||
      plan.version < 0 ||
      !Number.isSafeInteger(plan.configVersion) ||
      plan.configVersion < 0 ||
      !Number.isFinite(Date.parse(plan.expires))
    )
      throw new Error("access_log_request_failed");
    if (expected) {
      const equal = (a: AccessPolicy, b: AccessPolicy) =>
        a.enabled === b.enabled &&
        a.retentionHours === b.retentionHours &&
        a.maxEntries === b.maxEntries;
      if (
        plan.version !== expected.version ||
        plan.configVersion !== expected.configVersion ||
        !equal(plan.after, expected.policy) ||
        !equal(plan.before, expected.before)
      )
        throw new Error("approval_binding");
    }
    this.plan = copyPlan(plan);
    this.key = key;
  }
  execution(now = Date.now()) {
    if (this.unknown) throw new Error("outcome_unknown");
    if (!this.plan || Date.parse(this.plan.expires) <= now)
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key };
  }
  recovery(): AccessRecovery | null {
    return this.plan ? { plan: copyPlan(this.plan), key: this.key } : null;
  }
  restore(evidence: AccessRecovery) {
    this.review(evidence.plan, evidence.key);
    this.unknown = true;
  }
  resolve(receipt: AccessReceipt) {
    if (
      !this.plan ||
      typeof receipt.id !== "string" ||
      !receipt.id.trim() ||
      receipt.version !== this.plan.version + 1 ||
      receipt.planId !== this.plan.id ||
      receipt.status !== "succeeded"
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
export function accessQuery(draft: {
  service: string;
  method: string;
  statusClass: string;
  from: string;
  until: string;
  limit: number;
}): AccessQuery {
  const from = draft.from ? new Date(draft.from).toISOString() : "",
    until = draft.until ? new Date(draft.until).toISOString() : "";
  if (from && until && from >= until)
    throw new Error("access_log_invalid_query");
  return {
    limit: draft.limit,
    ...(draft.service ? { service: draft.service } : {}),
    ...(draft.method ? { method: draft.method } : {}),
    ...(draft.statusClass ? { statusClass: Number(draft.statusClass) } : {}),
    ...(from ? { from } : {}),
    ...(until ? { until } : {}),
  };
}
