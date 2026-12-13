import type { Job, Plan, Spec, STUNConfig } from "./api.ts";
import type { MessageKey } from "./locales.ts";
export interface StunDraft extends STUNConfig {
  transport: "udp" | "tcp";
  name: string;
  enabled: boolean;
}
export function stunDraft(): StunDraft {
  return {
    name: "",
    enabled: false,
    server: "127.0.0.1:16675",
    transport: "udp",
    timeoutMs: 1500,
    attempts: 1,
  };
}
export function stunPayload(d: StunDraft, selected?: Spec | null): Spec {
  // Omitted and explicit UDP are both valid but have distinct state hashes.
  const keepUDP =
    d.transport === "udp" &&
    selected?.kind === "stun" &&
    selected.name === d.name &&
    selected.stun?.transport === "udp";
  return {
    kind: "stun",
    name: d.name,
    enabled: d.enabled,
    stun: {
      server: d.server,
      timeoutMs: d.timeoutMs,
      attempts: d.attempts,
      ...(d.transport === "tcp" || keepUDP ? { transport: d.transport } : {}),
    },
  } as Spec;
}
export function stunField(d: StunDraft): keyof StunDraft | null {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name)) return "name";
  const m = /^(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{3,4})$/.exec(d.server);
  if (!m || Number(m[1]) < 1024 || Number(m[1]) > 65535) return "server";
  if (!Number.isInteger(d.timeoutMs) || d.timeoutMs < 500 || d.timeoutMs > 3000)
    return "timeoutMs";
  if (d.transport !== "udp" && d.transport !== "tcp") return "transport";
  if (
    (d.transport === "tcp" && d.attempts !== 1) ||
    !Number.isInteger(d.attempts) ||
    d.attempts < 1 ||
    d.attempts > 3
  )
    return "attempts";
  return null;
}
type UnknownReceipt = { jobId: string; planId: string; service: string };
export interface StunRecovery {
  acknowledged?: UnknownReceipt[];
  plan: Plan | null;
  key: string;
  jobId: string;
}
export class StunApproval {
  plan: Plan | null = null;
  key = "";
  submitted = false;
  jobId = "";
  acknowledgements: UnknownReceipt[] = [];
  verifiedUnknown: UnknownReceipt | null = null;
  acknowledged(j: Job) {
    return this.acknowledgements.some(
      (a) =>
        a.jobId === j.id &&
        a.planId === j.planId &&
        a.service === j.service &&
        j.operation === "stun.binding" &&
        j.status === "unknown",
    );
  }
  verifyUnknown(original: Job, read: Job | null) {
    this.verifiedUnknown = null;
    if (
      this.submitted &&
      this.plan?.operation === "stun.binding" &&
      this.plan.after.kind === "stun" &&
      this.plan.after.name === original.service &&
      this.plan.id === original.planId &&
      this.jobId === original.id &&
      read &&
      original.id &&
      original.planId &&
      original.service &&
      original.operation === "stun.binding" &&
      original.status === "unknown" &&
      original.code === "interrupted" &&
      read.id === original.id &&
      read.planId === original.planId &&
      read.service === original.service &&
      read.operation === "stun.binding" &&
      read.status === "unknown" &&
      read.code === "interrupted"
    )
      this.verifiedUnknown = {
        jobId: read.id,
        planId: read.planId,
        service: read.service,
      };
  }
  canAcknowledge(j: Job, blocked: boolean) {
    const v = this.verifiedUnknown;
    return (
      !blocked &&
      this.submitted &&
      this.plan?.id === j.planId &&
      this.plan.after.name === j.service &&
      this.jobId === j.id &&
      j.code === "interrupted" &&
      !!v &&
      j.status === "unknown" &&
      j.operation === "stun.binding" &&
      j.id === v.jobId &&
      j.planId === v.planId &&
      j.service === v.service
    );
  }
  acknowledgeUnknown(j: Job, blocked: boolean) {
    if (!this.canAcknowledge(j, blocked)) return false;
    const entry = { ...this.verifiedUnknown! };
    if (
      this.plan &&
      (this.plan.id !== entry.planId ||
        (this.jobId && this.jobId !== entry.jobId))
    )
      return false;
    this.acknowledgements = [
      ...this.acknowledgements.filter((a) => a.jobId !== entry.jobId),
      entry,
    ].slice(-128);
    this.clear();
    return true;
  }
  review(p: Plan, key: string) {
    if (this.acknowledgements.some((a) => a.planId === p.id))
      throw new Error("approval_binding");
    this.verifiedUnknown = null;
    this.plan = JSON.parse(JSON.stringify(p));
    this.key = key;
    this.submitted = false;
    this.jobId = "";
  }
  restore(r: StunRecovery) {
    this.clear();
    this.acknowledgements = JSON.parse(JSON.stringify(r.acknowledged ?? []));
    if (r.plan) {
      this.review(r.plan, r.key);
      this.jobId = r.jobId;
      this.submitted = true;
    }
  }
  execution(now = Date.now()) {
    if (!this.plan || this.submitted) throw new Error("outcome_unknown");
    if (
      !Number.isFinite(Date.parse(this.plan.expires)) ||
      Date.parse(this.plan.expires) <= now
    )
      throw new Error("plan_expired");
    return { planId: this.plan.id, key: this.key, confirm: true as const };
  }
  recovery(): StunRecovery | null {
    return this.plan || this.acknowledgements.length
      ? {
          acknowledged: JSON.parse(JSON.stringify(this.acknowledgements)),
          plan: JSON.parse(JSON.stringify(this.plan)),
          key: this.key,
          jobId: this.jobId,
        }
      : null;
  }
  resolve(j: Job) {
    if (
      !this.plan ||
      !j.id ||
      j.planId !== this.plan.id ||
      j.operation !== this.plan.operation
    )
      return false;
    if (this.jobId && this.jobId !== j.id) return false;
    this.jobId = j.id;
    if (j.status !== "succeeded" && j.status !== "failed") return false;
    if (
      j.status === "succeeded" &&
      this.plan.operation !== "stun.binding" &&
      j.version !== this.plan.version + 1
    )
      return false;
    this.clear();
    return true;
  }
  clear() {
    this.verifiedUnknown = null;
    this.plan = null;
    this.key = "";
    this.submitted = false;
    this.jobId = "";
  }
}
const failures: Record<string, MessageKey> = {
  interrupted: "stunInterrupted",
  persistence_uncertain: "stunPersistenceUncertain",
  stun_invalid: "stunInvalid",
  stun_disabled: "stunDisabled",
  stun_busy: "stunBusy",
  stun_timeout: "stunTimeout",
  stun_cancelled: "stunCancelled",
  stun_protocol: "stunProtocol",
  stun_auth_unsupported: "stunAuth",
  stun_redirect_unsupported: "stunRedirect",
  stun_unknown_attribute: "stunProtocol",
  stun_config_changed: "stunChanged",
  stun_invalid_response: "stunProtocol",
  stun_unavailable: "stunUnavailable",
};
export function stunError(code: string): MessageKey {
  return Object.hasOwn(failures, code) ? failures[code]! : "stunFailed";
}

// Jobs are in admission order. Only compare adjacent attempts on one
// current profile: never skip an intervening failure or revive an older
// success when a later observation is unavailable.
export function stunComparison(
  service: Spec,
  version: number,
  jobs: readonly Job[],
): { label: MessageKey; rows: Job[] } {
  const unavailable = { label: "stunCompareEmpty" as const, rows: [] };
  const profile = service.stun;
  if (
    !profile ||
    service.kind !== "stun" ||
    !service.enabled ||
    !Number.isSafeInteger(version) ||
    version < 0
  )
    return unavailable;
  const attempts = jobs.filter(
    (j) => j.operation === "stun.binding" && j.service === service.name,
  );
  const latest = attempts.at(-1),
    previous = attempts.at(-2);
  const matches = (j: Job) =>
    j.version === version &&
    /^[0-9a-f]{48}$/.test(j.id) &&
    /^[0-9a-f]{48}$/.test(j.planId) &&
    /^[0-9a-f]{64}$/.test(j.digest);
  const observed = (j: Job) =>
    j.status === "succeeded" &&
    j.stun?.scope === "loopback-only" &&
    j.stun.server === profile.server &&
    j.stun.transport === profile.transport &&
    j.stun.attempts >= 1 &&
    j.stun.attempts <= profile.attempts &&
    !!j.stun.mapped &&
    Number.isFinite(Date.parse(j.stun.observedAt));
  if (!latest || !matches(latest)) return unavailable;
  if (latest.status !== "succeeded")
    return {
      label:
        latest.status === "running"
          ? "stunRunning"
          : latest.status === "failed"
            ? stunError(latest.code ?? "")
            : "unknown",
      rows: [],
    };
  if (!observed(latest)) return unavailable;
  if (
    !previous ||
    !matches(previous) ||
    !observed(previous) ||
    previous.id === latest.id ||
    previous.planId === latest.planId ||
    previous.digest !== latest.digest ||
    Date.parse(previous.stun!.observedAt) > Date.parse(latest.stun!.observedAt)
  ) {
    return { label: "stunCompareOne", rows: [latest] };
  }
  return {
    label:
      previous.stun!.mapped === latest.stun!.mapped
        ? "stunCompareSame"
        : "stunCompareChanged",
    rows: [previous, latest],
  };
}
