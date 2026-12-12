import type { Spec } from "./api.ts";
export interface FixtureDraft {
  name: string;
  initiallyEnabled?: boolean;
  endpoint: string;
  domain: string;
  ipv4: string;
  ipv6: string;
  ttl: number;
}
export function fixturePayload(
  draft: FixtureDraft,
  currentServices: readonly Spec[] = [],
): Spec {
  if (
    currentServices.some(
      (s) => s.name === draft.name && Object.hasOwn(s, "cloudflareDNS"),
    )
  )
    throw Error("cloudflare_dns_readonly");
  const current = currentServices.find(
    (service) => service.name === draft.name && service.kind === "ddns",
  );
  return {
    kind: "ddns",
    name: draft.name,
    enabled: current?.enabled ?? draft.initiallyEnabled ?? true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: draft.endpoint,
      domain: draft.domain,
      ipv4: draft.ipv4,
      ipv6: draft.ipv6,
      ttl: Number(draft.ttl),
    },
  };
}
export function fixtureOutcome(job: {
  status: string;
}): "unknown" | "succeeded" | "failed" {
  return job.status === "succeeded"
    ? "succeeded"
    : job.status === "failed"
      ? "failed"
      : "unknown";
}
export function pendingFixtureJobs<
  T extends { operation?: string; status: string },
>(jobs: T[]): T[] {
  return jobs.filter(
    (j) =>
      j.operation === "ddns.fixture_sync" && fixtureOutcome(j) === "unknown",
  );
}
export function reviewImpact(plan: {
  after: Pick<Spec, "kind">;
  operation?: string;
}) {
  if (plan.after.kind === "stun")
    return plan.operation === "stun.binding"
      ? "stunProbeImpact"
      : "stunConfigImpact";
  if (plan.after.kind === "ddns")
    return plan.operation === "ddns.fixture_sync"
      ? "ddnsSyncImpact"
      : "ddnsConfigImpact";
  return plan.after.kind === "certificate"
    ? "certificateImpact"
    : plan.after.kind === "ipdb"
      ? "ipdbImpact"
      : "impact";
}

export function reviewRecovery(plan: { operation?: string }) {
  if (plan.operation === "stun.binding") return "stunBoundary";
  return plan.operation === "ddns.fixture_sync"
    ? "ddnsVerifyBoundary"
    : "recovery";
}
