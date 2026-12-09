import { isHTTPProxy } from "./service-http-model.ts";
import {
  backendDNSError,
  backendDNSValidationTarget,
} from "./backend-dns-model.ts";
import {
  backendTargetValid,
  backendTargetInCIDR,
  networkPolicy,
  networkDraft,
  networkValidation,
  type NetworkDraft,
} from "./service-network-model.ts";
import type { BackendTarget } from "./api.ts";
import type { MessageKey } from "./locales.ts";
import type { BackendPoolPolicy, State } from "./api.ts";
export function copyBackendPool(
  pool?: BackendPoolPolicy,
): BackendPoolPolicy | undefined {
  return pool
    ? {
        ...pool,
        targets: pool.targets.map((member) => ({
          ...member,
          backendDNS: member.backendDNS
            ? {
                ...member.backendDNS,
                addresses: [...member.backendDNS.addresses],
                ...(member.backendDNS.cnameChain
                  ? { cnameChain: [...member.backendDNS.cnameChain] }
                  : {}),
              }
            : undefined,
        })),
      }
    : undefined;
}
export function backendPoolPayload(
  pool: BackendPoolPolicy | undefined,
  tls: boolean,
): BackendPoolPolicy | undefined {
  return pool
    ? {
        mode: pool.mode,
        healthPath: pool.healthPath,
        intervalSeconds: pool.intervalSeconds,
        timeoutMillis: pool.timeoutMillis,
        targets: pool.targets.map((member) => ({
          target: member.target,
          tlsServerName:
            tls && !member.backendDNS ? member.tlsServerName : undefined,
          backendDNS: member.backendDNS
            ? {
                resolver: member.backendDNS.resolver,
                addresses: [],
                ...(member.backendDNS.family &&
                member.backendDNS.family !== "ipv4"
                  ? { family: member.backendDNS.family }
                  : {}),
                ...(member.backendDNS.family === "dual"
                  ? { preferIPv6: !!member.backendDNS.preferIPv6 }
                  : {}),
              }
            : undefined,
        })),
      }
    : undefined;
}

import type { Spec } from "./api.ts";
export function backendPoolError(
  draft: Spec,
  network: NetworkDraft = networkDraft(draft.network),
): string | null {
  const p = draft.backendPool;
  if (!isHTTPProxy(draft) || !p) return null;
  if (p.targets.length < 1 || p.targets.length > 3) return "pool-enabled";
  if (!["primary", "priority", "round-robin"].includes(p.mode))
    return "pool-mode";
  if (
    !/^\/(?!\/)[!-~]*$/.test(p.healthPath) ||
    p.healthPath.length > 256 ||
    /[?#%\\{}]|\/\/|(?:^|\/)\.{1,2}(?:\/|$)/.test(p.healthPath)
  )
    return "pool-path";
  if (
    !Number.isInteger(p.intervalSeconds) ||
    p.intervalSeconds < 2 ||
    p.intervalSeconds > 60
  )
    return "pool-interval";
  if (
    !Number.isInteger(p.timeoutMillis) ||
    p.timeoutMillis < 100 ||
    p.timeoutMillis > 1000
  )
    return "pool-timeout";
  const inheritedNetwork = networkPolicy(
    network,
    draft.kind,
    draft.httpHost,
    draft.backendDNS,
  );
  // Do not turn an invalid primary field into a secondary family error.
  const primaryValid =
    (draft.backendDNS
      ? !backendDNSError(draft, network)
      : backendTargetValid(draft.target, network.enabled) &&
        draft.target !== draft.listen &&
        (!inheritedNetwork ||
          (!inheritedNetwork.targetIPv6CIDR &&
            backendTargetInCIDR(draft.target, inheritedNetwork.targetCIDR))) &&
        (draft.upstreamScheme !== "https" ||
          backendTLSNameValid(draft.tlsServerName || ""))) &&
    (!network.enabled ||
      networkValidation(
        network,
        draft.kind,
        draft.listen,
        backendDNSValidationTarget(draft, network),
        draft.httpHost,
        draft.backendDNS,
      ) === null);
  let family = primaryValid ? validatedTargetFamily(draft) : undefined;
  const seen = new Set([draft.target.trim().toLowerCase()]);
  for (const [i, m] of p.targets.entries()) {
    const target = m.target.trim().toLowerCase();
    if (!target || seen.has(target)) return `pool-target-${i}`;
    seen.add(target);
    if (m.backendDNS) {
      const field = backendDNSError(
        {
          ...draft,
          target: m.target,
          backendDNS: m.backendDNS,
          tlsServerName: undefined,
        },
        network,
      );
      if (field)
        return field === "target"
          ? `pool-target-${i}`
          : field === "backend-dns-family"
            ? `pool-family-${i}`
            : `pool-resolver-${i}`;
    } else {
      if (
        !backendTargetValid(m.target, network.enabled) ||
        m.target === draft.listen ||
        (inheritedNetwork &&
          // A literal member has no dual DNS policy of its own. Go rejects an
          // inherited extra IPv6 CIDR, rather than selecting it for this member.
          (!!inheritedNetwork.targetIPv6CIDR ||
            !backendTargetInCIDR(m.target, inheritedNetwork.targetCIDR)))
      )
        return `pool-target-${i}`;
      if (
        draft.upstreamScheme === "https" &&
        !backendTLSNameValid(m.tlsServerName || "")
      )
        return `pool-tls-${i}`;
    }
    const memberFamily = validatedTargetFamily(m);
    if (
      family !== undefined &&
      memberFamily !== undefined &&
      family !== memberFamily
    )
      return m.backendDNS ? `pool-family-${i}` : `pool-target-${i}`;
    family ??= memberFamily;
  }
  return null;
}

// Only called after validation. Dual DNS has no known selected family until
// the server observes it; preferences and retained pins are never authority.
function validatedTargetFamily(member: BackendTarget): 4 | 6 | undefined {
  if (member.backendDNS)
    return member.backendDNS.family === "dual"
      ? undefined
      : member.backendDNS.family === "ipv6"
        ? 6
        : 4;
  return member.target.startsWith("[") ? 6 : 4;
}

// Matches upstreamTLSConfig's ASCII-label/IP identity profile, not the stricter
// public business-host profile. IPv6 TLS identities have no endpoint brackets.
export function backendTLSNameValid(name: string): boolean {
  if (!name) return true;
  if (name.length > 253) return false;
  if (name.includes(":")) {
    if (!/^[0-9a-f:.]+$/i.test(name)) return false;
    try {
      return new URL(`http://[${name}]/`).hostname.startsWith("[");
    } catch {
      return false;
    }
  }
  return name
    .split(".")
    .every((label) =>
      /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label),
    );
}
export function backendTLSIdentity(member: BackendTarget): string {
  if (member.tlsServerName) return member.tlsServerName;
  return member.target.startsWith("[")
    ? member.target.slice(1, member.target.indexOf("]"))
    : member.target.slice(0, member.target.lastIndexOf(":"));
}
export function poolModeMessage(mode: string): MessageKey {
  return mode === "primary"
    ? "poolPrimary"
    : mode === "priority"
      ? "poolPriority"
      : mode === "round-robin"
        ? "poolRoundRobin"
        : "poolUnknown";
}
export function poolHealthMessage(code: string): MessageKey {
  const keys: Record<string, MessageKey> = {
    pending: "poolPending",
    healthy: "poolHealthy",
    unhealthy: "poolUnhealthy",
    stale: "poolStale",
    revoked: "poolRevoked",
    "security-revoked": "poolRevoked",
    stopped: "poolStopped",
    available: "poolAvailable",
    unavailable: "poolUnavailable",
  };
  return keys[code] || "poolUnknown";
}

type HTTPDiagnostic = NonNullable<State["httpDiagnostics"]>[string];
export type BackendPoolObservation = NonNullable<HTTPDiagnostic["backendPool"]>;

/** Passive UI projection only. Never renew evidence or choose a new member. */
export function projectBackendPoolObservation(
  pool: BackendPoolObservation,
  now: number,
): { view: BackendPoolObservation; nextExpiry?: number } {
  let nextExpiry: number | undefined;
  const members = pool.members.map((member) => {
    if (member.code !== "healthy") return member;
    const expires = Date.parse(member.expiresAt ?? "");
    if (!Number.isFinite(expires) || expires <= now)
      return { ...member, code: "stale" };
    if (nextExpiry === undefined || expires < nextExpiry) nextExpiry = expires;
    return member;
  });
  const eligible = (index: number) =>
    (pool.mode !== "primary" || index === 0) &&
    members[index]?.code === "healthy";
  const code =
    pool.code === "available" && !members.some((_, index) => eligible(index))
      ? "stale"
      : pool.code;
  const selected =
    code === "available" && pool.selected && eligible(pool.selected - 1)
      ? pool.selected
      : undefined;
  return { view: { ...pool, code, selected, members }, nextExpiry };
}
