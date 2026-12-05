import type { Plan, Spec } from "./api.ts";
import {
  decodeCloudflareDNSSpec,
  type CloudflareDNSSpec,
} from "./cloudflare-dns-model.ts";
export interface CloudflareProposal {
  before: CloudflareDNSSpec | null;
  after: CloudflareDNSSpec;
}
function same(a: unknown, b: unknown): boolean {
  const ordered = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(ordered)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.entries(v)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, x]) => [k, ordered(x)]),
          )
        : v;
  return JSON.stringify(ordered(a)) === JSON.stringify(ordered(b));
}
export function cloudflareProposal(
  after: unknown,
  before: unknown,
  services: Spec[],
): CloudflareProposal {
  const a = decodeCloudflareDNSSpec(after),
    b = before === null ? null : decodeCloudflareDNSSpec(before);
  const matches = services.filter((s) => s.name === a.name);
  if (
    b
      ? b.name !== a.name || matches.length !== 1 || !same(matches[0], b)
      : matches.length !== 0
  )
    throw Error("cloudflare_config_stale");
  const target = a.cloudflareDNS;
  if (
    services.some(
      (s) =>
        s.name !== a.name &&
        s.cloudflareDNS?.zoneId === target.zoneId &&
        s.cloudflareDNS?.recordId === target.recordId,
    )
  )
    throw Error("cloudflare_config_target_conflict");
  return { before: b, after: a };
}
export function cloudflarePlanMatches(
  value: unknown,
  proposal: CloudflareProposal,
  version: number,
  identity: number,
): value is Plan {
  try {
    if (!value || typeof value !== "object" || Array.isArray(value))
      return false;
    const p = value as Record<string, unknown>;
    const keys = [
      "id",
      "actor",
      "version",
      "before",
      "after",
      "expires",
      "digest",
      "cancelled",
    ];
    if (
      !keys.every((k) => Object.hasOwn(p, k)) ||
      Object.keys(p).some(
        (k) =>
          ![...keys, "identityVersion", "operation", "restoreVersion"].includes(
            k,
          ),
      )
    )
      return false;
    if (
      typeof p.id !== "string" ||
      !/^[a-f0-9]{48}$/.test(p.id) ||
      typeof p.digest !== "string" ||
      !/^[a-f0-9]{64}$/.test(p.digest) ||
      typeof p.actor !== "string" ||
      !p.actor ||
      p.actor.length > 256 ||
      /[\p{Cc}\p{Cf}]/u.test(p.actor)
    )
      return false;
    if (
      !Number.isSafeInteger(version) ||
      version < 0 ||
      !Number.isSafeInteger(identity) ||
      identity < 0 ||
      p.version !== version ||
      (Object.hasOwn(p, "identityVersion")
        ? p.identityVersion !== identity
        : identity !== 0) ||
      p.cancelled !== false ||
      (Object.hasOwn(p, "operation") && p.operation !== "") ||
      (Object.hasOwn(p, "restoreVersion") && p.restoreVersion !== 0)
    )
      return false;
    if (typeof p.expires !== "string") return false;
    const date =
      /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?(Z|[+-](\d{2}):(\d{2}))$/.exec(
        p.expires,
      );
    if (
      !date ||
      !Number.isFinite(Date.parse(p.expires)) ||
      new Date(Date.parse(date[1] + "Z")).toISOString().slice(0, 19) !==
        date[1] ||
      Number(date[3] ?? 0) > 23 ||
      Number(date[4] ?? 0) > 59
    )
      return false;
    const after = decodeCloudflareDNSSpec(p.after),
      before = p.before === null ? null : decodeCloudflareDNSSpec(p.before);
    return same(after, proposal.after) && same(before, proposal.before);
  } catch {
    return false;
  }
}
