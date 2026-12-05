import type { ReceiptJob } from "./receipt-proof.ts";
export const WAF_OPERATION = "http.waf" as const;
export const WAF_SCHEMA = 25 as const;
export interface WAFJob extends ReceiptJob {
  operation: typeof WAF_OPERATION;
  service: string;
  status: "succeeded" | "unknown";
}
const hex = (value: unknown, size: number): value is string =>
  typeof value === "string" && new RegExp(`^[a-f0-9]{${size}}$`).test(value);
function utcInstant(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match =
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?Z$/.exec(value);
  if (!match || Number(match[1]) < 1) return false;
  const date = new Date(value);
  return (
    Number.isFinite(date.getTime()) &&
    [
      date.getUTCFullYear(),
      date.getUTCMonth() + 1,
      date.getUTCDate(),
      date.getUTCHours(),
      date.getUTCMinutes(),
      date.getUTCSeconds(),
    ].every((part, index) => part === Number(match[index + 1]))
  );
}
// PublicState, ExecuteWAF and ReadWAFReceipt use pseudonymized public actors.
// publicActor=false is an explicit raw-core boundary, never an API fallback.
// Only statuses/codes actually produced by this installed operation are accepted.
export function decodeWAFJob(
  value: unknown,
  publicActor = true,
): WAFJob | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  const required = [
    "id",
    "planId",
    "actor",
    "digest",
    "operation",
    "service",
    "version",
    "at",
    "status",
  ];
  if (
    !required.every((key) => Object.hasOwn(v, key)) ||
    Object.keys(v).some((key) => !required.includes(key) && key !== "code") ||
    !hex(v.id, 48) ||
    !hex(v.planId, 48) ||
    !hex(v.digest, 64) ||
    (publicActor
      ? typeof v.actor !== "string" || !/^actor-[a-f0-9]{24}$/.test(v.actor)
      : !hex(v.actor, 64)) ||
    v.operation !== WAF_OPERATION ||
    typeof v.service !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v.service) ||
    !Number.isSafeInteger(v.version) ||
    Number(v.version) < 1 ||
    !utcInstant(v.at) ||
    (v.status !== "succeeded" && v.status !== "unknown") ||
    (v.status === "succeeded"
      ? Object.hasOwn(v, "code")
      : !["interrupted", "persistence_uncertain"].includes(v.code as string))
  )
    return null;
  return { ...v } as unknown as WAFJob;
}
