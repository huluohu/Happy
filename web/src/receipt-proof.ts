// Detached, public readback evidence. Never contains a key or executable plan.
export interface ReceiptScope {
  ownerStamp: string;
  identityVersion: number;
}
export interface ReceiptEvidence extends ReceiptScope {
  module: string;
  planId: string;
  actor?: string;
  digest: string;
  operation: string;
  version: number;
}
export interface ReceiptJob {
  id: string;
  planId: string;
  actor: string;
  digest: string;
  operation?: string;
  version: number;
  at: string;
  status: string;
  code?: string;
}
export type ReceiptDecoder = (value: unknown) => ReceiptJob | null;
export type ReceiptOutcome = "unknown" | "succeeded" | "failed";
const keys = [
  "module",
  "planId",
  "actor",
  "digest",
  "operation",
  "version",
  "ownerStamp",
  "identityVersion",
];
const id = (s: unknown): s is string =>
  typeof s === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(s);
const hash = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
export function receiptEvidence(value: unknown): ReceiptEvidence {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("receipt_invalid");
  const v = value as ReceiptEvidence;
  if (
    Object.keys(v).some((k) => !keys.includes(k)) ||
    !keys.filter((k) => k !== "actor").every((k) => Object.hasOwn(v, k)) ||
    !id(v.module) ||
    !id(v.planId) ||
    (v.actor !== undefined && !id(v.actor)) ||
    !hash(v.digest) ||
    !hash(v.ownerStamp) ||
    typeof v.operation !== "string" ||
    (!(v.module === "webdav" && v.operation === "") &&
      !/^[a-z][a-z0-9_.]{0,95}$/.test(v.operation)) ||
    !Number.isSafeInteger(v.version) ||
    v.version < 0 ||
    !Number.isSafeInteger(v.identityVersion) ||
    v.identityVersion < 1
  )
    throw Error("receipt_invalid");
  return { ...v };
}
export function sameReceipt(a: ReceiptEvidence, b: ReceiptEvidence): boolean {
  return keys.every(
    (k) => a[k as keyof ReceiptEvidence] === b[k as keyof ReceiptEvidence],
  );
}
export function receiptProof(
  evidence: ReceiptEvidence,
  jobs: readonly unknown[],
  current: ReceiptScope,
  decode: ReceiptDecoder,
): ReceiptOutcome {
  // ownerStamp binds actor, identity epoch, auth version, role and scopes server-side.
  // Book identityVersion may legitimately advance after the original approval.
  if (
    current.ownerStamp !== evidence.ownerStamp ||
    !Number.isSafeInteger(current.identityVersion) ||
    current.identityVersion < evidence.identityVersion ||
    !Array.isArray(jobs) ||
    jobs.length > 10000
  )
    return "unknown";
  const matches = jobs.filter(
    (j) =>
      j &&
      typeof j === "object" &&
      "planId" in j &&
      j.planId === evidence.planId,
  );
  if (matches.length !== 1) return "unknown";
  let j: ReceiptJob | null;
  try {
    j = decode(matches[0]);
  } catch {
    return "unknown";
  }
  if (
    !j ||
    !id(j.id) ||
    !id(j.actor) ||
    j.planId !== evidence.planId ||
    (evidence.actor !== undefined && j.actor !== evidence.actor) ||
    j.digest !== evidence.digest ||
    (j.operation ?? "") !== evidence.operation ||
    j.version !== evidence.version ||
    typeof j.at !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(
      j.at,
    ) ||
    !Number.isFinite(Date.parse(j.at))
  )
    return "unknown";
  if (j.status === "succeeded" && (j.code === undefined || j.code === ""))
    return "succeeded";
  if (
    j.status === "failed" &&
    typeof j.code === "string" &&
    /^[a-z][a-z0-9_]{0,95}$/.test(j.code) &&
    ![
      "interrupted",
      "persistence_uncertain",
      "outcome_unknown",
      "connection_unknown",
      "ddns_receipt_unknown",
    ].includes(j.code)
  )
    return "failed";
  return "unknown";
}
