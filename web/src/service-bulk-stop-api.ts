import { api, APIError } from "./api.ts";
export type BulkStopKind = "tcp" | "udp" | "http" | "static";
export type BulkStopBatchState =
  | "prepared"
  | "running"
  | "completed"
  | "cancelled"
  | "expired"
  | "halted"
  | "unknown";
export type BulkStopItemState =
  | "pending"
  | "running"
  | "succeeded"
  | "failed"
  | "unknown"
  | "not_attempted";
export interface BulkStopReviewItem {
  name: string;
  kind: BulkStopKind;
  childPlanId: string;
  beforeDigest: string;
  afterDigest: string;
}
export interface BulkStopReview {
  batchId: string;
  digest: string;
  baseVersion: number;
  expiresAt: string;
  items: BulkStopReviewItem[];
  semantics: "sequential-stop-no-rollback";
  restart: "unresolved-no-resume";
  capacityGuarantee: "counts-only-per-item-byte-check";
}
export interface BulkStopStatusItem {
  name: string;
  kind: BulkStopKind;
  childPlanId: string;
  state: BulkStopItemState;
  jobId?: string;
  code?: string;
  version?: number;
}
export interface BulkStopStatus {
  batchId: string;
  digest: string;
  state: BulkStopBatchState;
  baseVersion: number;
  expectedVersion: number;
  acceptedAt?: string;
  deadlineAt?: string;
  cancelRequested: boolean;
  code?: string;
  items: BulkStopStatusItem[];
  finishedAt?: string;
}
export interface BulkStopReceiptJob {
  id: string;
  status: "running" | "succeeded" | "failed" | "unknown";
  code?: string;
  version: number;
  at: string;
}
export type BulkStopReceiptItem = {
  name: string;
  childPlanId: string;
} & (
  | { observation: "unresolved"; job?: never }
  | { observation: "receipt"; job: BulkStopReceiptJob }
);
export interface BulkStopReceipts {
  items: BulkStopReceiptItem[];
}
export type BulkStopCancelResult = BulkStopStatus | { cancelRequested: true };
const reject = (): never => {
  throw new APIError("bulk_stop_response_invalid");
};
const record = (
  value: unknown,
  required: string[],
  optional: string[] = [],
): value is Record<string, unknown> =>
  !!value &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  required.every((key) => Object.hasOwn(value, key)) &&
  Object.keys(value).every(
    (key) => required.includes(key) || optional.includes(key),
  );
const id = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{48}$/.test(value);
const digest = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const name = (value: unknown): value is string =>
  typeof value === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(value);
const integer = (value: unknown): value is number =>
  typeof value === "number" &&
  Number.isSafeInteger(value) &&
  value >= 0 &&
  !Object.is(value, -0);
// Mirrors the server's bulkStopSafeCode projection, never arbitrary error text.
const safeCodes = new Set([
  "idempotency_conflict",
  "capacity",
  "storage_limit",
  "forbidden",
  "unauthorized",
  "closed",
  "cancelled",
  "deadline",
  "version_changed",
  "config_conflict",
  "approval_binding",
  "approval_expired",
  "outcome_unknown",
  "persistence_uncertain",
  "interrupted",
  "recovery_required",
  "listen_failed",
  "business_auth_locked",
  "backend_dns_unavailable",
  "bulk_stop_halted",
]);
const code = (value: unknown): value is string =>
  typeof value === "string" && safeCodes.has(value);
const instant = (value: unknown): value is string => {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value)
  )
    return false;
  const stamp = Date.parse(value);
  return (
    Number.isFinite(stamp) &&
    new Date(stamp).toISOString().slice(0, 19) === value.slice(0, 19)
  );
};
// Receipts retain ordinary persisted Job timestamps, including RFC3339 offsets.
// Review and batch lifecycle timestamps remain the UTC-only contract above.
const jobInstant = (value: unknown): value is string => {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(
      value,
    )
  )
    return false;
  return (
    Number.isFinite(Date.parse(value)) && instant(value.slice(0, 19) + "Z")
  );
};
const kind = (value: unknown): value is BulkStopKind =>
  typeof value === "string" && ["tcp", "udp", "http", "static"].includes(value);
const optional = (
  value: Record<string, unknown>,
  key: string,
  check: (value: unknown) => boolean,
) => !Object.hasOwn(value, key) || check(value[key]);
function selection(names: unknown): string[] {
  if (
    !Array.isArray(names) ||
    names.length < 1 ||
    names.length > 128 ||
    !names.every(name) ||
    new Set(names).size !== names.length
  )
    return reject();
  return [...names].sort();
}
export function decodeBulkStopReview(
  value: unknown,
  expectedNames: readonly string[],
  version: number,
): BulkStopReview {
  const selected = selection(expectedNames);
  if (
    !integer(version) ||
    !record(value, [
      "batchId",
      "digest",
      "baseVersion",
      "expiresAt",
      "items",
      "semantics",
      "restart",
      "capacityGuarantee",
    ]) ||
    !id(value.batchId) ||
    !digest(value.digest) ||
    value.baseVersion !== version ||
    version > Number.MAX_SAFE_INTEGER - selected.length ||
    !instant(value.expiresAt) ||
    value.semantics !== "sequential-stop-no-rollback" ||
    value.restart !== "unresolved-no-resume" ||
    value.capacityGuarantee !== "counts-only-per-item-byte-check" ||
    !Array.isArray(value.items) ||
    value.items.length !== selected.length
  )
    return reject();
  const children = new Set<string>();
  for (const [index, item] of value.items.entries()) {
    if (
      !record(item, [
        "name",
        "kind",
        "childPlanId",
        "beforeDigest",
        "afterDigest",
      ]) ||
      item.name !== selected[index] ||
      !kind(item.kind) ||
      !id(item.childPlanId) ||
      children.has(item.childPlanId) ||
      !digest(item.beforeDigest) ||
      !digest(item.afterDigest)
    )
      return reject();
    children.add(item.childPlanId);
  }
  return structuredClone(value) as unknown as BulkStopReview;
}
function manifest(review: BulkStopReview): BulkStopReview {
  if (!review || !Array.isArray(review.items)) return reject();
  return decodeBulkStopReview(
    review,
    review.items.map((item) => item?.name),
    review.baseVersion,
  );
}
export function decodeBulkStopStatus(
  value: unknown,
  review: BulkStopReview,
): BulkStopStatus {
  const approved = manifest(review);
  if (
    !record(
      value,
      [
        "batchId",
        "digest",
        "state",
        "baseVersion",
        "expectedVersion",
        "cancelRequested",
        "items",
      ],
      ["acceptedAt", "deadlineAt", "code", "finishedAt"],
    ) ||
    value.batchId !== approved.batchId ||
    value.digest !== approved.digest ||
    value.baseVersion !== approved.baseVersion ||
    !integer(value.expectedVersion) ||
    value.expectedVersion < approved.baseVersion ||
    value.expectedVersion > approved.baseVersion + approved.items.length ||
    ![
      "prepared",
      "running",
      "completed",
      "cancelled",
      "expired",
      "halted",
      "unknown",
    ].includes(String(value.state)) ||
    typeof value.state !== "string" ||
    typeof value.cancelRequested !== "boolean" ||
    !optional(value, "acceptedAt", instant) ||
    !optional(value, "deadlineAt", instant) ||
    !optional(value, "finishedAt", instant) ||
    !optional(value, "code", code) ||
    !Array.isArray(value.items) ||
    value.items.length !== approved.items.length
  )
    return reject();
  const jobs = new Set<string>();
  for (const [index, item] of value.items.entries()) {
    const expected = approved.items[index]!;
    if (
      !record(
        item,
        ["name", "kind", "childPlanId", "state"],
        ["jobId", "code", "version"],
      ) ||
      item.name !== expected.name ||
      item.kind !== expected.kind ||
      item.childPlanId !== expected.childPlanId ||
      typeof item.state !== "string" ||
      ![
        "pending",
        "running",
        "succeeded",
        "failed",
        "unknown",
        "not_attempted",
      ].includes(item.state) ||
      !optional(item, "jobId", id) ||
      !optional(item, "code", code) ||
      !optional(item, "version", integer)
    )
      return reject();
    if (typeof item.jobId === "string") {
      if (jobs.has(item.jobId)) return reject();
      jobs.add(item.jobId);
    }
    if (value.state === "prepared" && item.state !== "pending") return reject();
    if (value.state === "completed" && item.state !== "succeeded")
      return reject();
  }
  // The worker is sequential. Terminalization replaces only pending items
  // with not_attempted; it must never disguise a running or unknown item.
  const states = value.items.map((item) => item.state);
  const firstUnsuccessful = states.findIndex((state) => state !== "succeeded");
  const tail = firstUnsuccessful < 0 ? [] : states.slice(firstUnsuccessful);
  const all = (state: string) => tail.every((item) => item === state);
  const optionalHead = (head: string, rest: string) =>
    (tail[0] === head ? tail.slice(1) : tail).every((item) => item === rest);
  switch (value.state) {
    case "running":
      if (!optionalHead("running", "pending")) return reject();
      break;
    case "cancelled":
      if (!all("not_attempted")) return reject();
      break;
    case "expired":
      if (!states.every((state) => state === "not_attempted")) return reject();
      break;
    case "halted":
      // A post-success version mismatch can halt even after the last item.
      if (!optionalHead("failed", "not_attempted")) return reject();
      break;
    case "unknown":
      if (
        tail[0] !== "unknown" ||
        !tail.slice(1).every((state) => state === "not_attempted")
      )
        return reject();
      break;
  }
  const succeeded = value.items.filter(
    (item) => item.state === "succeeded",
  ).length;
  if (value.expectedVersion !== approved.baseVersion + succeeded)
    return reject();
  return structuredClone(value) as unknown as BulkStopStatus;
}
export function decodeBulkStopCancel(
  value: unknown,
  review: BulkStopReview,
): BulkStopCancelResult {
  manifest(review);
  if (record(value, ["cancelRequested"]) && value.cancelRequested === true)
    return { cancelRequested: true };
  return decodeBulkStopStatus(value, review);
}
export function decodeBulkStopReceipts(
  value: unknown,
  review: BulkStopReview,
): BulkStopReceipts {
  const approved = manifest(review);
  if (
    !record(value, ["items"]) ||
    !Array.isArray(value.items) ||
    value.items.length !== approved.items.length
  )
    return reject();
  const jobs = new Set<string>();
  for (const [index, item] of value.items.entries()) {
    const expected = approved.items[index]!;
    if (
      !record(item, ["name", "childPlanId", "observation"], ["job"]) ||
      item.name !== expected.name ||
      item.childPlanId !== expected.childPlanId
    )
      return reject();
    if (item.observation === "unresolved") {
      if (Object.hasOwn(item, "job")) return reject();
    } else if (item.observation === "receipt") {
      const job = item.job;
      if (
        !record(job, ["id", "status", "version", "at"], ["code"]) ||
        !id(job.id) ||
        jobs.has(job.id) ||
        typeof job.status !== "string" ||
        !["running", "succeeded", "failed", "unknown"].includes(job.status) ||
        !integer(job.version) ||
        job.version === 0 ||
        !jobInstant(job.at) ||
        !optional(job, "code", code)
      )
        return reject();
      jobs.add(job.id);
    } else return reject();
  }
  return structuredClone(value) as unknown as BulkStopReceipts;
}
const route = "services/bulk-stop/";
export const bulkStopAPI = {
  async preview(
    names: readonly string[],
    version: number,
    signal?: AbortSignal,
  ): Promise<BulkStopReview> {
    const selected = selection(names);
    if (
      !integer(version) ||
      version > Number.MAX_SAFE_INTEGER - selected.length
    )
      return reject();
    const raw = await api<unknown>(
      route + "preview",
      { names: selected, version },
      signal,
    );
    return decodeBulkStopReview(raw, selected, version);
  },
  async execute(
    review: BulkStopReview,
    signal?: AbortSignal,
  ): Promise<BulkStopStatus> {
    const approved = manifest(review);
    return decodeBulkStopStatus(
      await api<unknown>(
        route + "execute",
        { batchId: approved.batchId, digest: approved.digest, confirm: true },
        signal,
      ),
      approved,
    );
  },
  async status(
    review: BulkStopReview,
    signal?: AbortSignal,
  ): Promise<BulkStopStatus> {
    const approved = manifest(review);
    return decodeBulkStopStatus(
      await api<unknown>(
        route + "status",
        { batchId: approved.batchId },
        signal,
      ),
      approved,
    );
  },
  async cancel(
    review: BulkStopReview,
    signal?: AbortSignal,
  ): Promise<BulkStopCancelResult> {
    const approved = manifest(review);
    return decodeBulkStopCancel(
      await api<unknown>(
        route + "cancel",
        { batchId: approved.batchId },
        signal,
      ),
      approved,
    );
  },
  async receipts(
    review: BulkStopReview,
    signal?: AbortSignal,
  ): Promise<BulkStopReceipts> {
    const approved = manifest(review);
    return decodeBulkStopReceipts(
      await api<unknown>(
        route + "receipts",
        {
          items: approved.items.map(({ name, childPlanId }) => ({
            name,
            childPlanId,
          })),
        },
        signal,
      ),
      approved,
    );
  },
};
