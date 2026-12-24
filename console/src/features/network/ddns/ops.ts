import { request } from "../../../app/api";
import {
  parseServiceJob,
  parseServicePlan,
  type ServiceJob,
  type ServicePlan,
} from "../../services/model";
import type { DDNSRecord } from "./model";

/**
 * The actions a DNS record can take besides being edited: the test
 * provider's one-off sync with its readback, the Cloudflare update with its
 * consented readback, and the automatic read check.
 */

// ---- the test provider's sync ----------------------------------------------

/** A plan to run one sync now. Same shape as a configuration plan. */
export function syncFixture(name: string): Promise<ServicePlan> {
  return request<unknown>("/api/ddns/fixture-preview", {
    method: "POST",
    body: { name },
  }).then(parseServicePlan);
}

/** Asks the provider what the record says now, once, after a sync. */
export function verifyFixture(jobId: string): Promise<ServiceJob> {
  return request<unknown>("/api/ddns/verify-fixture", {
    method: "POST",
    body: { jobId },
  }).then(parseServiceJob);
}

// ---- the Cloudflare update -------------------------------------------------

export interface CloudflareCredential {
  reference: string;
  /** What the credential may do, as the server reports it. */
  scope?: string;
}

export interface CloudflareDescriptor {
  available: boolean;
  credentials: CloudflareCredential[];
}

export function parseCloudflareDescriptor(
  value: unknown,
): CloudflareDescriptor {
  if (typeof value !== "object" || value === null)
    throw new Error("cloudflare_invalid");
  const v = value as Record<string, unknown>;
  if (typeof v.available !== "boolean" || !Array.isArray(v.credentials))
    throw new Error("cloudflare_invalid");
  return {
    available: v.available,
    credentials: v.credentials
      .filter(
        (c) =>
          typeof c === "object" &&
          c !== null &&
          typeof (c as Record<string, unknown>).reference === "string",
      )
      .map((c) => ({
        reference: (c as Record<string, unknown>).reference as string,
      })),
  };
}

export function cloudflareDescriptor(): Promise<CloudflareDescriptor> {
  return request<unknown>("/api/ddns/cloudflare/descriptor").then(
    parseCloudflareDescriptor,
  );
}

/** What one approved update would do, after the reader consented to the read. */
export interface CloudflareReview {
  id: string;
  service: string;
  expires: string;
  /** The address before and after; equal means nothing needs to change. */
  before: string;
  after: string;
  noOp: boolean;
}

export function parseCloudflareReview(value: unknown): CloudflareReview {
  if (typeof value !== "object" || value === null)
    throw new Error("cloudflare_invalid");
  const v = value as Record<string, unknown>;
  if (
    typeof v.id !== "string" ||
    typeof v.service !== "string" ||
    typeof v.expires !== "string"
  )
    throw new Error("cloudflare_invalid");
  return {
    id: v.id,
    service: v.service,
    expires: v.expires,
    before:
      typeof v.before === "object" &&
      v.before !== null &&
      typeof (v.before as Record<string, unknown>).content === "string"
        ? ((v.before as Record<string, unknown>).content as string)
        : "",
    after:
      typeof v.after === "object" &&
      v.after !== null &&
      typeof (v.after as Record<string, unknown>).content === "string"
        ? ((v.after as Record<string, unknown>).content as string)
        : "",
    noOp: v.noOp === true,
  };
}

/** Reads the record's current content and plans one content-only update. */
export function previewCloudflareUpdate(
  name: string,
): Promise<CloudflareReview> {
  return request<unknown>("/api/ddns/cloudflare/preview", {
    method: "POST",
    body: { name, readConsent: true },
  }).then(parseCloudflareReview);
}

/** Commits the planned update. The confirmation is the plan ID itself, per contract. */
export function executeCloudflareUpdate(
  review: CloudflareReview,
): Promise<ServiceJob> {
  return request<{ job: unknown }>("/api/ddns/cloudflare/execute", {
    method: "POST",
    body: {
      planId: review.id,
      key: `${review.id}-console`,
      confirm: review.id,
    },
  }).then((reply) => parseServiceJob(reply.job));
}

/**
 * Reads back the job after a lost reply. The same key returns the same job.
 */
export function cloudflareReceipt(
  review: CloudflareReview,
): Promise<ServiceJob> {
  return request<{ job: unknown }>("/api/ddns/cloudflare/receipt", {
    method: "POST",
    body: { planId: review.id, key: `${review.id}-console` },
  }).then((reply) => parseServiceJob(reply.job));
}

export interface CloudflareReadback {
  jobId: string;
  /** What the record says now. */
  content: string;
  matchesTarget: boolean;
}

export function parseCloudflareReadback(value: unknown): CloudflareReadback {
  if (typeof value !== "object" || value === null)
    throw new Error("cloudflare_invalid");
  const v = value as Record<string, unknown>;
  if (
    typeof v.jobId !== "string" ||
    typeof v.content !== "string" ||
    typeof v.matchesTarget !== "boolean"
  )
    throw new Error("cloudflare_invalid");
  return { jobId: v.jobId, content: v.content, matchesTarget: v.matchesTarget };
}

/** Reads the record once more after the update, to show what the provider holds. */
export function cloudflareReadCurrent(
  jobId: string,
): Promise<CloudflareReadback> {
  return request<unknown>("/api/ddns/cloudflare/read-current", {
    method: "POST",
    body: { jobId, readConsent: true },
  }).then(parseCloudflareReadback);
}

// ---- the automatic read check ----------------------------------------------

/** What a prepared check promises: one read at the stated time. */
export interface CheckReview {
  id: string;
  service: string;
  recordName: string;
  recordType: string;
  dueUTC: string;
}

export function parseCheckReview(value: unknown): CheckReview {
  if (typeof value !== "object" || value === null)
    throw new Error("check_invalid");
  const v = value as Record<string, unknown>;
  for (const key of ["id", "service", "recordName", "recordType", "dueUTC"]) {
    if (typeof v[key] !== "string") throw new Error("check_invalid");
  }
  return v as unknown as CheckReview;
}

/** How the scheduled check is doing, and what it last saw. */
export interface CheckStatus {
  service: string;
  /** scheduled | checking | idle | failed, as the server names them. */
  state: string;
  dueUTC: string;
  completedUTC: string;
  address: string;
  recordContent: string;
  scheduleId: string;
}

export function parseCheckStatus(value: unknown): CheckStatus {
  if (typeof value !== "object" || value === null)
    throw new Error("check_invalid");
  const v = value as Record<string, unknown>;
  if (typeof v.service !== "string" || typeof v.state !== "string")
    throw new Error("check_invalid");
  const at = (key: string): string =>
    typeof v[key] === "string" ? (v[key] as string) : "";
  return {
    service: v.service,
    state: v.state,
    dueUTC: at("dueUTC"),
    completedUTC: at("completedUTC"),
    address: at("address"),
    recordContent: at("recordContent"),
    scheduleId: at("scheduleId"),
  };
}

export function prepareCheck(record: DDNSRecord): Promise<CheckReview> {
  return request<unknown>("/api/ddns/read-check/prepare", {
    method: "POST",
    body: { name: record.name },
  }).then(parseCheckReview);
}

export function checkStatus(record: DDNSRecord): Promise<CheckStatus> {
  return request<unknown>("/api/ddns/read-check/status", {
    method: "POST",
    body: { name: record.name },
  }).then(parseCheckStatus);
}

export function enableCheck(review: CheckReview): Promise<void> {
  return request("/api/ddns/read-check/enable", {
    method: "POST",
    body: { id: review.id, confirm: review.id },
  }).then(() => undefined);
}

export function cancelCheck(
  record: DDNSRecord,
  scheduleId: string,
  dueUTC: string,
): Promise<void> {
  return request("/api/ddns/read-check/cancel", {
    method: "POST",
    body: { name: record.name, scheduleId, dueUTC },
  }).then(() => undefined);
}

export function discardCheckReview(
  record: DDNSRecord,
  review: CheckReview,
): Promise<void> {
  return request("/api/ddns/read-check/discard-review", {
    method: "POST",
    body: { name: record.name, id: review.id, dueUTC: review.dueUTC },
  }).then(() => undefined);
}
