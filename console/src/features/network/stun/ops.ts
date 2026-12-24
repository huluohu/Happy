import { request } from "../../../app/api";
import {
  parseServiceJob,
  parseServicePlan,
  type ServiceJob,
  type ServicePlan,
} from "../../services/model";

/**
 * The probe: one binding request to the configured server, as the plan
 * promises. The probe runs through its own endpoints because it is a typed
 * operation, not a configuration change.
 */

export function previewProbe(name: string): Promise<ServicePlan> {
  return request<unknown>("/api/stun/probe-preview", {
    method: "POST",
    body: { name },
  }).then(parseServicePlan);
}

export function executeProbe(plan: ServicePlan): Promise<ServiceJob> {
  return request<unknown>("/api/stun/probe-execute", {
    method: "POST",
    body: { planId: plan.id, key: `${plan.id}-console`, confirm: true },
  }).then(parseServiceJob);
}

export function cancelProbeJob(jobId: string): Promise<void> {
  return request("/api/stun/probe-cancel", {
    method: "POST",
    body: { jobId },
  }).then(() => undefined);
}

/** What one binding attempt saw. */
export interface StunObservation {
  jobId: string;
  status: string;
  code: string;
  /** The address the server saw, when the probe succeeded. */
  mapped: string;
  server: string;
  transport: string;
  attempts: number;
  observedAt: string;
}

export function parseObservation(value: unknown): StunObservation {
  if (typeof value !== "object" || value === null)
    throw new Error("stun_invalid");
  const v = value as Record<string, unknown>;
  if (
    typeof v.id !== "string" ||
    typeof v.status !== "string" ||
    typeof v.at !== "string"
  )
    throw new Error("stun_invalid");
  const stun =
    typeof v.stun === "object" && v.stun !== null
      ? (v.stun as Record<string, unknown>)
      : {};
  return {
    jobId: v.id,
    status: v.status,
    code: typeof v.code === "string" ? v.code : "",
    mapped: typeof stun.mapped === "string" ? stun.mapped : "",
    server: typeof stun.server === "string" ? stun.server : "",
    transport: typeof stun.transport === "string" ? stun.transport : "udp",
    attempts: typeof stun.attempts === "number" ? stun.attempts : 0,
    observedAt: typeof stun.observedAt === "string" ? stun.observedAt : "",
  };
}

/**
 * Reads the probe's job once. A job that is still running stays running: the
 * page asks again rather than guessing.
 */
export function probeResult(jobId: string): Promise<StunObservation> {
  return request<unknown>("/api/stun/probe-result", {
    method: "POST",
    body: { jobId },
  }).then(parseObservation);
}
