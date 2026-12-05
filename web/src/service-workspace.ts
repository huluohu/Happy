import type { Job, Spec } from "./api.ts";
import {
  serviceReceiptJob,
  serviceReceiptOutcome,
  type ServiceReceipt,
} from "./service-receipt.ts";
export type ServiceWorkspaceRoute = "web" | "forwarding";
export interface ServiceConfigurationResult {
  receipt: ServiceReceipt;
  outcome: "unknown" | "succeeded" | "failed" | "rejected";
  code: string;
}
export function isServiceWorkspaceRoute(
  route: string,
): route is ServiceWorkspaceRoute {
  return route === "web" || route === "forwarding";
}
export function serviceWorkspaceRoute(
  service: Spec,
): ServiceWorkspaceRoute | null {
  if (service.kind === "http" || service.kind === "static") return "web";
  if (!service.kind || service.kind === "tcp" || service.kind === "udp")
    return "forwarding";
  return null;
}
export function workspaceServices(
  services: Spec[],
  route: ServiceWorkspaceRoute,
): Spec[] {
  return services.filter((service) => serviceWorkspaceRoute(service) === route);
}
export function workspaceDefaultKind(
  route: ServiceWorkspaceRoute,
): "http" | "tcp" {
  return route === "web" ? "http" : "tcp";
}
export function configurationResult(
  receipt: ServiceReceipt,
  jobs: Job[],
): ServiceConfigurationResult {
  const job = serviceReceiptJob(receipt, jobs);
  return {
    receipt: { ...receipt, ...(job ? { jobId: job.id, jobAt: job.at } : {}) },
    outcome: serviceReceiptOutcome(receipt, jobs),
    code: job?.code ?? "",
  };
}
