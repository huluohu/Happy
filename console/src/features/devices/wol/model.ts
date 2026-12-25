import { ApiError, request } from "../../../app/api";

/** The network wake-up: interfaces, send preview-execute, and history. */

export interface WOLInterface {
  index: number;
  name: string;
  sourceIPv4: string;
  subnetCIDR: string;
  canUnicast: boolean;
  canBroadcast: boolean;
}

export interface WOLInterfaces {
  available: boolean;
  reason: string;
  interfaces: WOLInterface[];
}

const isText = (value: unknown): value is string => typeof value === "string";
export function parseInterfaces(value: unknown): WOLInterfaces {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).available !== "boolean" ||
    !isText((value as Record<string, unknown>).reason) ||
    !Array.isArray((value as Record<string, unknown>).interfaces)
  ) {
    throw new Error("wol_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    available: v.available as boolean,
    reason: v.reason as string,
    interfaces: (v.interfaces as unknown[]).map((entry) => {
      const e = entry as Record<string, unknown>;
      return {
        index: typeof e.index === "number" ? e.index : 0,
        name: isText(e.name) ? e.name : "",
        sourceIPv4: isText(e.sourceIPv4) ? e.sourceIPv4 : "",
        subnetCIDR: isText(e.subnetCIDR) ? e.subnetCIDR : "",
        canUnicast: e.canUnicast === true,
        canBroadcast: e.canBroadcast === true,
      };
    }),
  };
}

export function fetchInterfaces(): Promise<WOLInterfaces> {
  return request<unknown>("/api/wol/interfaces").then(parseInterfaces);
}

export interface WOLReceiptRead {
  status: string;
  unknownReview?: { id: string; expires: string };
}

export function sendPreview(input: {
  name: string;
  acknowledgmentId?: string;
}): Promise<{ id: string }> {
  return request<unknown>("/api/wol/send-preview", {
    method: "POST",
    body: {
      name: input.name,
      ...(input.acknowledgmentId
        ? { acknowledgmentId: input.acknowledgmentId }
        : {}),
    },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("wol_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

export function sendExecute(planId: string): Promise<unknown> {
  return request("/api/wol/send-execute", {
    method: "POST",
    body: { planId, key: `${planId}-console`, confirm: true },
  });
}

export function sendResult(jobId: string): Promise<WOLReceiptRead> {
  return request<unknown>("/api/wol/send-result", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      (typeof (value as Record<string, unknown>).job !== "object" &&
        (value as Record<string, unknown>).job !== null)
    ) {
      throw new Error("wol_invalid");
    }
    const v = value as Record<string, unknown>;
    const job = v.job as Record<string, unknown>;
    return {
      status: isText(job.status) ? job.status : "",
      unknownReview:
        typeof v.unknownReview === "object" && v.unknownReview !== null
          ? {
              id:
                ((v.unknownReview as Record<string, unknown>).id as string) ??
                "",
              expires:
                ((v.unknownReview as Record<string, unknown>)
                  .expires as string) ?? "",
            }
          : undefined,
    };
  });
}

export function acknowledgeUnknown(reviewId: string): Promise<unknown> {
  return request("/api/wol/unknown-acknowledge", {
    method: "POST",
    body: { reviewId, confirm: true },
  });
}

export function sendCancel(jobId: string): Promise<void> {
  return request("/api/wol/send-cancel", {
    method: "POST",
    body: { jobId },
  }).then(() => undefined);
}

/** What a refused WOL action says, in the interface's own words. */
export function wolProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "wol_busy":
    case "wol_stage_capacity":
      return "common.error.busy";
    case "wol_owner_required":
      return "devices.wol.error.owner_required";
    case "wol_network_blocked":
      return "devices.wol.error.network_blocked";
    case "wol_platform_unsupported":
      return "devices.wol.error.platform";
    case "wol_interface_unavailable":
    case "wol_interface_limit":
      return "devices.wol.error.interface_unavailable";
    case "wol_frontier_conflict":
      return "devices.wol.error.frontier_conflict";
    case "wol_ack_required":
    case "wol_ack_stale":
    case "wol_ack_expired":
      return "devices.wol.error.ack_required";
    case "wol_interface_changed":
      return "devices.wol.error.interface_changed";
    case "wol_receipt_invalid":
      return "devices.wol.error.receipt_invalid";
  }
  return "common.error.generic";
}
