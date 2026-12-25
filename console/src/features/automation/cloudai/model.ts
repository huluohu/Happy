import { ApiError, request } from "../../../app/api";

/**
 * The cloud assistant: one prompt answered by the instance's configured
 * provider, with the consent phrase the instance dictates shown verbatim.
 */

const isText = (value: unknown): value is string => typeof value === "string";

export interface CloudAICapability {
  available: boolean;
  provider?: string;
  model?: string;
  maxInputBytes?: number;
}

export function fetchCloudDescriptor(): Promise<CloudAICapability> {
  return request<unknown>("/api/assistant/cloud/descriptor").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      available: v.available === true,
      provider: isText(v.provider) ? v.provider : undefined,
      model: isText(v.model) ? v.model : undefined,
      maxInputBytes: typeof v.maxInputBytes === "number" ? v.maxInputBytes : undefined,
    };
  });
}

export interface CloudAIReview {
  id: string;
  provider: string;
  model: string;
  prompt: string;
  consent: string;
  expires: string;
}

/** Asks what would be sent to the provider, and what consent it wants. */
export function previewCloud(prompt: string): Promise<CloudAIReview> {
  return request<unknown>("/api/assistant/cloud/preview", {
    method: "POST",
    body: { prompt },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (
      !isText(v.id) ||
      !isText(v.consent) ||
      v.prompt !== prompt
    )
      throw new Error("cloudai_invalid");
    return {
      id: v.id,
      provider: isText(v.provider) ? v.provider : "",
      model: isText(v.model) ? v.model : "",
      prompt: v.prompt,
      consent: v.consent,
      expires: isText(v.expires) ? v.expires : "",
    };
  });
}

export interface CloudAIOutcome {
  status: string;
  text: string;
}

/** Sends the prompt after the consent phrase is echoed exactly. */
export function executeCloud(review: CloudAIReview): Promise<CloudAIOutcome> {
  return request<unknown>("/api/assistant/cloud/execute", {
    method: "POST",
    body: {
      reviewId: review.id,
      provider: review.provider,
      consent: review.consent,
      confirm: true,
    },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      status: isText(v.status) ? v.status : "",
      text: isText(v.text) ? v.text : "",
    };
  });
}

export function cloudResult(reviewId: string): Promise<CloudAIOutcome> {
  return request<unknown>("/api/assistant/cloud/result", {
    method: "POST",
    body: { reviewId },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      status: isText(v.status) ? v.status : "",
      text: isText(v.text) ? v.text : "",
    };
  });
}

export function cancelCloud(reviewId: string): Promise<void> {
  return request("/api/assistant/cloud/cancel", {
    method: "POST",
    body: { reviewId },
  }).then(() => undefined);
}

/** What a refused cloud step says, in the interface's own words. */
export function cloudAIProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "cloudai_busy":
    case "rate_limited":
      return "common.error.busy";
    case "cloudai_unavailable":
      return "automation.ai.error.cloudUnavailable";
    case "cloudai_consent":
      return "automation.ai.error.consent";
    case "cloudai_provider":
      return "automation.ai.error.provider";
    case "plan_missing":
      return "automation.ai.error.noAnswer";
    case "config_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
