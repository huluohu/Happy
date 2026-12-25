import { ApiError, executionKey, request } from "../../../app/api";

/**
 * The local assistant: one question over the chosen services' state, answered
 * from evidence the instance gathered itself.
 */

export interface LocalAIBudget {
  maxConcurrent: number;
  windowSeconds: number;
  maxRequests: number;
  remaining: number;
  retryAt: string;
}

export interface LocalAIDescriptor {
  available: boolean;
  model: { id: string; label?: string } | null;
  budget: LocalAIBudget;
  writesAvailable: boolean;
  cloudSending: boolean;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseBudget(value: unknown): LocalAIBudget {
  const v = (value ?? {}) as Record<string, unknown>;
  return {
    maxConcurrent: isCount(v.maxConcurrent) ? v.maxConcurrent : 0,
    windowSeconds: isCount(v.windowSeconds) ? v.windowSeconds : 0,
    maxRequests: isCount(v.maxRequests) ? v.maxRequests : 0,
    remaining: isCount(v.remaining) ? v.remaining : 0,
    retryAt: isText(v.retryAt) ? v.retryAt : "",
  };
}

export function fetchDescriptor(): Promise<LocalAIDescriptor> {
  return request<unknown>("/api/assistant/local/descriptor").then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    const model = v.model as Record<string, unknown> | null;
    return {
      available: v.available === true,
      model:
        model && isText(model.id)
          ? {
              id: model.id,
              label: isText(model.label) ? model.label : undefined,
            }
          : null,
      budget: parseBudget(v.budget),
      writesAvailable: v.writesAvailable === true,
      cloudSending: v.cloudSending === true,
    };
  });
}

export interface LocalAIReview {
  id: string;
  modelId: string;
  question: string;
  inputText: string;
  evidence: { name: string; state: string }[];
  budget: LocalAIBudget;
  expires: string;
}

/** Asks what the assistant would read, before anything runs. */
export function previewQuestion(input: {
  question: string;
  serviceNames: string[];
}): Promise<LocalAIReview> {
  return request<unknown>("/api/assistant/local/preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("localai_invalid");
    return {
      id: v.id,
      modelId: isText(v.modelId) ? v.modelId : "",
      question: isText(v.question) ? v.question : "",
      inputText: isText(v.inputText) ? v.inputText : "",
      evidence: Array.isArray(v.evidence)
        ? (v.evidence as Record<string, unknown>[]).map((row) => ({
            name: isText(row.name) ? row.name : "",
            state: isText(row.state) ? row.state : "",
          }))
        : [],
      budget: parseBudget(v.budget),
      expires: isText(v.expires) ? v.expires : "",
    };
  });
}

export function executeQuestion(planId: string): Promise<{ jobId: string }> {
  return request<unknown>("/api/assistant/local/execute", {
    method: "POST",
    body: { planId, key: executionKey(), confirm: true },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return { jobId: isText(v.jobId) ? v.jobId : "" };
  });
}

export interface LocalAIStatus {
  jobId: string;
  status: string;
  code?: string;
}

export function questionStatus(jobId: string): Promise<LocalAIStatus> {
  return request<unknown>("/api/assistant/local/status", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      jobId: isText(v.jobId) ? v.jobId : jobId,
      status: isText(v.status) ? v.status : "",
      code: isText(v.code) ? v.code : undefined,
    };
  });
}

export function questionResult(jobId: string): Promise<{
  status: string;
  text: string;
  finish: string;
}> {
  return request<unknown>("/api/assistant/local/result", {
    method: "POST",
    body: { jobId },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    return {
      status: isText(v.status) ? v.status : "",
      text: isText(v.text) ? v.text : "",
      finish: isText(v.finish) ? v.finish : "",
    };
  });
}

export function cancelQuestion(jobId: string): Promise<void> {
  return request("/api/assistant/local/cancel", {
    method: "POST",
    body: { jobId },
  }).then(() => undefined);
}

export function cancelQuestionReview(planId: string): Promise<void> {
  return request("/api/assistant/local/review-cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused assistant step says, in the interface's own words. */
export function aiProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "localai_unavailable":
      return "automation.ai.error.unavailable";
    case "localai_busy":
    case "rate_limited":
      return "common.error.busy";
    case "localai_budget":
      return "automation.ai.error.budget";
    case "config_conflict":
    case "identity_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
