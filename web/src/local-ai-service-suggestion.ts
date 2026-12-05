import type { ServiceIntent } from "./assistant-operation-model";
import { parseFileJSON } from "./file-browser-model.ts";

const safeName = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const action = "suggest-disable";

export function localAIStopSuggestionQuestion(
  question: string,
  selected: string,
): string | null {
  if (!safeName.test(selected)) return null;
  const example = JSON.stringify({ action, service: selected });
  return `${question}\n\nIf and only if you recommend disabling the one selected service, return only this exact JSON: ${example}. Otherwise answer normally. Do not choose another service or execute anything.`;
}

// The renderer never turns free-form conversation, Markdown, or endpoint
// values into an operation. This projection only allows a human to request
// a normal, separately authorized review for the opted-in evidence service.
export function localAIStopSuggestion(
  answer: string,
  approvedTarget: string | null,
): ServiceIntent | null {
  if (
    !approvedTarget ||
    !safeName.test(approvedTarget) ||
    new TextEncoder().encode(answer).length > 256 ||
    !/^[ \n\t\r]*\{/.test(answer)
  )
    return null;
  try {
    const row: unknown = parseFileJSON(answer, 256);
    if (
      !row ||
      typeof row !== "object" ||
      Array.isArray(row) ||
      Object.keys(row).length !== 2 ||
      !Object.hasOwn(row, "action") ||
      !Object.hasOwn(row, "service")
    )
      return null;
    const proposal = row as Record<string, unknown>;
    if (proposal.action !== action || proposal.service !== approvedTarget)
      return null;
    return {
      kind: "service.set-enabled",
      name: approvedTarget,
      enabled: false,
    };
  } catch {
    return null;
  }
}
