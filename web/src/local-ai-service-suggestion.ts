import type { ServiceIntent, TCPIdleIntent } from "./assistant-operation-model";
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

export type IdleTarget = { name: string; before: number };
function seconds(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 1 && n <= 300;
}
export function localAIIdleQuestion(
  question: string,
  target: IdleTarget,
): string | null {
  if (!safeName.test(target.name) || !seconds(target.before)) return null;
  const example = JSON.stringify({
    action: "suggest-tcp-idle",
    service: target.name,
    before: target.before,
    seconds: target.before === 30 ? 60 : 30,
  });
  return (
    question +
    "\n\nThe selected stopped TCP service has an idle timeout of " +
    target.before +
    " seconds. Only if recommending a change, return exactly this JSON with seconds replaced by your recommended integer (1-300): " +
    example +
    ". Otherwise answer normally. Do not execute anything."
  );
}
export function localAIIdleSuggestion(
  answer: string,
  target: IdleTarget,
): TCPIdleIntent | null {
  if (
    !safeName.test(target.name) ||
    !seconds(target.before) ||
    new TextEncoder().encode(answer).length > 256 ||
    !/^[ \n\t\r]*\{/.test(answer)
  )
    return null;
  try {
    const row = parseFileJSON(answer, 256) as Record<string, unknown>;
    if (
      !row ||
      typeof row !== "object" ||
      Array.isArray(row) ||
      Object.keys(row).length !== 4 ||
      !["action", "service", "before", "seconds"].every((k) =>
        Object.hasOwn(row, k),
      ) ||
      row.action !== "suggest-tcp-idle" ||
      row.service !== target.name ||
      row.before !== target.before ||
      !seconds(row.seconds) ||
      row.seconds === target.before
    )
      return null;
    return {
      kind: "service.set-tcp-idle",
      name: target.name,
      seconds: row.seconds,
    };
  } catch {
    return null;
  }
}
