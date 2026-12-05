import type { HTTPTextResponse } from "./api";
export interface HTTPTextDraft {
  status: string;
  body: string;
  // Detached display snapshot of a malformed loaded body, never response content.
  // Presence fences status-only edits until explicit body or full draft replacement.
  invalidBody?: string;
}
export const textStatuses = [
  200, 400, 403, 404, 410, 429, 500, 502, 503, 504,
] as const;
export function textDraft(
  policy?: HTTPTextResponse,
  requireLoadedPolicy = false,
): HTTPTextDraft {
  if (policy === undefined && !requireLoadedPolicy)
    return { status: "200", body: "" };
  const validBodyType = typeof policy?.body === "string";
  return {
    status:
      policy?.version === "constant-v1" && typeof policy.status === "number"
        ? String(policy.status)
        : "",
    body: validBodyType ? policy!.body : "",
    ...(!validBodyType
      ? { invalidBody: JSON.stringify(policy?.body) ?? "undefined" }
      : {}),
  };
}
export function replaceTextDraft(
  draft: HTTPTextDraft,
  policy?: HTTPTextResponse,
  requireLoadedPolicy = false,
): void {
  delete draft.invalidBody;
  Object.assign(draft, textDraft(policy, requireLoadedPolicy));
}
export function replaceTextBody(draft: HTTPTextDraft): void {
  draft.body = "";
  delete draft.invalidBody;
}
export function textBodyBytes(body: string): number {
  return new TextEncoder().encode(body).length;
}
function forbiddenTextCodePoint(cp: number): boolean {
  return (
    (cp < 0x20 && cp !== 9 && cp !== 10) ||
    (cp >= 0x7f && cp <= 0x9f) ||
    (cp >= 0xd800 && cp <= 0xdfff) ||
    cp === 0x061c ||
    (cp >= 0x200e && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  );
}
// Reject malformed UTF-16 before TextEncoder can substitute replacement bytes.
// These bodies must also stay out of editable textareas, whose DOM value would normalize CR.
export function textBodyEditable(body: string): boolean {
  if (typeof body !== "string") return false;
  for (const char of body)
    if (forbiddenTextCodePoint(char.codePointAt(0)!)) return false;
  return true;
}
export function textBodyDisclosure(draft: HTTPTextDraft): string {
  const snapshot =
    draft.invalidBody !== undefined
      ? draft.invalidBody
      : (JSON.stringify(draft.body) ?? "undefined");
  return visibleControlDisclosure(snapshot);
}
// Shared inspection-only boundary: keep the source exact but make forbidden
// control code points visible. JSON callers preserve round-trip values.
export function visibleControlDisclosure(snapshot: string): string {
  return Array.from(snapshot, (char) =>
    forbiddenTextCodePoint(char.codePointAt(0)!)
      ? "\\u" + char.codePointAt(0)!.toString(16).padStart(4, "0")
      : char,
  ).join("");
}
export function textErrorField(
  draft: HTTPTextDraft,
): "http-text-status" | "http-text-body" | null {
  if (!textStatuses.some((status) => String(status) === draft.status))
    return "http-text-status";
  if (
    draft.invalidBody !== undefined ||
    !textBodyEditable(draft.body) ||
    textBodyBytes(draft.body) > 8192
  )
    return "http-text-body";
  return null;
}
export function textPolicy(draft: HTTPTextDraft): HTTPTextResponse | undefined {
  if (textErrorField(draft)) return undefined;
  return {
    version: "constant-v1",
    status: Number(draft.status),
    body: draft.body,
  };
}
