import type { HTTPTransferPolicy } from "./api";
export interface HTTPTransferDraft {
  enabled: boolean;
  totalSeconds: string;
  uploadSeconds: string;
  responseHeaderSeconds: string;
}
export function transferDraft(p?: HTTPTransferPolicy): HTTPTransferDraft {
  return {
    enabled: !!p,
    totalSeconds: String(p?.totalSeconds ?? 120),
    uploadSeconds: String(p?.uploadSeconds ?? 120),
    responseHeaderSeconds: String(p?.responseHeaderSeconds ?? 15),
  };
}
export function replaceTransferDraft(
  d: HTTPTransferDraft,
  p?: HTTPTransferPolicy,
): void {
  Object.assign(d, transferDraft(p));
}
function integer(raw: string, min: number, max: number): boolean {
  return (
    /^[0-9]+$/.test(raw) &&
    Number.isSafeInteger(Number(raw)) &&
    Number(raw) >= min &&
    Number(raw) <= max
  );
}
export function transferErrorField(d: HTTPTransferDraft): string | null {
  if (!d.enabled) return null;
  if (!integer(d.totalSeconds, 5, 900)) return "http-transfer-total";
  if (!integer(d.uploadSeconds, 1, Math.min(900, Number(d.totalSeconds))))
    return "http-transfer-upload";
  if (
    !integer(d.responseHeaderSeconds, 1, Math.min(120, Number(d.totalSeconds)))
  )
    return "http-transfer-header";
  return null;
}
export function transferPolicy(
  d: HTTPTransferDraft,
): HTTPTransferPolicy | undefined {
  if (!d.enabled) return undefined;
  if (transferErrorField(d)) throw new Error("http_transfer_policy_invalid");
  return {
    version: "bounded-v1",
    totalSeconds: Number(d.totalSeconds),
    uploadSeconds: Number(d.uploadSeconds),
    responseHeaderSeconds: Number(d.responseHeaderSeconds),
  };
}
