export const cloudModel = "gpt-5.4-mini-2026-03-17";
export const cloudConsent =
  "openai-external-disclosure-retention-and-charges-v1";
export type CloudAct =
  | "descriptor"
  | "preview"
  | "execute"
  | "result"
  | "cancel";
export type CloudReview = {
  id: string;
  provider: "openai";
  model: typeof cloudModel;
  prompt: string;
  consent: typeof cloudConsent;
  expires: string;
};
type CloudResult =
  | { status: "running" | "no_result" | "cancelled_locally" }
  | { status: "succeeded"; text: string };
export type CloudWire =
  | { available: false }
  | {
      available: true;
      provider: "openai";
      model: typeof cloudModel;
      maxInputBytes: 4000;
    }
  | CloudReview
  | CloudResult;
export type CloudRequest = (
  action: CloudAct,
  body: Record<string, string | boolean> | undefined,
  signal: AbortSignal,
  expectedScope: string,
) => Promise<CloudWire>;
function invalid(): never {
  throw new Error("cloud_invalid_response");
}
function record(v: unknown, keys: string[]): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return invalid();
  const o = v as Record<string, unknown>;
  if (
    Object.keys(o).length !== keys.length ||
    !keys.every((k) => Object.hasOwn(o, k))
  )
    return invalid();
  return o;
}
export function validCloudPrompt(v: unknown): v is string {
  return (
    typeof v === "string" &&
    !!v.trim() &&
    !v.includes("\0") &&
    !/[\uD800-\uDFFF]/u.test(v) &&
    new TextEncoder().encode(v).length <= 4000
  );
}
export function decodeCloudWire(action: CloudAct, value: unknown): CloudWire {
  if (action === "descriptor") {
    if ((value as { available?: unknown } | null)?.available === false) {
      record(value, ["available"]);
      return { available: false };
    }
    const v = record(value, [
      "available",
      "provider",
      "model",
      "maxInputBytes",
    ]);
    if (
      v.available !== true ||
      v.provider !== "openai" ||
      v.model !== cloudModel ||
      v.maxInputBytes !== 4000
    )
      return invalid();
    return {
      available: true,
      provider: "openai",
      model: cloudModel,
      maxInputBytes: 4000,
    };
  }
  if (action === "preview") {
    const v = record(value, [
      "id",
      "provider",
      "model",
      "prompt",
      "consent",
      "expires",
    ]);
    if (
      typeof v.id !== "string" ||
      !/^[a-f0-9]{48}$/.test(v.id) ||
      !validCloudPrompt(v.prompt) ||
      v.provider !== "openai" ||
      v.model !== cloudModel ||
      v.consent !== cloudConsent ||
      typeof v.expires !== "string" ||
      !/Z$/.test(v.expires) ||
      !Number.isFinite(Date.parse(v.expires))
    )
      return invalid();
    return {
      id: v.id,
      provider: "openai",
      model: cloudModel,
      prompt: v.prompt,
      consent: cloudConsent,
      expires: v.expires,
    };
  }
  const status = (value as { status?: unknown } | null)?.status;
  if (
    (action === "execute" && status !== "running") ||
    (action === "cancel" && status !== "cancelled_locally")
  )
    return invalid();
  if (status === "succeeded") {
    const v = record(value, ["status", "text"]);
    if (
      typeof v.text !== "string" ||
      !v.text.trim() ||
      v.text.includes("\0") ||
      /[\uD800-\uDFFF]/u.test(v.text) ||
      new TextEncoder().encode(v.text).length > 16384
    )
      return invalid();
    return { status, text: v.text };
  }
  if (
    status !== "running" &&
    status !== "no_result" &&
    status !== "cancelled_locally"
  )
    return invalid();
  record(value, ["status"]);
  return { status };
}
export function buildCloudConsent(
  review: CloudReview,
  exact: string,
  confirmed: boolean,
) {
  const valid = decodeCloudWire("preview", review);
  if (
    !("prompt" in valid) ||
    !confirmed ||
    valid.prompt !== exact ||
    Date.now() >= Date.parse(valid.expires)
  )
    return invalid();
  return {
    reviewId: valid.id,
    provider: valid.provider,
    consent: valid.consent,
    confirm: true,
  } as const;
}
