import { isHTTPProxy } from "./service-http-model.ts";
import type { HTTPCORSPolicy, Spec } from "./api";
import {
  publicCORSRequestHeader,
  publicCORSExposeHeader,
} from "./service-response-headers.ts";
export interface CORSDraft {
  enabled: boolean;
  origins: string;
  methods: string;
  requestHeaders: string;
  exposeHeaders: string;
}
export function copyCORS(p?: HTTPCORSPolicy): HTTPCORSPolicy | undefined {
  return p
    ? {
        origins: [...p.origins],
        methods: [...p.methods],
        requestHeaders: [...(p.requestHeaders ?? [])],
        ...(p.exposeHeaders ? { exposeHeaders: [...p.exposeHeaders] } : {}),
      }
    : undefined;
}
export function corsDraft(p?: HTTPCORSPolicy): CORSDraft {
  return {
    enabled: !!p,
    origins: p?.origins.join("\n") ?? "",
    methods: p?.methods.join(", ") ?? "GET, HEAD",
    requestHeaders: p?.requestHeaders?.join(", ") ?? "",
    exposeHeaders: p?.exposeHeaders?.join(", ") ?? "",
  };
}
const list = (v: string) =>
  v.split(",").map((s) => s.replace(/^[ \t]+|[ \t]+$/g, ""));
export function corsPolicy(draft: CORSDraft): HTTPCORSPolicy | undefined {
  return draft.enabled
    ? {
        origins: draft.origins.split("\n"),
        ...(draft.exposeHeaders !== ""
          ? { exposeHeaders: list(draft.exposeHeaders) }
          : {}),
        methods: list(draft.methods),
        requestHeaders:
          draft.requestHeaders === "" ? [] : list(draft.requestHeaders),
      }
    : undefined;
}
function validOrigin(raw: string): boolean {
  if (
    raw.length > 300 ||
    Array.from(raw).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
  )
    return false;
  try {
    const u = new URL(raw);
    if (
      !["http:", "https:"].includes(u.protocol) ||
      u.origin !== raw ||
      u.port === "0" ||
      u.hostname.endsWith(".") ||
      u.hostname.startsWith("[::ffff:")
    )
      return false;
    if (u.hostname.startsWith("[")) return true;
    return (
      u.hostname.length <= 253 &&
      u.hostname
        .split(".")
        .every(
          (label) =>
            !label.startsWith("xn--") &&
            /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
        )
    );
  } catch {
    return false;
  }
}
export function corsError(
  draft: CORSDraft,
  kind?: Spec["kind"],
  action?: Spec["httpAction"],
): string | null {
  if (!draft.enabled || !isHTTPProxy({ kind, httpAction: action })) return null;
  const p = corsPolicy(draft)!;
  if (
    !p.origins.length ||
    p.origins.length > 8 ||
    new Set(p.origins).size !== p.origins.length ||
    p.origins.some((v) => !validOrigin(v))
  )
    return "cors-origins";
  if (
    !p.methods.length ||
    p.methods.length > 7 ||
    new Set(p.methods).size !== p.methods.length ||
    p.methods.some(
      (v) =>
        !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(
          v,
        ),
    )
  )
    return "cors-methods";
  const headers = p.requestHeaders ?? [];
  if (
    headers.length > 8 ||
    new Set(headers.map((v) => v.toLowerCase())).size !== headers.length ||
    headers.some((v) => !publicCORSRequestHeader(v))
  )
    return "cors-request-headers";
  const exposed = p.exposeHeaders ?? [];
  if (
    exposed.length > 8 ||
    new Set(exposed.map((v) => v.toLowerCase())).size !== exposed.length ||
    exposed.some((v) => !publicCORSExposeHeader(v))
  )
    return "cors-expose-headers";
  return null;
}
