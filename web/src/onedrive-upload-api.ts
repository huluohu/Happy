import { managementHeaders } from "./api.ts";

type Action =
  | "status"
  | "connect"
  | "advance"
  | "disconnect"
  | "preview"
  | "commit"
  | "cancel";
const actions = new Set<Action>([
  "status",
  "connect",
  "advance",
  "disconnect",
  "preview",
  "commit",
  "cancel",
]);
const reported = new Set([
  "onedrive_upload_conflict",
  "onedrive_upload_unconfirmed",
  "onedrive_upload_invalid",
  "onedrive_upload_journal",
  "onedrive_disconnected",
]);

export function uploadConsentLink(raw: string, phase: "read" | "write") {
  const u = new URL(raw);
  const exact = (key: string, value: string) => {
    const v = u.searchParams.getAll(key);
    return v.length === 1 && v[0] === value;
  };
  const scope =
    phase === "read"
      ? "openid profile Files.Read"
      : "openid profile Files.ReadWrite";
  if (
    u.origin !== "https://login.microsoftonline.com" ||
    u.username ||
    u.password ||
    u.hash ||
    u.pathname !== "/consumers/oauth2/v2.0/authorize" ||
    !exact("scope", scope) ||
    !exact("code_challenge_method", "S256") ||
    !exact("response_type", "code") ||
    u.searchParams.getAll("nonce").length !== 1 ||
    !/^[A-Za-z0-9_-]{43}$/.test(u.searchParams.get("nonce") ?? "")
  )
    throw new Error("onedrive_consent");
  return u.href;
}

export async function uploadRequest(
  action: Action,
  signal: AbortSignal,
  payload?: File | Record<string, boolean | string>,
) {
  if (!actions.has(action)) throw new Error("onedrive_upload_invalid");
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("missing_session");
  let body: BodyInit | undefined;
  if (action === "preview") {
    if (!(payload instanceof File)) throw new Error("onedrive_upload_invalid");
    const form = new FormData();
    form.append("file", payload, payload.name);
    body = form;
  } else if (action !== "status") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(payload ?? {});
  }
  const response = await fetch("/api/onedrive/upload/" + action, {
    method: action === "status" ? "GET" : "POST",
    body,
    headers,
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    const value = (await response.json().catch(() => ({}))) as {
      code?: string;
    };
    throw new Error(
      value.code && reported.has(value.code)
        ? value.code
        : "onedrive_upload_failed",
    );
  }
  return (await response.json()) as unknown;
}
