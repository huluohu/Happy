import { managementHeaders } from "./api.ts";

const actions = new Set([
  "status",
  "connect",
  "confirm",
  "disconnect",
  "list",
  "download",
  "narrow",
]);
type Action =
  | "status"
  | "connect"
  | "confirm"
  | "disconnect"
  | "list"
  | "download"
  | "narrow";

export function consentLink(raw: string): string {
  const target = new URL(raw);
  const single = (key: string, value: string) => {
    const values = target.searchParams.getAll(key);
    return values.length === 1 && values[0] === value;
  };
  if (
    target.origin !== "https://login.microsoftonline.com" ||
    target.username ||
    target.password ||
    target.hash ||
    target.pathname !== "/consumers/oauth2/v2.0/authorize" ||
    !single("scope", "Files.Read") ||
    !single("response_type", "code") ||
    !single("code_challenge_method", "S256")
  )
    throw new Error("invalid_consent");
  return target.href;
}

export async function oneDriveRequest(
  action: Action,
  itemId: string,
  signal: AbortSignal,
): Promise<Response> {
  if (
    !actions.has(action) ||
    (itemId !== "" && !/^[A-Za-z0-9!_-]{1,160}$/.test(itemId))
  )
    throw new Error("invalid_request");
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("missing_session");
  const response = await fetch("/api/onedrive/" + action, {
    method: action === "status" ? "GET" : "POST",
    body:
      action === "status"
        ? undefined
        : JSON.stringify(itemId ? { itemId } : {}),
    headers:
      action === "status"
        ? headers
        : { ...headers, "Content-Type": "application/json" },
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new Error("onedrive_request_failed");
  return response;
}

export type OneDriveExportEntry = {
  id: string;
  name: string;
  folder: boolean;
  size: number;
  revision?: string;
};

export type OneDriveReadReview = { folder: string; revision: string };

export function oneDriveReadReview(response: Response, folder: string) {
  const actual = response.headers.get("X-Happy-OneDrive-Folder") ?? "";
  const revision = response.headers.get("X-Happy-OneDrive-Read-Revision") ?? "";
  return /^[A-Za-z0-9!_-]{1,160}$/.test(actual) &&
    (!folder || actual === folder) &&
    /^[A-Za-z0-9_-]{43}$/.test(revision)
    ? { folder: actual, revision }
    : undefined;
}

export function oneDriveDownloadable(entry: OneDriveExportEntry) {
  return (
    !entry.folder &&
    /^[A-Za-z0-9!_-]{1,160}$/.test(entry.id) &&
    typeof entry.name === "string" &&
    !!entry.name &&
    Number.isSafeInteger(entry.size) &&
    entry.size >= 0 &&
    entry.size <= 16 << 20 &&
    /^[a-f0-9]{64}$/.test(entry.revision ?? "")
  );
}

export async function downloadOneDriveReviewed(
  review: OneDriveReadReview,
  entry: OneDriveExportEntry,
  signal: AbortSignal,
): Promise<Blob> {
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"] || !oneDriveDownloadable(entry))
    throw new Error("invalid_download");
  const response = await fetch("/api/onedrive/download-reviewed", {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify({ review, entry }),
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  const digest = response.headers.get("X-Happy-SHA256") ?? "";
  if (
    response.status !== 200 ||
    response.headers.get("content-type") !== "application/octet-stream" ||
    response.headers.get("Content-Length") !== String(entry.size) ||
    !/^[a-f0-9]{64}$/.test(digest)
  )
    throw new Error("download_unavailable");
  const data = await response.arrayBuffer();
  if (signal.aborted || data.byteLength !== entry.size)
    throw new Error("download_length");
  const actual = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  if (
    signal.aborted ||
    Array.from(actual, (b) => b.toString(16).padStart(2, "0")).join("") !==
      digest
  )
    throw new Error("download_integrity");
  return new Blob([data], { type: "application/octet-stream" });
}

export async function exportOneDriveFolder(
  itemId: string,
  entries: OneDriveExportEntry[],
  signal: AbortSignal,
): Promise<Blob> {
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("missing_session");
  const r = await fetch("/api/onedrive/export", {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify({ itemId, entries }),
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  const digest = r.headers.get("X-Happy-SHA256") ?? "";
  if (
    !r.ok ||
    r.headers.get("content-type") !== "application/zip" ||
    !/^[a-f0-9]{64}$/.test(digest)
  )
    throw new Error("export_failed");
  const data = await r.arrayBuffer();
  if (data.byteLength > 33 << 20) throw new Error("export_limit");
  const actual = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  if (
    Array.from(actual, (b) => b.toString(16).padStart(2, "0")).join("") !==
    digest
  )
    throw new Error("export_integrity");
  return new Blob([data], { type: "application/zip" });
}

export function safeDownloadName(name: string): string {
  const flat = Array.from(name, (char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 32 || code === 127 || char === "/" || char === "\\"
      ? "_"
      : char;
  })
    .join("")
    .trim();
  return !flat || flat === "." || flat === ".." ? "download" : flat;
}

export type OneDriveImportTarget = {
  parent: string;
  parentRevision: number;
  version: number;
  generation: number;
};

export async function oneDriveImportRequest(
  commit: boolean,
  source: OneDriveExportEntry,
  sourceFolder: string,
  destination: OneDriveImportTarget,
  review: string,
  signal: AbortSignal,
) {
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("no_session");
  const response = await fetch(
    "/api/onedrive/import/" + (commit ? "commit" : "preview"),
    {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      signal,
      body: JSON.stringify({
        source,
        sourceFolder,
        destination,
        confirm: commit,
        review,
      }),
    },
  );
  if (!response.ok) throw new Error("import_unavailable");
  return (await response.json()) as {
    status: "available" | "stored" | "exists";
    destination: string;
    review?: string;
    sha256?: string;
    name?: string;
  };
}
