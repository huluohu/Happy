import { downloadBytes, request } from "../../../app/api";

/**
 * Microsoft OneDrive Personal, read-only: the account's files, browsed and
 * carried out, and — with a separate create-only consent — the vault's
 * files pushed back. Both consents are Microsoft's own; this model only
 * checks that what Microsoft sent is what the instance asked for.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

const ITEM = /^[A-Za-z0-9!_-]{1,160}$/;
const HEX64 = /^[a-f0-9]{64}$/;

export interface OneDriveStatus {
  available: boolean;
  connected: boolean;
  awaitingCallback: boolean;
  readyToConfirm: boolean;
  folder: string;
  scheduleFolder: string;
}

/** How the read side stands: offered at all, and where its consent is. */
export function fetchOneDriveStatus(): Promise<OneDriveStatus> {
  return request<unknown>("/api/onedrive/status").then((value) => {
    const v = record(value);
    if (typeof v.available !== "boolean") throw new Error("onedrive_invalid");
    return {
      available: v.available,
      connected: v.connected === true,
      awaitingCallback: v.awaitingCallback === true,
      readyToConfirm: v.readyToConfirm === true,
      folder: isText(v.folder) ? v.folder : "",
      scheduleFolder: isText(v.scheduleFolder) ? v.scheduleFolder : "",
    };
  });
}

type ReadAction = "connect" | "confirm" | "disconnect" | "list" | "narrow";

/** One step of the read side; every id is checked before it travels. */
async function readAction(action: ReadAction, itemId = ""): Promise<Response> {
  if (!ITEM.test(itemId)) throw new Error("onedrive_invalid");
  return fetch(`/api/onedrive/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(itemId ? { itemId } : {}),
  }).then(async (response) => {
    if (!response.ok) {
      const body = (await response.json().catch(() => ({}))) as {
        code?: string;
      };
      throw new Error(body.code ?? "onedrive_request_failed");
    }
    return response;
  });
}

/** Microsoft's consent address, accepted only exactly as the instance built it. */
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

export interface OneDriveEntry {
  id: string;
  name: string;
  folder: boolean;
  size: number;
  revision?: string;
}

/** Asks for one folder of the account's files. */
export async function fetchOneDriveList(itemId = ""): Promise<OneDriveEntry[]> {
  const response = await readAction("list", itemId);
  const value = (await response.json()) as unknown;
  const v = record(value);
  if (!Array.isArray(v.children)) throw new Error("onedrive_invalid");
  return (v.children as unknown[]).flatMap((row) => {
    const e = record(row);
    const id = isText(e.id) ? e.id : "";
    const name = isText(e.name) ? e.name : "";
    if (!ITEM.test(id) || !name) return [];
    return [
      {
        id,
        name,
        folder: e.folder === true,
        size: typeof e.size === "number" ? e.size : 0,
        ...(isText(e.revision) ? { revision: e.revision } : {}),
      },
    ];
  });
}

/** Asks the account to open Microsoft's consent page. */
export async function startConnect(): Promise<string> {
  const response = await readAction("connect");
  const v = record(await response.json());
  const link = isText(v.consentURL) ? v.consentURL : "";
  if (!link) throw new Error("onedrive_request_failed");
  return consentLink(link);
}

export async function confirmConnect(): Promise<void> {
  await readAction("confirm");
}

export async function disconnectOneDrive(): Promise<void> {
  await readAction("disconnect");
}

/** Narrows the schedules' folder to one the account holds. */
export async function narrowSchedule(itemId: string): Promise<void> {
  await readAction("narrow", itemId);
}

export interface ReadReview {
  folder: string;
  revision: string;
}

/** The read review a download must carry back: folder and revision as sent. */
function readReviewFrom(
  response: Response,
  folder: string,
): ReadReview | undefined {
  const actual = response.headers.get("X-Happy-OneDrive-Folder") ?? "";
  const revision = response.headers.get("X-Happy-OneDrive-Read-Revision") ?? "";
  return ITEM.test(actual) &&
    (!folder || actual === folder) &&
    /^[A-Za-z0-9_-]{43}$/.test(revision)
    ? { folder: actual, revision }
    : undefined;
}

/** A file the account may hand over: named, small enough, with its revision. */
export function downloadable(entry: OneDriveEntry): boolean {
  return (
    !entry.folder &&
    ITEM.test(entry.id) &&
    !!entry.name &&
    Number.isSafeInteger(entry.size) &&
    entry.size >= 0 &&
    entry.size <= 16 << 20 &&
    HEX64.test(entry.revision ?? "")
  );
}

/** Carries one reviewed file out, byte for byte against its stated digest. */
export async function downloadReviewed(
  review: ReadReview,
  entry: OneDriveEntry,
): Promise<{ blob: Blob; name: string }> {
  if (!downloadable(entry)) throw new Error("download_unavailable");
  const response = await fetch("/api/onedrive/download-reviewed", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ review, entry }),
  });
  const digest = response.headers.get("X-Happy-SHA256") ?? "";
  if (
    response.status !== 200 ||
    response.headers.get("content-type") !== "application/octet-stream" ||
    response.headers.get("Content-Length") !== String(entry.size) ||
    !HEX64.test(digest)
  )
    throw new Error("download_unavailable");
  const data = await response.arrayBuffer();
  if (data.byteLength !== entry.size) throw new Error("download_unavailable");
  const actual = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  if (
    Array.from(actual, (b) => b.toString(16).padStart(2, "0")).join("") !==
    digest
  )
    throw new Error("download_unavailable");
  return {
    blob: new Blob([data], { type: "application/octet-stream" }),
    name: entry.name,
  };
}

/** Reads one folder's review; the browser or the schedules may pin it. */
export async function readReview(
  folder: string,
): Promise<ReadReview | undefined> {
  const response = await fetch("/api/onedrive/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(folder ? { itemId: folder } : {}),
  });
  if (!response.ok) throw new Error("onedrive_request_failed");
  return readReviewFrom(response, folder);
}

/** Writes one folder out as a zip, checked against its stated digest. */
export async function exportFolder(
  itemId: string,
  entries: OneDriveEntry[],
): Promise<{ blob: Blob; filename: string }> {
  if (!ITEM.test(itemId)) throw new Error("onedrive_invalid");
  const response = await fetch("/api/onedrive/export", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ itemId, entries }),
  });
  const digest = response.headers.get("X-Happy-SHA256") ?? "";
  if (
    !response.ok ||
    response.headers.get("content-type") !== "application/zip" ||
    !HEX64.test(digest)
  )
    throw new Error("onedrive_request_failed");
  const data = await response.arrayBuffer();
  if (data.byteLength > 33 << 20) throw new Error("onedrive_request_failed");
  const actual = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  if (
    Array.from(actual, (b) => b.toString(16).padStart(2, "0")).join("") !==
    digest
  )
    throw new Error("onedrive_request_failed");
  const name = response.headers.get("X-Happy-OneDrive-Folder") ?? "folder";
  return {
    blob: new Blob([data], { type: "application/zip" }),
    filename: `onedrive-${name}.zip`,
  };
}

export interface ImportTarget {
  parent: string;
  parentRevision: number;
  version: number;
  generation: number;
}

export interface ImportAnswer {
  status: "available" | "stored" | "exists";
  destination: string;
  review?: string;
  sha256?: string;
  name?: string;
}

/** Puts one carried-out file back into the local vault, reviewed twice. */
export async function importEntry(
  commit: boolean,
  source: OneDriveEntry,
  sourceFolder: string,
  destination: ImportTarget,
  review: string,
): Promise<ImportAnswer> {
  const response = await fetch(
    `/api/onedrive/import/${commit ? "commit" : "preview"}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        source,
        sourceFolder,
        destination,
        confirm: commit,
        review,
      }),
    },
  );
  if (!response.ok) throw new Error("onedrive_request_failed");
  const v = record(await response.json());
  const status = v.status;
  if (status !== "available" && status !== "stored" && status !== "exists")
    throw new Error("onedrive_request_failed");
  return {
    status,
    destination: isText(v.destination) ? v.destination : "",
    ...(isText(v.review) ? { review: v.review } : {}),
    ...(isText(v.sha256) ? { sha256: v.sha256 } : {}),
    ...(isText(v.name) ? { name: v.name } : {}),
  };
}

// ---- the write side: the vault pushed to OneDrive -------------------------------

export interface UploadStatus {
  available: boolean;
  phase: "idle" | "read" | "write" | "connected";
  ready: boolean;
  folder: string;
  maximumBytes: number;
  pairAvailable: boolean;
  pairConfigured: boolean;
}

export function fetchUploadStatus(): Promise<UploadStatus> {
  return request<unknown>("/api/onedrive/upload/status").then((value) => {
    const v = record(value);
    if (typeof v.phase !== "string") throw new Error("onedrive_invalid");
    return {
      available: v.available === true,
      phase: (["idle", "read", "write", "connected"].includes(v.phase)
        ? v.phase
        : "idle") as UploadStatus["phase"],
      ready: v.ready === true,
      folder: isText(v.folder) ? v.folder : "",
      maximumBytes: typeof v.maximumBytes === "number" ? v.maximumBytes : 0,
      pairAvailable: v.pairAvailable === true,
      pairConfigured: v.pairConfigured === true,
    };
  });
}

/** Microsoft's write consent, accepted only exactly as the instance built it. */
export function uploadConsentLink(
  raw: string,
  phase: "read" | "write",
): string {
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
    throw new Error("invalid_consent");
  return u.href;
}

export interface UploadStep {
  phase: "idle" | "read" | "write" | "connected";
  authorizationUrl?: string;
}

export interface UploadReview {
  reviewId: string;
  name: string;
  folder: string;
  sha256: string;
}

type UploadAction =
  "connect" | "advance" | "disconnect" | "preview" | "commit" | "cancel";

/** One step of the write side; a preview carries the file itself. */
export async function uploadAction(
  action: UploadAction,
  payload?: File | Record<string, boolean | string>,
): Promise<UploadStep | UploadReview> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  let body: BodyInit | undefined;
  if (action === "preview") {
    if (!(payload instanceof File)) throw new Error("onedrive_invalid");
    const form = new FormData();
    form.append("file", payload, payload.name);
    body = form;
    delete headers["Content-Type"];
  } else if (payload) {
    body = JSON.stringify(payload);
  }
  const response = await fetch(`/api/onedrive/upload/${action}`, {
    method: "POST",
    body,
    headers,
  });
  if (!response.ok) {
    const value = (await response.json().catch(() => ({}))) as {
      code?: string;
    };
    throw new Error(value.code ?? "onedrive_request_failed");
  }
  const v = record(await response.json());
  if (isText(v.reviewId)) {
    return {
      reviewId: v.reviewId,
      name: isText(v.name) ? v.name : "",
      folder: isText(v.folder) ? v.folder : "",
      sha256: isText(v.sha256) ? v.sha256 : "",
    };
  }
  return {
    phase: (["idle", "read", "write", "connected"].includes(String(v.phase))
      ? v.phase
      : "idle") as UploadStep["phase"],
    ...(isText(v.authorizationUrl)
      ? { authorizationUrl: v.authorizationUrl }
      : {}),
  };
}

// ---- the schedules, and the local folders that feed them ------------------------

export interface ScheduleStatus {
  available: boolean;
  folder: string;
  scheduleFolder: string;
  running: boolean;
  paused: boolean;
  lastAt?: string;
}

export function fetchSchedule(paired: boolean): Promise<ScheduleStatus> {
  return request<unknown>(
    `/api/onedrive/${paired ? "pair-" : ""}schedule/status`,
  ).then((value) => {
    const v = record(value);
    return {
      available: v.available === true,
      folder: isText(v.folder) ? v.folder : "",
      scheduleFolder: isText(v.scheduleFolder) ? v.scheduleFolder : "",
      running: v.running === true,
      paused: v.paused === true,
      ...(isText(v.lastAt) ? { lastAt: v.lastAt } : {}),
    };
  });
}

export async function scheduleAction(
  paired: boolean,
  action: "start" | "stop",
  data: Record<string, unknown> = {},
): Promise<void> {
  await request(`/api/onedrive/${paired ? "pair-" : ""}schedule/${action}`, {
    method: "POST",
    body: data,
  });
}

/** A local vault folder, as the fill and the import read it back. */
export interface LocalListing {
  current: {
    id: string;
    revision: number;
    version?: number;
    generation?: number;
  };
  children: { id: string; name: string; folder: boolean }[];
}

/** Opens one vault folder for the fill or the import to land in. */
export function openLocalFolder(parent: string): Promise<LocalListing> {
  return request<unknown>(
    `/api/files/folders?parent=${encodeURIComponent(parent)}`,
  ).then((value) => {
    const v = record(value);
    const current = record(v.current);
    if (!isText(current.id) || typeof current.revision !== "number")
      throw new Error("onedrive_invalid");
    return {
      current: {
        id: current.id,
        revision: current.revision,
        ...(typeof current.version === "number"
          ? { version: current.version }
          : {}),
        ...(typeof current.generation === "number"
          ? { generation: current.generation }
          : {}),
      },
      children: Array.isArray(v.children)
        ? (v.children as unknown[]).flatMap((row) => {
            const e = record(row);
            return isText(e.id) && isText(e.name)
              ? [{ id: e.id, name: e.name, folder: e.folder === true }]
              : [];
          })
        : [],
    };
  });
}

/** Fills a vault folder from OneDrive, previewed before it commits. */
export async function fill(
  action: "preview" | "commit" | "cancel",
  body: Record<string, string | boolean>,
): Promise<Record<string, unknown>> {
  return request<unknown>(`/api/onedrive/upload/fill/${action}`, {
    method: "POST",
    body,
  }) as Promise<Record<string, unknown>>;
}

/** Saves a blob the browser made, under a name safe for any file system. */
export function saveBlob(blob: Blob, name: string): void {
  const flat = Array.from(name, (char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 32 || code === 127 || char === "/" || char === "\\"
      ? "_"
      : char;
  })
    .join("")
    .trim();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = !flat || flat === "." || flat === ".." ? "download" : flat;
  link.click();
  URL.revokeObjectURL(link.href);
}

export { downloadBytes };
