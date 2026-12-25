import { ApiError, downloadBytes, request, rawPost } from "../../../app/api";

/**
 * The enrolled folder library: real directories on disk, shared by the
 * file services. Everything carries optimistic-concurrency versions, and
 * uploads are raw octet-stream with the request in a base64url header.
 */

export interface FolderRecord {
  id: string;
  parent: string;
  name: string;
  revision: number;
}

export interface FolderItem {
  id: string;
  name: string;
  bytes: number;
  sha256: string;
  revision: number;
  trashed: boolean;
}

export interface FolderListing {
  version: number;
  generation: number;
  current: FolderRecord;
  children: FolderRecord[];
  items: FolderItem[];
  trash: FolderItem[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseRecord(value: unknown): FolderRecord {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).parent) ||
    !isText((value as Record<string, unknown>).name) ||
    !isCount((value as Record<string, unknown>).revision)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    parent: v.parent as string,
    name: v.name as string,
    revision: v.revision as number,
  };
}

function parseItem(value: unknown): FolderItem {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).id) ||
    !isText((value as Record<string, unknown>).name) ||
    !isCount((value as Record<string, unknown>).revision)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    id: v.id as string,
    name: v.name as string,
    bytes: isCount(v.bytes) ? (v.bytes as number) : 0,
    sha256: isText(v.sha256) ? (v.sha256 as string) : "",
    revision: v.revision as number,
    trashed: v.trashed === true,
  };
}

export function parseListing(value: unknown): FolderListing {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).version) ||
    !isCount((value as Record<string, unknown>).generation) ||
    typeof (value as Record<string, unknown>).current !== "object" ||
    !Array.isArray((value as Record<string, unknown>).children)
  ) {
    throw new Error("files_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version: v.version as number,
    generation: v.generation as number,
    current: parseRecord(v.current),
    children: (v.children as unknown[]).map(parseRecord),
    items: Array.isArray(v.items) ? (v.items as unknown[]).map(parseItem) : [],
    trash: Array.isArray(v.trash) ? (v.trash as unknown[]).map(parseItem) : [],
  };
}

/** Opens one folder of the library; `root` is the library itself. */
export function fetchFolders(parent: string): Promise<FolderListing> {
  return request<unknown>(
    `/api/files/folders?parent=${encodeURIComponent(parent)}`,
  ).then(parseListing);
}

const base64url = (value: unknown): string => {
  const json = JSON.stringify(value);
  const b64 = btoa(json);
  return b64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};

/** Uploads one file into a folder: metadata in a header, bytes in the body. */
export async function uploadToFolder(
  upload: {
    parent: string;
    name: string;
    parentRevision: number;
    version: number;
    generation: number;
  },
  bytes: ArrayBuffer,
): Promise<FolderItem> {
  const response = await rawPost("/api/files/folders/upload", bytes, {
    "Content-Type": "application/octet-stream",
    "X-Happy-Folder-Upload": base64url(upload),
  });
  return response.json().then(parseItem);
}

export function createFolder(input: {
  parent: string;
  parentRevision: number;
  name: string;
  version: number;
  generation: number;
}): Promise<FolderListing> {
  return request<unknown>("/api/files/folders/create", {
    method: "POST",
    body: input,
  }).then(parseListing);
}

export function renameFolder(input: {
  parent: string;
  folder: string;
  name: string;
  parentRevision: number;
  folderRevision: number;
  version: number;
  generation: number;
}): Promise<FolderListing> {
  return request<unknown>("/api/files/folders/rename", {
    method: "POST",
    body: input,
  }).then(parseListing);
}

export function renameFile(input: {
  parent: string;
  fileId: string;
  name: string;
  parentRevision: number;
  fileRevision: number;
  version: number;
  generation: number;
}): Promise<FolderItem> {
  return request<unknown>("/api/files/folders/rename-file", {
    method: "POST",
    body: input,
  }).then(parseItem);
}

export function trashFile(input: {
  parent: string;
  fileId: string;
  parentRevision: number;
  fileRevision: number;
  version: number;
  generation: number;
}): Promise<FolderItem> {
  return request<unknown>("/api/files/folders/trash-file", {
    method: "POST",
    body: input,
  }).then(parseItem);
}

export function restoreFile(input: {
  parent: string;
  fileId: string;
  parentRevision: number;
  fileRevision: number;
  version: number;
  generation: number;
}): Promise<FolderItem> {
  return request<unknown>("/api/files/folders/restore-file", {
    method: "POST",
    body: input,
  }).then(parseItem);
}

/** Brings a folder file down: POST with JSON, octet-stream back. */
export function downloadFolderFile(input: {
  parent: string;
  fileId: string;
  revision: number;
  sha256: string;
}): Promise<{ filename: string; bytes: ArrayBuffer }> {
  return downloadBytes("/api/files/folders/download", input);
}

/** What a refused library action says, in the interface's own words. */
export function foldersProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "files_busy":
      return "common.error.busy";
    case "files_invalid":
      return "files.folders.error.invalid";
    case "files_forbidden":
      return "files.folders.error.forbidden";
    case "files_not_found":
      return "files.folders.error.not_found";
    case "files_conflict":
    case "files_name_conflict":
      return "files.folders.error.conflict";
    case "files_size":
      return "files.vault.error.size";
    case "files_media":
      return "files.vault.error.media";
    case "files_capacity":
      return "files.vault.error.capacity";
    case "files_storage_unavailable":
    case "files_storage_read_only":
    case "files_storage_uncertain":
      return "files.folders.error.unavailable";
    case "tls_required":
      return "files.folders.error.tls_required";
  }
  return "common.error.generic";
}
