import { rawPost, request, sessionStamps } from "../../../app/api";

/**
 * Writing into a registered DAV source: make a folder, carry a file in,
 * rename, delete. The instance binds a writer at startup — only where it
 * holds the source's credentials — and answers a disabled source with 404.
 * Every reply is a tiny JSON body the reader confirms byte for byte.
 */

const STAMP = /^[a-f0-9]{64}$/;
const SOURCE_ID = /^dav-[a-f0-9]{32}$/;
const BACKUP_ID = /^[a-f0-9]{64}$/;
const AMBIGUOUS = /%[0-9a-fA-F]{2}/;
const UPLOAD_LIMIT = 8 << 20;
const REPLY_LIMIT = 256;

/** A path segment the instance accepts, mirrored from its own rules. */
export function davSegment(value: string): boolean {
  return (
    value.length > 0 &&
    new TextEncoder().encode(value).length <= 255 &&
    !/[/\\:\p{Cc}]/u.test(value) &&
    value !== "." &&
    value !== ".." &&
    !AMBIGUOUS.test(value)
  );
}

/** A strong ETag: quoted, printable, no quotes inside. */
export function strongTag(tag: string): boolean {
  return (
    tag.length >= 2 &&
    tag.length <= 256 &&
    tag.startsWith('"') &&
    tag.endsWith('"') &&
    !/[^\x21\x23-\x7e]/.test(tag.slice(1, -1))
  );
}

export class DAVDeleteUnconfirmed extends Error {
  constructor(readonly backupId = "") {
    super("dav_delete_unconfirmed");
  }
}

export type WriteAction = "mkdir" | "create" | "rename" | "delete";

export interface WriteAuthority {
  session: string;
  owner: string;
}

/** The caller's own stamps, checked the way the instance checks them. */
export function writeAuthority(): WriteAuthority {
  const stamps = sessionStamps();
  if (!stamps || !STAMP.test(stamps.session) || !STAMP.test(stamps.owner))
    throw new Error("files_forbidden");
  return stamps;
}

/**
 * Reads one reply with the instance's own discipline: a Content-Length of
 * one to 256 bytes of JSON, no more and no less, and the key count the
 * caller expects. Anything else is unconfirmed.
 */
async function reply(
  response: Response,
  keys: number | number[],
): Promise<Record<string, unknown>> {
  const header = response.headers.get("Content-Length") ?? "";
  const length = Number(header);
  if (
    !/^[1-9][0-9]{0,2}$/.test(header) ||
    !Number.isInteger(length) ||
    length < 1 ||
    length > REPLY_LIMIT ||
    response.headers.get("Content-Type") !== "application/json" ||
    !response.body
  ) {
    throw new Error("dav_write_unconfirmed");
  }
  const buffer = new Uint8Array(length);
  const reader = response.body.getReader();
  let n = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      if (!chunk.value.length || n + chunk.value.length > length)
        throw new Error("dav_write_unconfirmed");
      buffer.set(chunk.value, n);
      n += chunk.value.length;
    }
  } finally {
    if (n !== length) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  if (n !== length) throw new Error("dav_write_unconfirmed");
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(buffer),
    );
  } catch {
    throw new Error("dav_write_unconfirmed");
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    !(Array.isArray(keys) ? keys : [keys]).includes(Object.keys(parsed).length)
  ) {
    throw new Error("dav_write_unconfirmed");
  }
  return parsed as Record<string, unknown>;
}

async function writeFetch(
  route: string,
  authority: WriteAuthority,
  body?: Record<string, unknown>,
): Promise<Response> {
  const stamps = sessionStamps();
  if (
    !stamps ||
    stamps.session !== authority.session ||
    stamps.owner !== authority.owner
  )
    throw new Error("files_forbidden");
  const headers: Record<string, string> = {
    "X-Happy-Session": authority.session,
    "X-Happy-Owner": authority.owner,
    ...(body ? { "Content-Type": "application/json" } : {}),
  };
  const response = await fetch(`/api/files/dav-source/write${route}`, {
    method: body ? "POST" : "GET",
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  return response;
}

const failure = (action: WriteAction) => (status: number, code: string) => {
  if (status === 404 || status === 424)
    throw new Error(`dav_${action}_disabled`);
  if (status === 401 || status === 403) throw new Error("files_forbidden");
  if (status === 429) throw new Error("files_busy");
  if ([400, 413, 415].includes(status)) throw new Error("files_invalid");
  if (status === 412) throw new Error("dav_source_revision_changed");
  throw new Error(code || `dav_${action}_failed`);
};

/** Asks whether a writer is bound; a disabled source answers 404 here.
 * The availability probe reads the create writer's own status — the upload
 * it bounds is the widest of the write capabilities, and its answer carries
 * the byte limit the upload obeys. */
export async function loadWrite(): Promise<{
  sourceId: string;
  maxBytes: number;
}> {
  const authority = writeAuthority();
  const response = await writeFetch("/create", authority);
  if (response.status === 404) throw new Error("dav_write_disabled");
  if (!response.ok) throw new Error("files_forbidden");
  const value = await reply(response, 2);
  const sourceId = value.sourceId;
  const maxBytes = value.maxBytes;
  if (
    typeof sourceId !== "string" ||
    !SOURCE_ID.test(sourceId) ||
    typeof maxBytes !== "number" ||
    !Number.isInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > UPLOAD_LIMIT
  )
    throw new Error("dav_write_disabled");
  return { sourceId, maxBytes };
}

/** Makes one folder in the source. */
export async function makeFolder(
  authority: WriteAuthority,
  sourceId: string,
  folder: string[],
  name: string,
): Promise<void> {
  if (
    !SOURCE_ID.test(sourceId) ||
    folder.length > 8 ||
    ![...folder, name].every(davSegment)
  )
    throw new Error("files_invalid");
  const response = await writeFetch("/mkdir", authority, {
    sourceId,
    folder,
    name,
    confirm: true,
  });
  const fail = failure("mkdir");
  if (response.status === 409) {
    const error = await reply(response, 1).catch(() => null);
    if (error?.code === "dav_source_file_exists")
      throw new Error("dav_mkdir_exists");
    if (error?.code === "dav_source_changed")
      throw new Error("dav_source_revision_changed");
    fail(409, "dav_mkdir_failed");
  }
  if (response.status !== 201) fail(response.status, "dav_mkdir_failed");
  const made = await reply(response, 1).catch(() => {
    throw new Error("dav_mkdir_unconfirmed");
  });
  if (made.created !== true) throw new Error("dav_mkdir_unconfirmed");
}

/** Carries one file in, up to the bound writer's stated limit. */
export async function uploadFile(
  authority: WriteAuthority,
  sourceId: string,
  folder: string[],
  file: File,
  maxBytes: number,
): Promise<void> {
  if (
    !SOURCE_ID.test(sourceId) ||
    folder.length > 8 ||
    ![...folder, file.name].every(davSegment)
  )
    throw new Error("files_invalid");
  if (
    !Number.isSafeInteger(file.size) ||
    file.size < 0 ||
    !Number.isInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > UPLOAD_LIMIT ||
    file.size > maxBytes
  )
    throw new Error("dav_upload_size");
  const stamps = sessionStamps();
  if (!stamps || stamps.session !== authority.session)
    throw new Error("files_forbidden");
  // The instance takes the upload's metadata in one base64url header —
  // the file's own digest binds what the browser read to what the source
  // must hold — and the body travels as bare octets.
  let sha256: string;
  let bytes: Blob;
  try {
    const raw = await file.arrayBuffer();
    if (raw.byteLength !== file.size) throw new Error("files_invalid");
    const digest = await crypto.subtle.digest("SHA-256", raw);
    sha256 = Array.from(new Uint8Array(digest), (part) =>
      part.toString(16).padStart(2, "0"),
    ).join("");
    bytes = new Blob([raw], { type: "application/octet-stream" });
  } catch {
    throw new Error("files_invalid");
  }
  const envelope = new TextEncoder().encode(
    JSON.stringify({
      sourceId,
      folder,
      name: file.name,
      sha256,
      confirm: true,
    }),
  );
  if (envelope.length > 4608) throw new Error("files_invalid");
  const metadata = btoa(String.fromCharCode(...envelope))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const response = await rawPost(`/api/files/dav-source/write/create`, bytes, {
    "Content-Type": "application/octet-stream",
    "X-Happy-DAV-Create": metadata,
    "Content-Length": String(file.size),
  });
  const fail = failure("create");
  if (response.status === 409) {
    const error = await reply(response, 1).catch(() => null);
    if (error?.code === "dav_source_file_exists")
      throw new Error("dav_upload_exists");
    if (error?.code === "dav_source_changed")
      throw new Error("dav_upload_changed");
    fail(409, "dav_upload_failed");
  }
  if (response.status !== 201) fail(response.status, "dav_upload_failed");
  const value = await reply(response, 2).catch(() => {
    throw new Error("dav_upload_unconfirmed");
  });
  if (value.created !== true || value.sha256 !== sha256)
    throw new Error("dav_upload_unconfirmed");
}

/** Reads the file back, digesting it for the rename/delete confirmations.
 * The read rides the source's download route — a reviewed POST whose body
 * carries the ETag the browser saw — and the digest binds this version to
 * the change about to happen. */
async function versionDigest(
  action: "rename" | "delete",
  authority: WriteAuthority,
  name: string,
  folder: string[],
  ifMatch: string,
): Promise<string> {
  void action;
  const read = await fetch("/api/files/dav-source/download", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      "X-Happy-Session": authority.session,
      "X-Happy-Owner": authority.owner,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ folder, name, ifMatch }),
  }).catch(() => {
    throw new Error("files_invalid");
  });
  if (!read.ok) throw new Error("files_invalid");
  const bytes = await read.arrayBuffer().catch(() => {
    throw new Error("files_invalid");
  });
  if (bytes.byteLength > UPLOAD_LIMIT) throw new Error("files_invalid");
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (part) =>
    part.toString(16).padStart(2, "0"),
  ).join("");
}

export interface RenameInput {
  sourceId: string;
  folder: string[];
  from: string;
  to: string;
  destinationFolder?: string[];
  ifMatch: string;
}

/** Renames (or moves) one entry, confirmed by its content digest. */
export async function renameEntry(
  authority: WriteAuthority,
  input: RenameInput,
): Promise<void> {
  const { sourceId, folder, from, to, destinationFolder, ifMatch } = input;
  const cross =
    destinationFolder !== undefined &&
    (folder.length !== destinationFolder.length ||
      folder.some((part, i) => part !== destinationFolder[i]));
  if (
    !SOURCE_ID.test(sourceId) ||
    folder.length > 8 ||
    ![...folder, from, to].every(davSegment) ||
    (destinationFolder !== undefined &&
      (destinationFolder.length > 8 || !destinationFolder.every(davSegment))) ||
    (!cross && from.toUpperCase() === to.toUpperCase()) ||
    !strongTag(ifMatch)
  )
    throw new Error("files_invalid");
  const sha256 = await versionDigest(
    "rename",
    authority,
    from,
    folder,
    ifMatch,
  );
  const response = await writeFetch("/rename", authority, {
    sourceId,
    folder,
    from,
    to,
    ...(cross ? { destinationFolder } : {}),
    ifMatch,
    sha256,
    confirm: true,
  });
  const fail = failure("rename");
  if (response.status === 409) {
    const error = await reply(response, 1).catch(() => null);
    if (error?.code === "dav_source_rename_conflict")
      throw new Error("dav_rename_conflict");
    if (error?.code === "dav_source_changed")
      throw new Error("dav_source_revision_changed");
    fail(409, "dav_rename_failed");
  }
  if (response.status === 412) throw new Error("dav_source_revision_changed");
  if (response.status !== 200) fail(response.status, "dav_rename_failed");
  const value = await reply(response, 2).catch(() => {
    throw new Error("dav_rename_unconfirmed");
  });
  if (value.renamed !== true || value.sha256 !== sha256)
    throw new Error("dav_rename_unconfirmed");
}

export interface DeleteInput {
  sourceId: string;
  folder: string[];
  name: string;
  ifMatch: string;
}

/** Deletes one entry into the source's recovery, confirmed by its digest. */
export async function deleteEntry(
  authority: WriteAuthority,
  input: DeleteInput,
): Promise<string> {
  const { sourceId, folder, name, ifMatch } = input;
  if (
    !SOURCE_ID.test(sourceId) ||
    folder.length > 8 ||
    ![...folder, name].every(davSegment) ||
    !strongTag(ifMatch)
  )
    throw new Error("files_invalid");
  const sha256 = await versionDigest(
    "delete",
    authority,
    name,
    folder,
    ifMatch,
  );
  const response = await writeFetch("/delete", authority, {
    sourceId,
    folder,
    name,
    ifMatch,
    sha256,
    confirm: true,
  });
  const fail = failure("delete");
  if (response.status === 507) {
    const refusal = await reply(response, 1).catch(() => null);
    if (refusal?.code === "dav_source_recovery_full")
      throw new Error("dav_source_recovery_full");
    fail(507, "dav_delete_failed");
  }
  if (response.status === 503) {
    const proof = await reply(response, [1, 2]).catch(() => null);
    if (
      proof?.code === "dav_source_write_unconfirmed" &&
      typeof proof.backupId === "string" &&
      BACKUP_ID.test(proof.backupId)
    )
      throw new DAVDeleteUnconfirmed(proof.backupId);
    if (
      proof?.code === "dav_source_recovery_unavailable" &&
      Object.keys(proof).length === 1
    )
      throw new Error("dav_source_recovery_unavailable");
    fail(503, "dav_delete_failed");
  }
  if (response.status === 409) {
    const error = await reply(response, 1).catch(() => null);
    if (error?.code === "dav_source_changed")
      throw new Error("dav_source_revision_changed");
    fail(409, "dav_delete_failed");
  }
  if (response.status !== 200) fail(response.status, "dav_delete_failed");
  const value = await reply(response, 3).catch(() => {
    throw new DAVDeleteUnconfirmed();
  });
  if (
    value.deleted !== true ||
    value.sha256 !== sha256 ||
    typeof value.backupId !== "string" ||
    !BACKUP_ID.test(value.backupId)
  )
    throw new DAVDeleteUnconfirmed();
  return value.backupId;
}

/** Reads the writer's status view for the page. */
export async function fetchWriteStatus(): Promise<{
  bound: boolean;
  sourceId: string;
  maxBytes: number;
}> {
  try {
    const { sourceId, maxBytes } = await loadWrite();
    return { bound: true, sourceId, maxBytes };
  } catch (error) {
    if (error instanceof Error && error.message === "files_forbidden")
      throw error;
    return { bound: false, sourceId: "", maxBytes: 0 };
  }
}

void request;
