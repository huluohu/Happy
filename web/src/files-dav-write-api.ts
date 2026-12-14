import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import {
  davFolderSegment,
  downloadFilesDAV,
  strongDAVTag,
} from "./files-dav-api.ts";

type Authority = { session: string; owner: string };
const stamp = /^[a-f0-9]{64}$/;
const id = /^dav-[a-f0-9]{32}$/;
const base = "files/dav-source/write";
const limit = 256;

async function reply(
  r: Response,
  signal: AbortSignal,
  keys: number | number[] = 1,
) {
  const header = r.headers.get("Content-Length") ?? "";
  const length = Number(header);
  if (
    !/^[1-9][0-9]{0,2}$/.test(header) ||
    !Number.isInteger(length) ||
    length < 1 ||
    length > limit ||
    r.headers.get("Content-Type") !== "application/json" ||
    !r.body
  ) {
    throw Error("dav_mkdir_unconfirmed");
  }
  const buffer = new Uint8Array(length);
  const reader = r.body.getReader();
  let n = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      signal.throwIfAborted();
      if (chunk.done) break;
      if (!chunk.value.length || n + chunk.value.length > length)
        throw Error("dav_mkdir_unconfirmed");
      buffer.set(chunk.value, n);
      n += chunk.value.length;
    }
  } finally {
    if (n !== length) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  if (n !== length) throw Error("dav_mkdir_unconfirmed");
  const value = parseFileJSON(
    new TextDecoder("utf-8", { fatal: true }).decode(buffer),
    limit,
  );
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !(Array.isArray(keys) ? keys : [keys]).includes(Object.keys(value).length)
  )
    throw Error("dav_mkdir_unconfirmed");
  return value as Record<string, unknown>;
}

async function request(
  authority: Authority,
  lifetime: AbortSignal,
  body?: { sourceId: string; folder: string[]; name: string; confirm: true },
  onDispatch?: () => void,
) {
  const route = body ? base + "/mkdir" : base;
  const headers = managementHeaders(route);
  if (
    !stamp.test(authority.session) ||
    !stamp.test(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(15_000)]);
  signal.throwIfAborted();
  const response = fetch("/api/" + route, {
    method: body ? "POST" : "GET",
    headers: {
      ...headers,
      "X-Happy-Owner": authority.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (body) onDispatch?.();
  const r = await response;
  signal.throwIfAborted();
  if (r.status === 404 || r.status === 424) throw Error("dav_mkdir_disabled");
  if (r.status === 401 || r.status === 403) throw Error("files_forbidden");
  if (r.status === 429) throw Error("files_busy");
  if (r.status === 400) throw Error("files_invalid");
  if (r.status === 409) {
    const err = await reply(r, signal);
    throw Error(
      err.code === "dav_source_collection_rejected"
        ? "dav_mkdir_rejected"
        : "dav_mkdir_changed",
    );
  }
  if (r.status !== (body ? 201 : 200)) throw Error("dav_mkdir_unconfirmed");
  return reply(r, signal);
}

export async function loadDAVMkdir(authority: Authority, signal: AbortSignal) {
  const result = await request(authority, signal);
  if (typeof result.sourceId !== "string" || !id.test(result.sourceId))
    throw Error("dav_mkdir_unconfirmed");
  return result.sourceId;
}

export async function createDAVDirectory(
  authority: Authority,
  signal: AbortSignal,
  sourceId: string,
  folder: string[],
  name: string,
  onDispatch?: () => void,
) {
  if (
    !id.test(sourceId) ||
    folder.length >= 8 ||
    ![...folder, name].every(davFolderSegment)
  )
    throw Error("files_invalid");
  const result = await request(
    authority,
    signal,
    {
      sourceId,
      folder,
      name,
      confirm: true,
    },
    onDispatch,
  );
  if (result.created !== true) throw Error("dav_mkdir_unconfirmed");
}

const uploadRoute = base + "/create";
const uploadMax = 8 << 20;

async function uploadRequest(
  authority: Authority,
  signal: AbortSignal,
  payload?: { metadata: string; bytes: Blob },
  onDispatch?: () => void,
) {
  const headers = managementHeaders(uploadRoute);
  if (
    !stamp.test(authority.session) ||
    !stamp.test(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  signal.throwIfAborted();
  let r: Response;
  try {
    const response = fetch("/api/" + uploadRoute, {
      method: payload ? "POST" : "GET",
      headers: {
        ...headers,
        "X-Happy-Owner": authority.owner,
        ...(payload
          ? {
              "Content-Type": "application/octet-stream",
              "X-Happy-DAV-Create": payload.metadata,
            }
          : {}),
      },
      body: payload?.bytes,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal,
    });
    if (payload) onDispatch?.();
    r = await response;
    signal.throwIfAborted();
  } catch {
    throw Error(payload ? "dav_upload_unconfirmed" : "offline");
  }
  if (r.status === 404 || r.status === 424) throw Error("dav_upload_disabled");
  if (r.status === 401 || r.status === 403) throw Error("files_forbidden");
  if (r.status === 429) throw Error("files_busy");
  if (r.status === 413) throw Error("dav_upload_size");
  if ([400, 411, 415].includes(r.status)) throw Error("files_invalid");
  if (r.status === 409) {
    let code: unknown;
    try {
      code = (await reply(r, signal)).code;
    } catch {
      throw Error(payload ? "dav_upload_unconfirmed" : "offline");
    }
    if (code === "dav_source_file_exists") throw Error("dav_upload_exists");
    if (code === "dav_source_changed") throw Error("dav_upload_changed");
  }
  if (r.status !== (payload ? 201 : 200))
    throw Error(payload ? "dav_upload_unconfirmed" : "offline");
  try {
    return await reply(r, signal, 2);
  } catch {
    throw Error(payload ? "dav_upload_unconfirmed" : "offline");
  }
}

export async function loadDAVUpload(
  authority: Authority,
  lifetime: AbortSignal,
) {
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(15_000)]);
  const { sourceId, maxBytes } = await uploadRequest(authority, signal);
  if (
    typeof sourceId !== "string" ||
    !id.test(sourceId) ||
    typeof maxBytes !== "number" ||
    !Number.isInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > uploadMax
  )
    throw Error("offline");
  return { sourceId, maxBytes };
}

export async function uploadDAVFile(
  authority: Authority,
  lifetime: AbortSignal,
  sourceId: string,
  folder: string[],
  file: File,
  maxBytes: number,
  onDispatch?: () => void,
) {
  const name = file.name;
  if (
    !id.test(sourceId) ||
    folder.length > 8 ||
    ![...folder, name].every(davFolderSegment)
  )
    throw Error("files_invalid");
  if (
    !Number.isSafeInteger(file.size) ||
    file.size < 0 ||
    !Number.isInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > uploadMax ||
    file.size > maxBytes
  )
    throw Error("dav_upload_size");

  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(20_000)]);
  let sha256: string;
  let bytes: Blob;
  try {
    signal.throwIfAborted();
    const raw = await file.arrayBuffer();
    if (raw.byteLength !== file.size) throw Error();
    signal.throwIfAborted();
    const digest = await crypto.subtle.digest("SHA-256", raw);
    sha256 = Array.from(new Uint8Array(digest), (part) =>
      part.toString(16).padStart(2, "0"),
    ).join("");
    bytes = new Blob([raw], { type: "application/octet-stream" });
  } catch {
    throw Error("files_invalid");
  }
  const envelope = new TextEncoder().encode(
    JSON.stringify({ sourceId, folder, name, sha256, confirm: true }),
  );
  if (envelope.length > 4608) throw Error("files_invalid");
  const metadata = btoa(String.fromCharCode(...envelope))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const result = await uploadRequest(
    authority,
    signal,
    { metadata, bytes },
    onDispatch,
  );
  if (result.created !== true || result.sha256 !== sha256)
    throw Error("dav_upload_unconfirmed");
}

type VersionedAction = "rename" | "delete";
const mutationRoute = (action: VersionedAction) => base + "/" + action;
const backupID = /^[a-f0-9]{64}$/;
export class DAVDeleteUnconfirmed extends Error {
  readonly backupId?: string;
  constructor(backupId?: string) {
    super("dav_delete_unconfirmed");
    this.backupId = backupId;
  }
}
export type DAVDelete = Omit<DAVRename, "from" | "to" | "destinationFolder"> & {
  name: string;
};
export type DAVRename = {
  sourceId: string;
  viewedSource?: string;
  folder: string[];
  from: string;
  to: string;
  destinationFolder?: string[];
  ifMatch: string;
};

async function versionedRequest(
  action: VersionedAction,
  authority: Authority,
  lifetime: AbortSignal,
  body?: (Omit<DAVRename, "viewedSource"> | Omit<DAVDelete, "viewedSource">) & {
    sha256: string;
    confirm: true;
  },
  onDispatch?: () => void,
) {
  const route = mutationRoute(action);
  const unknown = () =>
    !body
      ? Error("offline")
      : action === "delete"
        ? new DAVDeleteUnconfirmed()
        : Error("dav_rename_unconfirmed");
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(16_000)]);
  const headers = managementHeaders(route);
  if (
    !stamp.test(authority.session) ||
    !stamp.test(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  signal.throwIfAborted();
  let response: Response;
  try {
    if (body) onDispatch?.();
    response = await fetch("/api/" + route, {
      method: body ? "POST" : "GET",
      headers: {
        ...headers,
        "X-Happy-Owner": authority.owner,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
    signal.throwIfAborted();
  } catch {
    throw unknown();
  }
  if (response.status === 404 || response.status === 424)
    throw Error("dav_" + action + "_disabled");
  if (response.status === 401 || response.status === 403)
    throw Error("files_forbidden");
  if (response.status === 429) throw Error("files_busy");
  if ([400, 413, 415].includes(response.status)) throw Error("files_invalid");
  if (response.status === 412) throw Error("dav_source_revision_changed");
  if (response.status === 409) {
    const error = await reply(response, signal).catch(() => null);
    if (error?.code === "dav_source_rename_conflict")
      throw Error("dav_rename_conflict");
    if (error?.code === "dav_source_changed")
      throw Error("dav_source_revision_changed");
  }
  if (action === "delete" && body) {
    if (response.status === 507) {
      const refusal = await reply(response, signal).catch(() => null);
      if (refusal?.code === "dav_source_recovery_full")
        throw Error(refusal.code);
    }
    if (response.status === 503) {
      const proof = await reply(response, signal, [1, 2]).catch(() => null);
      if (
        proof?.code === "dav_source_write_unconfirmed" &&
        typeof proof.backupId === "string" &&
        backupID.test(proof.backupId)
      )
        throw new DAVDeleteUnconfirmed(proof.backupId);
      if (
        proof?.code === "dav_source_recovery_unavailable" &&
        Object.keys(proof).length === 1
      )
        throw Error(proof.code);
    }
  }
  if (response.status !== 200) throw unknown();
  try {
    return await reply(
      response,
      signal,
      body ? (action === "delete" ? 3 : 2) : 1,
    );
  } catch {
    throw unknown();
  }
}

export async function loadDAVRename(authority: Authority, signal: AbortSignal) {
  const result = await versionedRequest("rename", authority, signal);
  if (typeof result.sourceId !== "string" || !id.test(result.sourceId))
    throw Error("offline");
  return result.sourceId;
}

export async function renameDAVFile(
  authority: Authority,
  signal: AbortSignal,
  input: DAVRename,
  onDispatch?: () => void,
) {
  const {
    from,
    to,
    folder,
    destinationFolder,
    sourceId,
    viewedSource,
    ifMatch,
  } = input;
  const cross =
    destinationFolder !== undefined &&
    (folder.length !== destinationFolder.length ||
      folder.some((part, i) => part !== destinationFolder[i]));
  if (
    !id.test(sourceId) ||
    (viewedSource && viewedSource !== sourceId) ||
    folder.length > 8 ||
    ![...folder, from, to].every(davFolderSegment) ||
    (destinationFolder !== undefined &&
      (destinationFolder.length > 8 ||
        !destinationFolder.every(davFolderSegment))) ||
    (!cross && from.toUpperCase() === to.toUpperCase()) ||
    !strongDAVTag(ifMatch)
  )
    throw Error("files_invalid");
  const sha256 = await readVersionDigest(
    "rename",
    authority,
    signal,
    from,
    folder,
    viewedSource,
    ifMatch,
  );
  const result = await versionedRequest(
    "rename",
    authority,
    signal,
    {
      sourceId,
      folder,
      from,
      to,
      ...(cross ? { destinationFolder } : {}),
      ifMatch,
      sha256,
      confirm: true,
    },
    onDispatch,
  );
  if (result.renamed !== true || result.sha256 !== sha256)
    throw Error("dav_rename_unconfirmed");
}

async function readVersionDigest(
  action: VersionedAction,
  authority: Authority,
  signal: AbortSignal,
  name: string,
  folder: string[],
  viewedSource: string | undefined,
  ifMatch: string,
) {
  if (
    !stamp.test(authority.owner) ||
    !stamp.test(authority.session) ||
    managementHeaders(mutationRoute(action))["X-Happy-Session"] !==
      authority.session
  )
    throw Error("files_forbidden");
  const bytes = await downloadFilesDAV(
    name,
    authority.session,
    signal,
    folder,
    viewedSource,
    ifMatch,
  );
  signal.throwIfAborted();
  let sha256: string;
  try {
    if (bytes.size > uploadMax) throw Error();
    const digest = await crypto.subtle.digest(
      "SHA-256",
      await bytes.arrayBuffer(),
    );
    sha256 = Array.from(new Uint8Array(digest), (part) =>
      part.toString(16).padStart(2, "0"),
    ).join("");
  } catch {
    throw Error("files_invalid");
  }
  signal.throwIfAborted();
  return sha256;
}

export async function loadDAVDelete(authority: Authority, signal: AbortSignal) {
  const result = await versionedRequest("delete", authority, signal);
  if (typeof result.sourceId !== "string" || !id.test(result.sourceId))
    throw Error("offline");
  return result.sourceId;
}

export async function deleteDAVFile(
  authority: Authority,
  signal: AbortSignal,
  input: DAVDelete,
  onDispatch?: () => void,
) {
  const { sourceId, viewedSource, folder, name, ifMatch } = input;
  if (
    !id.test(sourceId) ||
    (viewedSource && viewedSource !== sourceId) ||
    folder.length > 8 ||
    ![...folder, name].every(davFolderSegment) ||
    !strongDAVTag(ifMatch)
  )
    throw Error("files_invalid");
  const sha256 = await readVersionDigest(
    "delete",
    authority,
    signal,
    name,
    folder,
    viewedSource,
    ifMatch,
  );
  const result = await versionedRequest(
    "delete",
    authority,
    signal,
    {
      sourceId,
      folder,
      name,
      ifMatch,
      sha256,
      confirm: true,
    },
    onDispatch,
  );
  if (
    result.deleted !== true ||
    result.sha256 !== sha256 ||
    typeof result.backupId !== "string" ||
    !backupID.test(result.backupId)
  )
    throw new DAVDeleteUnconfirmed();
  return result.backupId;
}
