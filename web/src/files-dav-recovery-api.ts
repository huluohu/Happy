import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import {
  davFolderSegment,
  readDAVRestoreTarget,
  strongDAVTag,
} from "./files-dav-api.ts";

type Authority = { session: string; owner: string };
export type DAVRecoveryPreview = {
  backupId: string;
  sourceId: string;
  folder: string[];
  name: string;
  etag: string;
  sha256: string;
  bytes: number;
  canRestore?: boolean;
};
// The original reviewed metadata is evidence for readback only. Neither an
// approval nor any request or session state belongs in the retained index.
export type DAVRestoreRecord = { target: string; reviewed: DAVRecoveryPreview };
const route = "files/dav-source/write/recovery";
const maxCopy = 8 * 1024 * 1024;
const maxRecord = 8192;
// serveDAVRecovery replaces "version":1 with a 64-digit backupId,
// bytes (at most 8388608), and canRestore (false is longer than true).
const maxPreview = maxRecord + 101;
function fitsRecoveryRecord(review: DAVRecoveryPreview, wireSize: number) {
  const { backupId, sourceId, folder, name, etag, sha256, bytes, canRestore } =
    review;
  const version = 1;
  const overhead =
    JSON.stringify({ backupId, bytes, canRestore }).length -
    JSON.stringify({ version }).length;
  if (wireSize > maxRecord + overhead) return false;
  // davRecoveryIdentity caps the UTF-8 json.Marshal record, not the HTTP
  // response. Recheck even compact JSON whose HTML escapes were omitted.
  const canonical = JSON.stringify({
    version,
    sourceId,
    folder,
    name,
    etag,
    sha256,
  }).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return new TextEncoder().encode(canonical).byteLength <= maxRecord;
}
export function validDAVBackupId(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function validPreview(
  value: unknown,
  backupId: string,
): value is DAVRecoveryPreview {
  if (!value || typeof value !== "object") return false;
  const p = value as Partial<DAVRecoveryPreview>;
  if (Object.hasOwn(p, "canRestore")) {
    if (typeof p.canRestore !== "boolean" || Object.keys(p).length !== 8)
      return false;
  } else if (Object.keys(p).length !== 7) return false;
  return (
    p.backupId === backupId &&
    typeof p.sourceId === "string" &&
    /^dav-[a-f0-9]{32}$/.test(p.sourceId) &&
    Array.isArray(p.folder) &&
    p.folder.length <= 8 &&
    p.folder.every(
      (part) => typeof part === "string" && davFolderSegment(part),
    ) &&
    typeof p.name === "string" &&
    davFolderSegment(p.name) &&
    strongDAVTag(p.etag) &&
    validDAVBackupId(p.sha256) &&
    typeof p.bytes === "number" &&
    Number.isSafeInteger(p.bytes) &&
    p.bytes >= 0 &&
    p.bytes <= maxCopy
  );
}

async function readRecovery(
  authority: Authority,
  lifetime: AbortSignal,
  backupId: string,
  preview?: DAVRecoveryPreview,
) {
  if (!validDAVBackupId(backupId)) throw Error("files_invalid");
  const headers = managementHeaders(route);
  if (
    !validDAVBackupId(authority.session) ||
    !validDAVBackupId(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  const local = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    local.signal,
    AbortSignal.timeout(12000),
  ]);
  try {
    signal.throwIfAborted();
    const response = await fetch("/api/" + route, {
      method: "POST",
      body: JSON.stringify({ backupId, download: !!preview }),
      headers: {
        ...headers,
        "X-Happy-Owner": authority.owner,
        "Content-Type": "application/json",
      },
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal,
    });
    signal.throwIfAborted();
    if (response.status === 403 || response.status === 401)
      throw Error("files_forbidden");
    if (response.status === 429) throw Error("files_busy");
    if (response.status !== 200) throw Error("dav_recovery_invalid");
    const length = response.headers.get("Content-Length") ?? "";
    const size = Number(length);
    if (
      !/^(?:0|[1-9][0-9]{0,6})$/.test(length) ||
      size > (preview ? maxCopy : maxPreview) ||
      response.headers.get("Content-Type") !==
        (preview ? "application/octet-stream" : "application/json") ||
      (preview &&
        (size !== preview.bytes ||
          response.headers.get("X-Happy-SHA256") !== preview.sha256)) ||
      (!response.body && size !== 0)
    )
      throw Error("dav_recovery_invalid");
    return await readExactly(response, signal, size);
  } finally {
    local.abort();
  }
}

async function readExactly(
  response: Response,
  signal: AbortSignal,
  size: number,
) {
  const out = new Uint8Array(size);
  const reader = response.body?.getReader();
  if (!reader) {
    if (!size) return out;
    throw Error("dav_recovery_invalid");
  }
  let offset = 0;
  try {
    for (;;) {
      const next = await reader.read();
      signal.throwIfAborted();
      if (next.done) break;
      if (!next.value.byteLength || offset + next.value.byteLength > size)
        throw Error("dav_recovery_invalid");
      out.set(next.value, offset);
      offset += next.value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  if (offset !== size) throw Error("dav_recovery_invalid");
  return out;
}

export async function previewDAVRecovery(
  authority: Authority,
  signal: AbortSignal,
  backupId: string,
) {
  const bytes = await readRecovery(authority, signal, backupId);
  let parsed: unknown;
  try {
    parsed = parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      maxPreview,
    );
  } catch {
    throw Error("dav_recovery_invalid");
  }
  signal.throwIfAborted();
  if (
    !validPreview(parsed, backupId) ||
    !fitsRecoveryRecord(parsed, bytes.byteLength)
  )
    throw Error("dav_recovery_invalid");
  return parsed;
}

export async function downloadDAVRecovery(
  authority: Authority,
  signal: AbortSignal,
  review: DAVRecoveryPreview,
) {
  if (!validPreview(review, review.backupId))
    throw Error("dav_recovery_invalid");
  const expected = review.sha256;
  const bytes = await readRecovery(authority, signal, review.backupId, review);
  const hash = Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
  signal.throwIfAborted();
  if (hash !== expected) throw Error("dav_recovery_invalid");
  return new Blob([bytes], { type: "application/octet-stream" });
}

// The native restore validator applies Unicode full folding. Keep this
// common full-fold case aligned; native admission remains authoritative.
const recoveryCopyNameFold = (name: string) =>
  name.toLowerCase().replaceAll("ß", "ss");

export function validDAVRecoveryCopyName(name: string, original: string) {
  return (
    davFolderSegment(name) &&
    name === name.trim() &&
    !name.endsWith(".") &&
    !/[\uFFFD\p{Cf}\p{Cs}]/u.test(name) &&
    name === name.normalize("NFC") &&
    recoveryCopyNameFold(name) !==
      recoveryCopyNameFold(original.normalize("NFC"))
  );
}

// Only a matching Happy refusal can clear an outstanding restore. An
// intermediary status or a rejected fetch is not proof that no write ran.
const restoreRefusals: Readonly<Record<number, readonly string[]>> = {
  400: ["dav_source_input"],
  401: ["unauthorized"],
  403: ["files_forbidden"],
  404: ["dav_source_write_disabled", "dav_source_recovery_unavailable"],
  409: [
    "dav_source_changed",
    "dav_source_recovery_changed",
    "dav_source_file_exists",
  ],
  412: ["dav_source_revision_changed"],
  413: ["dav_source_size"],
  415: ["content_type"],
  424: ["dav_source_access_denied"],
  429: ["files_busy"],
};
class RestoreRefusal extends Error {}

export async function restoreDAVRecovery(
  authority: Authority,
  lifetime: AbortSignal,
  review: DAVRecoveryPreview,
  copyName?: string,
) {
  if (
    !validPreview(review, review.backupId) ||
    review.canRestore !== true ||
    (copyName !== undefined && !validDAVRecoveryCopyName(copyName, review.name))
  )
    throw Error("dav_restore_rejected");
  const restore = route + "/restore";
  const headers = managementHeaders(restore);
  if (
    !validDAVBackupId(authority.session) ||
    !validDAVBackupId(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  const local = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    local.signal,
    AbortSignal.timeout(15000),
  ]);
  const { backupId, sourceId, sha256 } = review;
  try {
    signal.throwIfAborted();
    const response = await fetch("/api/" + restore, {
      method: "POST",
      headers: {
        ...headers,
        "X-Happy-Owner": authority.owner,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        backupId,
        sourceId,
        sha256,
        confirm: true,
        ...(copyName === undefined ? {} : { copyName }),
      }),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal,
    });
    signal.throwIfAborted();
    const status = response.status;
    if (
      (status !== 201 && !Object.hasOwn(restoreRefusals, status)) ||
      response.headers.get("Content-Type") !== "application/json"
    )
      throw Error("dav_restore_unconfirmed");
    const length = response.headers.get("Content-Length") ?? "";
    const limit = status === 201 && copyName !== undefined ? 2048 : 256;
    if (!/^[1-9][0-9]{0,3}$/.test(length) || Number(length) > limit)
      throw Error("dav_restore_unconfirmed");
    const bytes = await readExactly(response, signal, Number(length));
    const value = parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      limit,
    ) as Record<string, unknown> | null;
    if (status !== 201) {
      if (
        !value ||
        Object.keys(value).length !== 1 ||
        !Object.hasOwn(value, "code") ||
        typeof value.code !== "string" ||
        !restoreRefusals[status]?.includes(value.code)
      )
        throw Error("dav_restore_unconfirmed");
      throw new RestoreRefusal(
        status === 401 || status === 403
          ? "files_forbidden"
          : status === 429
            ? "files_busy"
            : "dav_restore_rejected",
      );
    }
    if (
      !value ||
      Object.keys(value).length !== (copyName === undefined ? 3 : 4) ||
      value.copyName !== copyName ||
      value.restored !== true ||
      value.backupId !== backupId ||
      value.sha256 !== sha256
    )
      throw Error("dav_restore_unconfirmed");
  } catch (error) {
    if (error instanceof RestoreRefusal) throw error;
    throw Error("dav_restore_unconfirmed", { cause: error });
  } finally {
    local.abort();
  }
}

// A matching file proves its contents at read time, never the outcome of
// an earlier write. The old ETag belongs to the deleted object, not its copy.
export async function verifyDAVRestoreTarget(
  authority: Authority,
  signal: AbortSignal,
  review: DAVRecoveryPreview,
  target: string,
  evidence: "pending" | "preview" = "pending",
) {
  if (
    (evidence === "preview" && target !== review.name) ||
    !validPreview(review, review.backupId) ||
    review.canRestore !== true ||
    (target !== review.name && !validDAVRecoveryCopyName(target, review.name))
  )
    throw Error("dav_recovery_invalid");
  const { backupId, sourceId, name, etag, sha256, bytes } = review;
  const folder = [...review.folder];
  const fresh = await previewDAVRecovery(authority, signal, backupId);
  if (
    (evidence === "preview" && fresh.canRestore !== true) ||
    fresh.sourceId !== sourceId ||
    fresh.name !== name ||
    fresh.etag !== etag ||
    fresh.sha256 !== sha256 ||
    fresh.bytes !== bytes ||
    fresh.folder.length !== folder.length ||
    fresh.folder.some((part, i) => folder[i] !== part)
  )
    throw Error("dav_recovery_invalid");
  signal.throwIfAborted();
  const file = await readDAVRestoreTarget(
    target,
    authority.session,
    signal,
    folder,
    sourceId,
    bytes,
  );
  try {
    signal.throwIfAborted();
    const digest = await crypto.subtle.digest("SHA-256", file);
    signal.throwIfAborted();
    return (
      Array.from(new Uint8Array(digest), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join("") === sha256
    );
  } finally {
    file.fill(0);
  }
}
