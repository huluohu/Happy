import { managementHeaders } from "./api.ts";
import {
  parseFileJSON,
  validFileName,
  validFileNameCharacters,
} from "./file-browser-model.ts";

export type DAVFile = { name: string; directory: boolean; etag?: string };
export type DAVQuotaState = "uncomputed" | "unknown" | "unlimited";
export type DAVQuota = { usedBytes: string } & (
  | { availableBytes: string; availableState?: never }
  | { availableBytes?: never; availableState: DAVQuotaState }
);
const path = "files/dav-source";
const fileLimit = 8 * 1024 * 1024;
const decoder = new TextDecoder("utf-8", { fatal: true });

const ambiguousSegment = /%[0-9a-f]{2}/i;

export function strongDAVTag(tag: unknown): tag is string {
  return (
    typeof tag === "string" &&
    tag.length >= 2 &&
    tag.length <= 256 &&
    tag.startsWith('"') &&
    tag.endsWith('"') &&
    !/[^\x21\x23-\x7e]/.test(tag.slice(1, -1))
  );
}

export function davFolderSegment(value: string) {
  return (
    value.length > 0 &&
    new TextEncoder().encode(value).length <= 255 &&
    !/[/\\:\p{Cc}]/u.test(value) &&
    value !== "." &&
    value !== ".." &&
    !ambiguousSegment.test(value)
  );
}

type DAVRead =
  | { kind: "list"; observe?: (id: string | undefined) => void }
  | { kind: "quota" }
  | { kind: "snapshot"; tree?: true }
  | {
      kind: "download";
      name: string;
      ifMatch?: string;
      expectedBytes?: number;
    };

async function read(
  session: string,
  lifetime: AbortSignal,
  folder: readonly string[],
  source: string | undefined,
  request: DAVRead,
): Promise<Uint8Array<ArrayBuffer>> {
  const { kind } = request;
  const suffix =
    kind === "list" ? (folder.length ? "/browse" : "") : "/" + kind;
  const route = path + suffix;
  const post = suffix !== "";
  const snapshot = kind === "snapshot";
  const name = request.kind === "download" ? request.name : undefined;
  const ifMatch = request.kind === "download" ? request.ifMatch : undefined;
  const expectedBytes =
    request.kind === "download" ? request.expectedBytes : undefined;
  const caller = managementHeaders(route);
  if (kind === "list") caller["X-Happy-DAV-Validators"] = "strong-etag";
  if (ifMatch !== undefined && (name === undefined || !strongDAVTag(ifMatch)))
    throw Error("files_invalid");
  if (snapshot && !source) throw Error("files_invalid");
  if (source !== undefined) {
    if (!/^dav-[a-f0-9]{32}$/.test(source)) throw Error("files_invalid");
    caller["X-Happy-DAV-Source"] = source;
  }
  if (!/^[a-f0-9]{64}$/.test(session) || caller["X-Happy-Session"] !== session)
    throw Error("files_forbidden");
  if (
    folder.length > 8 ||
    folder.some((part) => !davFolderSegment(part)) ||
    (name !== undefined &&
      // Recovery hashes a reviewed remote sibling in memory. It does not
      // hand its name to the browser as a local download.
      (expectedBytes !== undefined
        ? typeof name !== "string" ||
          !davFolderSegment(name) ||
          !validFileNameCharacters(name)
        : !validFileName(name) ||
          (folder.length > 0 && ambiguousSegment.test(name))))
  )
    throw Error("files_invalid");
  const local = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    local.signal,
    AbortSignal.timeout(snapshot ? 17_000 : 12_000),
  ]);
  try {
    signal.throwIfAborted();
    const r = await fetch("/api/" + route, {
      method: post ? "POST" : "GET",
      headers: post
        ? { ...caller, "Content-Type": "application/json" }
        : caller,
      body: post
        ? JSON.stringify({
            name,
            folder: folder.length ? folder : undefined,
            ifMatch,
            tree: request.kind === "snapshot" ? request.tree : undefined,
          })
        : undefined,
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      signal,
    });
    signal.throwIfAborted();
    if (r.status !== 200) {
      if ((snapshot || ifMatch !== undefined) && r.status === 412)
        throw Error("dav_source_revision_changed");
      if (r.status === 409) throw Error("dav_source_changed");
      if (r.status === 404) throw Error("dav_source_not_configured");
      if (r.status === 424) throw Error("dav_source_access_denied");
      if (snapshot && (r.status === 422 || r.status === 413))
        throw Error("dav_source_snapshot_ineligible");
      if (kind === "quota" && r.status === 422)
        throw Error("dav_source_quota_unavailable");
      if (r.status === 503) throw Error("dav_source_unavailable");
      if (r.status === 429) throw Error("files_busy");
      if (r.status === 401 || r.status === 403) throw Error("files_forbidden");
      throw Error("files_invalid");
    }
    const stamp = r.headers.get("X-Happy-DAV-Source");
    if (source !== undefined && stamp !== source)
      throw Error("dav_source_changed");
    if (ifMatch !== undefined && r.headers.get("ETag") !== ifMatch)
      throw Error("dav_source_revision_changed");
    const limit = snapshot
      ? 33 * 1024 * 1024
      : kind === "quota"
        ? 512
        : name === undefined
          ? 256 * 1024
          : fileLimit;
    const length = r.headers.get("Content-Length");
    const size = Number(length);
    if (
      length === null ||
      !/^(?:0|[1-9][0-9]*)$/.test(length) ||
      !Number.isSafeInteger(size) ||
      size > limit ||
      (expectedBytes !== undefined && size !== expectedBytes) ||
      (snapshot && size < 22) ||
      !r.body ||
      r.headers.get("Content-Type") !==
        (snapshot
          ? "application/zip"
          : name === undefined
            ? "application/json"
            : "application/octet-stream")
    ) {
      // Do not lock or drain a body that cannot match the reviewed size.
      void r.body?.cancel().catch(() => {});
      throw Error("files_invalid");
    }
    const exact = new Uint8Array(size);
    const reader = r.body.getReader();
    let offset = 0,
      eof = false;
    try {
      for (;;) {
        const chunk = await reader.read();
        signal.throwIfAborted();
        if (chunk.done) {
          eof = true;
          break;
        }
        if (!chunk.value.byteLength || chunk.value.byteLength > size - offset)
          throw Error("files_invalid");
        exact.set(chunk.value, offset);
        offset += chunk.value.byteLength;
      }
    } finally {
      // A valid prefix followed by extra bytes is not a complete file.
      if (!eof) void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    if (offset !== size) throw Error("files_invalid");
    if (
      snapshot &&
      (exact[0] !== 80 ||
        exact[1] !== 75 ||
        !(
          (exact[2] === 3 && exact[3] === 4) ||
          (exact[2] === 5 && exact[3] === 6)
        ))
    )
      throw Error("files_invalid");
    if (request.kind === "list")
      request.observe?.(
        stamp && /^dav-[a-f0-9]{32}$/.test(stamp) ? stamp : undefined,
      );
    return exact;
  } finally {
    local.abort();
  }
}

export async function listFilesDAV(
  session: string,
  signal: AbortSignal,
  folder: readonly string[] = [],
  source?: string,
  observe?: (id: string | undefined) => void,
): Promise<DAVFile[]> {
  const raw = parseFileJSON(
    decoder.decode(
      await read(session, signal, folder, source, { kind: "list", observe }),
    ),
    256 * 1024,
  );
  if (!Array.isArray(raw) || raw.length > 512) throw Error("files_invalid");
  const seen = new Set<string>();
  return raw.map((v): DAVFile => {
    if (
      !v ||
      typeof v !== "object" ||
      !["directory,name", "directory,etag,name"].includes(
        Object.keys(v).sort().join(","),
      ) ||
      ("etag" in v && (v.directory !== false || !strongDAVTag(v.etag))) ||
      typeof v.name !== "string" ||
      v.name.length === 0 ||
      new TextEncoder().encode(v.name).length > 255 ||
      /[/\\:\p{Cc}]/u.test(v.name) ||
      v.name === "." ||
      v.name === ".." ||
      typeof v.directory !== "boolean" ||
      seen.has(v.name)
    )
      throw Error("files_invalid");
    seen.add(v.name);
    return {
      name: v.name,
      directory: v.directory,
      ...("etag" in v ? { etag: v.etag } : {}),
    };
  });
}

// Keep the existing strict source and Content-Length checks. Recovery
// verification reads the exact byte budget directly, without a Blob copy.
export async function readDAVRestoreTarget(
  name: string,
  session: string,
  signal: AbortSignal,
  folder: readonly string[],
  source: string,
  expectedBytes: number,
) {
  if (
    !source ||
    !Number.isSafeInteger(expectedBytes) ||
    expectedBytes < 0 ||
    expectedBytes > fileLimit
  )
    throw Error("files_invalid");
  return read(session, signal, folder, source, {
    kind: "download",
    name,
    expectedBytes,
  });
}

export async function downloadFilesDAV(
  name: string,
  session: string,
  signal: AbortSignal,
  folder: readonly string[] = [],
  source?: string,
  ifMatch?: string,
): Promise<Blob> {
  return new Blob(
    [
      await read(session, signal, folder, source, {
        kind: "download",
        name,
        ifMatch,
      }),
    ],
    {
      type: "application/octet-stream",
    },
  );
}

export async function downloadDAVSnapshot(
  session: string,
  signal: AbortSignal,
  folder: readonly string[],
  source: string,
  tree = false,
): Promise<Blob> {
  return new Blob(
    [
      await read(session, signal, folder, source, {
        kind: "snapshot",
        tree: tree ? true : undefined,
      }),
    ],
    { type: "application/zip" },
  );
}

function quotaBytes(s: unknown): s is string {
  return (
    typeof s === "string" &&
    /^(?:0|[1-9][0-9]{0,19})$/.test(s) &&
    (s.length < 20 || s <= "18446744073709551615")
  );
}

export async function quotaFilesDAV(
  session: string,
  signal: AbortSignal,
  folder: readonly string[] = [],
  source?: string,
): Promise<DAVQuota> {
  const record = parseFileJSON(
    decoder.decode(
      await read(session, signal, folder, source, { kind: "quota" }),
    ),
    512,
  );
  if (
    !record ||
    typeof record !== "object" ||
    !("usedBytes" in record) ||
    !quotaBytes(record.usedBytes)
  )
    throw Error("files_invalid");
  const keys = Object.keys(record).sort().join(",");
  if (
    keys === "availableBytes,usedBytes" &&
    "availableBytes" in record &&
    quotaBytes(record.availableBytes)
  )
    return {
      usedBytes: record.usedBytes,
      availableBytes: record.availableBytes,
    };
  if (
    keys === "availableState,usedBytes" &&
    "availableState" in record &&
    (record.availableState === "uncomputed" ||
      record.availableState === "unknown" ||
      record.availableState === "unlimited")
  )
    return {
      usedBytes: record.usedBytes,
      availableState: record.availableState,
    };
  throw Error("files_invalid");
}
