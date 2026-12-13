import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { davFolderSegment, strongDAVTag } from "./files-dav-api.ts";
import type { DAVCatalogAuthority } from "./files-dav-catalog-api.ts";

export type DAVSyncSelection = {
  from: string;
  to: string;
  sourceFolder: string[];
  targetFolder: string[];
  bidirectional?: true;
  recursive?: true;
  preserveConflict?: true;
  conflictBatch?: DAVSyncConflictNames[];
  conflictName?: string;
  conflictIntoTarget?: string;
  conflictIntoSource?: string;
};
export type DAVSyncConflictNames = {
  original: string;
  intoTarget: string;
  intoSource: string;
};
type DAVSyncConflictBatchReview = DAVSyncConflictNames & DAVSyncConflictReview;
type DAVSyncConflictReview = { sourceSHA256: string; targetSHA256: string };
export type DAVSyncPreview = {
  observation?: DAVSyncObservation;
  conflict?: DAVSyncConflictReview;
  conflicts?: DAVSyncConflictBatchReview[];
  id: string;
  missing: string[];
  reverseMissing?: string[];
  createDirectories?: string[];
  reverseDirectories?: string[];
  occupied: string[];
  subdirectories: number;
};
export type DAVSyncObservation = {
  ref: string;
  selection: DAVSyncSelection;
  entries: DAVSyncEntry[];
};
type DAVSyncEntry = {
  name: string;
  reverse: boolean;
  directory: boolean;
  hash?: string;
};
export type DAVSyncFinding = {
  name: string;
  reverse: boolean;
  directory: boolean;
  state: "bytesMatch" | "bytesDifferent" | "unresolved";
  bytes?: number;
  sha256?: string;
};
export type DAVSyncReceipt = {
  state: "completed" | "stopped" | "unconfirmed";
  copied: { name: string; sha256: string; toSource?: true }[];
  failed?: string;
  failedToSource?: true;
  createdDirectories?: string[];
  createdToSource?: string[];
  failedDirectory?: true;
};
const base = "files/dav-source/sync";
const stamp = /^[a-f0-9]{64}$/;
const sourceId = /^dav-[a-f0-9]{32}$/;
const id = /^[a-f0-9]{48}$/;
const limit = 48 * 1024;

function invalid(): never {
  throw Error("dav_sync_unverified");
}
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Record<string, unknown>;
}
function name(value: unknown): value is string {
  return typeof value === "string" && davFolderSegment(value);
}
function treeName(value: unknown, limit = 5): value is string {
  if (typeof value !== "string" || new TextEncoder().encode(value).length > 512)
    return false;
  const parts = value.split("/");
  return parts.length <= limit && parts.every(davFolderSegment);
}
export function parseDAVSyncFolder(value: string): string[] | null {
  if (!value || value === "/") return [];
  const folder = value.split("/");
  return folder.length <= 8 && folder.every(davFolderSegment) ? folder : null;
}
async function request(
  suffix: "" | "/preview" | "/apply" | "/inspect",
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
  body?:
    | DAVSyncSelection
    | { planId: string; confirm: true }
    | { observation: string },
  onApplyDispatch?: () => void,
): Promise<unknown> {
  const headers = managementHeaders(base + suffix);
  if (
    !stamp.test(authority.session) ||
    !stamp.test(authority.owner) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  const lifetime = AbortSignal.any([signal, AbortSignal.timeout(100_000)]);
  lifetime.throwIfAborted();
  const pending = fetch("/api/" + base + suffix, {
    method: body ? "POST" : "GET",
    headers: {
      ...headers,
      "X-Happy-Owner": authority.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    redirect: "error",
    credentials: "same-origin",
    signal: lifetime,
  });
  if (suffix === "/apply") onApplyDispatch?.();
  const res = await pending;
  lifetime.throwIfAborted();
  if (res.status === 403 || res.status === 401) throw Error("files_forbidden");
  if (res.status === 404) throw Error("dav_sync_disabled");
  if (res.status === 412) throw Error("dav_source_revision_changed");
  if (res.status === 424) throw Error("dav_source_access_denied");
  if (res.status === 429) throw Error("files_busy");
  if (res.status !== 200 && !(res.status === 409 && suffix === "/apply"))
    throw Error("dav_sync_denied");
  const len = res.headers.get("Content-Length") ?? "";
  if (
    !/^[1-9][0-9]{0,5}$/.test(len) ||
    Number(len) > limit ||
    res.headers.get("Content-Type") !== "application/json" ||
    !res.body
  )
    invalid();
  const raw = new Uint8Array(Number(len));
  const reader = res.body.getReader();
  let used = 0;
  try {
    for (;;) {
      const result = await reader.read();
      lifetime.throwIfAborted();
      if (result.done) break;
      if (!result.value.length || result.value.length > raw.length - used)
        invalid();
      raw.set(result.value, used);
      used += result.value.length;
    }
  } finally {
    if (used !== raw.length) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  if (used !== raw.length) invalid();
  return parseFileJSON(
    new TextDecoder("utf-8", { fatal: true }).decode(raw),
    limit,
  );
}
export async function probeDAVSync(
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
) {
  const r = record(await request("", authority, signal));
  if (r.ready !== true) invalid();
}
export async function previewDAVSync(
  scope: DAVSyncSelection,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
): Promise<DAVSyncPreview> {
  if (
    !sourceId.test(scope.from) ||
    !sourceId.test(scope.to) ||
    scope.from === scope.to ||
    [scope.sourceFolder, scope.targetFolder].some(
      (f) => f.length > 8 || !f.every(davFolderSegment),
    )
  )
    invalid();
  const conflictMode = scope.preserveConflict === true;
  const batch = scope.conflictBatch;
  const legacy = [
    scope.conflictName,
    scope.conflictIntoSource,
    scope.conflictIntoTarget,
  ];
  if (batch !== undefined) {
    if (
      !conflictMode ||
      !Array.isArray(batch) ||
      batch.length < 2 ||
      batch.length > 4 ||
      legacy.some((v) => v !== undefined)
    )
      invalid();
    const all = batch.flatMap(({ original, intoTarget, intoSource }) => [
      original,
      intoTarget,
      intoSource,
    ]);
    if (
      !all.every(name) ||
      new Set(all.map((v) => v.normalize("NFKC").toLowerCase())).size !==
        all.length
    )
      invalid();
  }
  if (
    !conflictMode &&
    [
      scope.conflictName,
      scope.conflictIntoSource,
      scope.conflictIntoTarget,
    ].some((v) => v !== undefined)
  )
    invalid();
  if (
    conflictMode &&
    (!scope.bidirectional ||
      scope.recursive ||
      (!batch &&
        (!name(scope.conflictName) ||
          !name(scope.conflictIntoSource) ||
          !name(scope.conflictIntoTarget) ||
          new Set(legacy).size !== 3)))
  )
    invalid();
  const r = record(await request("/preview", authority, signal, scope));
  if (typeof r.id !== "string" || !id.test(r.id)) invalid();
  const { view, entries } = decodeListing(scope, r.plan);
  if (
    r.observation !== undefined &&
    (typeof r.observation !== "string" || !stamp.test(r.observation))
  )
    invalid();
  return {
    id: r.id,
    ...view,
    ...(typeof r.observation === "string"
      ? { observation: { ref: r.observation, selection: scope, entries } }
      : {}),
  };
}

// A listing is not an executable plan. Only preview can attach an approval ID.
function decodeListing(scope: DAVSyncSelection, raw: unknown) {
  const batch = scope.conflictBatch;
  const conflictMode = scope.preserveConflict === true;
  const p = record(raw);
  const checkName = scope.recursive ? treeName : name;
  if (
    typeof p.digest !== "string" ||
    !stamp.test(p.digest) ||
    !Array.isArray(p.missing) ||
    !Array.isArray(p.occupied) ||
    p.missing.length > 32 ||
    p.bidirectional !== scope.bidirectional ||
    p.occupied.length > (scope.bidirectional ? 64 : 32) ||
    !p.occupied.every((v: unknown) => checkName(v)) ||
    p.recursive !== scope.recursive ||
    typeof p.subdirectories !== "number" ||
    !Number.isSafeInteger(p.subdirectories) ||
    p.subdirectories < 0 ||
    p.subdirectories > (scope.bidirectional ? 1024 : 512)
  )
    invalid();
  const validate = (entry: unknown) => {
    const e = record(entry);
    if (!checkName(e.name) || e.directory !== false || !strongDAVTag(e.etag))
      invalid();
    return e.name;
  };
  const missing = p.missing.map(validate);
  if (
    p.reverseMissing !== undefined &&
    (!scope.bidirectional || !Array.isArray(p.reverseMissing))
  )
    invalid();
  const reverseMissing: string[] = Array.isArray(p.reverseMissing)
    ? p.reverseMissing.map(validate)
    : [];
  const listDirs = (raw: unknown, allowed: boolean): string[] => {
    if (raw === undefined) return [];
    if (
      !allowed ||
      !Array.isArray(raw) ||
      raw.length > 24 ||
      !raw.every((v: unknown) => treeName(v, 4))
    )
      invalid();
    return raw as string[];
  };
  const directories = listDirs(p.createDirectories, !!scope.recursive);
  const reverseDirectories = listDirs(
    p.reverseDirectories,
    !!scope.recursive && !!scope.bidirectional,
  );
  if (
    directories.length + reverseDirectories.length > 24 ||
    (scope.recursive && p.subdirectories !== 0)
  )
    invalid();
  const names = [
    ...missing,
    ...reverseMissing,
    ...p.occupied,
    ...directories,
    ...reverseDirectories,
  ];
  if (
    missing.length + reverseMissing.length > 32 ||
    names.length > (scope.recursive ? 56 : scope.bidirectional ? 64 : 32) ||
    new Set(names).size !== names.length
  )
    invalid();
  let conflict: DAVSyncConflictReview | undefined;
  let conflicts: DAVSyncConflictBatchReview[] | undefined;
  if (batch) {
    if (
      p.conflict !== undefined ||
      p.subdirectories !== 0 ||
      !Array.isArray(p.conflicts) ||
      p.conflicts.length !== batch.length ||
      p.occupied.length !== batch.length
    )
      invalid();
    const copyOrder = (actual: string[], allowed: string[]) =>
      actual.every(
        (v, i) =>
          allowed.indexOf(v) >= 0 &&
          (i === 0 || allowed.indexOf(v) > allowed.indexOf(actual[i - 1]!)),
      );
    if (
      !copyOrder(
        missing,
        batch.map((v) => v.intoTarget),
      ) ||
      !copyOrder(
        reverseMissing,
        batch.map((v) => v.intoSource),
      )
    )
      invalid();
    const occupiedBatch = p.occupied;
    conflicts = p.conflicts.map((item: unknown, i: number) => {
      const row = record(item),
        chosen = batch[i]!;
      if (
        occupiedBatch[i] !== chosen.original ||
        Object.keys(row).length !== 5 ||
        row.original !== chosen.original ||
        row.intoTarget !== chosen.intoTarget ||
        row.intoSource !== chosen.intoSource ||
        typeof row.sourceSHA256 !== "string" ||
        !stamp.test(row.sourceSHA256) ||
        typeof row.targetSHA256 !== "string" ||
        !stamp.test(row.targetSHA256) ||
        row.sourceSHA256 === row.targetSHA256
      )
        invalid();
      return {
        ...chosen,
        sourceSHA256: row.sourceSHA256,
        targetSHA256: row.targetSHA256,
      };
    });
  } else if (p.conflicts !== undefined) {
    invalid();
  } else if (conflictMode) {
    const c = record(p.conflict);
    if (
      typeof c.sourceSHA256 !== "string" ||
      !stamp.test(c.sourceSHA256) ||
      typeof c.targetSHA256 !== "string" ||
      !stamp.test(c.targetSHA256) ||
      c.sourceSHA256 === c.targetSHA256 ||
      p.subdirectories !== 0 ||
      p.occupied.length !== 1 ||
      p.occupied[0] !== scope.conflictName ||
      missing.length > 1 ||
      reverseMissing.length > 1 ||
      (missing.length === 1 && missing[0] !== scope.conflictIntoTarget) ||
      (reverseMissing.length === 1 &&
        reverseMissing[0] !== scope.conflictIntoSource)
    )
      invalid();
    conflict = { sourceSHA256: c.sourceSHA256, targetSHA256: c.targetSHA256 };
  } else if (p.conflict !== undefined) {
    invalid();
  }
  const entries: DAVSyncEntry[] = [];
  for (const reverse of [false, true]) {
    for (const name of reverse ? reverseDirectories : directories)
      entries.push({ name, reverse, directory: true });
    for (const name of reverse ? reverseMissing : missing) {
      const pair =
        conflict ??
        conflicts?.find(
          (row) => (reverse ? row.intoSource : row.intoTarget) === name,
        );
      entries.push({
        name,
        reverse,
        directory: false,
        ...(pair
          ? { hash: reverse ? pair.targetSHA256 : pair.sourceSHA256 }
          : {}),
      });
    }
  }
  return {
    entries,
    view: {
      ...(conflict ? { conflict } : {}),
      ...(conflicts ? { conflicts } : {}),
      missing,
      ...(scope.bidirectional ? { reverseMissing } : {}),
      ...(scope.recursive ? { createDirectories: directories } : {}),
      ...(scope.recursive && scope.bidirectional ? { reverseDirectories } : {}),
      occupied: p.occupied as string[],
      subdirectories: p.subdirectories,
    },
  };
}

export async function inspectDAVSync(
  original: DAVSyncObservation,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
): Promise<DAVSyncFinding[]> {
  if (!stamp.test(original.ref)) invalid();
  const r = record(
    await request("/inspect", authority, signal, { observation: original.ref }),
  );
  if (r.observation !== original.ref || Object.keys(r).length !== 2) invalid();
  const expected = original.entries.filter((entry) => !entry.directory);
  const checks = r.checks;
  if (!Array.isArray(checks) || checks.length > expected.length) invalid();
  let total = 0;
  return expected.map(({ name, reverse, hash }, i) => {
    if (i >= checks.length)
      return { name, reverse, directory: false, state: "unresolved" };
    const row = record(checks[i]);
    if (
      Object.keys(row).length !== 5 ||
      row.name !== name ||
      row.toSource !== reverse ||
      typeof row.bytes !== "number" ||
      !Number.isSafeInteger(row.bytes) ||
      row.bytes < 0 ||
      row.bytes > 8 * 1024 * 1024 ||
      typeof row.sha256 !== "string" ||
      !stamp.test(row.sha256) ||
      (hash !== undefined && row.sha256 !== hash) ||
      (row.state !== "bytesMatch" &&
        row.state !== "bytesDifferent" &&
        row.state !== "unresolved")
    )
      invalid();
    total += row.bytes;
    if (total > 32 * 1024 * 1024) invalid();
    return {
      name,
      reverse,
      directory: false,
      bytes: row.bytes,
      sha256: row.sha256,
      state: row.state,
    };
  });
}
export async function applyDAVSync(
  plan: DAVSyncPreview,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
  onDispatch?: () => void,
): Promise<DAVSyncReceipt> {
  if (!id.test(plan.id)) invalid();
  const expected = [...plan.missing, ...(plan.reverseMissing ?? [])];
  const plannedDirectories = plan.createDirectories ?? [];
  const plannedReverse = plan.reverseDirectories ?? [];
  const allDirs = [...plannedDirectories, ...plannedReverse];
  const checkName = plan.createDirectories ? treeName : name;
  const r = record(
    await request(
      "/apply",
      authority,
      signal,
      { planId: plan.id, confirm: true },
      onDispatch,
    ),
  );
  const receiptDirs = (
    raw: unknown,
    pathList: string[] | undefined,
  ): string[] => {
    if (raw === undefined) return [];
    if (
      !pathList ||
      !Array.isArray(raw) ||
      raw.length > pathList.length ||
      !raw.every((v: unknown, i: number) => treeName(v, 4) && v === pathList[i])
    )
      invalid();
    return raw as string[];
  };
  const createdDirectories = receiptDirs(
    r.createdDirectories,
    plan.createDirectories,
  );
  const createdToSource = receiptDirs(
    r.createdToSource,
    plan.reverseDirectories,
  );
  const dirCount = createdDirectories.length + createdToSource.length;
  if (
    (createdToSource.length &&
      createdDirectories.length !== plannedDirectories.length) ||
    (r.failedDirectory !== undefined &&
      (r.failedDirectory !== true || !plan.createDirectories))
  )
    invalid();
  if (
    (r.state !== "completed" &&
      r.state !== "stopped" &&
      r.state !== "unconfirmed") ||
    !Array.isArray(r.copied) ||
    r.copied.length > expected.length
  )
    invalid();
  const copied = r.copied.map((item: unknown, i: number) => {
    const row = record(item);
    const toSource = i >= plan.missing.length;
    const reviewedPair = plan.conflicts?.find(
      (file) => (toSource ? file.intoSource : file.intoTarget) === expected[i],
    );
    if (
      (plan.conflicts &&
        (!reviewedPair ||
          row.sha256 !==
            (toSource
              ? reviewedPair.targetSHA256
              : reviewedPair.sourceSHA256))) ||
      !checkName(row.name) ||
      row.name !== expected[i] ||
      row.toSource !== (i >= plan.missing.length ? true : undefined) ||
      typeof row.sha256 !== "string" ||
      !stamp.test(row.sha256) ||
      (plan.conflict &&
        row.sha256 !==
          (i >= plan.missing.length
            ? plan.conflict.targetSHA256
            : plan.conflict.sourceSHA256))
    )
      invalid();
    return {
      name: row.name,
      sha256: row.sha256,
      ...(row.toSource === true ? { toSource: true as const } : {}),
    };
  });
  if (
    r.state === "completed"
      ? copied.length !== expected.length ||
        r.failed !== undefined ||
        r.failedToSource !== undefined ||
        r.failedDirectory !== undefined ||
        dirCount !== allDirs.length
      : r.failedDirectory
        ? !treeName(r.failed, 4) ||
          r.failed !== allDirs[dirCount] ||
          r.failedToSource !==
            (dirCount >= plannedDirectories.length ? true : undefined) ||
          copied.length !== 0
        : !checkName(r.failed) ||
          r.failed !== expected[copied.length] ||
          dirCount !== allDirs.length ||
          r.failedToSource !==
            (copied.length >= plan.missing.length ? true : undefined)
  )
    invalid();
  return {
    state: r.state,
    copied,
    ...(plan.createDirectories ? { createdDirectories } : {}),
    ...(plan.reverseDirectories ? { createdToSource } : {}),
    ...(r.failedDirectory === true ? { failedDirectory: true as const } : {}),
    ...(typeof r.failed === "string" ? { failed: r.failed } : {}),
    ...(r.failedToSource === true ? { failedToSource: true as const } : {}),
  };
}
