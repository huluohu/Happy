import { sessionStamps } from "../../../app/api";

/**
 * Two directions that ride on a bound writer: the reviewed add-only sync
 * between two collections, and the recovery of a deleted file. Both run
 * only where the instance binds its writers at startup; elsewhere they
 * answer 404 and the card says so.
 */

const STAMP = /^[a-f0-9]{64}$/;
const PLAN_ID = /^[a-f0-9]{48}$/;
const BACKUP_ID = /^[a-f0-9]{64}$/;
const HEX64 = /^[a-f0-9]{64}$/;

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

function stamps(): { session: string; owner: string } {
  const own = sessionStamps();
  if (!own || !STAMP.test(own.session) || !STAMP.test(own.owner))
    throw new Error("files_forbidden");
  return own;
}

/** The sync engine serves WITHOUT the write-card prefix (/sync*); the
 * recovery of one deleted file rides the bound writer (/write/recovery). */
function davRoute(route: string): string {
  return route.startsWith("/sync")
    ? `/api/files/dav-source${route}`
    : `/api/files/dav-source/write${route}`;
}

async function davFetch(
  route: string,
  body?: Record<string, unknown>,
): Promise<Response> {
  const own = stamps();
  const response = await fetch(davRoute(route), {
    method: body ? "POST" : "GET",
    headers: {
      "X-Happy-Session": own.session,
      "X-Happy-Owner": own.owner,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  return response;
}

// ---- the add-only sync -------------------------------------------------------

export interface SyncSelection {
  from: string;
  to: string;
  sourceFolder: string[];
  targetFolder: string[];
  bidirectional: boolean;
  recursive: boolean;
  preserveConflict: boolean;
  conflictName: string;
  conflictIntoTarget: string;
  conflictIntoSource: string;
}

export interface SyncPlanView {
  id: string;
  observation: string;
  digest: string;
  missing: { id: string; name: string }[];
  occupied: string[];
  createDirectories: string[];
  subdirectories: number;
  conflicts: number;
  bidirectional: boolean;
  reverseMissing: { id: string; name: string }[];
}

/** Asks whether this instance runs the sync engine at all: the answer is
 * false where it was started without the sync credential directories — the
 * feature is off there, not failing. */
export async function fetchSyncReady(): Promise<boolean> {
  try {
    const response = await davFetch("/sync");
    if (!response.ok) return false;
    return record(await response.json()).ready === true;
  } catch {
    return false;
  }
}

/** Asks what one add-only sync would do; the plan binds for 90 seconds. */
export async function previewSync(
  selection: SyncSelection,
): Promise<SyncPlanView> {
  const response = await davFetch("/sync/preview", {
    ...selection,
    ...(selection.conflictName ? {} : {}),
  });
  if (response.status === 404) throw new Error("dav_sync_disabled");
  if (response.status === 403) throw new Error("files_forbidden");
  if (!response.ok) throw new Error("dav_sync_failed");
  const v = record(await response.json());
  if (!isText(v.id) || !PLAN_ID.test(v.id) || !isText(v.observation))
    throw new Error("dav_sync_failed");
  const plan = record(v.plan);
  // A server entry carries {name, directory, etag}; the view keeps the name
  // and, where the wire supplies no id, answers with the name itself.
  const entryNames = (rows: unknown): { id: string; name: string }[] =>
    Array.isArray(rows)
      ? (rows as unknown[]).flatMap((row) => {
          const e = record(row);
          return isText(e.name)
            ? [{ id: isText(e.id) ? e.id : e.name, name: e.name }]
            : [];
        })
      : [];
  const missing = entryNames(plan.missing);
  const reverseMissing = entryNames(plan.reverseMissing);
  return {
    id: v.id,
    observation: v.observation,
    digest: isText(plan.digest) ? plan.digest : "",
    missing,
    occupied: Array.isArray(plan.occupied)
      ? (plan.occupied as unknown[]).filter(isText)
      : [],
    createDirectories: Array.isArray(plan.createDirectories)
      ? (plan.createDirectories as unknown[]).filter(isText)
      : [],
    subdirectories: isCount(plan.subdirectories) ? plan.subdirectories : 0,
    conflicts: Array.isArray(plan.conflicts) ? plan.conflicts.length : 0,
    bidirectional: plan.bidirectional === true,
    reverseMissing,
  };
}

export interface SyncReceipt {
  state: string;
  copied: string[];
  failed: string;
}

/** Applies the reviewed plan; the receipt says what moved and what didn't. */
export async function applySync(planId: string): Promise<SyncReceipt> {
  const response = await davFetch("/sync/apply", {
    planId,
    confirm: true,
  });
  const v = record(await response.json());
  const receipt: SyncReceipt = {
    state: isText(v.state) ? v.state : "unknown",
    copied: Array.isArray(v.copied)
      ? (v.copied as unknown[]).flatMap((row) => {
          const e = record(row);
          return isText(e.name) ? [e.name] : [];
        })
      : [],
    failed: isText(v.failed) ? v.failed : "",
  };
  if (response.status === 409) throw new Error(`dav_sync_${receipt.state}`);
  if (!response.ok) throw new Error("dav_sync_failed");
  return receipt;
}

// ---- the recovery of a deleted file ---------------------------------------------

export interface RecoveryPreview {
  backupId: string;
  sourceId: string;
  folder: string[];
  name: string;
  etag: string;
  sha256: string;
  bytes: number;
  canRestore: boolean;
}

/** Asks what one backup holds, and whether it could go back now. */
export async function previewRecovery(
  backupId: string,
): Promise<RecoveryPreview> {
  if (!BACKUP_ID.test(backupId)) throw new Error("files_invalid");
  const response = await davFetch("/recovery", {
    backupId,
    download: false,
  });
  if (response.status === 404)
    throw new Error("dav_source_recovery_unavailable");
  if (response.status === 403) throw new Error("files_forbidden");
  if (!response.ok) throw new Error("dav_sync_failed");
  const v = record(await response.json());
  const folder = Array.isArray(v.folder)
    ? (v.folder as unknown[]).filter(isText)
    : [];
  return {
    backupId: isText(v.backupId) ? v.backupId : backupId,
    sourceId: isText(v.sourceId) ? v.sourceId : "",
    folder,
    name: isText(v.name) ? v.name : "",
    etag: isText(v.etag) ? v.etag : "",
    sha256: isText(v.sha256) ? v.sha256 : "",
    bytes: isCount(v.bytes) ? v.bytes : 0,
    canRestore: v.canRestore === true,
  };
}

/** Carries the backup's original bytes out, digest-checked. */
export async function downloadRecovery(
  backupId: string,
  preview: RecoveryPreview,
): Promise<Blob> {
  if (!BACKUP_ID.test(backupId)) throw new Error("files_invalid");
  const response = await davFetch("/recovery", { backupId, download: true });
  const digest = response.headers.get("X-Happy-SHA256") ?? "";
  if (
    response.status !== 200 ||
    response.headers.get("Content-Type") !== "application/octet-stream" ||
    Number(response.headers.get("Content-Length") ?? -1) !== preview.bytes ||
    !HEX64.test(digest)
  )
    throw new Error("dav_sync_failed");
  const data = await response.arrayBuffer();
  if (data.byteLength !== preview.bytes) throw new Error("dav_sync_failed");
  const actual = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  if (
    Array.from(actual, (b) => b.toString(16).padStart(2, "0")).join("") !==
    digest
  )
    throw new Error("dav_sync_failed");
  return new Blob([data], { type: "application/octet-stream" });
}

/** Puts a deleted file back — or in as a copy, with its reviewed name. */
export async function restoreRecovery(
  preview: RecoveryPreview,
  copyName?: string,
): Promise<void> {
  if (!preview.canRestore) throw new Error("dav_restore_rejected");
  const response = await davFetch("/recovery/restore", {
    backupId: preview.backupId,
    sourceId: preview.sourceId,
    sha256: preview.sha256,
    confirm: true,
    ...(copyName !== undefined ? { copyName } : {}),
  });
  if (!response.ok) throw new Error("dav_restore_rejected");
  await response.arrayBuffer().catch(() => undefined);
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
