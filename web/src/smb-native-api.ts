import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";

export type NativeSMBStatus = {
  enabled: boolean;
  listening: boolean;
  readOnly: boolean;
  signingRequired: boolean;
  encryptionRequired?: true;
  savedDedicatedLoopback?: true;
  savedWritableWorkspace?: true;
  address?: string;
  share?: "happy";
  additionalShares?: string[];
  writableWorkspace?: string;
  revocationAffectedAccounts?: number;
  revokeDataAccess?: true;
  dedicatedAccountTransports?: true;
};

const stamp = /^[a-f0-9]{64}$/;
const unusable = () => Error("smb_native_unavailable");

function exactPrivateAddress(host: string): boolean {
  const parts = host.split(".");
  if (
    parts.length !== 4 ||
    parts.some(
      (part) => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255,
    )
  )
    return false;
  const [first, second] = parts.map(Number);
  return (
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}

export function decodeNativeSMBStatus(value: unknown): NativeSMBStatus {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw unusable();
  const row = value as Record<string, unknown>;
  const common = ["enabled", "listening", "readOnly", "signingRequired"];
  const keys = row.enabled ? [...common, "address", "share"] : common;
  const hasExtras =
    row.enabled === true && Object.hasOwn(row, "additionalShares");
  const hasEncryption =
    row.enabled === true && Object.hasOwn(row, "encryptionRequired");
  const hasWorkspace =
    row.enabled === true && Object.hasOwn(row, "writableWorkspace");
  const hasRevocation =
    row.enabled === true && Object.hasOwn(row, "revocationAffectedAccounts");
  const dedicated = Object.hasOwn(row, "dedicatedAccountTransports");
  if (dedicated) {
    if (
      row.enabled !== true ||
      row.listening !== true ||
      row.dedicatedAccountTransports !== true
    )
      throw unusable();
    keys.push("dedicatedAccountTransports");
  }
  const hasDataAccess = Object.hasOwn(row, "revokeDataAccess");
  if (hasDataAccess) {
    if (
      row.enabled !== true ||
      row.listening !== true ||
      row.revokeDataAccess !== true
    )
      throw unusable();
    keys.push("revokeDataAccess");
  }
  if (hasRevocation) keys.push("revocationAffectedAccounts");
  if (hasWorkspace) keys.push("writableWorkspace");
  if (hasExtras) keys.push("additionalShares");
  if (hasEncryption) keys.push("encryptionRequired");
  const savedDedicatedLoopback = Object.hasOwn(row, "savedDedicatedLoopback");
  const savedWritableWorkspace = Object.hasOwn(row, "savedWritableWorkspace");
  if (savedWritableWorkspace) {
    if (
      !savedDedicatedLoopback ||
      !hasWorkspace ||
      row.savedWritableWorkspace !== true
    )
      throw unusable();
    keys.push("savedWritableWorkspace");
  }
  if (savedDedicatedLoopback) {
    if (!hasEncryption || row.savedDedicatedLoopback !== true) throw unusable();
    keys.push("savedDedicatedLoopback");
  }
  if (
    Object.keys(row).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(row, key))
  )
    throw unusable();
  if (
    row.enabled === false &&
    row.listening === false &&
    row.readOnly === false &&
    row.signingRequired === false
  )
    return {
      enabled: false,
      listening: false,
      readOnly: false,
      signingRequired: false,
    };
  const address =
    typeof row.address === "string"
      ? /^([0-9.]+):([1-9][0-9]{3,4})$/.exec(row.address)
      : null;
  // V3 is still strictly read-only. A workspace on this encrypted
  // loopback requires the separate saved V4 runtime marker.
  const encryptedLoopback =
    address?.[1] === "127.0.0.1" &&
    !hasExtras &&
    hasWorkspace === savedWritableWorkspace &&
    dedicated === hasDataAccess &&
    (!hasRevocation ||
      (typeof row.revocationAffectedAccounts === "number" &&
        row.revocationAffectedAccounts <= (savedWritableWorkspace ? 8 : 3)));
  if (
    row.enabled !== true ||
    typeof row.listening !== "boolean" ||
    row.readOnly !== true ||
    row.signingRequired !== true ||
    row.share !== "happy" ||
    typeof row.address !== "string" ||
    !address ||
    Number(address[2]) < 1024 ||
    Number(address[2]) > 65535 ||
    (hasEncryption
      ? row.encryptionRequired !== true ||
        (savedDedicatedLoopback
          ? !encryptedLoopback
          : !exactPrivateAddress(address[1]))
      : address[1] !== "127.0.0.1")
  )
    throw unusable();
  const affected = row.revocationAffectedAccounts;
  // One primary plus two readers, three additional shares with up to
  // three accounts each, and at most five workspace accounts.
  if (
    hasRevocation &&
    (row.listening ||
      typeof affected !== "number" ||
      !Number.isInteger(affected) ||
      affected < 1 ||
      affected > 17)
  )
    throw unusable();
  let additionalShares: string[] | undefined;
  if (hasExtras) {
    const names = row.additionalShares;
    if (
      !Array.isArray(names) ||
      names.length < 1 ||
      names.length > 3 ||
      new Set(names).size !== names.length ||
      names.some(
        (name) =>
          typeof name !== "string" ||
          !/^[a-z0-9][a-z0-9_-]{0,23}$/.test(name) ||
          ["happy", "ipc", "admin", "print"].includes(name),
      )
    )
      throw unusable();
    additionalShares = [...names];
  }
  const workspace = row.writableWorkspace;
  if (
    hasWorkspace &&
    (typeof workspace !== "string" ||
      !/^[a-z0-9][a-z0-9_-]{0,23}$/.test(workspace) ||
      ["happy", "ipc", "admin", "print"].includes(workspace) ||
      additionalShares?.includes(workspace))
  )
    throw unusable();
  return {
    enabled: true,
    listening: row.listening,
    readOnly: true,
    signingRequired: true,
    address: row.address,
    share: "happy",
    ...(dedicated ? { dedicatedAccountTransports: true as const } : {}),
    ...(hasDataAccess ? { revokeDataAccess: true as const } : {}),
    ...(hasRevocation && typeof affected === "number"
      ? { revocationAffectedAccounts: affected }
      : {}),
    ...(additionalShares ? { additionalShares } : {}),
    ...(hasEncryption ? { encryptionRequired: true as const } : {}),
    ...(savedDedicatedLoopback
      ? { savedDedicatedLoopback: true as const }
      : {}),
    ...(savedWritableWorkspace
      ? { savedWritableWorkspace: true as const }
      : {}),
    ...(hasWorkspace && typeof workspace === "string"
      ? { writableWorkspace: workspace }
      : {}),
  };
}

type Authority = { owner: string; session: string };
export async function readNativeSMBStatus(
  identity: Authority,
  lifetime: AbortSignal,
): Promise<NativeSMBStatus> {
  const { data } = await requestSMB(identity, lifetime, "smb-local/status");
  return decodeNativeSMBStatus(data);
}

export type NativeSMBWorkspaceReview = {
  name: string;
  directoryId: string;
  writers: string[];
};
export type NativeSMBSetupView = (
  | { state: "ready"; revision: 0; port: number }
  | { state: "saved" | "legacy"; revision: 1; port: number }
  | { state: "revoked"; revision: 2; port: number }
  | { state: "blocked"; revision: 0 | 1; port: number }
) & { workspace?: NativeSMBWorkspaceReview; migrationInterrupted?: true };

function setupFields(value: unknown, keys: string[]) {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw unusable();
  const fields = value as Record<string, unknown>;
  if (
    Object.keys(fields).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(fields, key))
  )
    throw unusable();
  return fields;
}
function setupWithWorkspace(data: unknown, keys: string[]) {
  const hasWorkspace =
    !!data && typeof data === "object" && Object.hasOwn(data, "workspace");
  return setupFields(data, hasWorkspace ? [...keys, "workspace"] : keys);
}
function setupWorkspace(value: unknown): NativeSMBWorkspaceReview | undefined {
  if (value === undefined) return undefined;
  const { name, directoryId, writers } = setupFields(value, [
    "name",
    "directoryId",
    "writers",
  ]);
  if (
    typeof name !== "string" ||
    !/^[a-z0-9][a-z0-9_-]{0,23}$/.test(name) ||
    typeof directoryId !== "string" ||
    !/^[0-9a-f]{64}$/.test(directoryId) ||
    !Array.isArray(writers) ||
    writers.length < 1 ||
    writers.length > 3 ||
    !writers.every(
      (user: unknown) =>
        typeof user === "string" && /^[a-z_][a-z0-9_-]{0,31}$/.test(user),
    ) ||
    new Set(writers).size !== writers.length
  )
    throw unusable();
  return { name, directoryId, writers };
}
export function sameNativeSMBWorkspace(
  a?: NativeSMBWorkspaceReview,
  b?: NativeSMBWorkspaceReview,
) {
  if (!a || !b) return a === b;
  return (
    a.name === b.name &&
    a.directoryId === b.directoryId &&
    a.writers.length === b.writers.length &&
    a.writers.every((writer, i) => writer === b.writers[i])
  );
}
function setupPort(value: unknown) {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1024 ||
    value > 65535
  )
    throw unusable();
  return value;
}
function decodeNativeSMBSetup(data: unknown): NativeSMBSetupView {
  const pending =
    !!data &&
    typeof data === "object" &&
    Object.hasOwn(data, "migrationInterrupted");
  const {
    state,
    revision,
    port: candidate,
    workspace: scope,
    migrationInterrupted,
  } = setupWithWorkspace(data, [
    "state",
    "revision",
    "port",
    ...(pending ? ["migrationInterrupted"] : []),
  ]);
  if (pending && (state !== "legacy" || migrationInterrupted !== true))
    throw unusable();
  const port = setupPort(candidate);
  const workspace = setupWorkspace(scope);
  const binding = workspace ? { workspace } : {};
  if (state === "ready" && revision === 0)
    return { state, revision, port, ...binding };
  if (state === "saved" && revision === 1)
    return { state, revision, port, ...binding };
  if (state === "legacy" && revision === 1 && !workspace)
    return {
      state,
      revision,
      port,
      ...(pending ? { migrationInterrupted: true as const } : {}),
    };
  if (workspace && state === "revoked" && revision === 2)
    return { state, revision, port, workspace };
  if (!workspace && state === "blocked" && (revision === 0 || revision === 1))
    return { state, revision, port };
  throw unusable();
}
const setupReviewID = /^[a-f0-9]{48}$/;
const setupExpiry =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export async function readNativeSMBSetup(
  identity: Authority,
  lifetime: AbortSignal,
) {
  try {
    const { data } = await requestSMB(identity, lifetime, "smb-local/setup");
    return decodeNativeSMBSetup(data);
  } catch (error) {
    if (error instanceof Error && error.message === "smb_setup_unavailable")
      return null;
    throw error;
  }
}
export async function reviewNativeSMBSetup(
  identity: Authority,
  lifetime: AbortSignal,
  expectedRevision: 0 | 1 = 0,
) {
  const { data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/setup/review",
    { revision: expectedRevision },
  );
  const migration =
    !!data &&
    typeof data === "object" &&
    Object.hasOwn(data, "dedicatedMigration");
  const { revision, reviewId, port, expires, workspace, dedicatedMigration } =
    setupWithWorkspace(data, [
      "revision",
      "reviewId",
      "port",
      "expires",
      ...(migration ? ["dedicatedMigration"] : []),
    ]);
  if (
    revision !== expectedRevision ||
    (revision === 1 && workspace === undefined && !migration) ||
    (migration &&
      (revision !== 1 ||
        workspace !== undefined ||
        dedicatedMigration !== true)) ||
    typeof reviewId !== "string" ||
    !setupReviewID.test(reviewId) ||
    typeof expires !== "string" ||
    !setupExpiry.test(expires)
  )
    throw unusable();
  const deadline = Date.parse(expires);
  if (!Number.isFinite(deadline)) throw unusable();
  return {
    reviewId,
    revision: expectedRevision,
    port: setupPort(port),
    deadline,
    workspace: setupWorkspace(workspace),
    ...(migration ? { dedicatedMigration: true as const } : {}),
  };
}
export async function confirmNativeSMBSetup(
  identity: Authority,
  reviewId: string,
  lifetime: AbortSignal,
  workspace?: NativeSMBWorkspaceReview,
  revision: 0 | 1 = 0,
  dedicatedMigration = false,
) {
  if (
    !setupReviewID.test(reviewId) ||
    (revision === 1 && !workspace && !dedicatedMigration) ||
    (dedicatedMigration && (revision !== 1 || workspace))
  )
    throw unusable();
  const { code, data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/setup/confirm",
    {
      revision,
      reviewId,
      confirm: true,
      ...(dedicatedMigration ? { confirmDedicatedMigration: true } : {}),
      ...(workspace
        ? revision === 1
          ? { revokeWorkspaceWrites: workspace.directoryId }
          : { confirmWorkspaceWrites: workspace.directoryId }
        : {}),
    },
  );
  if (code === 409) {
    const fields = setupFields(data, ["code"]);
    if (fields.code === "smb_setup_conflict")
      return { state: "conflict" } as const;
    throw unusable();
  }
  const saved = decodeNativeSMBSetup(data);
  if (
    saved.state !==
      (revision === 1 && !dedicatedMigration ? "revoked" : "saved") ||
    (dedicatedMigration && saved.workspace)
  )
    throw unusable();
  return saved;
}

type State = "pending" | "retry" | "settled";
export function decodeSMBRetirement(code: number, value: unknown): State {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 2
  )
    throw unusable();
  const r = value as Record<string, unknown>;
  if (r.untilRestart !== true) throw unusable();
  if (code === 202 && (r.state === "pending" || r.state === "retry"))
    return r.state;
  if (code === 200 && r.state === "settled") return "settled";
  throw unusable();
}
export async function reviewNativeSMBRetirement(
  identity: Authority,
  account: string,
  lifetime: AbortSignal,
) {
  const { data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/retire/preview",
    { account },
  );
  return decodeReview(data, true);
}
function decodeReview(data: unknown, allowAfterPause = false) {
  if (
    !data ||
    typeof data !== "object" ||
    Object.keys(data).length !== 1 ||
    !("review" in data) ||
    typeof data.review !== "string" ||
    (!/^[0-9]{10}\.[a-f0-9]{64}$/.test(data.review) &&
      !(
        allowAfterPause &&
        /^after-pause\.[0-9]{10}\.[a-f0-9]{64}$/.test(data.review)
      ))
  )
    throw unusable();
  return data.review;
}
export async function readNativeSMBRetirement(
  identity: Authority,
  account: string,
  lifetime: AbortSignal,
) {
  const { code, data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/retire/receipt",
    { account },
  );
  return decodeSMBRetirement(code, data);
}
export async function executeNativeSMBRetirement(
  identity: Authority,
  account: string,
  review: string,
  lifetime: AbortSignal,
  afterPause = false,
) {
  if (afterPause !== review.startsWith("after-pause.")) throw unusable();
  const { code, data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/retire/execute",
    afterPause
      ? { account, review, confirmAfterPauseUntilRestart: true }
      : { account, review, confirmUntilRestart: true },
  );
  if (
    !afterPause &&
    code === 409 &&
    data &&
    typeof data === "object" &&
    Object.keys(data).length === 1 &&
    "code" in data &&
    Object.hasOwn(data, "code") &&
    data.code === "smb_retirement_pause_review_required"
  )
    return "pauseReview" as const;
  return decodeSMBRetirement(code, data);
}
// Never treat a hard disconnect receipt as a data-only result or vice versa.
export function decodeSMBDataAccess(code: number, value: unknown): State {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 3 ||
    !Object.hasOwn(value, "operation") ||
    !Object.hasOwn(value, "state") ||
    !Object.hasOwn(value, "untilRestart")
  )
    throw unusable();
  const { operation, state, untilRestart } = value as Record<string, unknown>;
  if (operation !== "revoke-data-access") throw unusable();
  return decodeSMBRetirement(code, { state, untilRestart });
}

export async function reviewNativeSMBDataAccess(
  identity: Authority,
  account: string,
  lifetime: AbortSignal,
) {
  const { data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/revoke-data-access/preview",
    { account },
  );
  return decodeReview(data);
}

export async function readNativeSMBDataAccess(
  identity: Authority,
  account: string,
  lifetime: AbortSignal,
) {
  const { code, data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/revoke-data-access/receipt",
    { account },
  );
  return decodeSMBDataAccess(code, data);
}

export async function executeNativeSMBDataAccess(
  identity: Authority,
  account: string,
  review: string,
  lifetime: AbortSignal,
) {
  const { code, data } = await requestSMB(
    identity,
    lifetime,
    "smb-local/revoke-data-access/execute",
    { account, review, confirmDataOnlyUntilRestart: true },
  );
  return decodeSMBDataAccess(code, data);
}

async function requestSMB(
  identity: Authority,
  lifetime: AbortSignal,
  route:
    | "smb-local/status"
    | "smb-local/setup"
    | "smb-local/setup/review"
    | "smb-local/setup/confirm"
    | "smb-local/retire/preview"
    | "smb-local/retire/receipt"
    | "smb-local/retire/execute"
    | "smb-local/revoke-data-access/preview"
    | "smb-local/revoke-data-access/execute"
    | "smb-local/revoke-data-access/receipt",
  body?: Record<string, unknown>,
) {
  const headers = managementHeaders(route);
  if (
    !stamp.test(identity.owner) ||
    !stamp.test(identity.session) ||
    headers["X-Happy-Session"] !== identity.session
  )
    throw Error("smb_native_forbidden");
  const stop = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    stop.signal,
    AbortSignal.timeout(8000),
  ]);
  try {
    signal.throwIfAborted();
    const res = await fetch("/api/" + route, {
      method: body ? "POST" : "GET",
      body: body ? JSON.stringify(body) : undefined,
      headers: {
        ...headers,
        ...(body ? { "Content-Type": "application/json" } : {}),
        "X-Happy-Owner": identity.owner,
      },
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      signal,
    });
    signal.throwIfAborted();
    if (res.status === 401 || res.status === 403)
      throw Error("smb_native_forbidden");
    const raw = res.headers.get("Content-Length") ?? "";
    if (
      res.redirected ||
      (res.status !== 200 &&
        res.status !== 404 &&
        !(
          res.status === 409 &&
          (route === "smb-local/retire/execute" ||
            route === "smb-local/setup/confirm")
        ) &&
        !(
          res.status === 202 &&
          (route === "smb-local/retire/execute" ||
            route === "smb-local/retire/receipt" ||
            route === "smb-local/revoke-data-access/execute" ||
            route === "smb-local/revoke-data-access/receipt")
        )) ||
      (route.startsWith("smb-local/setup") &&
        res.headers.get("Cache-Control") !== "no-store") ||
      res.headers.get("Content-Type") !== "application/json" ||
      !/^[1-9][0-9]{0,2}$/.test(raw) ||
      Number(raw) > 512 ||
      !res.body
    )
      throw unusable();
    const exact = new Uint8Array(Number(raw));
    const reader = res.body.getReader();
    let used = 0;
    try {
      for (;;) {
        const r = await reader.read();
        signal.throwIfAborted();
        if (r.done) break;
        if (!r.value.length || r.value.length > exact.length - used)
          throw unusable();
        exact.set(r.value, used);
        used += r.value.length;
      }
    } finally {
      if (used !== exact.length) void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    if (used !== exact.length) throw unusable();
    // Only the route's exact fileServerProblem response establishes absence.
    // A proxy 404 after submission must not discard a pending account receipt.
    if (res.status === 404) {
      const code =
        route === "smb-local/status"
          ? "smb_native_not_enabled"
          : route === "smb-local/setup"
            ? "smb_setup_unavailable"
            : "smb_retirement_unavailable";
      const expected = new TextEncoder().encode(JSON.stringify({ code }));
      if (
        res.headers.get("Cache-Control") !== "no-store" ||
        expected.length !== used ||
        !expected.every((byte, i) => exact[i] === byte)
      )
        throw unusable();
      throw Error(
        route === "smb-local/setup" ? code : "smb_native_not_enabled",
      );
    }
    return {
      code: res.status,
      data: parseFileJSON(
        new TextDecoder("utf-8", { fatal: true }).decode(exact),
        512,
      ),
    };
  } finally {
    stop.abort();
  }
}
