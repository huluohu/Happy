import { ApiError, request } from "../../../app/api";

/**
 * The machine's own SMB: one workspace served natively, set up through a
 * review, retired or frozen through async state machines that answer
 * 202 with pending/retry until they settle.
 */

export interface SMBStatus {
  savedWritableWorkspace?: {
    name: string;
    directoryId: string;
    writers: string[];
  };
  enabled: boolean;
  listening: boolean;
  address?: string;
  share?: string;
  additionalShares?: string[];
  writableWorkspace?: string;
  readOnly: boolean;
  signingRequired: boolean;
  encryptionRequired?: boolean;
  revocationAffectedAccounts?: string[];
  revokeDataAccess?: boolean;
}

export interface SMBSetup {
  migrationInterrupted?: boolean;
  state: string;
  revision: number;
  port: number;
  workspace?: { name: string; directoryId: string; writers: string[] };
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseStatus(value: unknown): SMBStatus {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).enabled !== "boolean" ||
    typeof (value as Record<string, unknown>).listening !== "boolean" ||
    typeof (value as Record<string, unknown>).readOnly !== "boolean"
  ) {
    throw new Error("smb_invalid");
  }
  const v = value as Record<string, unknown>;
  const workspace = v.savedWritableWorkspace;
  return {
    savedWritableWorkspace:
      typeof workspace === "object" && workspace !== null
        ? {
            name: (workspace as Record<string, string>).name ?? "",
            directoryId:
              (workspace as Record<string, string>).directoryId ?? "",
            writers: Array.isArray(
              (workspace as Record<string, unknown>).writers,
            )
              ? ((workspace as Record<string, unknown>).writers as string[])
              : [],
          }
        : undefined,
    enabled: v.enabled as boolean,
    listening: v.listening as boolean,
    address: isText(v.address) ? v.address : undefined,
    share: isText(v.share) ? v.share : undefined,
    additionalShares: Array.isArray(v.additionalShares)
      ? (v.additionalShares as string[])
      : undefined,
    writableWorkspace: isText(v.writableWorkspace)
      ? v.writableWorkspace
      : undefined,
    readOnly: v.readOnly as boolean,
    signingRequired: v.signingRequired === true,
    encryptionRequired: v.encryptionRequired === true,
    revocationAffectedAccounts: Array.isArray(v.revocationAffectedAccounts)
      ? (v.revocationAffectedAccounts as string[])
      : undefined,
    revokeDataAccess: v.revokeDataAccess === true,
  };
}

export function fetchSMBStatus(): Promise<SMBStatus> {
  return request<unknown>("/api/smb-local/status").then(parseStatus);
}

export function parseSetup(value: unknown): SMBSetup {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).state) ||
    !isCount((value as Record<string, unknown>).revision) ||
    !isCount((value as Record<string, unknown>).port)
  ) {
    throw new Error("smb_invalid");
  }
  const v = value as Record<string, unknown>;
  const workspace = v.workspace;
  return {
    migrationInterrupted: v.migrationInterrupted === true,
    state: v.state as string,
    revision: v.revision as number,
    port: v.port as number,
    workspace:
      typeof workspace === "object" && workspace !== null
        ? {
            name: (workspace as Record<string, string>).name ?? "",
            directoryId:
              (workspace as Record<string, string>).directoryId ?? "",
            writers: Array.isArray(
              (workspace as Record<string, unknown>).writers,
            )
              ? ((workspace as Record<string, unknown>).writers as string[])
              : [],
          }
        : undefined,
  };
}

export function fetchSMBSetup(): Promise<SMBSetup> {
  return request<unknown>("/api/smb-local/setup").then(parseSetup);
}

export interface SMBReview {
  revision: number;
  reviewId: string;
  port: number;
  expires: string;
  /** A legacy state proposes the dedicated-workspace migration. */
  dedicatedMigration?: boolean;
  workspace?: { name: string; directoryId: string; writers: string[] };
}

export function setupReview(revision: number): Promise<SMBReview> {
  return request<unknown>("/api/smb-local/setup/review", {
    method: "POST",
    body: { revision },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).reviewId) ||
      !isCount((value as Record<string, unknown>).revision)
    ) {
      throw new Error("smb_invalid");
    }
    const v = value as Record<string, unknown>;
    const workspace = v.workspace;
    return {
      revision: v.revision as number,
      reviewId: v.reviewId as string,
      port: isCount(v.port) ? v.port : 0,
      expires: isText(v.expires) ? v.expires : "",
      dedicatedMigration: v.dedicatedMigration === true,
      workspace:
        typeof workspace === "object" && workspace !== null
          ? {
              name: (workspace as Record<string, string>).name ?? "",
              directoryId:
                (workspace as Record<string, string>).directoryId ?? "",
              writers: Array.isArray(
                (workspace as Record<string, unknown>).writers,
              )
                ? ((workspace as Record<string, unknown>).writers as string[])
                : [],
            }
          : undefined,
    };
  });
}

/** Commits the dedicated-workspace migration a legacy review proposed. */
export function setupMigrateDedicated(
  reviewId: string,
): Promise<SMBSetup> {
  return request<unknown>("/api/smb-local/setup/confirm", {
    method: "POST",
    body: {
      revision: 1,
      reviewId,
      confirm: true,
      confirmDedicatedMigration: true,
    },
  }).then(parseSetup);
}

/** Hands the workspace's writes back: the directory stops being shared. */
export function setupRevokeWorkspace(
  reviewId: string,
  directoryId: string,
): Promise<SMBSetup> {
  return request<unknown>("/api/smb-local/setup/confirm", {
    method: "POST",
    body: {
      revision: 1,
      reviewId,
      confirm: true,
      revokeWorkspaceWrites: directoryId,
    },
  }).then(parseSetup);
}

/** Confirms the reviewed workspace writes stay shared. */
export function setupConfirmWorkspace(
  reviewId: string,
  directoryId: string,
): Promise<SMBSetup> {
  return request<unknown>("/api/smb-local/setup/confirm", {
    method: "POST",
    body: {
      revision: 0,
      reviewId,
      confirm: true,
      confirmWorkspaceWrites: directoryId,
    },
  }).then(parseSetup);
}

export function setupConfirm(
  input: Record<string, unknown>,
): Promise<SMBSetup> {
  return request<unknown>("/api/smb-local/setup/confirm", {
    method: "POST",
    body: { confirm: true, ...input },
  }).then(parseSetup);
}

/** Retirement and data-freeze: 60-second HMAC reviews, async settling. */
export function retirePreview(input: {
  account: string;
  dataOnly?: boolean;
}): Promise<{ review: string }> {
  return request<unknown>(
    input.dataOnly
      ? "/api/smb-local/revoke-data-access/preview"
      : "/api/smb-local/retire/preview",
    {
      method: "POST",
      body: { account: input.account },
    },
  ).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).review)
    ) {
      throw new Error("smb_invalid");
    }
    return { review: (value as Record<string, string>).review };
  });
}

export interface SMBRetireResult {
  state: "pending" | "retry" | "settled";
  untilRestart: boolean;
  operation?: string;
}

export function retireExecute(input: {
  account: string;
  review: string;
  dataOnly?: boolean;
}): Promise<SMBRetireResult> {
  const body = input.dataOnly
    ? {
        account: input.account,
        review: input.review,
        confirmDataOnlyUntilRestart: true,
      }
    : {
        account: input.account,
        review: input.review,
        confirmUntilRestart: true,
      };
  return request<unknown>(
    input.dataOnly
      ? "/api/smb-local/revoke-data-access/execute"
      : "/api/smb-local/retire/execute",
    { method: "POST", body },
  ).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).state)
    ) {
      throw new Error("smb_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      state: v.state as SMBRetireResult["state"],
      untilRestart: v.untilRestart === true,
      operation: isText(v.operation) ? v.operation : undefined,
    };
  });
}

export function retireReceipt(input: {
  account: string;
  dataOnly?: boolean;
}): Promise<SMBRetireResult> {
  return request<unknown>(
    input.dataOnly
      ? "/api/smb-local/revoke-data-access/receipt"
      : "/api/smb-local/retire/receipt",
    { method: "POST", body: { account: input.account } },
  ).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).state)
    ) {
      throw new Error("smb_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      state: v.state as SMBRetireResult["state"],
      untilRestart: v.untilRestart === true,
      operation: isText(v.operation) ? v.operation : undefined,
    };
  });
}

/** What a refused SMB action says, in the interface's own words. */
export function smbProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "smb_native_not_enabled":
    case "smb_setup_unavailable":
      return "files.smb.error.not_enabled";
    case "smb_native_forbidden":
    case "smb_setup_forbidden":
      return "files.smb.error.forbidden";
    case "smb_setup_conflict":
      return "files.smb.error.conflict";
    case "smb_setup_unknown":
    case "smb_retirement_unavailable":
    case "smb_data_freeze_unavailable":
    case "smb_stage_unavailable":
    case "smb_setup_stage_unavailable":
      return "files.smb.error.unavailable";
    case "smb_retirement_pause_review_required":
      return "files.smb.error.pause_review";
  }
  return "common.error.generic";
}
