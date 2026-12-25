import { ApiError, request } from "../../../app/api";

/**
 * The FTP services: their whole state reads from one status call, edits go
 * through a review with staged credentials and TLS material, and accounts
 * are suspended through their own preview-execute family.
 */

export interface FTPConfig {
  ControlListen: string;
  PassiveFirst: number;
  PassiveLast: number;
  AllowedClients: string[];
  ServiceID: string;
  ImplicitTLS: boolean;
  MaxSessions: number;
  IdleTimeout: number;
  TransferTimeout: number;
  SessionTimeout: number;
}

export interface FTPRecord {
  name: string;
  revision: number;
  enabled: boolean;
  phase: string;
  resourceId: string;
  subjects: { username: string; subjectId: string }[];
  config: FTPConfig;
  certificate?: string;
  certificateSHA256?: string;
  digest?: string;
}

export interface FTPServiceState extends FTPRecord {
  runtime: string;
  address?: string;
  occupancy?: { controlConnections: number; passivePortsReserved: number };
}

export interface FTPStatus {
  version: number;
  services: FTPServiceState[];
  credentialMode: string;
  tlsMode: string;
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

function parseConfig(value: unknown): FTPConfig {
  if (typeof value !== "object" || value === null)
    throw new Error("ftp_invalid");
  const v = value as Record<string, unknown>;
  return {
    ControlListen: isText(v.ControlListen) ? v.ControlListen : "",
    PassiveFirst: isCount(v.PassiveFirst) ? v.PassiveFirst : 0,
    PassiveLast: isCount(v.PassiveLast) ? v.PassiveLast : 0,
    AllowedClients: Array.isArray(v.AllowedClients)
      ? (v.AllowedClients as string[])
      : [],
    ServiceID: isText(v.ServiceID) ? v.ServiceID : "",
    ImplicitTLS: v.ImplicitTLS === true,
    MaxSessions: isCount(v.MaxSessions) ? v.MaxSessions : 0,
    IdleTimeout: isCount(v.IdleTimeout) ? v.IdleTimeout : 0,
    TransferTimeout: isCount(v.TransferTimeout) ? v.TransferTimeout : 0,
    SessionTimeout: isCount(v.SessionTimeout) ? v.SessionTimeout : 0,
  };
}

function parseRecord(value: unknown): FTPRecord {
  if (
    typeof value !== "object" ||
    value === null ||
    !isText((value as Record<string, unknown>).name) ||
    !isCount((value as Record<string, unknown>).revision) ||
    typeof (value as Record<string, unknown>).enabled !== "boolean" ||
    !isText((value as Record<string, unknown>).phase)
  ) {
    throw new Error("ftp_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    name: v.name as string,
    revision: v.revision as number,
    enabled: v.enabled as boolean,
    phase: v.phase as string,
    resourceId: isText(v.resourceId) ? (v.resourceId as string) : "",
    subjects: Array.isArray(v.subjects)
      ? (v.subjects as unknown[]).map((subject) => {
          const s = subject as Record<string, unknown>;
          return {
            username: isText(s.username) ? s.username : "",
            subjectId: isText(s.subjectId) ? s.subjectId : "",
          };
        })
      : [],
    config: parseConfig(v.config),
    certificate: isText(v.certificate) ? (v.certificate as string) : undefined,
    certificateSHA256: isText(v.certificateSHA256)
      ? (v.certificateSHA256 as string)
      : undefined,
    digest: isText(v.digest) ? (v.digest as string) : undefined,
  };
}

export function parseStatus(value: unknown): FTPStatus {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).version) ||
    !Array.isArray((value as Record<string, unknown>).services)
  ) {
    throw new Error("ftp_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version: v.version as number,
    services: (v.services as unknown[]).map((service) => {
      const record = parseRecord(service);
      const s = service as Record<string, unknown>;
      return {
        ...record,
        runtime: isText(s.runtime) ? (s.runtime as string) : "",
        address: isText(s.address) ? (s.address as string) : undefined,
        occupancy:
          typeof s.occupancy === "object" && s.occupancy !== null
            ? {
                controlConnections: isCount(
                  (s.occupancy as Record<string, unknown>).controlConnections,
                )
                  ? ((s.occupancy as Record<string, unknown>)
                      .controlConnections as number)
                  : 0,
                passivePortsReserved: isCount(
                  (s.occupancy as Record<string, unknown>).passivePortsReserved,
                )
                  ? ((s.occupancy as Record<string, unknown>)
                      .passivePortsReserved as number)
                  : 0,
              }
            : undefined,
      };
    }),
    credentialMode: isText(v.credentialMode) ? v.credentialMode : "",
    tlsMode: isText(v.tlsMode) ? v.tlsMode : "",
  };
}

export function fetchFTPStatus(): Promise<FTPStatus> {
  return request<unknown>("/api/ftp/status").then(parseStatus);
}

/** Asks what one service change would do; credentials ride the review. */
export function previewFTP(draft: {
  name: string;
  version: number;
  config: FTPConfig;
  authStageId?: string;
  certificate?: string;
  materialId?: string;
}): Promise<{ id: string; digest: string; expires: string }> {
  return request<unknown>("/api/ftp/preview", {
    method: "POST",
    body: draft,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("ftp_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      digest: isText(v.digest) ? (v.digest as string) : "",
      expires: isText(v.expires) ? (v.expires as string) : "",
    };
  });
}

export function previewFTPStop(input: {
  name: string;
  version: number;
}): Promise<{ id: string }> {
  return request<unknown>("/api/ftp/stop-preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("ftp_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

export function executeFTP(planId: string, digest: string): Promise<unknown> {
  return request("/api/ftp/execute", {
    method: "POST",
    body: { planId, digest, key: `${planId}-console`, confirm: true },
  });
}

export function cancelFTP(planId: string): Promise<void> {
  return request("/api/ftp/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** Stages the users of a service; the stage id rides the review. */
/** Stages the private key of one stored certificate service, for FTP's own TLS. */
export function stageFTPTLS(input: {
  name: string;
  certificate: string;
  version: number;
  keyPEM: string;
}): Promise<{ id: string }> {
  return request<unknown>("/api/ftp/stage-tls", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("ftp_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

export function stageCredentials(input: {
  name: string;
  users: { username: string; password: string }[];
}): Promise<{ id: string }> {
  return request<unknown>("/api/ftp/stage-credentials", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("ftp_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

/** What a refused FTP action says, in the interface's own words. */
export function ftpProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "rate_limited":
    case "ftp_busy":
    case "capacity":
    case "password_busy":
    case "business_auth_capacity":
      return "common.error.busy";
    case "ftp_invalid":
    case "business_auth_invalid":
    case "invalid_key":
      return "files.ftp.error.invalid";
    case "password_invalid":
    case "password_blocked":
      return "files.ftp.error.password";
    case "ftp_conflict":
      return "files.ftp.error.conflict";
    case "ftp_credentials_required":
      return "files.ftp.error.credentials_required";
    case "ftp_tls_required":
      return "files.ftp.error.tls_required";
    case "ftp_initialization_unknown":
    case "outcome_unknown":
      return "files.ftp.error.outcome_unknown";
    case "ftp_subject_binding":
      return "files.ftp.error.subject_binding";
    case "business_auth_stage_unavailable":
      return "files.ftp.error.stage_unavailable";
    case "forbidden":
      return "files.ftp.error.forbidden";
    case "plan_missing":
    case "approval_expired":
    case "approval_binding":
    case "idempotency_conflict":
    case "config_conflict":
      return "services.error.plan_expired";
    case "recovery_required":
      return "services.error.unavailable";
  }
  return "common.error.generic";
}
