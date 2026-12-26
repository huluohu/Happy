import { request } from "../../../../app/api";
import type { ServicePlan } from "../../../services/model";
import type { StoredSpec } from "../../../services/model";

/**
 * The advanced HTTP settings this page edits beyond the basics: CORS
 * origins, transfer budget, backend pool with DNS, business auth users,
 * and the plaintext policy. Each is optional; a field absent from the
 * draft stays absent from the payload.
 */

export interface CORSDraft {
  enabled: boolean;
  origins: string;
  methods: string[];
  requestHeaders: string;
  exposeHeaders: string;
}

export interface TransferDraft {
  totalSeconds: string;
  uploadSeconds: string;
  responseHeaderSeconds: string;
}

export interface BackendPoolDraft {
  enabled: boolean;
  mode: "primary" | "priority" | "round-robin";
  healthPath: string;
  intervalSeconds: string;
  timeoutMillis: string;
  targets: string;
}

export interface BackendDNSDraft {
  family: "" | "ipv4" | "ipv6" | "dual";
  preferIPv6: boolean;
  resolver: string;
}

/** One business-auth credential row. The password lives only in the form. */
export interface AuthUserDraft {
  username: string;
  password: string;
}

export interface BusinessAuthDraft {
  enabled: boolean;
  mode: "basic" | "session";
  excludedPaths: string;
  /** Typed here, staged once, never read back: the server keeps only hashes. */
  users: AuthUserDraft[];
}

export interface AdvancedDraft {
  cors: CORSDraft;
  transfer: TransferDraft;
  pool: BackendPoolDraft;
  dns: BackendDNSDraft;
  auth: BusinessAuthDraft;
}

const corsMethods = [
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
];

function splitList(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseCors(spec: StoredSpec): CORSDraft {
  const cors = spec.httpCORS as Record<string, unknown> | undefined;
  if (!cors || typeof cors !== "object") {
    return {
      enabled: false,
      origins: "",
      methods: ["GET"],
      requestHeaders: "",
      exposeHeaders: "",
    };
  }
  return {
    enabled: true,
    origins: Array.isArray(cors.origins)
      ? (cors.origins as string[]).join(", ")
      : "",
    methods: Array.isArray(cors.methods) ? (cors.methods as string[]) : ["GET"],
    requestHeaders: Array.isArray(cors.requestHeaders)
      ? (cors.requestHeaders as string[]).join(", ")
      : "",
    exposeHeaders: Array.isArray(cors.exposeHeaders)
      ? (cors.exposeHeaders as string[]).join(", ")
      : "",
  };
}

function parseTransfer(spec: StoredSpec): TransferDraft {
  const t = spec.httpTransfer as Record<string, unknown> | undefined;
  if (!t || typeof t !== "object") {
    return { totalSeconds: "", uploadSeconds: "", responseHeaderSeconds: "" };
  }
  return {
    totalSeconds: t.totalSeconds !== undefined ? String(t.totalSeconds) : "",
    uploadSeconds: t.uploadSeconds !== undefined ? String(t.uploadSeconds) : "",
    responseHeaderSeconds:
      t.responseHeaderSeconds !== undefined
        ? String(t.responseHeaderSeconds)
        : "",
  };
}

function parsePool(spec: StoredSpec): BackendPoolDraft {
  const pool = spec.backendPool as Record<string, unknown> | undefined;
  if (!pool || typeof pool !== "object") {
    return {
      enabled: false,
      mode: "primary",
      healthPath: "/health",
      intervalSeconds: "10",
      timeoutMillis: "500",
      targets: "",
    };
  }
  const targets = Array.isArray(pool.targets)
    ? (pool.targets as unknown[])
    : [];
  return {
    enabled: true,
    mode: (pool.mode as BackendPoolDraft["mode"]) ?? "primary",
    healthPath: typeof pool.healthPath === "string" ? pool.healthPath : "",
    intervalSeconds:
      pool.intervalSeconds !== undefined ? String(pool.intervalSeconds) : "",
    timeoutMillis:
      pool.timeoutMillis !== undefined ? String(pool.timeoutMillis) : "",
    targets: targets
      .map((t) => {
        const entry = t as Record<string, unknown>;
        return typeof entry.target === "string" ? entry.target : "";
      })
      .filter(Boolean)
      .join("\n"),
  };
}

function parseDNS(spec: StoredSpec): BackendDNSDraft {
  const dns = spec.backendDNS as Record<string, unknown> | undefined;
  if (!dns || typeof dns !== "object") {
    return { family: "", preferIPv6: false, resolver: "" };
  }
  return {
    family: (dns.family as BackendDNSDraft["family"]) ?? "",
    preferIPv6: dns.preferIPv6 === true,
    resolver: typeof dns.resolver === "string" ? dns.resolver : "",
  };
}

function parseAuth(spec: StoredSpec): BusinessAuthDraft {
  const auth = spec.httpAuth as Record<string, unknown> | undefined;
  if (!auth || typeof auth !== "object") {
    return {
      enabled: false,
      mode: "basic",
      excludedPaths: "",
      users: [newAuthUser()],
    };
  }
  return {
    enabled: true,
    mode: (auth.mode as BusinessAuthDraft["mode"]) ?? "basic",
    excludedPaths: Array.isArray(auth.excludedPaths)
      ? (auth.excludedPaths as string[]).join("\n")
      : "",
    // The stored policy holds no credentials; rows are typed fresh each time.
    users: [newAuthUser()],
  };
}

export const newAuthUser = (): AuthUserDraft => ({
  username: "",
  password: "",
});

export function parseAdvanced(spec: StoredSpec): AdvancedDraft {
  return {
    cors: parseCors(spec),
    transfer: parseTransfer(spec),
    pool: parsePool(spec),
    dns: parseDNS(spec),
    auth: parseAuth(spec),
  };
}

// ---- validation ---------------------------------------------------------------

export interface AdvancedProblems {
  corsOrigins?: string;
  corsMethods?: string;
  transferTotal?: string;
  transferUpload?: string;
  poolTargets?: string;
  poolInterval?: string;
  dnsResolver?: string;
  authUsers?: string;
}

export function advancedProblems(draft: AdvancedDraft): AdvancedProblems {
  const found: AdvancedProblems = {};
  if (draft.cors.enabled) {
    const origins = splitList(draft.cors.origins);
    if (origins.length < 1 || origins.length > 8) found.corsOrigins = "origins";
    const methods = draft.cors.methods.filter((m) => corsMethods.includes(m));
    if (methods.length < 1 || methods.length > 7) found.corsMethods = "methods";
  }
  if (draft.transfer.totalSeconds) {
    const total = Number(draft.transfer.totalSeconds);
    if (!Number.isInteger(total) || total < 5 || total > 900)
      found.transferTotal = "total";
    const upload = Number(draft.transfer.uploadSeconds);
    if (
      !Number.isInteger(upload) ||
      upload < 1 ||
      upload > 900 ||
      upload > total
    )
      found.transferUpload = "upload";
    const header = Number(draft.transfer.responseHeaderSeconds);
    if (
      !Number.isInteger(header) ||
      header < 1 ||
      header > 120 ||
      header > total
    )
      found.transferUpload = "upload";
  }
  if (draft.pool.enabled) {
    const targets = draft.pool.targets.split("\n").filter(Boolean);
    if (targets.length < 1 || targets.length > 3) found.poolTargets = "targets";
    const interval = Number(draft.pool.intervalSeconds);
    if (!Number.isInteger(interval) || interval < 2 || interval > 60)
      found.poolInterval = "interval";
  }
  if (draft.auth.enabled) {
    const users = draft.auth.users.filter(
      (u) => u.username.trim() && u.password,
    );
    const names = new Set(users.map((u) => u.username.trim().toLowerCase()));
    if (users.length < 1 || users.length > 8 || names.size !== users.length)
      found.authUsers = "users";
  }
  return found;
}

// ---- staging credentials -------------------------------------------------------

/**
 * The credentials for one service, handed over once: the server hashes them
 * and answers with a stage id that the next preview binds to the change.
 */
export function stageAuthUsers(
  service: string,
  users: AuthUserDraft[],
): Promise<string> {
  return request<{ id: string }>("/api/http/auth/stage", {
    method: "POST",
    body: {
      service,
      users: users.map((u) => ({
        username: u.username.trim(),
        password: u.password,
      })),
    },
  }).then((stage: { id?: unknown }) => {
    if (!stage || typeof stage.id !== "string" || !stage.id)
      throw new Error("business_auth_invalid");
    return stage.id;
  });
}

/** Drops a stage that was made and not bound to a review. */
export function discardAuthStage(stageId: string): Promise<void> {
  return request("/api/http/auth/discard", {
    method: "POST",
    body: { stageId },
  }).then(() => undefined);
}

/** Asks what this change would do, with credentials already staged. */
export function previewWithAuthStage(
  spec: StoredSpec,
  stageId: string,
): Promise<ServicePlan> {
  return request<ServicePlan>("/api/http/auth/preview", {
    method: "POST",
    body: { spec, stageId },
  });
}
