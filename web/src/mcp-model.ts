import {
  decodeCloudflareJob,
  decodeCloudflareAuditEntry,
} from "./cloudflare-operation-model.ts";
import { assertCloudflareDNSStateBoundary } from "./cloudflare-dns-model.ts";
import type { ReceiptJob } from "./receipt-proof.ts";
export interface MCPGrant {
  id: string;
  planId: string;
  names: string[];
  expires: string;
  configVersion: number;
  status: "active" | "revoked" | "expired" | "invalidated";
  replacementStarted?: true;
}
export interface MCPList {
  processId: string;
  observedAt: string;
  available: boolean;
  reason?:
    | "mcp_native_local_required"
    | "mcp_disabled_by_owner"
    | "mcp_owner_off_unknown";
  ownerOffAvailable?: true;
  configVersion: number;
  items: MCPGrant[];
}
export interface MCPPlan {
  id: string;
  operation: "mcp.grant.create";
  configVersion: number;
  names: string[];
  ttlSeconds: number;
  audience: string;
  expires: string;
  grantExpires: string;
  sourceGrantId?: string;
}
export interface MCPReceipt {
  id: string;
  planId: string;
  grantId: string;
  operation: "mcp.grant.create" | "mcp.grant.revoke";
  status: "succeeded" | "unknown";
  expires: string;
}
export interface MCPCredential {
  version: 1;
  endpoint: string;
  token: string;
}
export interface MCPOutcome {
  receipt: MCPReceipt;
  credential: MCPCredential | null;
}
export interface MCPAudit {
  grantId: string;
  names: string[];
  expires: string;
  configVersion: number;
}
export type MCPAction =
  | "list"
  | "preview"
  | "execute"
  | "cancel"
  | "receipt"
  | "revoke"
  | "retire";
export interface MCPContext {
  owner: string;
  session: string;
  identityVersion: number;
  configVersion: number;
}
export type MCPRecovery = (
  | { operation: "mcp.grant.create"; plan: MCPPlan; key: string }
  | { operation: "mcp.grant.revoke"; grant: MCPGrant; key: string }
) & { processId: string };
function bad(): never {
  throw new Error("mcp_invalid_response");
}
export function mcpObject(
  value: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return bad();
  const v = value as Record<string, unknown>;
  if (
    !required.every((k) => Object.hasOwn(v, k)) ||
    Object.keys(v).some((k) => !required.includes(k) && !optional.includes(k))
  )
    return bad();
  return v;
}
const id = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{48}$/.test(v);
const name = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(v);
const version = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
function instant(v: unknown): v is string {
  return (
    typeof v === "string" &&
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$/.test(
      v,
    ) &&
    !v.startsWith("0000-") &&
    Number.isFinite(Date.parse(v)) &&
    new Date(Date.parse(v)).toISOString().slice(0, 19) === v.slice(0, 19)
  );
}
function names(v: unknown): v is string[] {
  return (
    Array.isArray(v) &&
    v.length >= 1 &&
    v.length <= 32 &&
    v.every((x, i) => name(x) && (i === 0 || v[i - 1] < x))
  );
}
export function validMCPEndpoint(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const m = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{3,4})\/api\/mcp\/read$/.exec(v);
  return !!m && Number(m[1]) >= 1024 && Number(m[1]) <= 65535;
}
export function validMCPCredential(v: unknown): v is MCPCredential {
  try {
    const c = mcpObject(v, ["version", "endpoint", "token"]);
    return (
      c.version === 1 &&
      validMCPEndpoint(c.endpoint) &&
      typeof c.token === "string" &&
      /^[a-f0-9]{64}$/.test(c.token)
    );
  } catch {
    return false;
  }
}
export function decodeMCPGrant(value: unknown): MCPGrant {
  const v = mcpObject(
    value,
    ["id", "planId", "names", "expires", "configVersion", "status"],
    ["replacementStarted"],
  );
  if (
    !id(v.id) ||
    !id(v.planId) ||
    !names(v.names) ||
    !instant(v.expires) ||
    !version(v.configVersion) ||
    (Object.hasOwn(v, "replacementStarted") &&
      (v.replacementStarted !== true ||
        (v.status !== "expired" && v.status !== "revoked"))) ||
    !["active", "revoked", "expired", "invalidated"].includes(
      v.status as string,
    )
  )
    return bad();
  return {
    id: v.id,
    planId: v.planId as string,
    names: [...v.names],
    expires: v.expires,
    configVersion: v.configVersion,
    status: v.status as MCPGrant["status"],
    ...(v.replacementStarted === true
      ? { replacementStarted: true as const }
      : {}),
  };
}
export function decodeMCPList(value: unknown): MCPList {
  const v = mcpObject(
    value,
    ["processId", "observedAt", "available", "configVersion", "items"],
    ["reason", "ownerOffAvailable"],
  );
  const reason = v.reason,
    supported =
      reason === "mcp_native_local_required" ||
      reason === "mcp_disabled_by_owner" ||
      reason === "mcp_owner_off_unknown";
  if (
    !id(v.processId) ||
    !instant(v.observedAt) ||
    typeof v.available !== "boolean" ||
    !version(v.configVersion) ||
    !Array.isArray(v.items) ||
    v.items.length > 256 ||
    (Object.hasOwn(v, "ownerOffAvailable") && v.ownerOffAvailable !== true) ||
    (v.available ? Object.hasOwn(v, "reason") : !supported)
  )
    return bad();
  const items = v.items.map(decodeMCPGrant);
  if (
    new Set(items.map((i) => i.id)).size !== items.length ||
    new Set(items.map((i) => i.planId)).size !== items.length
  )
    return bad();
  const active = items.filter((i) => i.status === "active"),
    observedAt = mcpNanoseconds(v.observedAt);
  if (
    active.length > 64 ||
    ((reason === "mcp_disabled_by_owner" ||
      reason === "mcp_owner_off_unknown") &&
      active.length !== 0) ||
    active.some(
      (i) =>
        i.configVersion !== v.configVersion ||
        mcpNanoseconds(i.expires) <= observedAt,
    )
  )
    return bad();
  return {
    processId: v.processId,
    observedAt: v.observedAt,
    available: v.available,
    configVersion: v.configVersion,
    items,
    ...(supported ? { reason } : {}),
    ...(v.ownerOffAvailable === true
      ? { ownerOffAvailable: true as const }
      : {}),
  };
}
export function decodeMCPPlan(value: unknown): MCPPlan {
  const v = mcpObject(
    value,
    [
      "id",
      "operation",
      "configVersion",
      "names",
      "ttlSeconds",
      "audience",
      "expires",
      "grantExpires",
    ],
    ["sourceGrantId"],
  );
  if (
    !id(v.id) ||
    (Object.hasOwn(v, "sourceGrantId") && !id(v.sourceGrantId)) ||
    v.operation !== "mcp.grant.create" ||
    !version(v.configVersion) ||
    !names(v.names) ||
    !Number.isInteger(v.ttlSeconds) ||
    typeof v.ttlSeconds !== "number" ||
    v.ttlSeconds < 60 ||
    v.ttlSeconds > 600 ||
    !validMCPEndpoint(v.audience) ||
    !instant(v.expires) ||
    !instant(v.grantExpires) ||
    mcpNanoseconds(v.expires) > mcpNanoseconds(v.grantExpires)
  )
    return bad();
  return {
    id: v.id,
    operation: v.operation,
    configVersion: v.configVersion,
    names: [...v.names],
    ttlSeconds: v.ttlSeconds,
    audience: v.audience,
    expires: v.expires,
    grantExpires: v.grantExpires,
    ...(id(v.sourceGrantId) ? { sourceGrantId: v.sourceGrantId } : {}),
  };
}
export function decodeMCPReceipt(value: unknown): MCPReceipt {
  const v = mcpObject(value, [
    "id",
    "planId",
    "grantId",
    "operation",
    "status",
    "expires",
  ]);
  if (
    !id(v.id) ||
    !id(v.grantId) ||
    !instant(v.expires) ||
    !["succeeded", "unknown"].includes(v.status as string) ||
    !(v.operation === "mcp.grant.create"
      ? id(v.planId)
      : v.operation === "mcp.grant.revoke" && v.planId === "")
  )
    return bad();
  return {
    id: v.id,
    planId: v.planId as string,
    grantId: v.grantId,
    operation: v.operation as MCPReceipt["operation"],
    status: v.status as MCPReceipt["status"],
    expires: v.expires,
  };
}
export function decodeMCPOutcome(value: unknown): MCPOutcome {
  const v = mcpObject(value, ["receipt", "credential"]),
    receipt = decodeMCPReceipt(v.receipt);
  if (
    receipt.operation !== "mcp.grant.create" ||
    (v.credential !== null &&
      (!validMCPCredential(v.credential) || receipt.status !== "succeeded"))
  )
    return bad();
  return {
    receipt,
    credential:
      v.credential === null ? null : { ...(v.credential as MCPCredential) },
  };
}
export function decodeMCPAudit(value: unknown): MCPAudit {
  const v = mcpObject(value, ["grantId", "names", "expires", "configVersion"]);
  if (
    !id(v.grantId) ||
    !names(v.names) ||
    !instant(v.expires) ||
    !version(v.configVersion)
  )
    return bad();
  return {
    grantId: v.grantId,
    names: [...v.names],
    expires: v.expires,
    configVersion: v.configVersion,
  };
}
export function decodeMCPContext(value: unknown): MCPContext {
  const v = mcpObject(value, [
    "owner",
    "session",
    "identityVersion",
    "configVersion",
  ]);
  if (
    typeof v.owner !== "string" ||
    !v.owner ||
    v.owner.length > 128 ||
    typeof v.session !== "string" ||
    !v.session ||
    v.session.length > 128 ||
    !version(v.identityVersion) ||
    !version(v.configVersion)
  )
    return bad();
  return { ...v } as unknown as MCPContext;
}
export function sameMCPContext(a: MCPContext, b: MCPContext | null): boolean {
  return (
    !!b &&
    a.owner === b.owner &&
    a.session === b.session &&
    a.identityVersion === b.identityVersion &&
    a.configVersion === b.configVersion
  );
}
export function validateMCPRequest(action: MCPAction, value: unknown): void {
  if (action === "list") {
    if (value !== undefined) return bad();
    return;
  }
  if (action === "retire") {
    const v = mcpObject(value, ["version", "confirm"]);
    if (!version(v.version) || v.confirm !== true) return bad();
    return;
  }
  if (action === "preview") {
    const v = mcpObject(
      value,
      ["version", "names", "ttlSeconds"],
      ["sourceGrantId"],
    );
    if (
      !version(v.version) ||
      (Object.hasOwn(v, "sourceGrantId") && !id(v.sourceGrantId)) ||
      !names(v.names) ||
      typeof v.ttlSeconds !== "number" ||
      !Number.isInteger(v.ttlSeconds) ||
      v.ttlSeconds < 60 ||
      v.ttlSeconds > 600
    )
      return bad();
    return;
  }
  const v = mcpObject(
    value,
    action === "cancel"
      ? ["planId"]
      : action === "execute"
        ? ["planId", "key", "confirm"]
        : action === "revoke"
          ? ["grantId", "key", "confirm"]
          : ["planId", "key"],
  );
  if (
    action === "revoke"
      ? !id(v.grantId)
      : action === "receipt"
        ? !(v.planId === "" || id(v.planId))
        : !id(v.planId)
  )
    return bad();
  if (
    action !== "cancel" &&
    (typeof v.key !== "string" || !/^[a-zA-Z0-9_-]{16,128}$/.test(v.key))
  )
    return bad();
  if ((action === "execute" || action === "revoke") && v.confirm !== true)
    return bad();
}
export class MCPApproval {
  review: MCPPlan | null = null;
  revokeGrant: MCPGrant | null = null;
  private submitted: MCPRecovery | null = null;
  get unknown() {
    return this.submitted !== null;
  }
  get canExecute() {
    return !!(this.review || this.revokeGrant) && !this.unknown;
  }
  preview(value: unknown) {
    if (this.unknown) return bad();
    this.revokeGrant = null;
    this.review = decodeMCPPlan(value);
  }
  revoke(value: unknown) {
    if (this.unknown) return bad();
    this.review = null;
    this.revokeGrant = decodeMCPGrant(value);
  }
  invalidate() {
    this.review = null;
    this.revokeGrant = null;
  }
  dispatch(key: string, processId: string) {
    if (!id(processId) || !this.canExecute) return bad();
    this.submitted = this.review
      ? {
          operation: "mcp.grant.create",
          plan: decodeMCPPlan(this.review),
          key,
          processId,
        }
      : {
          operation: "mcp.grant.revoke",
          grant: decodeMCPGrant(this.revokeGrant),
          key,
          processId,
        };
    return this.recovery()!;
  }
  recovery(): MCPRecovery | null {
    const r = this.submitted;
    return !r
      ? null
      : r.operation === "mcp.grant.create"
        ? {
            operation: r.operation,
            plan: decodeMCPPlan(r.plan),
            key: r.key,
            processId: r.processId,
          }
        : {
            operation: r.operation,
            grant: decodeMCPGrant(r.grant),
            key: r.key,
            processId: r.processId,
          };
  }
  restore(value: MCPRecovery | null) {
    this.invalidate();
    this.submitted = null;
    if (value === null) return;
    if (!value || typeof value !== "object" || Array.isArray(value))
      return bad();
    const v = mcpObject(
      value,
      value.operation === "mcp.grant.create"
        ? ["operation", "plan", "key", "processId"]
        : ["operation", "grant", "key", "processId"],
    );
    if (
      !id(v.processId) ||
      typeof v.key !== "string" ||
      !/^[a-zA-Z0-9_-]{16,128}$/.test(v.key)
    )
      return bad();
    if (v.operation === "mcp.grant.create")
      this.submitted = {
        operation: v.operation,
        plan: decodeMCPPlan(v.plan),
        key: v.key,
        processId: v.processId,
      };
    else if (v.operation === "mcp.grant.revoke")
      this.submitted = {
        operation: v.operation,
        grant: decodeMCPGrant(v.grant),
        key: v.key,
        processId: v.processId,
      };
    else return bad();
  }
  matches(receipt: MCPReceipt) {
    const r = this.submitted;
    return (
      !!r &&
      receipt.operation === r.operation &&
      (r.operation === "mcp.grant.create"
        ? receipt.planId === r.plan.id &&
          receipt.expires === r.plan.grantExpires
        : receipt.planId === "" &&
          receipt.grantId === r.grant.id &&
          receipt.expires === r.grant.expires)
    );
  }
  settle(value: unknown) {
    const receipt = decodeMCPReceipt(value);
    if (!this.matches(receipt) || receipt.status !== "succeeded") return false;
    this.submitted = null;
    this.invalidate();
    return true;
  }
  rejectKnown() {
    this.submitted = null;
    this.invalidate();
  }
}

export type MCPRequest = (
  action: MCPAction,
  body: unknown,
  context: MCPContext,
  onDispatch?: () => void,
) => Promise<unknown>;

export interface MCPRecoveryState {
  pending: MCPRecovery | null;
  reduction: MCPRecovery | null;
  history: MCPRecovery[];
  retirementPending?: true;
}
export function cloneMCPRecovery(
  value: MCPRecovery | null,
): MCPRecovery | null {
  const a = new MCPApproval();
  a.restore(value);
  return a.recovery();
}
export function decodeMCPRecoveryState(value: unknown): MCPRecoveryState {
  const v = mcpObject(
    value,
    ["pending", "reduction", "history"],
    ["retirementPending"],
  );
  if (
    !Array.isArray(v.history) ||
    v.history.length > 64 ||
    (Object.hasOwn(v, "retirementPending") && v.retirementPending !== true)
  )
    return bad();
  return {
    pending: cloneMCPRecovery(v.pending as MCPRecovery | null),
    reduction: cloneMCPRecovery(v.reduction as MCPRecovery | null),
    ...(v.retirementPending === true
      ? { retirementPending: true as const }
      : {}),
    history: v.history.map((x) => {
      if (!x) return bad();
      return cloneMCPRecovery(x)!;
    }),
  };
}
// Nanosecond precision: Date.parse alone rounds the fractional boundary down.
export function mcpNanoseconds(value: string): bigint {
  if (!instant(value)) return bad();
  const m = /^(.*T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(
    value,
  )!;
  return (
    BigInt(Date.parse(m[1] + m[3])) * 1000000n +
    BigInt((m[2] ?? "").padEnd(9, "0"))
  );
}
export function mcpRiskEnded(recovery: MCPRecovery, list: MCPList): boolean {
  if (list.processId !== recovery.processId) return true;
  const expiry =
    recovery.operation === "mcp.grant.create"
      ? recovery.plan.grantExpires
      : recovery.grant.expires;
  if (mcpNanoseconds(list.observedAt) >= mcpNanoseconds(expiry)) return true;
  const item = list.items.find((v) =>
    recovery.operation === "mcp.grant.create"
      ? v.planId === recovery.plan.id
      : v.id === recovery.grant.id && v.planId === recovery.grant.planId,
  );
  const version =
    recovery.operation === "mcp.grant.create"
      ? recovery.plan.configVersion
      : recovery.grant.configVersion;
  return (
    !!item &&
    item.status !== "active" &&
    item.expires === expiry &&
    JSON.stringify(item.names) ===
      JSON.stringify(
        recovery.operation === "mcp.grant.create"
          ? recovery.plan.names
          : recovery.grant.names,
      ) &&
    item.configVersion === version
  );
}
export function mcpReductionMatches(
  recovery: MCPRecovery,
  item: MCPGrant,
): boolean {
  return (
    recovery.operation === "mcp.grant.create" &&
    recovery.plan.id === item.planId &&
    recovery.plan.grantExpires === item.expires &&
    JSON.stringify(recovery.plan.names) === JSON.stringify(item.names) &&
    recovery.plan.configVersion === item.configVersion
  );
}

// Validate new metadata before it enters any global State/history view. Secrets
// are never an accepted field of this owner-only metadata projection.
export function assertMCPAuditEntries(
  entries: unknown,
  owner: boolean,
  field: "action" | "operation" = "action",
): void {
  if (!Array.isArray(entries)) return bad();
  for (const raw of entries) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return bad();
    const r = raw as Record<string, unknown>;
    const cloudflare =
      typeof r[field] === "string" &&
      (r[field] as string).startsWith("ddns.cloudflare");
    if (cloudflare) {
      if (field === "operation") decodeCloudflareJob(r, "public");
      else decodeCloudflareAuditEntry(r);
    } else if (Object.hasOwn(r, "cloudflareDNS")) return bad();
    const mcp =
      typeof r[field] === "string" && (r[field] as string).startsWith("mcp.");
    if (mcp) {
      if (!owner || !Object.hasOwn(r, "mcpGrant")) return bad();
      if (r[field] !== "mcp.grant.create" && r[field] !== "mcp.grant.revoke")
        return bad();
      decodeMCPAudit(r.mcpGrant);
      if (field === "operation") decodeMCPJob(r);
      else decodeMCPAuditEntry(r);
    } else if (Object.hasOwn(r, "mcpGrant")) return bad();
  }
}
export function assertMCPStateBoundary(raw: unknown): void {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return bad();
  const s = raw as Record<string, unknown>;
  if (
    (Object.hasOwn(s, "schema") &&
      (!Number.isSafeInteger(s.schema) ||
        typeof s.schema !== "number" ||
        s.schema < 1 ||
        s.schema > 36)) ||
    (!Object.hasOwn(s, "schema") && Object.hasOwn(s, "canManageMCPGrants")) ||
    ([34, 35, 36].includes(s.schema as number) &&
      typeof s.canManageMCPGrants !== "boolean") ||
    (Object.hasOwn(s, "canManageMCPGrants") &&
      typeof s.canManageMCPGrants !== "boolean")
  )
    return bad();
  for (const key of [
    "mcp",
    "MCP",
    "mcpGrants",
    "MCPGrants",
    "credential",
    "token",
  ])
    if (Object.hasOwn(s, key)) return bad();
  assertCloudflareDNSStateBoundary(s);
  for (const field of ["jobs", "audit"])
    if (Array.isArray(s[field]))
      for (const row of s[field]) {
        if (
          row &&
          typeof row === "object" &&
          (Object.hasOwn(row, "cloudflareDNS") ||
            String(row.operation ?? row.action ?? "").startsWith(
              "ddns.cloudflare",
            ))
        ) {
          if (s.schema !== 35 && s.schema !== 36) return bad();
          if (
            field === "jobs" &&
            (!Number.isSafeInteger(s.version) ||
              row.version > (s.version as number))
          )
            return bad();
        }
      }
  const owner =
    [34, 35, 36].includes(s.schema as number) && s.canManageMCPGrants === true;
  for (const key of ["jobs", "audit"])
    if (Object.hasOwn(s, key))
      assertMCPAuditEntries(
        s[key],
        owner,
        key === "jobs" ? "operation" : "action",
      );
}

export function decodeMCPJob(
  value: unknown,
): ReceiptJob & { mcpGrant: MCPAudit } {
  const v = mcpObject(
    value,
    [
      "id",
      "planId",
      "operation",
      "actor",
      "digest",
      "status",
      "version",
      "at",
      "mcpGrant",
    ],
    ["code"],
  );
  if (
    !id(v.id) ||
    !(v.operation === "mcp.grant.create"
      ? id(v.planId)
      : v.operation === "mcp.grant.revoke" && v.planId === "") ||
    typeof v.actor !== "string" ||
    !/^actor-[a-f0-9]{24}$/.test(v.actor) ||
    typeof v.digest !== "string" ||
    !/^[a-f0-9]{64}$/.test(v.digest) ||
    !version(v.version) ||
    !instant(v.at) ||
    (v.status !== "succeeded" && v.status !== "unknown") ||
    (v.status === "succeeded" && Object.hasOwn(v, "code")) ||
    (Object.hasOwn(v, "code") &&
      v.code !== "persistence_uncertain" &&
      v.code !== "interrupted")
  )
    return bad();
  const metadata = decodeMCPAudit(v.mcpGrant);
  if (
    metadata.configVersion > v.version ||
    (v.operation === "mcp.grant.create" && metadata.configVersion !== v.version)
  )
    return bad();
  return { ...v, mcpGrant: metadata } as unknown as ReceiptJob & {
    mcpGrant: MCPAudit;
  };
}

export function decodeMCPAuditEntry(value: unknown): Record<string, unknown> {
  const v = mcpObject(value, [
    "id",
    "jobId",
    "actor",
    "service",
    "action",
    "status",
    "at",
    "mcpGrant",
  ]);
  if (
    typeof v.id !== "string" ||
    !/^event-[a-f0-9]{24}$/.test(v.id) ||
    typeof v.jobId !== "string" ||
    !/^job-[a-f0-9]{24}$/.test(v.jobId) ||
    typeof v.actor !== "string" ||
    !/^actor-[a-f0-9]{24}$/.test(v.actor) ||
    v.service !== "" ||
    (v.action !== "mcp.grant.create" && v.action !== "mcp.grant.revoke") ||
    (v.status !== "succeeded" && v.status !== "unknown") ||
    !instant(v.at)
  )
    return bad();
  return { ...v, mcpGrant: decodeMCPAudit(v.mcpGrant) };
}
