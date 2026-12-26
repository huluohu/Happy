import { ApiError, request } from "../../../app/api";

/** MCP grants: what the instance issues to MCP clients, revoked and retired. */

export interface MCPGrantView {
  id: string;
  names: string[];
  expires: string;
  status: string;
}

export interface MCPGrantList {
  available: boolean;
  reason?: string;
  ownerOffAvailable?: boolean;
  configVersion: number;
  items: MCPGrantView[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseGrantList(value: unknown): MCPGrantList {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).available !== "boolean" ||
    !Array.isArray((value as Record<string, unknown>).items)
  ) {
    throw new Error("mcp_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    available: v.available as boolean,
    reason: isText(v.reason) ? (v.reason as string) : undefined,
    ownerOffAvailable: v.ownerOffAvailable === true,
    configVersion: isCount(v.configVersion) ? v.configVersion : 0,
    items: (v.items as unknown[]).map((item) => {
      const i = item as Record<string, unknown>;
      return {
        id: isText(i.id) ? (i.id as string) : "",
        names: Array.isArray(i.names) ? (i.names as string[]) : [],
        expires: isText(i.expires) ? (i.expires as string) : "",
        status: isText(i.status) ? (i.status as string) : "",
      };
    }),
  };
}

export function fetchGrants(): Promise<MCPGrantList> {
  return request<unknown>("/api/mcp/grants").then(parseGrantList);
}

/** Reads a grant back by the key it was published with. */
export function grantReceipt(
  planId: string,
  key: string,
): Promise<MCPGrantOutcome> {
  return request<unknown>("/api/mcp/grants/receipt", {
    method: "POST",
    body: { planId, key },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      typeof (value as Record<string, unknown>).receipt !== "object"
    ) {
      throw new Error("mcp_invalid");
    }
    const v = value as Record<string, unknown>;
    const receipt = v.receipt as Record<string, unknown>;
    const credential = v.credential as Record<string, unknown> | undefined;
    return {
      grantId: isText(receipt.grantId) ? receipt.grantId : "",
      credential:
        credential && isText(credential.token)
          ? {
              version:
                typeof credential.version === "number" ? credential.version : 1,
              endpoint: isText(credential.endpoint) ? credential.endpoint : "",
              token: credential.token,
            }
          : null,
    };
  });
}

/** Drops a reviewed grant that was not published. */
export function cancelGrant(planId: string): Promise<void> {
  return request("/api/mcp/grants/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

export function revokeGrant(input: { grantId: string }): Promise<unknown> {
  return request("/api/mcp/grants/revoke", {
    method: "POST",
    body: {
      grantId: input.grantId,
      key: `${input.grantId}-console`,
      confirm: true,
    },
  });
}

export function retireMCP(version: number): Promise<unknown> {
  return request("/api/mcp/grants/retire", {
    method: "POST",
    body: { version, confirm: true },
  });
}

export interface MCPGrantPlan {
  id: string;
  names: string[];
  ttlSeconds: number;
  grantExpires: string;
}

/** Asks what one authorization would expose, and for how long. */
export function previewGrant(input: {
  version: number;
  names: string[];
  ttlSeconds: number;
}): Promise<MCPGrantPlan> {
  return request<unknown>("/api/mcp/grants/preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("mcp_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      names: Array.isArray(v.names) ? (v.names as string[]) : [],
      ttlSeconds: isCount(v.ttlSeconds) ? v.ttlSeconds : 0,
      grantExpires: isText(v.grantExpires) ? v.grantExpires : "",
    };
  });
}

export interface MCPCredential {
  version: number;
  endpoint: string;
  token: string;
}

export interface MCPGrantOutcome {
  grantId: string;
  credential: MCPCredential | null;
}

/** Publishes the reviewed authorization; the token is shown exactly once. */
export function executeGrant(
  planId: string,
  key: string,
): Promise<MCPGrantOutcome> {
  return request<unknown>("/api/mcp/grants/execute", {
    method: "POST",
    body: { planId, key, confirm: true },
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      typeof (value as Record<string, unknown>).receipt !== "object"
    ) {
      throw new Error("mcp_invalid");
    }
    const v = value as Record<string, unknown>;
    const receipt = v.receipt as Record<string, unknown>;
    const credential = v.credential as Record<string, unknown> | null;
    return {
      grantId: isText(receipt.grantId) ? receipt.grantId : "",
      credential:
        credential && isText(credential.endpoint) && isText(credential.token)
          ? {
              version:
                typeof credential.version === "number" ? credential.version : 1,
              endpoint: credential.endpoint,
              token: credential.token,
            }
          : null,
    };
  });
}

export function mcpProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "mcp_busy":
      return "common.error.busy";
    case "mcp_scope_denied":
      return "automation.mcp.error.scope_denied";
    case "mcp_grant_missing":
      return "automation.mcp.error.not_found";
    case "mcp_capacity":
      return "automation.mcp.error.capacity";
    case "mcp_invalidated":
    case "mcp_expired":
      return "automation.mcp.error.invalidated";
    case "config_conflict":
      return "services.error.plan_expired";
    case "mcp_unavailable":
      return "automation.mcp.error.unavailable";
  }
  return "common.error.generic";
}
