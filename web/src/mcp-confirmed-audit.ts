import {
  decodeMCPJob,
  type MCPReceipt,
  type MCPRecovery,
} from "./mcp-model.ts";

export interface MCPConfirmedAudit {
  receipt: MCPReceipt;
  names: string[];
  configVersion: number;
  processId: string;
}

// Retain the reviewed scope and public receipt only; the recovery key and
// one-time credential must never enter the audit viewer.
export function confirmedMCPAudit(
  receipt: MCPReceipt,
  original: MCPRecovery,
): MCPConfirmedAudit {
  const reviewed =
    original.operation === "mcp.grant.create" ? original.plan : original.grant;
  return {
    receipt: { ...receipt },
    names: [...reviewed.names],
    configVersion: reviewed.configVersion,
    processId: original.processId,
  };
}

export function matchMCPAudit(
  confirmed: MCPConfirmedAudit,
  candidates: unknown,
) {
  const { receipt, names, configVersion } = confirmed;
  if (receipt.status !== "succeeded" || !Array.isArray(candidates)) return null;
  const matches = candidates.filter(
    (row) => row && typeof row === "object" && row.id === receipt.id,
  );
  if (matches.length !== 1) return null;
  try {
    const job = decodeMCPJob(matches[0]);
    const meta = job.mcpGrant;
    return job.status === "succeeded" &&
      job.operation === receipt.operation &&
      job.planId === receipt.planId &&
      meta.grantId === receipt.grantId &&
      meta.expires === receipt.expires &&
      meta.configVersion === configVersion &&
      meta.names.length === names.length &&
      meta.names.every((name, index) => name === names[index])
      ? job
      : null;
  } catch {
    return null;
  }
}
