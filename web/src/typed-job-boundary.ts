import { decodeCloudflareJob } from "./cloudflare-operation-model.ts";
import { decodeMCPJob } from "./mcp-model.ts";
import { decodeCloudflaredJob } from "./cloudflared-model.ts";
import { decodeDockerPublicJob } from "./docker-model.ts";
import { decodeDevicePublicJob } from "./device-identity-model.ts";
import { decodeTerminalPublicJob } from "./terminal-model.ts";
import { decodePasskeyReceiptJob } from "./passkey-model.ts";
import { decodeFTPPublicJob } from "./ftp-model.ts";
import { decodeWAFJob, WAF_OPERATION } from "./waf-job-model.ts";
import { decodeRcloneReceiptJob } from "./rclone-model.ts";
import { parseWebDAVJob } from "./webdav-model.ts";
import { decodeDLNAJob } from "./dlna-model.ts";
import { oidcReceiptJob } from "./oidc-model.ts";
import type { ReceiptJob } from "./receipt-proof.ts";
// undefined: a legacy family owned by its existing parser.
// null: recognized typed namespace, but not a valid installed operation/shape.
// A schema number alone never permits an unknown operation or field.
export function installedReceiptJob(
  value: unknown,
): ReceiptJob | null | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return undefined;
  const operation = (value as { operation?: unknown }).operation;
  if (typeof operation !== "string") return undefined;
  if (operation.startsWith("ddns.cloudflare")) {
    try {
      return decodeCloudflareJob(value, "public");
    } catch {
      return null;
    }
  }
  if (operation.startsWith("mcp.")) {
    try {
      return decodeMCPJob(value);
    } catch {
      return null;
    }
  }
  if (operation.startsWith("cloudflared.")) {
    try {
      return decodeCloudflaredJob(value);
    } catch {
      return null;
    }
  }
  if (operation.startsWith("docker.")) {
    try {
      return decodeDockerPublicJob(value);
    } catch {
      return null;
    }
  }
  if (operation.startsWith("identity.device.")) {
    try {
      return decodeDevicePublicJob(value);
    } catch {
      return null;
    }
  }
  if (operation.startsWith("terminal.")) {
    try {
      return decodeTerminalPublicJob(value);
    } catch {
      return null;
    }
  }
  if (/^(?:frp|smb|device)\./.test(operation)) return null;
  if (operation.startsWith("identity.passkey."))
    return decodePasskeyReceiptJob(value);
  if (operation.startsWith("ftp.")) return decodeFTPPublicJob(value);
  if (operation.startsWith("dlna.")) return decodeDLNAJob(value, true);
  if (operation.startsWith("identity.oidc."))
    return oidcReceiptJob(value, true);
  if (operation.startsWith("rclone.")) return decodeRcloneReceiptJob(value);
  if (operation.startsWith("webdav.")) {
    const j = parseWebDAVJob(value);
    return j &&
      (j.operation === "webdav.initialize" ||
        j.operation === "webdav.grant_reader") &&
      /^actor-[a-f0-9]{24}$/.test(j.actor)
      ? j
      : null;
  }
  if (operation.startsWith(WAF_OPERATION))
    return operation === WAF_OPERATION ? decodeWAFJob(value, true) : null;
  if (/^(?:rclone|webdav|waf)\./.test(operation)) return null;
  return undefined;
}
