import { decodeCloudflareDNSSpec } from "./cloudflare-dns-model.ts";
import {
  decodeCloudflareReview,
  type CloudflareReview,
} from "./cloudflare-operation-model.ts";
async function sha256(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}
// Go Spec field order, not caller object insertion order. All accepted fields
// are bounded ASCII; Go's HTML escaping cannot change these wire bytes.
export async function cloudflareConfigDigest(value: unknown): Promise<string> {
  const s = decodeCloudflareDNSSpec(value),
    c = s.cloudflareDNS;
  return sha256(
    JSON.stringify({
      cloudflareDNS: {
        provider: c.provider,
        credentialRef: c.credentialRef,
        zoneId: c.zoneId,
        recordId: c.recordId,
        recordName: c.recordName,
        recordType: c.recordType,
        content: c.content,
      },
      kind: s.kind,
      name: s.name,
      listen: s.listen,
      target: s.target,
      enabled: s.enabled,
    }),
  );
}
export async function cloudflareReviewDigest(
  value: CloudflareReview,
  configDigest: string,
): Promise<string> {
  const r = decodeCloudflareReview(value);
  return sha256(
    "happy.cloudflare.intent.v1\0" +
      JSON.stringify({
        operation: r.operation,
        service: r.service,
        version: r.version,
        intent: {
          provider: r.provider,
          credentialRef: r.credentialRef,
          zoneId: r.zoneId,
          recordId: r.recordId,
          recordName: r.recordName,
          recordType: r.recordType,
          before: r.before,
          after: r.after,
          configDigest,
        },
      }),
  );
}
