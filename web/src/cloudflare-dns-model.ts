import type { Spec, CloudflareDNSConfig } from "./api.ts";
import { nativeIPv6 } from "./backend-address.ts";
const bad = (): never => {
  throw Error("cloudflare_dns_invalid");
};
function object(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((k) => Object.hasOwn(value, k))
  )
    return bad();
  return value as Record<string, unknown>;
}
export function touchesCloudflareDNS(value: unknown): boolean {
  return (
    !!value &&
    typeof value === "object" &&
    Object.hasOwn(value, "cloudflareDNS")
  );
}
// Decode the bounded RFC 3492 payload before consulting the browser URL mapper.
// URL host parsing alone accepts truncated ACE payloads on some engines.
function decodeACE(label: string): string | undefined {
  const input = label.slice(4),
    output: number[] = [];
  let pos = 0,
    n = 128,
    i = 0,
    bias = 72;
  const delimiter = input.lastIndexOf("-");
  if (delimiter >= 0) {
    for (const c of input.slice(0, delimiter)) output.push(c.charCodeAt(0));
    pos = delimiter + 1;
  }
  const adapt = (delta: number, points: number, first: boolean) => {
    delta = first ? Math.floor(delta / 700) : Math.floor(delta / 2);
    delta += Math.floor(delta / points);
    let k = 0;
    while (delta > 455) {
      delta = Math.floor(delta / 35);
      k += 36;
    }
    return k + Math.floor((36 * delta) / (delta + 38));
  };
  while (pos < input.length) {
    const old = i;
    let weight = 1;
    for (let k = 36; ; k += 36) {
      if (pos >= input.length) return;
      const c = input.charCodeAt(pos++);
      const digit =
        c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : 36;
      if (digit >= 36 || !Number.isSafeInteger(i + digit * weight)) return;
      i += digit * weight;
      const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < threshold) break;
      weight *= 36 - threshold;
      if (!Number.isSafeInteger(weight)) return;
    }
    const length = output.length + 1;
    bias = adapt(i - old, length, old === 0);
    n += Math.floor(i / length);
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return;
    i %= length;
    output.splice(i, 0, n);
    i++;
  }
  if (!output.length || output.every((c) => c < 128)) return;
  return String.fromCodePoint(...output);
}
export function cloudflareRecordName(value: string): boolean {
  if (
    !value ||
    value.length > 253 ||
    !value
      .split(".")
      .every(
        (label) =>
          label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
      )
  )
    return false;
  for (const label of value.split(".")) {
    if (!label.startsWith("xn--")) {
      // idna.Lookup enables CheckHyphens for ordinary labels too.
      if (label.length > 4 && label.slice(2, 4) === "--") return false;
      continue;
    }
    const decoded = decodeACE(label);
    if (!decoded) return false;
    // Go idna.Lookup checks these positions in the decoded UTF-8 label,
    // not JavaScript UTF-16 code units (for example é--a).
    const bytes = new TextEncoder().encode(decoded);
    if (bytes.length > 4 && bytes[2] === 45 && bytes[3] === 45) return false;
    // Canonical remapping is an additional check, not a substitute for ACE
    // decoding. The alphabetic suffix avoids URL numeric-host heuristics.
    try {
      if (new URL(`http://${decoded}.invalid/`).hostname !== `${label}.invalid`)
        return false;
    } catch {
      return false;
    }
  }
  return true;
}
export function validCloudflareContent(type: string, value: string): boolean {
  if (type === "A") {
    const xs = value.split(".");
    if (
      xs.length !== 4 ||
      !xs.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255)
    )
      return false;
    const first = Number(xs[0]);
    return value !== "0.0.0.0" && !(first >= 224 && first <= 239);
  }
  if (type !== "AAAA") return false;
  const n = nativeIPv6(value);
  return n !== undefined && n !== 0n && n >> 120n !== 255n;
}
export type CloudflareDNSSpec = Spec & {
  kind: "ddns";
  cloudflareDNS: CloudflareDNSConfig;
};
export function decodeCloudflareDNSSpec(value: unknown): CloudflareDNSSpec {
  const s = object(value, [
    "kind",
    "name",
    "enabled",
    "listen",
    "target",
    "cloudflareDNS",
  ]);
  const c = object(s.cloudflareDNS, [
    "provider",
    "credentialRef",
    "zoneId",
    "recordId",
    "recordName",
    "recordType",
    "content",
  ]);
  if (
    s.kind !== "ddns" ||
    typeof s.name !== "string" ||
    !/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(s.name) ||
    typeof s.enabled !== "boolean" ||
    s.listen !== "" ||
    s.target !== "" ||
    !Object.values(c).every((v) => typeof v === "string") ||
    c.provider !== "cloudflare-v1" ||
    !/^[a-z][a-z0-9-]{0,31}$/.test(c.credentialRef as string) ||
    !/^[a-f0-9]{32}$/.test(c.zoneId as string) ||
    !/^[a-f0-9]{32}$/.test(c.recordId as string) ||
    !cloudflareRecordName(c.recordName as string) ||
    !validCloudflareContent(c.recordType as string, c.content as string)
  )
    return bad();
  return structuredClone(s) as unknown as CloudflareDNSSpec;
}
export function assertCloudflareDNSStateBoundary(value: unknown): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const s = value as Record<string, unknown>;
  const check = (services: unknown) => {
    if (!Array.isArray(services)) return;
    const targets = new Set<string>();
    for (const spec of services) {
      if (!touchesCloudflareDNS(spec)) continue;
      if (s.schema !== 35 && s.schema !== 36) return bad();
      const decoded = decodeCloudflareDNSSpec(spec),
        target =
          decoded.cloudflareDNS.zoneId + ":" + decoded.cloudflareDNS.recordId;
      if (targets.has(target)) return bad();
      targets.add(target);
    }
  };
  check(s.services);
  if (Array.isArray(s.snapshots))
    for (const snapshot of s.snapshots)
      if (snapshot && typeof snapshot === "object") check(snapshot.services);
}
