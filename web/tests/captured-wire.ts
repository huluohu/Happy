import { readFileSync as readPhysical } from "node:fs";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
// Independent constants pinned before envelope conversion. The envelope's own
// sha256 is metadata, never authority for replacing captured bytes.
const originalSHA256: Record<string, string> = {
  "cloudflare-config-generic-dto.json":
    "c60dc82c707f942348515eb40c3f769df1cf4440c9c1a13231cf8dd9ec8bd5db",
  "cloudflare-dns-task1-snapshot.json":
    "42bc6b2758bbd7e055de2fda1006dd4d1edde81ee6c07e4d09374b4e56494048",
  "cloudflare-public-execution-core.json":
    "cd6fdfd8eb4e1fdbf63ecb6a0719791c8e12639165d219b008538e794b3b4842",
  "cloudflare-http-tls/lost-response.json":
    "0188ab993e795583196f37ebb716c1f295771990d4af35aea487164ebfec7d4f",
  "cloudflare-http-tls/revoke.json":
    "e21984d08fec167e13da0f870729023365fdabdd3c7e632832dea93133e82405",
  "cloudflare-http-tls/verified-aaaa.json":
    "00a6bbd349462f0674fe7c1887c5bddf2afbf72eb425c45380063f50640d377f",
  "cloudflare-http-tls/verified.json":
    "887d4826fc7106b36ea1a5c89df6940f8bee1512e1235d8a4ee0080f72c6d48b",
};
export function decodeCapturedWire(
  bytes: Uint8Array,
  expected: string,
): Buffer {
  const invalid = (): never => {
    throw Error("captured_wire_invalid");
  };
  if (!/^[a-f0-9]{64}$/.test(expected) || bytes.length > 8 * 1024 * 1024)
    return invalid();
  const v: unknown = JSON.parse(Buffer.from(bytes).toString("utf8"));
  if (
    !v ||
    typeof v !== "object" ||
    Array.isArray(v) ||
    Object.keys(v).length !== 3 ||
    !("encoding" in v) ||
    !("sha256" in v) ||
    !("bodyBase64" in v) ||
    v.encoding !== "base64" ||
    v.sha256 !== expected ||
    typeof v.bodyBase64 !== "string"
  )
    return invalid();
  const raw = Buffer.from(v.bodyBase64, "base64");
  if (
    raw.toString("base64") !== v.bodyBase64 ||
    createHash("sha256").update(raw).digest("hex") !== expected
  )
    return invalid();
  return raw;
}
export function readFileSync(path: URL, encoding: "utf8"): string;
export function readFileSync(path: URL): Buffer;
export function readFileSync(path: URL, encoding?: "utf8"): Buffer | string {
  const physical = readPhysical(path),
    name =
      fileURLToPath(path).replaceAll("\\", "/").split("/fixtures/").at(-1) ??
      "",
    expected = originalSHA256[name];
  const raw = expected ? decodeCapturedWire(physical, expected) : physical;
  return encoding ? raw.toString(encoding) : raw;
}
