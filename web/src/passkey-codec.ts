export const passkeyInvalid = (): never => {
  throw Error("passkey_invalid");
};
export const passkeyHex = (v: unknown, n: number): v is string =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
export const passkeyInteger = (
  v: unknown,
  min = 0,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  Number.isSafeInteger(v) && Number(v) >= min && Number(v) <= max;
export function passkeyObject(
  v: unknown,
  required: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return passkeyInvalid();
  const o = v as Record<string, unknown>;
  if (
    Object.keys(o).some((k) => ![...required, ...optional].includes(k)) ||
    required.some((k) => !Object.hasOwn(o, k))
  )
    return passkeyInvalid();
  return o;
}
export const passkeyClone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
export function passkeyText(v: unknown, min: number, max: number): v is string {
  return (
    typeof v === "string" &&
    Array.from(v).length >= min &&
    Array.from(v).length <= max &&
    !/[\p{C}]/u.test(v)
  );
}
export function encodeBase64URL(buffer: ArrayBuffer): string {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength > 65536)
    return passkeyInvalid();
  const bytes = new Uint8Array(buffer);
  let raw = "";
  for (const byte of bytes) raw += String.fromCharCode(byte);
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
export function decodeBase64URL(
  value: unknown,
  min: number,
  max: number,
): Uint8Array<ArrayBuffer> {
  if (
    typeof value !== "string" ||
    !value ||
    value.length > Math.ceil((max * 4) / 3) ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  )
    return passkeyInvalid();
  let raw: string;
  try {
    raw = atob(
      value.replace(/-/g, "+").replace(/_/g, "/") +
        "=".repeat((4 - (value.length % 4)) % 4),
    );
  } catch {
    return passkeyInvalid();
  }
  if (raw.length < min || raw.length > max) return passkeyInvalid();
  const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  if (encodeBase64URL(bytes.buffer) !== value) return passkeyInvalid();
  return bytes;
}
export const passkeyInstant = (v: unknown): v is string =>
  typeof v === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$/.test(
    v,
  ) &&
  Number.isFinite(Date.parse(v));
export function passkeyOrigin(value: unknown): {
  origin: string;
  rpID: string;
} {
  if (typeof value !== "string" || value.length > 256) return passkeyInvalid();
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return passkeyInvalid();
  }
  if (
    u.origin !== value ||
    u.username ||
    u.password ||
    !u.hostname ||
    u.hostname !== u.hostname.toLowerCase() ||
    u.hostname.endsWith(".") ||
    !(
      u.protocol === "https:" ||
      (u.protocol === "http:" && u.hostname === "localhost")
    ) ||
    u.hostname.includes(":") ||
    /^\d+(?:\.\d+){3}$/.test(u.hostname)
  )
    return passkeyInvalid();
  return { origin: value, rpID: u.hostname };
}
