// Numeric IPv6 checks only. URL parses a literal; this never resolves or sends.
export function nativeIPv6(raw: string): bigint | undefined {
  if (!/^[0-9a-f:]+$/.test(raw)) return;
  try {
    if (new URL(`http://[${raw}]/`).hostname !== `[${raw}]`) return;
  } catch {
    return;
  }
  const halves = raw.split("::");
  if (halves.length > 2) return;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const groups =
    halves.length === 2
      ? [
          ...left,
          ...Array<string>(8 - left.length - right.length).fill("0"),
          ...right,
        ]
      : left;
  if (groups.length !== 8) return;
  const value = groups.reduce(
    (n, g) => n * 65536n + BigInt(parseInt(g, 16)),
    0n,
  );
  if (value >> 32n === 65535n) return; // IPv4-mapped; never unmap into permission.
  return value;
}
export function localIPv6(value: bigint): boolean {
  return value === 1n || value >> 120n === 253n;
}
export function ipv6Prefix(raw: string): [bigint, bigint] | undefined {
  const [ip, bits, ...extra] = raw.split("/"),
    value = nativeIPv6(ip ?? ""),
    n = Number(bits);
  if (
    extra.length ||
    value === undefined ||
    !/^(0|[1-9]\d{0,2})$/.test(bits ?? "") ||
    n > 128
  )
    return;
  const size = 1n << BigInt(128 - n);
  if (
    value % size !== 0n ||
    !(raw === "::1/128" || (n >= 8 && value >> 120n === 253n))
  )
    return;
  return [value, size];
}
export function ipv6Endpoint(
  raw: string,
  standardHTTP = false,
  dns = false,
): [bigint, number] | undefined {
  const match = /^\[([^\]]+)\]:([1-9]\d{0,4})$/.exec(raw);
  if (!match) return;
  const value = nativeIPv6(match[1]!),
    port = Number(match[2]);
  if (
    value === undefined ||
    port > 65535 ||
    (port < 1024 &&
      !(standardHTTP && [80, 443].includes(port)) &&
      !(dns && port === 53))
  )
    return;
  return [value, port];
}
