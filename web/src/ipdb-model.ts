import { nativeIPv6 } from "./backend-address.ts";

export {
  ReadEpoch as IPDBReadEpoch,
  PreviewGate as IPDBPreviewGate,
  type PreviewRequest as IPDBPreviewRequest,
} from "./request-gate.ts";

export function comparisonIPDBAddress(value: string): string | null {
  if (value.length > 64) return null;
  if (/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(value))
    return value.split(".").every((group) => Number(group) <= 255)
      ? value
      : null;
  if (!value.includes(":") || !/^[0-9a-f:]+$/i.test(value)) return null;
  try {
    // Literal-only parsing; constructing a URL here performs no I/O.
    const canonical = new URL(`http://[${value}]/`).hostname.slice(1, -1);
    return nativeIPv6(canonical) === undefined ? null : canonical;
  } catch {
    return null;
  }
}

export function comparisonIPDBInputs(text: string): string[] | null {
  if (text.length > 260) return null;
  const lines = text
    .trim()
    .split(/\r?\n/)
    .map((line) => line.trim());
  if (lines.length < 2 || lines.length > 4) return null;
  const values = lines.map(comparisonIPDBAddress);
  if (
    values.some((value) => value === null) ||
    new Set(values).size !== values.length
  )
    return null;
  return values as string[];
}
