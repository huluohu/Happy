// Passkey wire grammar only. COSE algorithm IDs are signed integers; accepting
// them here does not authorize negative values in other DTO fields. Their closed
// decoders retain all field-specific bounds. No shared WoL/File grammar changes.
export function parsePasskeyJSON(raw: string, limit = 65536): unknown {
  const invalid = (): never => {
    throw new Error("passkey_invalid");
  };
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > 65536 ||
    raw.length > limit ||
    new TextEncoder().encode(raw).length > limit
  )
    return invalid();
  let i = 0;
  const whitespace = () => {
    while (/[\t\n\r ]/.test(raw[i] ?? "!")) i++;
  };
  const string = (): string => {
    const start = i++;
    while (i < raw.length) {
      const c = raw[i++]!;
      if (c === "\\") {
        i++;
        continue;
      }
      if (c === '"') {
        const decoded = JSON.parse(raw.slice(start, i)) as string;
        // Unicode-mode ranges match lone UTF-16 surrogates, not valid pairs.
        if (/[\uD800-\uDFFF]/u.test(decoded)) return invalid();
        return decoded;
      }
    }
    return invalid();
  };
  const value = (depth: number): void => {
    whitespace();
    const c = raw[i];
    if (c === '"') {
      string();
      return;
    }
    if (c === "{" || c === "[") {
      if (depth >= 16) return invalid();
      i++;
      const object = c === "{";
      const end = object ? "}" : "]";
      const keys = new Set<string>();
      whitespace();
      if (raw[i] === end) {
        i++;
        return;
      }
      for (;;) {
        if (object) {
          whitespace();
          if (raw[i] !== '"') return invalid();
          const key = string();
          if (keys.has(key)) return invalid();
          keys.add(key);
          whitespace();
          if (raw[i++] !== ":") return invalid();
        }
        value(depth + 1);
        whitespace();
        const next = raw[i++];
        if (next === end) return;
        if (next !== ",") return invalid();
      }
    }
    const start = i;
    while (i < raw.length && !/[\t\n\r ,}\]]/.test(raw[i]!)) i++;
    const token = raw.slice(start, i);
    if (/^(?:true|false|null)$/.test(token)) return;
    // No fractions, exponents, leading zeroes, plus sign, or negative zero.
    if (!/^(?:0|-?[1-9][0-9]*)$/.test(token)) return invalid();
    if (!Number.isSafeInteger(Number(token))) return invalid();
  };
  // Validate nesting before JSON.parse builds a graph. Byte bounds plus maximum
  // container depth bound both work and recursion, including malformed inputs.
  value(0);
  whitespace();
  if (i !== raw.length) return invalid();
  return JSON.parse(raw) as unknown;
}
