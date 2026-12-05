// The local reader and network transport share this strict, fail-closed wire
// boundary. This is a public configuration report, not an importable policy.
export type ServiceConfigJSONValue =
  | null
  | string
  | number
  | boolean
  | readonly ServiceConfigJSONValue[]
  | ServiceConfigObject;
export interface ServiceConfigObject {
  readonly [key: string]: ServiceConfigJSONValue;
}
export interface ServiceConfigService extends ServiceConfigObject {
  readonly name: string;
}
declare const decodedReport: unique symbol;
export interface ServiceConfigReport {
  readonly [decodedReport]: true;
  readonly version: number;
  readonly generatedAt: string;
  readonly names: readonly string[];
  readonly services: readonly ServiceConfigService[];
}
// Weak membership proves origin without retaining cleared local reports.
const reports = new WeakSet<object>();
export function isDecodedServiceConfigReport(
  value: unknown,
): value is ServiceConfigReport {
  return !!value && typeof value === "object" && reports.has(value);
}
const maximumBytes = 8 * 1024 * 1024;
const failed = () => new Error("Invalid service configuration report");
type Check = (value: unknown) => boolean;
const record = (
  v: unknown,
  required: string[],
  optional: string[] = [],
): v is Record<string, unknown> =>
  !!v &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  required.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
const string: Check = (v) => typeof v === "string";
const boolean: Check = (v) => typeof v === "boolean";
const integer: Check = (v) =>
  typeof v === "number" && Number.isSafeInteger(v) && !Object.is(v, -0);
const version: Check = (v) => integer(v) && (v as number) >= 0;
const name: Check = (v) =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(v);
const array =
  (check: Check, nullable = false): Check =>
  (v) =>
    (nullable && v === null) || (Array.isArray(v) && v.every(check));
const object =
  (
    required: Record<string, Check>,
    optional: Record<string, Check> = {},
  ): Check =>
  (v) =>
    record(v, Object.keys(required), Object.keys(optional)) &&
    Object.entries({ ...required, ...optional }).every(
      ([k, check]) => !Object.hasOwn(v, k) || check(v[k]),
    );
const strings = array(string),
  nullableStrings = array(string, true);
const dns = object(
  { resolver: string, addresses: nullableStrings },
  { family: string, preferIPv6: boolean, cnameChain: strings },
);
const spec = object(
  { name, listen: string, target: string, enabled: boolean },
  {
    kind: (v) =>
      string(v) && ["", "tcp", "udp", "http", "static"].includes(v as string),
    ...Object.fromEntries(
      [
        "site",
        "siteDigest",
        "upstreamScheme",
        "tlsRootPEM",
        "tlsServerName",
        "frontendProtocol",
        "httpAction",
        "httpRedirectURL",
        "httpRedirectQuery",
        "httpHost",
        "httpForwardHeaders",
        "httpPathPrefix",
      ].map((k) => [k, string]),
    ),
    ...Object.fromEntries(
      [
        "tcpMaxConnections",
        "tcpIdleSeconds",
        "udpIdleSeconds",
        "udpMaxSessions",
        "webSocketMaxSeconds",
        "httpRedirectStatus",
      ].map((k) => [k, integer]),
    ),
    webSocket: boolean,
    httpPreserveHost: boolean,
    httpStripPrefix: boolean,
    network: object(
      { mode: string, sourceCIDRs: nullableStrings, targetCIDR: string },
      { targetIPv6CIDR: string, httpAuthority: string },
    ),
    httpAuth: object(
      { version: string, mode: string },
      { excludedPaths: strings },
    ),
    staticPolicy: object(
      { version: string, cacheMode: string },
      {
        indexFiles: strings,
        notFoundFile: string,
        spaFallback: string,
        directoryListing: boolean,
      },
    ),
    backendDNS: dns,
    backendPool: object({
      mode: string,
      healthPath: string,
      intervalSeconds: integer,
      timeoutMillis: integer,
      targets: array(
        object({ target: string }, { tlsServerName: string, backendDNS: dns }),
        true,
      ),
    }),
    httpPlaintext: object({ mode: string, query: string }),
    httpCORS: object(
      { origins: nullableStrings, methods: nullableStrings },
      { requestHeaders: strings, exposeHeaders: strings },
    ),
    httpResponseHeaders: array(object({ name: string, value: string })),
    httpText: object({ version: string, status: integer, body: string }),
    httpTransfer: object({
      version: string,
      totalSeconds: integer,
      uploadSeconds: integer,
      responseHeaderSeconds: integer,
    }),
  },
);
const instant: Check = (v) => {
  if (
    typeof v !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(v)
  )
    return false;
  const stamp = Date.parse(v);
  return (
    Number.isFinite(stamp) &&
    new Date(stamp).toISOString().slice(0, 19) === v.slice(0, 19)
  );
};
function validateEnvelope(value: unknown) {
  if (
    !record(value, [
      "format",
      "formatVersion",
      "generatedAt",
      "version",
      "names",
      "services",
      "purpose",
      "restorable",
      "dependenciesIncluded",
    ]) ||
    value.format !== "happy-authorized-service-config" ||
    value.formatVersion !== 1 ||
    !instant(value.generatedAt) ||
    !version(value.version) ||
    value.purpose !== "review-and-migration-preparation" ||
    value.restorable !== false ||
    value.dependenciesIncluded !== false ||
    !Array.isArray(value.names) ||
    value.names.length < 1 ||
    value.names.length > 128 ||
    !value.names.every(name) ||
    !value.names.every((v, i, names) => i === 0 || names[i - 1] < v) ||
    !Array.isArray(value.services) ||
    value.services.length !== value.names.length ||
    !value.services.every(
      (v, i) => spec(v) && v.name === (value.names as string[])[i],
    )
  )
    throw failed();
}

// Run the bounded token pass BEFORE JSON.parse can allocate an object graph.
// Parsing individual key strings is safe here; complete JSON syntax is still
// checked by the final parse. Parsed Numbers alone lose rounding/underflow proof.
function parseStrictJSON(text: string): unknown {
  const stack: ({ keys: Set<string>; nextKey: boolean } | null)[] = [];
  let offset = 0;
  // Advance one cursor monotonically. In particular, a malformed string must
  // fail once, not restart a string-token search at each escaped inner quote.
  while (offset < text.length) {
    const start = offset,
      part = text[offset++]!,
      top = stack.at(-1);
    if (part === '"') {
      let closed = false;
      while (offset < text.length) {
        const character = text[offset++]!;
        if (character === "\\") offset++;
        else if (character === '"') {
          closed = true;
          break;
        }
      }
      if (!closed) throw failed();
      if (top?.nextKey) {
        const key = JSON.parse(text.slice(start, offset)) as string;
        if (top.keys.has(key)) throw failed();
        top.keys.add(key);
        top.nextKey = false;
      }
    } else if (part === "-" || (part >= "0" && part <= "9")) {
      while (text[offset]! >= "0" && text[offset]! <= "9") offset++;
      const number = text.slice(start, offset);
      // Fractions/exponents cannot pass the remaining character scan. Reject
      // -0, leading zeroes and unsafe integers before conversion loses proof.
      if (
        !/^(?:0|-?[1-9]\d*)$/.test(number) ||
        !Number.isSafeInteger(Number(number))
      )
        throw failed();
    } else if (part === "{" || part === "[") {
      if (stack.length >= 16) throw failed();
      stack.push(part === "{" ? { keys: new Set(), nextKey: true } : null);
    } else if (part === "}" || part === "]") stack.pop();
    else if (part === ",") {
      if (top) top.nextKey = true;
    } else if (part === ":" || " \t\r\n".includes(part)) continue;
    else if (text.startsWith("true", start)) offset = start + 4;
    else if (text.startsWith("false", start)) offset = start + 5;
    else if (text.startsWith("null", start)) offset = start + 4;
    else throw failed();
  }
  return JSON.parse(text) as unknown;
}

function freezeJSON(value: ServiceConfigJSONValue): void {
  if (!value || typeof value !== "object") return;
  Object.values(value).forEach(freezeJSON);
  Object.freeze(value);
}

export function parseServiceConfigReport(text: string): ServiceConfigReport {
  if (
    typeof text !== "string" ||
    text.length > maximumBytes ||
    new TextEncoder().encode(text).byteLength > maximumBytes
  )
    throw failed();
  const value = parseStrictJSON(text);
  validateEnvelope(value);
  // Validation establishes every field's JSON type. Freeze the exact decoded
  // representation; never normalize missing/null/defaults or configuration text.
  const report = value as ServiceConfigReport;
  freezeJSON(report as unknown as ServiceConfigObject);
  reports.add(report);
  return report;
}
