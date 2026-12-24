import { ApiError } from "../../../app/api";
import { serviceProblem } from "../../services/model";
import type { ServicesState, StoredSpec } from "../../services/model";

export type Provider = "fixture" | "cloudflare";

/**
 * One DNS record this instance keeps current: with the local test provider,
 * or a Cloudflare record updated through its API.
 */
export interface DDNSRecord {
  name: string;
  provider: Provider;
  enabled: boolean;
  /** The fixture provider's own host:port, or the record's name for Cloudflare. */
  summary: string;
  /** The address the record points at, as either family. */
  address: string;
  domain: string;
  ttl: number;
  credentialRef: string;
  zoneId: string;
  recordId: string;
  recordName: string;
  recordType: string;
  /** The service as stored, so a change sends back everything this page leaves alone. */
  spec: StoredSpec;
}

/** A ddns service carries exactly one provider's configuration and nothing else. */
export function isDDNS(spec: StoredSpec): boolean {
  return spec.kind === "ddns" && !!(spec.ddns || spec.cloudflareDNS);
}

function text(value: unknown, code: string): string {
  if (typeof value !== "string") throw new Error(code);
  return value;
}

export function parseRecord(spec: StoredSpec): DDNSRecord {
  if (spec.kind !== "ddns" || typeof spec.enabled !== "boolean")
    throw new Error("ddns_invalid");
  const base = {
    name: spec.name,
    enabled: spec.enabled,
    domain: "",
    ttl: 0,
    address: "",
    credentialRef: "",
    zoneId: "",
    recordId: "",
    recordName: "",
    recordType: "",
    spec,
  };
  const config = spec.ddns ?? spec.cloudflareDNS;
  if (!config || typeof config !== "object") throw new Error("ddns_invalid");
  const c = config as Record<string, unknown>;
  if (spec.ddns) {
    if (c.provider !== "fixture-v1") throw new Error("ddns_invalid");
    return {
      ...base,
      provider: "fixture",
      summary: text(c.endpoint, "ddns_invalid"),
      domain: text(c.domain, "ddns_invalid"),
      ttl: typeof c.ttl === "number" ? c.ttl : 0,
      address: (
        text(c.ipv4, "ddns_invalid") +
        " " +
        text(c.ipv6, "ddns_invalid")
      ).trim(),
    };
  }
  if (
    c.provider !== "cloudflare-v1" ||
    (c.recordType !== "A" && c.recordType !== "AAAA")
  )
    throw new Error("ddns_invalid");
  return {
    ...base,
    provider: "cloudflare",
    summary: text(c.recordName, "ddns_invalid"),
    domain: text(c.recordName, "ddns_invalid"),
    credentialRef: text(c.credentialRef, "ddns_invalid"),
    zoneId: text(c.zoneId, "ddns_invalid"),
    recordId: text(c.recordId, "ddns_invalid"),
    recordName: text(c.recordName, "ddns_invalid"),
    recordType: text(c.recordType, "ddns_invalid"),
    address: text(c.content, "ddns_invalid"),
  };
}

export function records(state: ServicesState): DDNSRecord[] {
  return state.services.filter(isDDNS).map(parseRecord);
}

export interface RecordDraft {
  provider: Provider;
  name: string;
  enabled: boolean;
  // fixture
  endpointHost: string;
  endpointPort: string;
  domain: string;
  ipv4: string;
  ipv6: string;
  ttl: string;
  // cloudflare
  credentialRef: string;
  zoneId: string;
  recordId: string;
  recordName: string;
  recordType: "A" | "AAAA";
  content: string;
}

export function newRecord(provider: Provider): RecordDraft {
  return {
    provider,
    name: "",
    enabled: false,
    endpointHost: "127.0.0.1",
    endpointPort: "",
    domain: "",
    ipv4: "",
    ipv6: "",
    ttl: "300",
    credentialRef: "",
    zoneId: "",
    recordId: "",
    recordName: "",
    recordType: "A",
    content: "",
  };
}

function split(endpoint: string): { host: string; port: string } {
  const cut = endpoint.lastIndexOf(":");
  return cut < 0
    ? { host: "", port: "" }
    : { host: endpoint.slice(0, cut), port: endpoint.slice(cut + 1) };
}

export function draftOfRecord(record: DDNSRecord): RecordDraft {
  const shared = {
    provider: record.provider,
    name: record.name,
    enabled: record.enabled,
    credentialRef: record.credentialRef,
    zoneId: record.zoneId,
    recordId: record.recordId,
    recordName: record.recordName,
    recordType: (record.recordType || "A") as "A" | "AAAA",
    content: record.address,
    domain: record.domain,
    ttl: record.ttl ? String(record.ttl) : "300",
  };
  if (record.provider === "cloudflare") {
    return {
      ...newRecord("cloudflare"),
      ...shared,
      ipv4: "",
      ipv6: "",
      endpointHost: "127.0.0.1",
      endpointPort: "",
    };
  }
  const { host, port } = split(record.summary);
  const isV6 = record.address.includes(":");
  return {
    ...newRecord("fixture"),
    ...shared,
    endpointHost: host,
    endpointPort: port,
    ipv4: !isV6 ? record.address : "",
    ipv6: isV6 ? record.address : "",
  };
}

export type Field =
  | "name"
  | "endpointPort"
  | "domain"
  | "address"
  | "ttl"
  | "credentialRef"
  | "zoneId"
  | "recordId"
  | "recordName"
  | "content";

/** A reason key under `network.ddns.problem`, by field. */
export type DraftProblems = Partial<Record<Field, string>>;

const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const portOf = (text: string): number | null =>
  /^\d{1,5}$/.test(text) ? Number(text) : null;
const validPort = (port: number | null): port is number =>
  port !== null && port >= 1024 && port <= 65535;
const hexID = /^[0-9a-f]{32}$/;
const ipv4 = (value: string): boolean => {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return false;
  const octets = value.split(".").map(Number);
  return (
    octets.every((n) => n <= 255) &&
    String(octets[0]) +
      "." +
      String(octets[1]) +
      "." +
      String(octets[2]) +
      "." +
      String(octets[3]) ===
      value &&
    !(
      octets[0] === 0 &&
      octets[1] === 0 &&
      octets[2] === 0 &&
      octets[3] === 0
    ) &&
    !(octets[0] === 224) &&
    !(octets[0] >= 240)
  );
};
// A canonical IPv6 address: colon-separated hex groups, one :: at most, no zone.
const ipv6 = (value: string): boolean =>
  /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){1,7}$/.test(value) &&
  (value.match(/::/g)?.length ?? 0) <= 1 &&
  !value.includes("%") &&
  /^[0-9a-f:]+$/.test(value) &&
  (value === "::" || /:[0-9a-f]/.test(value) || /^[0-9a-f]/.test(value)) &&
  !(value.startsWith("::ffff:") || value.startsWith("::ffff")) &&
  value === value.toLowerCase() &&
  /[0-9a-f]{1,4}/.test(value) &&
  (value.split("::").length === 2
    ? (value.split("::")[1]?.match(/[0-9a-f]{1,4}/g)?.length ?? 0) +
        (value.split("::")[0]?.match(/[0-9a-f]{1,4}/g)?.length ?? 0) <=
      7
    : (value.match(/[0-9a-f]{1,4}/g)?.length ?? 0) === 8);

const within = (text: string, low: number, high: number): boolean =>
  /^\d{1,5}$/.test(text) && Number(text) >= low && Number(text) <= high;

/**
 * What the server would refuse, seen before it is asked. `taken` holds the
 * names of the other services, `management` is this console's own address.
 */
export function draftProblems(
  draft: RecordDraft,
  taken: readonly string[],
  management: string,
  editing?: string,
): DraftProblems {
  const found: DraftProblems = {};
  if (!namePattern.test(draft.name)) found.name = "name_invalid";
  else if (draft.name !== editing && taken.includes(draft.name))
    found.name = "name_taken";

  if (draft.provider === "fixture") {
    const port = portOf(draft.endpointPort);
    if (!validPort(port)) found.endpointPort = "port_invalid";
    else if (`127.0.0.1:${port}` === management)
      found.endpointPort = "management_target";
    const labels = draft.domain.split(".");
    if (
      !draft.domain ||
      draft.domain.length > 253 ||
      labels.length < 2 ||
      !labels.every((part) => label.test(part))
    )
      found.domain = "domain_invalid";
    const has4 = ipv4(draft.ipv4);
    const has6 = ipv6(draft.ipv6);
    if (!draft.ipv4 && !draft.ipv6) found.address = "address_required";
    else if ((draft.ipv4 && !has4) || (draft.ipv6 && !has6))
      found.address = "address_invalid";
    if (!within(draft.ttl, 60, 86400)) found.ttl = "ttl_invalid";
  } else {
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(draft.credentialRef))
      found.credentialRef = "credential_invalid";
    if (!hexID.test(draft.zoneId)) found.zoneId = "id_invalid";
    if (!hexID.test(draft.recordId)) found.recordId = "id_invalid";
    const parts = draft.recordName.split(".");
    if (
      !draft.recordName ||
      draft.recordName.length > 253 ||
      !parts.every(
        (part) =>
          part.length > 0 &&
          part.length <= 63 &&
          !part.startsWith("-") &&
          !part.endsWith("-") &&
          /^[a-z0-9-]+$/.test(part),
      )
    )
      found.recordName = "record_invalid";
    const good =
      draft.recordType === "A" ? ipv4(draft.content) : ipv6(draft.content);
    if (!good) found.content = "content_invalid";
  }
  return found;
}

const endpoint = (host: string, port: string) =>
  host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;

/** The service to send for review: exactly what a ddns record carries. */
export function payload(draft: RecordDraft, original?: DDNSRecord): StoredSpec {
  const spec: Record<string, unknown> = { ...(original?.spec ?? {}) };
  for (const key of ["ddns", "cloudflareDNS"]) delete spec[key];
  if (draft.provider === "fixture") {
    spec.kind = "ddns";
    spec.name = draft.name;
    spec.enabled = draft.enabled;
    spec.ddns = {
      provider: "fixture-v1",
      endpoint: endpoint(draft.endpointHost, draft.endpointPort),
      domain: draft.domain,
      ipv4: draft.ipv4,
      ipv6: draft.ipv6,
      ttl: Number(draft.ttl),
    };
  } else {
    spec.kind = "ddns";
    spec.name = draft.name;
    spec.enabled = draft.enabled;
    spec.cloudflareDNS = {
      provider: "cloudflare-v1",
      credentialRef: draft.credentialRef,
      zoneId: draft.zoneId,
      recordId: draft.recordId,
      recordName: draft.recordName,
      recordType: draft.recordType,
      content: draft.content,
    };
  }
  return spec as StoredSpec;
}

export type ChangeField =
  | "name"
  | "provider"
  | "endpoint"
  | "domain"
  | "address"
  | "ttl"
  | "enabled"
  | "credentialRef"
  | "recordName"
  | "content";

export interface Change {
  field: ChangeField;
  before: string;
  after: string;
}

function shown(record: DDNSRecord): Record<ChangeField, string> {
  const fixture = record.provider === "fixture";
  return {
    name: record.name,
    provider: record.provider,
    endpoint: fixture ? record.summary : "",
    domain: record.domain,
    address: record.address,
    ttl: fixture ? String(record.ttl) : "",
    enabled: record.enabled ? "on" : "off",
    credentialRef: record.credentialRef,
    recordName: record.recordName,
    content: record.address,
  };
}

/** The fields a change alters, in the order the form shows them. */
/** What a refused record or action says, in the interface's own words. */
export function ddnsProblem(error: unknown): string {
  if (error instanceof ApiError) {
    const codes: Record<string, string> = {
      ddns_invalid: "services.error.ddns_invalid",
      ddns_limit: "services.error.ddns_limit",
      ddns_disabled: "services.error.ddns_disabled",
      ddns_unavailable: "services.error.ddns_unavailable",
      ddns_busy: "common.error.busy",
      ddns_reconcile_required: "services.error.ddns_reconcile_required",
      cloudflare_dns_invalid: "services.error.cloudflare_dns_invalid",
      cloudflare_dns_target_conflict:
        "services.error.cloudflare_dns_target_conflict",
      cloudflare_dns_busy: "common.error.busy",
      cloudflare_dns_unavailable: "services.error.unavailable",
      cloudflare_dns_read_failed: "services.error.unavailable",
      auto_check_unavailable: "services.error.auto_check_unavailable",
      auto_check_busy: "services.error.auto_check_busy",
      auto_check_capacity: "services.error.auto_check_busy",
      auto_check_expired: "services.error.plan_expired",
      auto_check_review_unavailable: "services.error.plan_expired",
      auto_check_review_already_enabled: "services.error.plan_expired",
    };
    if (codes[error.code]) return codes[error.code];
  }
  return serviceProblem(error);
}

export function changesOfRecords(
  before: DDNSRecord | null,
  after: DDNSRecord,
): Change[] {
  const was = before ? shown(before) : null;
  const now = shown(after);
  const order: ChangeField[] =
    after.provider === "fixture"
      ? ["name", "provider", "endpoint", "domain", "address", "ttl", "enabled"]
      : [
          "name",
          "provider",
          "credentialRef",
          "recordName",
          "content",
          "enabled",
        ];
  return order
    .filter(
      (field) =>
        now[field] !== "" && (was === null || was[field] !== now[field]),
    )
    .map((field) => ({
      field,
      before: was ? was[field] : "",
      after: now[field],
    }));
}
