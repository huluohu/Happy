import type { Job } from "./api.ts";
import type { FileItem } from "./file-browser-model.ts";
import { ownedFolderView, type FolderView } from "./owned-folders-model.ts";
export const DLNA_MIMES = [
  "audio/mpeg",
  "audio/mp4",
  "audio/flac",
  "audio/wav",
  "audio/ogg",
  "video/mp4",
  "video/mpeg",
  "video/webm",
  "image/jpeg",
  "image/png",
] as const;
export const DLNA_FOLDER_MAX = 16;
export const DLNA_FOLDER_MAX_BYTES = 128 * 1024 * 1024;
const folderID = (v: unknown): v is string =>
  typeof v === "string" && /^d-[0-9a-f]{32}$/.test(v);
export interface DLNAFolderScope {
  mode: "exact-members";
  folderId: string;
  folderRevision: number;
}
export interface DLNASelection {
  folderId?: string;
  fileId: string;
  revision: number;
  sha256: string;
  title: string;
  mime: string;
}
export interface DLNAResource {
  ID: string;
  Version: string;
  Title: string;
  MIME: string;
  Size: number;
  ETag: string;
  Modified: string;
}
export interface DLNAConfig {
  Network: {
    InterfaceName: string;
    InterfaceIndex: number;
    InterfaceAddress: string;
    MulticastGroup: string;
  } | null;
  ApprovedNetworkDigest: string;
  DeviceID: string;
  FriendlyName: string;
  GroupByMediaType?: true;
  HTTPListen: string;
  AdvertiseURL: string;
  ApprovedShareID: string;
  ApprovedDigest: string;
  AllowedClients: string[];
  EventTargets: string[] | null;
  SSDP: {
    MulticastTTL: number;
    Multicast: boolean;
    Listen: string;
    NotifyTargets: string[] | null;
    MaxAge: number;
  } | null;
  Limits: {
    MaxSnapshotBytes: number;
    MaxItems: number;
    MaxConcurrent: number;
    MaxSOAPBytes: number;
    RequestTimeout: number;
    IdleTimeout: number;
  };
}
export interface DLNARequest {
  name: string;
  version: number;
  folderScope?: DLNAFolderScope;
  selections: DLNASelection[];
  config: DLNAConfig;
}
export interface DLNAReview {
  id: string;
  name: string;
  operation: "dlna.start" | "dlna.stop";
  version: number;
  configVersion: number;
  digest: string;
  expires: string;
  folderScope?: DLNAFolderScope;
  selections: DLNASelection[];
  resources: DLNAResource[];
  config: DLNAConfig;
}
export interface DLNAService {
  name: string;
  revision: number;
  enabled: boolean;
  runtime: string;
  address?: string;
  digest: string;
  folderScope?: DLNAFolderScope;
  selections: DLNASelection[];
  config: DLNAConfig;
}
export interface DLNAState {
  version: number;
  services: DLNAService[];
}
export interface DLNAContext {
  session: string;
  owner: string;
  identity: number;
  version: number;
  active: boolean;
  current: boolean;
  allowed: boolean;
  blocked: boolean;
}
/** Detached, read-only evidence. Never contains a reusable approval or execute key. */
export interface DLNAReceipt {
  module: "dlna";
  planId: string;
  digest: string;
  operation: "dlna.start" | "dlna.stop";
  name: string;
  version: number;
  moduleVersion: number;
  ownerStamp: string;
  identityVersion: number;
  resources: DLNAResource[];
  jobId: string;
  jobAt: string;
  state: "pending" | "unknown";
}
export interface DLNAEvidenceKey {
  module: "dlna";
  planId: string;
  digest: string;
  operation: "dlna.start" | "dlna.stop";
  version: number;
  moduleVersion: number;
  ownerStamp: string;
  identityVersion: number;
}
export interface DLNARecovery {
  receipts: DLNAReceipt[];
}
export interface DLNAForm {
  name: string;
  friendlyName: string;
  groupByMediaType: boolean;
  deviceId: string;
  listen: string;
  mode: "loopback" | "lan";
  interfaceName: string;
  interfaceIndex: string;
  interfaceAddress: string;
  cidrs: string;
  advertise: string;
  ssdp: boolean;
  ssdpListen: string;
  multicast: boolean;
  notifyTargets: string;
  eventTargets: string;
  maxAge: string;
  ttl: string;
  totalSeconds: string;
  idleSeconds: string;
  maxConcurrent: string;
  maxItems: string;
  maxBytes: string;
  soapBytes: string;
  folderScope: DLNAFolderScope | null;
  selected: {
    folderId?: string;
    id: string;
    revision: number;
    sha256: string;
    title: string;
    mime: string;
  }[];
}
export const dlnaCopy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
export function dlnaForm(source?: DLNAService): DLNAForm {
  const c = source?.config;
  return {
    name: source?.name ?? "",
    friendlyName: c?.FriendlyName ?? "Happy media",
    groupByMediaType: c?.GroupByMediaType === true,
    deviceId: c?.DeviceID ?? "",
    listen: c?.HTTPListen ?? "127.0.0.1:23020",
    mode: c?.Network ? "lan" : "loopback",
    interfaceName: c?.Network?.InterfaceName ?? "",
    interfaceIndex: c?.Network ? String(c.Network.InterfaceIndex) : "",
    interfaceAddress: c?.Network?.InterfaceAddress ?? "",
    cidrs: c?.AllowedClients.join("\n") ?? "127.0.0.1/32",
    advertise: c?.AdvertiseURL ?? "",
    ssdp: !!c?.SSDP,
    ssdpListen: c?.SSDP?.Listen ?? "127.0.0.1:23021",
    multicast: c?.SSDP?.Multicast ?? false,
    notifyTargets:
      c?.SSDP?.NotifyTargets?.filter((x) => x !== "239.255.255.250:1900").join(
        "\n",
      ) ?? "",
    eventTargets: c?.EventTargets?.join("\n") ?? "",
    maxAge: String((c?.SSDP?.MaxAge ?? 1800000000000) / 1e9),
    ttl: String(c?.SSDP?.MulticastTTL ?? 2),
    totalSeconds: String((c?.Limits.RequestTimeout ?? 7200000000000) / 1e9),
    idleSeconds: String((c?.Limits.IdleTimeout ?? 15000000000) / 1e9),
    maxConcurrent: String(c?.Limits.MaxConcurrent ?? 16),
    maxItems: String(c?.Limits.MaxItems ?? 8),
    maxBytes: String(c?.Limits.MaxSnapshotBytes ?? 134217728),
    soapBytes: String(c?.Limits.MaxSOAPBytes ?? 65536),
    folderScope: source?.folderScope ? dlnaCopy(source.folderScope) : null,
    selected:
      source?.selections.map((s) => ({
        ...(s.folderId ? { folderId: s.folderId } : {}),
        id: s.fileId,
        revision: s.revision,
        sha256: s.sha256,
        title: s.title,
        mime: s.mime,
      })) ?? [],
  };
}
const exact = (
  v: unknown,
  required: string[],
  optional: string[] = [],
): v is Record<string, unknown> =>
  !!v &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  required.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
const integer = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER) =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const hex = (v: unknown, n: number) =>
  typeof v === "string" && new RegExp(`^[a-f0-9]{${n}}$`).test(v);
const text = (v: unknown, max: number) =>
  typeof v === "string" &&
  v.length > 0 &&
  new TextEncoder().encode(v).length <= max &&
  !Array.from(v).some((c) => {
    const n = c.codePointAt(0)!;
    return (
      n < 32 ||
      n === 127 ||
      n === 65534 ||
      n === 65535 ||
      (n >= 55296 && n <= 57343)
    );
  });
const instant = (v: unknown) => {
  if (typeof v !== "string") return false;
  const m =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?Z$/.exec(v);
  if (!m) return false;
  const d = new Date(v);
  return (
    Number.isFinite(d.getTime()) &&
    d.getUTCFullYear() === Number(m[1]) &&
    d.getUTCMonth() + 1 === Number(m[2]) &&
    d.getUTCDate() === Number(m[3]) &&
    d.getUTCHours() === Number(m[4]) &&
    d.getUTCMinutes() === Number(m[5]) &&
    d.getUTCSeconds() === Number(m[6])
  );
};
const uuid = (v: unknown) =>
  typeof v === "string" &&
  /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(v);
const lines = (v: string) => v.split("\n").filter((x) => x !== "");
const number = (v: string, min: number, max: number) =>
  /^[1-9]\d*$/.test(v) && integer(Number(v), min, max);
function ipv4(v: string): number | null {
  const p = v.split(".");
  if (
    p.length !== 4 ||
    p.some(
      (x) => !/^\d{1,3}$/.test(x) || String(Number(x)) !== x || Number(x) > 255,
    )
  )
    return null;
  return p.reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
}
function prefix(v: string) {
  const p = v.split("/");
  if (
    p.length !== 2 ||
    !/^\d{1,2}$/.test(p[1]) ||
    Number(p[1]) > 32 ||
    String(Number(p[1])) !== p[1]
  )
    return null;
  const a = ipv4(p[0]);
  return a === null
    ? null
    : {
        ip: a,
        bits: Number(p[1]),
        host: p[0],
        mask:
          (Number(p[1]) === 0 ? 0 : 0xffffffff << (32 - Number(p[1]))) >>> 0,
      };
}
function privateIP(ip: number) {
  return (
    ip >>> 24 === 127 ||
    ip >>> 24 === 10 ||
    ip >>> 20 === 0xac1 ||
    ip >>> 16 === 0xc0a8
  );
}
function privatePrefix(v: string, host = false) {
  const p = prefix(v);
  if (!p || !privateIP(p.ip) || (!host && (p.ip & p.mask) >>> 0 !== p.ip))
    return false;
  const floor =
    p.ip >>> 24 === 127 || p.ip >>> 24 === 10
      ? 8
      : p.ip >>> 20 === 0xac1
        ? 12
        : 16;
  return p.bits >= floor;
}
function endpoint(v: string, low = false) {
  const m = /^([\d.]+):([1-9]\d*)$/.exec(v);
  if (
    !m ||
    ipv4(m[1]) === null ||
    !integer(Number(m[2]), low ? 1 : 1024, 65535)
  )
    return null;
  return { ip: ipv4(m[1])!, host: m[1], port: Number(m[2]) };
}
function validConfig(v: unknown, fresh = false): v is DLNAConfig {
  if (
    !exact(
      v,
      [
        "Network",
        "ApprovedNetworkDigest",
        "DeviceID",
        "FriendlyName",
        "HTTPListen",
        "AdvertiseURL",
        "ApprovedShareID",
        "ApprovedDigest",
        "AllowedClients",
        "EventTargets",
        "SSDP",
        "Limits",
      ],
      ["GroupByMediaType"],
    ) ||
    (Object.hasOwn(v, "GroupByMediaType") && v.GroupByMediaType !== true) ||
    !uuid(v.DeviceID) ||
    !text(v.FriendlyName, 128) ||
    typeof v.HTTPListen !== "string" ||
    !endpoint(v.HTTPListen) ||
    typeof v.AdvertiseURL !== "string" ||
    !Array.isArray(v.AllowedClients) ||
    v.AllowedClients.length < 1 ||
    v.AllowedClients.length > 8 ||
    !v.AllowedClients.every((x) => typeof x === "string" && privatePrefix(x)) ||
    new Set(v.AllowedClients).size !== v.AllowedClients.length
  )
    return false;
  const c = v as unknown as DLNAConfig;
  const listen = endpoint(c.HTTPListen)!;
  if (fresh) {
    if (
      c.ApprovedShareID !== "" ||
      c.ApprovedDigest !== "" ||
      c.ApprovedNetworkDigest !== ""
    )
      return false;
  } else if (
    !/^dlna-[a-f0-9]{48}$/.test(c.ApprovedShareID) ||
    !hex(c.ApprovedDigest, 64)
  )
    return false;
  if (
    !exact(c.Limits, [
      "MaxSnapshotBytes",
      "MaxItems",
      "MaxConcurrent",
      "MaxSOAPBytes",
      "RequestTimeout",
      "IdleTimeout",
    ]) ||
    !integer(c.Limits.MaxSnapshotBytes, 1, 2 ** 50) ||
    !integer(c.Limits.MaxItems, 1, 4096) ||
    !integer(c.Limits.MaxConcurrent, 1, 64) ||
    !integer(c.Limits.MaxSOAPBytes, 1024, 262144) ||
    !integer(c.Limits.RequestTimeout, 1000000, 86400000000000) ||
    !integer(c.Limits.IdleTimeout, 1000000, 60000000000)
  )
    return false;
  const target = (x: unknown) => {
    if (typeof x !== "string") return false;
    const a = endpoint(x, true);
    if (!a || !privateIP(a.ip)) return false;
    if (!c.Network) return a.host.startsWith("127.");
    const p = prefix(c.Network.InterfaceAddress)!;
    if ((a.ip & p.mask) >>> 0 !== (p.ip & p.mask) >>> 0) return false;
    if (
      p.bits < 31 &&
      (a.ip === (p.ip & p.mask) >>> 0 ||
        a.ip === ((p.ip & p.mask) | ~p.mask) >>> 0)
    )
      return false;
    return c.AllowedClients.some((raw) => {
      const n = prefix(raw)!;
      return (a.ip & n.mask) >>> 0 === n.ip;
    });
  };
  if (c.Network === null) {
    if (
      !listen.host.startsWith("127.") ||
      c.ApprovedNetworkDigest !== "" ||
      (c.AdvertiseURL !== "" && c.AdvertiseURL !== "http://" + c.HTTPListen) ||
      c.AllowedClients.some((x) => !x.startsWith("127."))
    )
      return false;
  } else {
    if (
      !exact(c.Network, [
        "InterfaceName",
        "InterfaceIndex",
        "InterfaceAddress",
        "MulticastGroup",
      ]) ||
      !text(c.Network.InterfaceName, 128) ||
      !integer(c.Network.InterfaceIndex, 1, 2147483647) ||
      typeof c.Network.InterfaceAddress !== "string" ||
      typeof c.Network.MulticastGroup !== "string" ||
      !privatePrefix(c.Network.InterfaceAddress, true) ||
      listen.host !== prefix(c.Network.InterfaceAddress)?.host ||
      c.AdvertiseURL !== "http://" + c.HTTPListen ||
      (!fresh && !hex(c.ApprovedNetworkDigest, 64))
    )
      return false;
    const subnet = prefix(c.Network.InterfaceAddress)!;
    if (
      c.AllowedClients.some((raw) => {
        const p = prefix(raw)!;
        return (
          p.bits < subnet.bits ||
          (p.ip & subnet.mask) >>> 0 !== (subnet.ip & subnet.mask) >>> 0
        );
      })
    )
      return false;
  }
  if (
    c.EventTargets !== null &&
    (!Array.isArray(c.EventTargets) ||
      c.EventTargets.length > 16 ||
      !c.EventTargets.every(target))
  )
    return false;
  if (c.SSDP !== null) {
    if (
      !exact(c.SSDP, [
        "MulticastTTL",
        "Multicast",
        "Listen",
        "NotifyTargets",
        "MaxAge",
      ]) ||
      typeof c.SSDP.Multicast !== "boolean" ||
      !integer(c.SSDP.MulticastTTL, 1, 2) ||
      !integer(c.SSDP.MaxAge, 2000000000, 86400000000000) ||
      typeof c.SSDP.Listen !== "string" ||
      !endpoint(c.SSDP.Listen)
    )
      return false;
    if (c.Network) {
      if (endpoint(c.SSDP.Listen)!.host !== listen.host) return false;
    } else if (
      !endpoint(c.SSDP.Listen)!.host.startsWith("127.") ||
      c.SSDP.Multicast
    )
      return false;
    if (
      c.SSDP.NotifyTargets !== null &&
      (!Array.isArray(c.SSDP.NotifyTargets) ||
        c.SSDP.NotifyTargets.length > 8 ||
        !c.SSDP.NotifyTargets.every(
          (x) =>
            (c.SSDP!.Multicast && x === "239.255.255.250:1900") || target(x),
        ))
    )
      return false;
    if (
      c.SSDP.Multicast &&
      (!c.Network ||
        c.Network.MulticastGroup !== "239.255.255.250:1900" ||
        endpoint(c.SSDP.Listen)!.port !== 1900 ||
        !c.SSDP.NotifyTargets?.includes("239.255.255.250:1900"))
    )
      return false;
  }
  if (c.Network && !c.SSDP?.Multicast && c.Network.MulticastGroup !== "")
    return false;
  return true;
}
function selections(v: unknown): v is DLNASelection[] {
  return (
    Array.isArray(v) &&
    v.length > 0 &&
    v.length <= (v[0]?.folderId ? DLNA_FOLDER_MAX : 8) &&
    new Set(v.map((x) => x?.fileId)).size === v.length &&
    v.every(
      (s) =>
        exact(
          s,
          ["fileId", "revision", "sha256", "title", "mime"],
          ["folderId"],
        ) &&
        s.folderId === v[0]?.folderId &&
        (s.folderId === undefined || folderID(s.folderId)) &&
        typeof s.fileId === "string" &&
        /^f-[a-f0-9]{32}$/.test(s.fileId) &&
        integer(s.revision, 1) &&
        hex(s.sha256, 64) &&
        text(s.title, 512) &&
        typeof s.mime === "string" &&
        (DLNA_MIMES as readonly string[]).includes(s.mime),
    )
  );
}
function validFolderScope(
  value: unknown,
  members: readonly { folderId?: string }[],
): value is DLNAFolderScope {
  return (
    exact(value, ["mode", "folderId", "folderRevision"]) &&
    value.mode === "exact-members" &&
    folderID(value.folderId) &&
    integer(value.folderRevision, 1) &&
    members.length > 0 &&
    members.every((member) => member.folderId === value.folderId)
  );
}
function resources(
  v: unknown,
  selected: DLNASelection[],
  items?: FileItem[],
): v is DLNAResource[] {
  return (
    Array.isArray(v) &&
    v.length === selected.length &&
    new Set(v.map((x) => x?.ID)).size === v.length &&
    v.every(
      (r) =>
        exact(r, [
          "ID",
          "Version",
          "Title",
          "MIME",
          "Size",
          "ETag",
          "Modified",
        ]) &&
        selected.some(
          (s) =>
            r.ID === s.fileId &&
            r.Version === s.sha256 &&
            r.ETag === s.sha256 &&
            r.Title === s.title &&
            r.MIME === s.mime,
        ) &&
        integer(r.Size, 0, 2 ** 50) &&
        instant(r.Modified) &&
        (!items ||
          items.some(
            (i) => i.id === r.ID && i.bytes === r.Size && i.sha256 === r.ETag,
          )),
    )
  );
}
function configFromForm(d: DLNAForm): DLNAConfig {
  // Loopback hides LAN controls. Only retain an explicit URL if it still
  // matches the local listener; otherwise the service uses that listener.
  // Keep visible targets subject to validation, and leave the draft intact.
  const multicast = d.mode === "lan" && d.ssdp && d.multicast;
  return {
    Network:
      d.mode === "lan"
        ? {
            InterfaceName: d.interfaceName,
            InterfaceIndex: Number(d.interfaceIndex),
            InterfaceAddress: d.interfaceAddress,
            MulticastGroup: multicast ? "239.255.255.250:1900" : "",
          }
        : null,
    ApprovedNetworkDigest: "",
    DeviceID: d.deviceId,
    FriendlyName: d.friendlyName,
    ...(d.groupByMediaType ? { GroupByMediaType: true as const } : {}),
    HTTPListen: d.listen,
    AdvertiseURL:
      d.mode === "lan" || d.advertise === "http://" + d.listen
        ? d.advertise
        : "",
    ApprovedShareID: "",
    ApprovedDigest: "",
    AllowedClients: lines(d.cidrs),
    EventTargets: lines(d.eventTargets).length ? lines(d.eventTargets) : null,
    SSDP: d.ssdp
      ? {
          MulticastTTL: Number(d.ttl),
          Multicast: multicast,
          Listen: d.ssdpListen,
          NotifyTargets: multicast
            ? ["239.255.255.250:1900", ...lines(d.notifyTargets)]
            : lines(d.notifyTargets).length
              ? lines(d.notifyTargets)
              : null,
          MaxAge: Number(d.maxAge) * 1e9,
        }
      : null,
    Limits: {
      MaxSnapshotBytes: Number(d.maxBytes),
      MaxItems: Number(d.maxItems),
      MaxConcurrent: Number(d.maxConcurrent),
      MaxSOAPBytes: Number(d.soapBytes),
      RequestTimeout: Number(d.totalSeconds) * 1e9,
      IdleTimeout: Number(d.idleSeconds) * 1e9,
    },
  };
}
export type DLNAField =
  | "name"
  | "friendlyName"
  | "deviceId"
  | "listen"
  | "resources"
  | "network"
  | "ssdp"
  | "limits";
export function dlnaField(
  d: DLNAForm,
  items: FileItem[],
  lanAllowed: boolean,
): DLNAField | null {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(d.name)) return "name";
  if (!text(d.friendlyName, 128)) return "friendlyName";
  if (!uuid(d.deviceId)) return "deviceId";
  if (!endpoint(d.listen)) return "listen";
  if (
    d.selected.length < 1 ||
    d.selected.length > (d.selected[0]?.folderId ? DLNA_FOLDER_MAX : 8) ||
    d.selected.some(
      (s) =>
        s.folderId !== d.selected[0]?.folderId ||
        (s.folderId !== undefined && !folderID(s.folderId)),
    ) ||
    (d.folderScope !== null && !validFolderScope(d.folderScope, d.selected)) ||
    new Set(d.selected.map((s) => s.id)).size !== d.selected.length ||
    d.selected.some(
      (s) =>
        !items.some(
          (i) =>
            i.id === s.id &&
            !i.trashed &&
            i.revision === s.revision &&
            i.sha256 === s.sha256,
        ) ||
        !text(s.title, 512) ||
        !(DLNA_MIMES as readonly string[]).includes(s.mime),
    )
  )
    return "resources";
  if (
    !number(d.maxBytes, 1, 2 ** 50) ||
    !number(d.maxItems, 1, 4096) ||
    !number(d.maxConcurrent, 1, 64) ||
    !number(d.soapBytes, 1024, 262144) ||
    !number(d.totalSeconds, 1, 86400) ||
    !number(d.idleSeconds, 1, 60) ||
    d.selected.length > Number(d.maxItems) ||
    (d.folderScope !== null &&
      items
        .filter((i) => d.selected.some((s) => s.id === i.id))
        .reduce((n, i) => n + i.bytes, 0) > DLNA_FOLDER_MAX_BYTES) ||
    items
      .filter((i) => d.selected.some((s) => s.id === i.id))
      .reduce((n, i) => n + i.bytes, 0) > Number(d.maxBytes)
  )
    return "limits";
  if (
    d.mode === "lan" &&
    (!lanAllowed ||
      !number(d.interfaceIndex, 1, 2147483647) ||
      !privatePrefix(d.interfaceAddress, true) ||
      !text(d.interfaceName, 128))
  )
    return "network";
  if (d.ssdp && (!number(d.maxAge, 2, 86400) || !number(d.ttl, 1, 2)))
    return "ssdp";
  if (!validConfig(configFromForm(d), true)) return d.ssdp ? "ssdp" : "network";
  return null;
}
export function dlnaPayload(
  d: DLNAForm,
  items: FileItem[],
  version: number,
  lanAllowed: boolean,
): DLNARequest {
  if (!integer(version) || dlnaField(d, items, lanAllowed))
    throw Error("dlna_invalid");
  return {
    name: d.name,
    version,
    ...(d.folderScope ? { folderScope: dlnaCopy(d.folderScope) } : {}),
    selections: d.selected.map((s) => {
      const item = items.find(
        (i) =>
          i.id === s.id &&
          !i.trashed &&
          i.revision === s.revision &&
          i.sha256 === s.sha256,
      )!;
      return {
        ...(s.folderId ? { folderId: s.folderId } : {}),
        fileId: item.id,
        revision: item.revision,
        sha256: item.sha256,
        title: s.title,
        mime: s.mime,
      };
    }),
    config: configFromForm(d),
  };
}
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (
    !a ||
    !b ||
    typeof a !== "object" ||
    typeof b !== "object" ||
    Array.isArray(a) !== Array.isArray(b)
  )
    return false;
  const x = a as Record<string, unknown>,
    y = b as Record<string, unknown>;
  return (
    Object.keys(x).length === Object.keys(y).length &&
    Object.keys(x).every((k) => Object.hasOwn(y, k) && same(x[k], y[k]))
  );
}
export function decodeDLNAState(v: unknown): DLNAState | null {
  if (
    !exact(v, ["version", "services"]) ||
    !integer(v.version) ||
    !Array.isArray(v.services) ||
    v.services.length > 16 ||
    new Set(v.services.map((x) => x?.name)).size !== v.services.length
  )
    return null;
  for (const r of v.services) {
    if (
      !exact(
        r,
        [
          "name",
          "revision",
          "enabled",
          "runtime",
          "digest",
          "selections",
          "config",
        ],
        ["address", "folderScope"],
      ) ||
      typeof r.name !== "string" ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(r.name) ||
      !integer(r.revision, 1, Number(v.version)) ||
      typeof r.enabled !== "boolean" ||
      !hex(r.digest, 64) ||
      typeof r.runtime !== "string" ||
      ![
        "stopped",
        "restart_locked",
        "listening",
        "starting",
        "stopping",
        "revoked",
        "cancelled",
        "closed",
        "failed",
      ].includes(r.runtime) ||
      !selections(r.selections) ||
      (Object.hasOwn(r, "folderScope") &&
        !validFolderScope(r.folderScope, r.selections)) ||
      !validConfig(r.config)
    )
      return null;
    if (
      r.address !== undefined &&
      (r.runtime !== "listening" ||
        r.address !== "http://" + r.config.HTTPListen)
    )
      return null;
  }
  return dlnaCopy(v as unknown as DLNAState);
}
export function decodeDLNAReview(
  v: unknown,
  request: DLNARequest,
  context: DLNAContext,
  version: number,
  items: FileItem[],
  stop?: DLNAService,
): DLNAReview | null {
  if (
    !exact(
      v,
      [
        "id",
        "name",
        "operation",
        "version",
        "configVersion",
        "digest",
        "expires",
        "selections",
        "resources",
        "config",
      ],
      ["folderScope"],
    ) ||
    !hex(v.id, 48) ||
    !hex(v.digest, 64) ||
    v.name !== request.name ||
    v.operation !== (stop ? "dlna.stop" : "dlna.start") ||
    v.version !== version ||
    v.configVersion !== context.version ||
    !instant(v.expires) ||
    Date.parse(String(v.expires)) <= Date.now() ||
    Date.parse(String(v.expires)) > Date.now() + 180000 ||
    !selections(v.selections) ||
    (Object.hasOwn(v, "folderScope") &&
      !validFolderScope(v.folderScope, v.selections)) ||
    !same(v.folderScope, stop ? stop.folderScope : request.folderScope) ||
    !validConfig(v.config) ||
    !resources(v.resources, v.selections, stop ? undefined : items)
  )
    return null;
  const config = dlnaCopy(v.config);
  if (!stop && config.ApprovedShareID !== "dlna-" + v.id) return null;
  if (stop) {
    if (!same(config, stop.config) || !same(v.selections, stop.selections))
      return null;
  } else {
    config.ApprovedShareID = "";
    config.ApprovedDigest = "";
    config.ApprovedNetworkDigest = "";
    if (
      !same(config, request.config) ||
      !same(v.selections, request.selections)
    )
      return null;
  }
  return dlnaCopy(v as unknown as DLNAReview);
}
/** Strict typed receipt decoder, also usable by shared public-state proofs.
 * publicActor=true requires the server's exact actor-24hex pseudonym. No opaque
 * module payloads, extra fields, contradictory codes or legacy operations pass.
 */
export function decodeDLNAJob(value: unknown, publicActor = false): Job | null {
  if (
    !exact(
      value,
      [
        "operation",
        "service",
        "planId",
        "id",
        "actor",
        "digest",
        "status",
        "version",
        "at",
      ],
      ["code"],
    ) ||
    (value.operation !== "dlna.start" && value.operation !== "dlna.stop") ||
    typeof value.service !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(value.service) ||
    !hex(value.planId, 48) ||
    !hex(value.id, 48) ||
    !hex(value.digest, 64) ||
    !integer(value.version) ||
    !text(value.actor, 256) ||
    (publicActor && !/^actor-[a-f0-9]{24}$/.test(String(value.actor))) ||
    !instant(value.at)
  )
    return null;
  const status = value.status,
    code = value.code;
  if (
    !(
      ((status === "running" || status === "succeeded") &&
        code === undefined) ||
      (status === "failed" &&
        (code === "dlna_listener_unavailable" ||
          (value.operation === "dlna.start" &&
            code === "dlna_folder_changed"))) ||
      (status === "unknown" &&
        (code === "interrupted" || code === "persistence_uncertain"))
    )
  )
    return null;
  return dlnaCopy(value as unknown as Job);
}
export function dlnaReceiptJob(
  receipt: DLNAReceipt | null,
  value: unknown,
  publicActor = false,
): Job | null {
  const job = decodeDLNAJob(value, publicActor);
  if (
    !receipt ||
    !job ||
    job.operation !== receipt.operation ||
    job.service !== receipt.name ||
    job.planId !== receipt.planId ||
    job.digest !== receipt.digest ||
    job.version !== receipt.version ||
    (receipt.jobId !== "" && job.id !== receipt.jobId) ||
    (receipt.jobAt !== "" && job.at !== receipt.jobAt)
  )
    return null;
  return job;
}

export function dlnaContextSame(a: DLNAContext, b: DLNAContext) {
  return (
    a.session === b.session &&
    a.owner === b.owner &&
    a.identity === b.identity &&
    a.version === b.version &&
    b.active &&
    b.current &&
    b.allowed
  );
}
export function dlnaGuessMIME(name: string): string {
  const extension = name.toLowerCase().split(".").at(-1);
  return (
    (
      {
        mp3: "audio/mpeg",
        m4a: "audio/mp4",
        flac: "audio/flac",
        wav: "audio/wav",
        ogg: "audio/ogg",
        mp4: "video/mp4",
        mpeg: "video/mpeg",
        webm: "video/webm",
        jpg: "image/jpeg",
        jpeg: "image/jpeg",
        png: "image/png",
      } as Record<string, string>
    )[extension ?? ""] ?? ""
  );
}

export type DLNAMediaCategory = "audio" | "video" | "image" | "other";
export function dlnaMediaCategory(name: string): DLNAMediaCategory {
  const guessed =
    name.lastIndexOf(".") > 0 ? dlnaGuessMIME(name).split("/")[0] : "";
  return guessed === "audio" || guessed === "video" || guessed === "image"
    ? guessed
    : "other";
}

export type DLNASourceFreshness =
  | "matches"
  | "changed"
  | "absent"
  | "unavailable";
export function dlnaSavedSourceFreshness(
  approved: DLNASelection,
  currentCatalog: readonly FileItem[] | null,
): DLNASourceFreshness {
  if (!currentCatalog) return "unavailable";
  const source = currentCatalog.find(
    (item) => !item.trashed && item.id === approved.fileId,
  );
  if (!source) return "absent";
  return source.revision === approved.revision &&
    source.sha256 === approved.sha256
    ? "matches"
    : "changed";
}
export function dlnaDetachedReceipt(
  review: DLNAReview,
  context: DLNAContext,
): DLNAReceipt {
  return {
    module: "dlna",
    planId: review.id,
    digest: review.digest,
    operation: review.operation,
    name: review.name,
    version: review.configVersion,
    moduleVersion: review.version,
    ownerStamp: context.owner,
    identityVersion: context.identity,
    resources: dlnaCopy(review.resources),
    jobId: "",
    jobAt: "",
    state: "pending",
  };
}
export function dlnaRestore(value: unknown): DLNAReceipt | null {
  if (
    !exact(value, ["receipt"]) ||
    !exact(value.receipt, [
      "module",
      "planId",
      "digest",
      "operation",
      "name",
      "version",
      "moduleVersion",
      "ownerStamp",
      "identityVersion",
      "resources",
      "jobId",
      "jobAt",
      "state",
    ])
  )
    return null;
  const r = value.receipt;
  if (
    r.module !== "dlna" ||
    !hex(r.planId, 48) ||
    !hex(r.digest, 64) ||
    (r.operation !== "dlna.start" && r.operation !== "dlna.stop") ||
    typeof r.name !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(r.name) ||
    !integer(r.version) ||
    !integer(r.moduleVersion) ||
    !text(r.ownerStamp, 512) ||
    !integer(r.identityVersion) ||
    typeof r.jobId !== "string" ||
    typeof r.jobAt !== "string" ||
    (r.jobId !== "" && !hex(r.jobId, 48)) ||
    (r.jobAt !== "" && !instant(r.jobAt)) ||
    (r.state !== "pending" && r.state !== "unknown") ||
    !Array.isArray(r.resources) ||
    r.resources.length < 1 ||
    r.resources.length > DLNA_FOLDER_MAX ||
    new Set(r.resources.map((x) => x?.ID)).size !== r.resources.length ||
    !r.resources.every(
      (x) =>
        exact(x, [
          "ID",
          "Version",
          "Title",
          "MIME",
          "Size",
          "ETag",
          "Modified",
        ]) &&
        typeof x.ID === "string" &&
        /^f-[a-f0-9]{32}$/.test(x.ID) &&
        hex(x.Version, 64) &&
        x.Version === x.ETag &&
        text(x.Title, 512) &&
        typeof x.MIME === "string" &&
        (DLNA_MIMES as readonly string[]).includes(x.MIME) &&
        integer(x.Size, 0, 2 ** 50) &&
        instant(x.Modified),
    ) ||
    new TextEncoder().encode(JSON.stringify(value)).length > 65536
  )
    return null;
  return { ...dlnaCopy(r as unknown as DLNAReceipt), state: "unknown" };
}

export function dlnaEvidenceKey(receipt: DLNAReceipt): DLNAEvidenceKey {
  return {
    module: "dlna",
    planId: receipt.planId,
    digest: receipt.digest,
    operation: receipt.operation,
    version: receipt.version,
    moduleVersion: receipt.moduleVersion,
    ownerStamp: receipt.ownerStamp,
    identityVersion: receipt.identityVersion,
  };
}
export function dlnaEvidenceSame(a: DLNAEvidenceKey, b: DLNAEvidenceKey) {
  return (
    a.module === b.module &&
    a.planId === b.planId &&
    a.digest === b.digest &&
    a.operation === b.operation &&
    a.version === b.version &&
    a.moduleVersion === b.moduleVersion &&
    a.ownerStamp === b.ownerStamp &&
    a.identityVersion === b.identityVersion
  );
}
export function restoreDLNARecovery(value: unknown): DLNAReceipt[] | null {
  if (value === null || value === undefined) return [];
  if (
    !exact(value, ["receipts"]) ||
    !Array.isArray(value.receipts) ||
    value.receipts.length > 16 ||
    new TextEncoder().encode(JSON.stringify(value)).length > 1048576
  )
    return null;
  const all: DLNAReceipt[] = [];
  for (const raw of value.receipts) {
    const receipt = dlnaRestore({ receipt: raw });
    if (!receipt || all.some((r) => r.planId === receipt.planId)) return null;
    all.push(receipt);
  }
  return all;
}

export type DLNAFolderView = FolderView & {
  excluded: number;
  overLimit: boolean;
};
export function decodeDLNAFolder(v: unknown, id: string): DLNAFolderView {
  const mounted =
    v !== null && typeof v === "object" && Object.hasOwn(v, "mountedMedia");
  if (
    (id !== "root" && !folderID(id)) ||
    !exact(v, [
      "version",
      "generation",
      "current",
      "children",
      "items",
      "excluded",
      "overLimit",
      ...(mounted ? ["mountedMedia"] : []),
    ]) ||
    typeof v.excluded !== "number" ||
    !integer(v.excluded, 0, 64) ||
    typeof v.overLimit !== "boolean"
  )
    throw Error("dlna_invalid");
  const { version, generation, current, children, items, excluded, overLimit } =
    v;
  const view = ownedFolderView(
    {
      version,
      generation,
      current,
      children,
      items,
      ...(mounted ? { mountedMedia: v.mountedMedia } : {}),
    },
    id,
  );
  if (
    view.items.some((item) => dlnaMediaCategory(item.name) === "other") ||
    overLimit !==
      (view.items.length > DLNA_FOLDER_MAX ||
        view.items.reduce((n, item) => n + item.bytes, 0) >
          DLNA_FOLDER_MAX_BYTES)
  )
    throw Error("dlna_invalid");
  return { ...view, excluded, overLimit };
}
