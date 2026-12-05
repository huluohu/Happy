import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { validDAVPrivateIP } from "./files-dav-registry-api.ts";

export type DAVCatalogSource = {
  id: string;
  collection: string;
  caSha256: string;
  privateLan: boolean;
  privateIP?: string;
};
export type DAVCatalog = {
  active: string;
  revision: number;
  editable: boolean;
  sources: DAVCatalogSource[];
};
export type DAVCatalogDraft =
  | {
      operation: "add";
      collection: string;
      caPEM: string;
      privateLan: boolean;
      privateIP?: string;
    }
  | { operation: "select" | "forget"; sourceId: string };
export type DAVCatalogReview = {
  id: string;
  expires: string;
  operation: DAVCatalogDraft["operation"];
  revision: number;
  source: DAVCatalogSource;
};
export type DAVCatalogAuthority = { owner: string; session: string };

const base = "files/dav-source/registry/catalog";
const stamp = /^[a-f0-9]{64}$/;
const planID = /^[a-f0-9]{48}$/;
const id = /^dav-[a-f0-9]{32}$/;
const limit = 64 * 1024;
const uncertain = () => Error("dav_catalog_unconfirmed");

function object(value: unknown, required: string[], optional: string[] = []) {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw uncertain();
  const row = value as Record<string, unknown>;
  if (
    required.some((key) => !Object.hasOwn(row, key)) ||
    Object.keys(row).some(
      (key) => !required.includes(key) && !optional.includes(key),
    )
  )
    throw uncertain();
  return row;
}
function revision(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function source(value: unknown): DAVCatalogSource {
  // The native DTO omits privateIP for loopback and literal IP sources.
  const row = object(
    value,
    ["id", "collection", "caSha256", "privateLan"],
    ["privateIP"],
  );
  if (
    typeof row.id !== "string" ||
    !id.test(row.id) ||
    typeof row.collection !== "string" ||
    !row.collection.startsWith("https://") ||
    !row.collection.endsWith("/") ||
    row.collection.length > 2048 ||
    /[\p{Cc}]/u.test(row.collection) ||
    typeof row.caSha256 !== "string" ||
    !stamp.test(row.caSha256) ||
    typeof row.privateLan !== "boolean" ||
    (row.privateIP !== undefined &&
      (!row.privateLan || !validDAVPrivateIP(row.privateIP)))
  )
    throw uncertain();
  const endpoint = new URL(row.collection);
  if (
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash
  )
    throw uncertain();
  return {
    id: row.id,
    collection: row.collection,
    caSha256: row.caSha256,
    privateLan: row.privateLan,
    ...(typeof row.privateIP === "string" ? { privateIP: row.privateIP } : {}),
  };
}

function catalog(value: unknown): DAVCatalog {
  const row = object(value, ["active", "revision", "editable", "sources"]);
  if (
    typeof row.active !== "string" ||
    !revision(row.revision) ||
    typeof row.editable !== "boolean" ||
    !Array.isArray(row.sources) ||
    row.sources.length > 16
  )
    throw uncertain();
  const items = row.sources.map(source);
  if (
    (items.length === 0 &&
      (row.active !== "" || row.revision !== 0 || row.editable)) ||
    (items.length > 0 && !items.some((item) => item.id === row.active)) ||
    new Set(items.map((item) => item.collection)).size !== items.length ||
    items.some((item, i) => i > 0 && items[i - 1]!.id >= item.id)
  )
    throw uncertain();
  return {
    active: row.active,
    revision: row.revision,
    editable: row.editable,
    sources: items,
  };
}

async function request(
  suffix: "" | "/preview" | "/commit" | "/cancel",
  authority: DAVCatalogAuthority,
  lifetime: AbortSignal,
  body?: DAVCatalogDraft | { planId: string; confirm?: true },
) {
  const route = base + suffix;
  const headers = managementHeaders(route);
  if (
    !stamp.test(authority.owner) ||
    !stamp.test(authority.session) ||
    headers["X-Happy-Session"] !== authority.session
  )
    throw Error("files_forbidden");
  const local = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    local.signal,
    AbortSignal.timeout(10_000),
  ]);
  try {
    signal.throwIfAborted();
    const res = await fetch("/api/" + route, {
      method: body ? "POST" : "GET",
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      headers: {
        ...headers,
        "X-Happy-Owner": authority.owner,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal,
    });
    signal.throwIfAborted();
    if (res.status === 401 || res.status === 403)
      throw Error("files_forbidden");
    if (res.status === 404) throw Error("dav_registry_not_enabled");
    if (res.status === 400) throw Error("dav_registry_invalid");
    if (res.status === 409) throw Error("dav_registry_conflict");
    if (res.status !== 200) throw uncertain();
    const len = res.headers.get("Content-Length") ?? "";
    if (
      !/^[1-9][0-9]{0,4}$/.test(len) ||
      Number(len) > limit ||
      res.headers.get("Content-Type") !== "application/json" ||
      !res.body
    )
      throw uncertain();
    const size = Number(len);
    const bytes = new Uint8Array(size);
    const reader = res.body.getReader();
    let seen = 0;
    try {
      for (;;) {
        const item = await reader.read();
        signal.throwIfAborted();
        if (item.done) break;
        if (!item.value.length || item.value.length > size - seen)
          throw uncertain();
        bytes.set(item.value, seen);
        seen += item.value.length;
      }
    } finally {
      if (seen !== size) void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    if (seen !== size) throw uncertain();
    return parseFileJSON(
      new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      limit,
    );
  } finally {
    local.abort();
  }
}

export async function loadDAVCatalog(
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
) {
  return catalog(await request("", authority, signal));
}

export async function previewDAVCatalog(
  draft: DAVCatalogDraft,
  current: DAVCatalog,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
): Promise<DAVCatalogReview> {
  const row = object(await request("/preview", authority, signal, draft), [
    "id",
    "expires",
    "operation",
    "revision",
    "source",
  ]);
  const selected = source(row.source);
  if (
    typeof row.id !== "string" ||
    !planID.test(row.id) ||
    typeof row.expires !== "string" ||
    !Number.isFinite(Date.parse(row.expires)) ||
    row.operation !== draft.operation ||
    row.revision !== current.revision
  )
    throw uncertain();
  if (draft.operation === "add") {
    if (
      selected.collection !== draft.collection ||
      selected.privateLan !== draft.privateLan ||
      selected.privateIP !== draft.privateIP ||
      current.sources.some(
        (item) =>
          item.id === selected.id || item.collection === selected.collection,
      )
    )
      throw uncertain();
  } else if (
    draft.sourceId === current.active ||
    selected.id !== draft.sourceId ||
    !current.sources.some((item) => same(item, selected))
  ) {
    throw uncertain();
  }
  return {
    id: row.id,
    expires: row.expires,
    operation: draft.operation,
    revision: current.revision,
    source: selected,
  };
}

export async function commitDAVCatalog(
  id: string,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
) {
  if (!planID.test(id)) throw uncertain();
  return catalog(
    await request("/commit", authority, signal, { planId: id, confirm: true }),
  );
}
export async function cancelDAVCatalog(
  id: string,
  authority: DAVCatalogAuthority,
  signal: AbortSignal,
) {
  if (!planID.test(id)) throw uncertain();
  const row = object(
    await request("/cancel", authority, signal, { planId: id }),
    ["cancelled"],
  );
  if (row.cancelled !== true) throw uncertain();
}
const same = (a: DAVCatalogSource, b: DAVCatalogSource) =>
  a.id === b.id &&
  a.collection === b.collection &&
  a.caSha256 === b.caSha256 &&
  a.privateLan === b.privateLan &&
  a.privateIP === b.privateIP;

export function matchesDAVCatalogResult(
  plan: DAVCatalogReview,
  original: DAVCatalog,
  result: DAVCatalog,
) {
  if (
    !result.editable ||
    plan.revision !== original.revision ||
    result.revision !== original.revision + 1 ||
    result.active !==
      (plan.operation === "select" ? plan.source.id : original.active)
  )
    return false;
  const expected =
    plan.operation === "add"
      ? [...original.sources, plan.source]
      : plan.operation === "forget"
        ? original.sources.filter((row) => row.id !== plan.source.id)
        : original.sources;
  return (
    expected.length === result.sources.length &&
    expected.every((row) =>
      result.sources.some((current) => same(row, current)),
    )
  );
}
