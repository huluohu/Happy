import { managementHeaders } from "./api.ts";
import { parseFileJSON } from "./file-browser-model.ts";
import { validPrivateIPv4 as validDAVPrivateIP } from "./private-ipv4.ts";
export { validDAVPrivateIP };

export type DAVRegistryDraft = {
  collection: string;
  caPEM: string;
  privateLan: boolean;
  privateIP?: string;
};
export type DAVRegistryState = {
  configured: boolean;
  privateLan: boolean;
  privateIP?: string;
  collection?: string;
  caSha256?: string;
};
export type DAVRegistryReview = DAVRegistryState & {
  id: string;
  expires: string;
};
const base = "files/dav-source/registry";

async function request(
  suffix: string,
  session: string,
  lifetime: AbortSignal,
  payload?: DAVRegistryDraft | { planId: string; confirm: true },
) {
  const path = base + suffix;
  const headers = managementHeaders(path);
  if (!/^[a-f0-9]{64}$/.test(session) || headers["X-Happy-Session"] !== session)
    throw Error("files_forbidden");
  const cancel = new AbortController();
  const signal = AbortSignal.any([
    lifetime,
    AbortSignal.timeout(10_000),
    cancel.signal,
  ]);
  try {
    signal.throwIfAborted();
    const res = await fetch("/api/" + path, {
      method: payload === undefined ? "GET" : "POST",
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      headers:
        payload === undefined
          ? headers
          : { ...headers, "Content-Type": "application/json" },
      body: payload === undefined ? undefined : JSON.stringify(payload),
      signal,
    });
    signal.throwIfAborted();
    if (res.status === 404) throw Error("dav_registry_not_enabled");
    if (res.status === 403 || res.status === 401)
      throw Error("files_forbidden");
    if (res.status === 409) throw Error("dav_registry_conflict");
    if (res.status === 400) throw Error("dav_registry_invalid");
    const length = res.headers.get("Content-Length");
    if (
      res.status !== 200 ||
      res.headers.get("Content-Type") !== "application/json" ||
      !length ||
      !/^\d{1,4}$/.test(length) ||
      Number(length) > 8192
    )
      throw Error("dav_registry_unconfirmed");
    const text = await res.text();
    signal.throwIfAborted();
    if (new TextEncoder().encode(text).length !== Number(length))
      throw Error("dav_registry_unconfirmed");
    return parseFileJSON(text, 8192);
  } finally {
    cancel.abort();
  }
}

function state(value: unknown, preview = false): DAVRegistryState {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw Error("dav_registry_unconfirmed");
  const row = value as Record<string, unknown>;
  if (
    typeof row.configured !== "boolean" ||
    typeof row.privateLan !== "boolean" ||
    (row.privateIP !== undefined &&
      ((!row.configured && !preview) ||
        !row.privateLan ||
        !validDAVPrivateIP(row.privateIP))) ||
    Object.keys(row).some(
      (k) =>
        ![
          "configured",
          "privateLan",
          "privateIP",
          "collection",
          "caSha256",
          ...(preview ? ["id", "expires"] : []),
        ].includes(k),
    )
  )
    throw Error("dav_registry_unconfirmed");
  if (row.configured || preview) {
    if (
      typeof row.collection !== "string" ||
      !row.collection.startsWith("https://") ||
      row.collection.length > 2048 ||
      /[\p{Cc}]/u.test(row.collection) ||
      typeof row.caSha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(row.caSha256)
    )
      throw Error("dav_registry_unconfirmed");
    return {
      configured: row.configured,
      privateLan: row.privateLan,
      ...(typeof row.privateIP === "string"
        ? { privateIP: row.privateIP }
        : {}),
      collection: row.collection,
      caSha256: row.caSha256,
    };
  }
  return { configured: false, privateLan: row.privateLan };
}

export async function davRegistryStatus(session: string, signal: AbortSignal) {
  return state(await request("", session, signal));
}
export async function previewDAVRegistry(
  draft: DAVRegistryDraft,
  session: string,
  signal: AbortSignal,
): Promise<DAVRegistryReview> {
  const value = await request("/preview", session, signal, draft);
  const interpreted = state(value, true);
  const row = value as Record<string, unknown>;
  if (
    interpreted.configured ||
    interpreted.collection !== draft.collection ||
    interpreted.privateLan !== draft.privateLan ||
    interpreted.privateIP !== draft.privateIP ||
    typeof row.id !== "string" ||
    !/^[a-f0-9]{48}$/.test(row.id) ||
    typeof row.expires !== "string" ||
    !Number.isFinite(Date.parse(row.expires))
  )
    throw Error("dav_registry_unconfirmed");
  return { ...interpreted, id: row.id, expires: row.expires };
}
export async function commitDAVRegistry(
  planId: string,
  session: string,
  signal: AbortSignal,
) {
  if (!/^[a-f0-9]{48}$/.test(planId)) throw Error("dav_registry_invalid");
  return state(
    await request("/commit", session, signal, { planId, confirm: true }),
  );
}
