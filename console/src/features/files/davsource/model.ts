import { ApiError, request } from "../../../app/api";

/**
 * The folder library's external WebDAV source: where its files come from.
 * One upstream collection is registered once — its URL, the certificate
 * authority that signed it, and whether it may be reached over the private
 * LAN — and the catalog then switches between the sources on file.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export interface SourceStatus {
  configured: boolean;
  collection?: string;
  caSha256?: string;
  privateLan: boolean;
  privateIP?: string;
}

export interface SourcePlan {
  id: string;
  expires: string;
  collection: string;
  caSha256: string;
  privateLan: boolean;
  privateIP?: string;
}

function parseStatus(value: unknown): SourceStatus {
  const v = (value ?? {}) as Record<string, unknown>;
  if (typeof v.configured !== "boolean" || typeof v.privateLan !== "boolean")
    throw new Error("dav_source_input");
  if (!v.configured)
    return { configured: false, privateLan: v.privateLan === true };
  if (!isText(v.collection) || !isText(v.caSha256))
    throw new Error("dav_source_input");
  return {
    configured: true,
    collection: v.collection,
    caSha256: v.caSha256,
    privateLan: v.privateLan === true,
    privateIP: isText(v.privateIP) ? v.privateIP : undefined,
  };
}

export function fetchSourceStatus(): Promise<SourceStatus> {
  return request<unknown>("/api/files/dav-source/registry").then(parseStatus);
}

export interface CatalogSource {
  id: string;
  collection: string;
  caSha256: string;
  privateLan: boolean;
  privateIP?: string;
}

export interface SourceCatalog {
  active: string;
  revision: number;
  editable: boolean;
  sources: CatalogSource[];
}

export function fetchCatalog(): Promise<SourceCatalog> {
  return request<unknown>("/api/files/dav-source/registry/catalog").then(
    (value) => {
      const v = (value ?? {}) as Record<string, unknown>;
      if (
        !isText(v.active) ||
        !isCount(v.revision) ||
        typeof v.editable !== "boolean" ||
        !Array.isArray(v.sources)
      )
        throw new Error("dav_source_input");
      return {
        active: v.active,
        revision: v.revision,
        editable: v.editable,
        sources: (v.sources as Record<string, unknown>[]).map((row) => ({
          id: isText(row.id) ? row.id : "",
          collection: isText(row.collection) ? row.collection : "",
          caSha256: isText(row.caSha256) ? row.caSha256 : "",
          privateLan: row.privateLan === true,
          privateIP: isText(row.privateIP) ? row.privateIP : undefined,
        })),
      };
    },
  );
}

export interface SourceDraft {
  collection: string;
  caPEM: string;
  privateLan: boolean;
  privateIP?: string;
}

/** Asks the instance to reach out and vet one candidate upstream. */
export function previewSource(
  draft: SourceDraft,
  catalog: { revision: number; editable: boolean } | null,
): Promise<SourcePlan> {
  if (catalog) {
    // A live catalog registers through the catalog's own preview; its plan
    // nests the vetted source one level below the single-registry shape.
    return request<unknown>("/api/files/dav-source/registry/catalog/preview", {
      method: "POST",
      body: {
        operation: "add",
        collection: draft.collection,
        caPEM: draft.caPEM,
        privateLan: draft.privateLan,
        privateIP: draft.privateIP ?? "",
        sourceId: "",
      },
    }).then((value) => {
      const v = (value ?? {}) as Record<string, unknown>;
      const source = (v.source ?? {}) as Record<string, unknown>;
      return parseSourcePlan(
        {
          id: v.id,
          expires: v.expires,
          configured: false,
          collection: source.collection,
          caSha256: source.caSha256,
          privateLan: source.privateLan,
          privateIP: source.privateIP,
        },
        draft,
      );
    });
  }
  return request<unknown>("/api/files/dav-source/registry/preview", {
    method: "POST",
    body: draft,
  }).then((value) => parseSourcePlan(value, draft));
}

function parseSourcePlan(value: unknown, draft: SourceDraft): SourcePlan {
  const v = (value ?? {}) as Record<string, unknown>;
  if (
    !isText(v.id) ||
    !isText(v.expires) ||
    v.configured === true ||
    !isText(v.collection) ||
    v.collection !== draft.collection
  )
    throw new Error("dav_source_input");
  return {
    id: v.id,
    expires: v.expires,
    collection: v.collection,
    caSha256: isText(v.caSha256) ? v.caSha256 : "",
    privateLan: v.privateLan === true,
    privateIP: isText(v.privateIP) ? v.privateIP : undefined,
  };
}

/** Publishes the vetted source; the answer is the whole new state. */
export function commitSource(
  planId: string,
  catalog: { revision: number; editable: boolean } | null,
): Promise<unknown> {
  if (catalog) {
    return request<unknown>("/api/files/dav-source/registry/catalog/commit", {
      method: "POST",
      body: { planId, confirm: true },
    });
  }
  return request<unknown>("/api/files/dav-source/registry/commit", {
    method: "POST",
    body: { planId, confirm: true },
  });
}

/** Drops one registered source from the catalog. */
export function forgetSource(input: {
  sourceId: string;
  revision: number;
}): Promise<unknown> {
  return request<unknown>("/api/files/dav-source/registry/catalog/preview", {
    method: "POST",
    body: {
      operation: "forget",
      collection: "",
      caPEM: "",
      privateLan: false,
      privateIP: "",
      sourceId: input.sourceId,
    },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("dav_source_input");
    return request<unknown>("/api/files/dav-source/registry/catalog/commit", {
      method: "POST",
      body: { planId: v.id, confirm: true },
    });
  });
}

/** Makes one registered source the one in use. */
export function activateSource(input: {
  sourceId: string;
  revision: number;
}): Promise<unknown> {
  return request<unknown>("/api/files/dav-source/registry/catalog/preview", {
    method: "POST",
    body: {
      operation: "select",
      collection: "",
      caPEM: "",
      privateLan: false,
      privateIP: "",
      sourceId: input.sourceId,
    },
  }).then((value) => {
    const v = (value ?? {}) as Record<string, unknown>;
    if (!isText(v.id)) throw new Error("dav_source_input");
    return request<unknown>("/api/files/dav-source/registry/catalog/commit", {
      method: "POST",
      body: { planId: v.id, confirm: true },
    });
  });
}

export function cancelSourcePlan(planId: string): Promise<void> {
  return request("/api/files/dav-source/registry/catalog/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused source step says, in the interface's own words. */
export function davSourceProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "dav_registry_not_enabled":
      return "files.davsource.error.not_enabled";
    case "dav_source_already_registered":
      return "files.davsource.error.already_registered";
    case "dav_source_input":
    case "dav_source_collection_rejected":
      return "files.davsource.error.input";
    case "dav_registry_plan_stale":
    case "dav_catalog_changed":
    case "dav_catalog_conflict":
      return "files.davsource.error.stale";
    case "dav_registry_unconfirmed":
    case "dav_source_registration_durability_unconfirmed":
    case "dav_source_unavailable":
    case "dav_source_quota_unavailable":
      return "files.davsource.error.unavailable";
    case "dav_source_access_denied":
    case "dav_catalog_credentials":
      return "files.davsource.error.access";
    case "files_forbidden":
      return "files.davsource.error.forbidden";
  }
  return "common.error.generic";
}
