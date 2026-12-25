import { ApiError, request } from "../../../app/api";

/** DLNA: what the machine serves to LAN media players, and its folder source. */

export interface DLNAServiceState {
  name: string;
  revision: number;
  enabled: boolean;
  runtime: string;
  address?: string;
}

export interface DLNAStatus {
  version: number;
  services: DLNAServiceState[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseStatus(value: unknown): DLNAStatus {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).version) ||
    !Array.isArray((value as Record<string, unknown>).services)
  ) {
    throw new Error("dlna_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version: v.version as number,
    services: (v.services as unknown[]).map((service) => {
      const s = service as Record<string, unknown>;
      return {
        name: isText(s.name) ? (s.name as string) : "",
        revision: isCount(s.revision) ? (s.revision as number) : 0,
        enabled: s.enabled === true,
        runtime: isText(s.runtime) ? (s.runtime as string) : "",
        address: isText(s.address) ? (s.address as string) : undefined,
      };
    }),
  };
}

export function fetchDLNAStatus(): Promise<DLNAStatus> {
  return request<unknown>("/api/dlna/status").then(parseStatus);
}

export interface DLNAFolderView {
  current: { id: string; parent: string; name: string; revision: number };
  children: { id: string; name: string }[];
  items: {
    id: string;
    name: string;
    bytes: number;
    sha256: string;
    revision: number;
  }[];
  excluded: number;
  overLimit: boolean;
}

export function parseFolderView(value: unknown): DLNAFolderView {
  if (
    typeof value !== "object" ||
    value === null ||
    typeof (value as Record<string, unknown>).current !== "object"
  ) {
    throw new Error("dlna_invalid");
  }
  const v = value as Record<string, unknown>;
  const current = v.current as Record<string, unknown>;
  return {
    current: {
      id: isText(current.id) ? current.id : "",
      parent: isText(current.parent) ? current.parent : "",
      name: isText(current.name) ? current.name : "",
      revision: isCount(current.revision) ? current.revision : 0,
    },
    children: Array.isArray(v.children)
      ? (v.children as unknown[]).map((child) => {
          const c = child as Record<string, unknown>;
          return {
            id: isText(c.id) ? c.id : "",
            name: isText(c.name) ? c.name : "",
          };
        })
      : [],
    items: Array.isArray(v.items)
      ? (v.items as unknown[]).map((item) => {
          const i = item as Record<string, unknown>;
          return {
            id: isText(i.id) ? i.id : "",
            name: isText(i.name) ? i.name : "",
            bytes: isCount(i.bytes) ? i.bytes : 0,
            sha256: isText(i.sha256) ? i.sha256 : "",
            revision: isCount(i.revision) ? i.revision : 0,
          };
        })
      : [],
    excluded: isCount(v.excluded) ? v.excluded : 0,
    overLimit: v.overLimit === true,
  };
}

/** What a shared file announces to players; the instance allows these only. */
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

export function guessMIME(name: string): string {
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

export function browseFolder(id: string): Promise<DLNAFolderView> {
  return request<unknown>("/api/dlna/folder", {
    method: "POST",
    body: { id },
  }).then(parseFolderView);
}

export function stopPreview(input: {
  name: string;
  version: number;
}): Promise<{ id: string; digest: string }> {
  return request<unknown>("/api/dlna/stop-preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("dlna_invalid");
    }
    const v = value as Record<string, unknown>;
    return {
      id: v.id as string,
      digest: isText(v.digest) ? v.digest : "",
    };
  });
}

export function executeDLNA(planId: string, digest: string): Promise<unknown> {
  return request("/api/dlna/execute", {
    method: "POST",
    body: { planId, digest, key: `${planId}-console`, confirm: true },
  });
}

export function cancelDLNA(planId: string): Promise<void> {
  return request("/api/dlna/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** What a refused DLNA action says, in the interface's own words. */
export function dlnaProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "dlna_busy":
    case "files_busy":
    case "capacity":
      return "common.error.busy";
    case "dlna_invalid":
    case "dlna_resources_invalid":
    case "dlna_listener_invalid":
      return "devices.dlna.error.invalid";
    case "dlna_requires_stop":
      return "devices.dlna.error.requires_stop";
    case "dlna_device_in_use":
      return "devices.dlna.error.device_in_use";
    case "files_not_found":
      return "files.vault.error.not_found";
    case "dlna_folder_changed":
      return "files.folders.error.conflict";
    case "recovery_required":
      return "services.error.unavailable";
    case "tls_required":
      return "devices.dlna.error.tls_required";
    case "plan_missing":
    case "approval_binding":
    case "approval_expired":
    case "idempotency_conflict":
      return "services.error.plan_expired";
  }
  return "common.error.generic";
}
