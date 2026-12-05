import { managementHeaders } from "./api.ts";

const readWrite = new Set(["preview", "commit", "cancel"]);
export interface LocalFolder {
  id: string;
  parent: string;
  name: string;
}
export interface LocalFolderListing {
  current: LocalFolder;
  children: LocalFolder[];
}
export async function openLocalFolder(
  parent: string,
  signal: AbortSignal,
): Promise<LocalFolderListing> {
  if (!/^(root|d-[0-9a-f]{32})$/.test(parent)) throw new Error("files_invalid");
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("missing_session");
  const r = await fetch("/api/files/folders?parent=" + parent, {
    signal,
    headers,
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
  });
  if (!r.ok) throw new Error("files_unavailable");
  return (await r.json()) as LocalFolderListing;
}
export async function fillRequest(
  action: "preview" | "commit" | "cancel",
  body: Record<string, string | boolean>,
  signal: AbortSignal,
) {
  if (!readWrite.has(action)) throw new Error("invalid_input");
  const headers = managementHeaders();
  if (!headers["X-Happy-Session"]) throw new Error("missing_session");
  const r = await fetch("/api/onedrive/upload/fill/" + action, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
  });
  const v = (await r.json().catch(() => ({}))) as { code?: string };
  if (!r.ok) throw new Error(v.code ?? "unknown");
  return v as unknown;
}
