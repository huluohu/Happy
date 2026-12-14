import { validFileName, type FileItem } from "./file-browser-model.ts";

export type Folder = {
  id: string;
  parent: string;
  name: string;
  revision: number;
};
export type FolderView = {
  observation?: string;
  version: number;
  generation: number;
  current: Folder;
  children: Folder[];
  items: FileItem[];
  trash?: FileItem[];
  mountedMedia?: "mounted-media-v1";
};
export type FolderCreate = {
  parent: string;
  parentRevision: number;
  name: string;
  version: number;
  generation: number;
};

export type FolderRename = FolderCreate & {
  folder: string;
  folderRevision: number;
};

export function ownedFolderRenamePayload(input: FolderRename): FolderRename {
  const {
    parent,
    parentRevision,
    name,
    version,
    generation,
    folder,
    folderRevision,
  } = exact(input, [
    "parent",
    "parentRevision",
    "name",
    "version",
    "generation",
    "folder",
    "folderRevision",
  ]);
  const base = ownedFolderPayload({
    parent,
    parentRevision,
    name,
    version,
    generation,
  } as FolderCreate);
  if (
    !folderID(folder) ||
    folder === "root" ||
    folder === base.parent ||
    !integer(folderRevision) ||
    folderRevision > base.version
  )
    throw Error("files_invalid");
  return { ...base, folder, folderRevision };
}

export function ownedFolderRenamed(raw: unknown, input: FolderRename): Folder {
  const result = record(raw);
  if (
    result.id !== input.folder ||
    result.parent !== input.parent ||
    result.name !== input.name ||
    result.revision !== input.folderRevision + 1
  )
    throw Error("files_invalid");
  return result;
}

export type FolderMove = {
  from: string;
  to: string;
  folder: string;
  fromRevision: number;
  toRevision: number;
  folderRevision: number;
  version: number;
  generation: number;
};

export const folderID = (value: unknown): value is string =>
  typeof value === "string" && /^(root|d-[0-9a-f]{32})$/.test(value);
const integer = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

function exact(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(value, key))
  )
    throw Error("files_invalid");
  return value as Record<string, unknown>;
}

function record(raw: unknown): Folder {
  const { id, parent, name, revision } = exact(raw, [
    "id",
    "parent",
    "name",
    "revision",
  ]);
  if (
    !folderID(id) ||
    !integer(revision) ||
    !validFileName(name) ||
    (id === "root"
      ? parent !== "" || name !== "root"
      : !folderID(parent) || parent === id)
  )
    throw Error("files_invalid");
  return { id, parent: parent as string, name, revision };
}

export function ownedFolderView(raw: unknown, target: string): FolderView {
  const hasItems =
    raw !== null && typeof raw === "object" && Object.hasOwn(raw, "items");
  const hasTrash =
    raw !== null && typeof raw === "object" && Object.hasOwn(raw, "trash");
  const hasMountedMedia =
    raw !== null &&
    typeof raw === "object" &&
    Object.hasOwn(raw, "mountedMedia");
  const fields = ["version", "generation", "current", "children"];
  if (hasMountedMedia) fields.push("mountedMedia");
  if (hasItems) fields.push("items");
  if (hasTrash) fields.push("trash");
  const { version, generation, current, children, items, trash, mountedMedia } =
    exact(raw, fields);
  const owner = record(current);
  if (
    hasMountedMedia &&
    (mountedMedia !== "mounted-media-v1" || target === "root")
  )
    throw Error("files_invalid");
  const isMounted = hasMountedMedia;
  if (
    owner.id !== target ||
    !integer(version) ||
    !integer(generation) ||
    version > generation ||
    !Array.isArray(children) ||
    children.length >= version ||
    children.length > 63 ||
    owner.revision < children.length + 1 ||
    owner.revision > version
  )
    throw Error("files_invalid");
  const seen = new Set<string>();
  const rows = children.map((child) => {
    const item = record(child);
    if (item.parent !== target || item.id === "root" || seen.has(item.id))
      throw Error("files_invalid");
    seen.add(item.id);
    return item;
  });
  if (hasItems && (!Array.isArray(items) || items.length > 64))
    throw Error("files_invalid");
  const files = Array.isArray(items)
    ? items.map((file) => parseFolderItem(file, false, isMounted))
    : [];
  if (
    hasTrash &&
    (!Array.isArray(trash) || trash.length === 0 || trash.length > 64)
  )
    throw Error("files_invalid");
  const trashedFiles = Array.isArray(trash)
    ? trash.map((file) => parseFolderItem(file, true, isMounted))
    : [];
  const allFiles = [...files, ...trashedFiles];
  if (
    allFiles.length > 64 ||
    owner.revision < rows.length + allFiles.length + 1 ||
    new Set(allFiles.map((f) => f.id)).size !== allFiles.length ||
    allFiles.some((f) => f.revision > version)
  )
    throw Error("files_invalid");
  return {
    version,
    generation,
    current: owner,
    children: rows,
    items: files,
    ...(hasTrash ? { trash: trashedFiles } : {}),
    ...(isMounted ? { mountedMedia: "mounted-media-v1" as const } : {}),
  };
}

export function ownedFolderCreated(raw: unknown, input: FolderCreate): Folder {
  const created = record(raw);
  if (
    created.id === "root" ||
    created.parent !== input.parent ||
    created.name !== input.name ||
    created.revision !== 1
  )
    throw Error("files_invalid");
  return created;
}

export function ownedFolderPayload(input: FolderCreate): FolderCreate {
  const { parent, parentRevision, name, version, generation } = exact(input, [
    "parent",
    "parentRevision",
    "name",
    "version",
    "generation",
  ]);
  if (
    !folderID(parent) ||
    !integer(parentRevision) ||
    !integer(version) ||
    !integer(generation) ||
    version > generation ||
    parentRevision > version ||
    !validFileName(name)
  )
    throw Error("files_invalid");
  return { parent, parentRevision, name, version, generation };
}

export function ownedFolderMovePayload(input: FolderMove): FolderMove {
  const {
    from,
    to,
    folder,
    fromRevision,
    toRevision,
    folderRevision,
    version,
    generation,
  } = exact(input, [
    "from",
    "to",
    "folder",
    "fromRevision",
    "toRevision",
    "folderRevision",
    "version",
    "generation",
  ]);
  if (
    !folderID(from) ||
    !folderID(to) ||
    !folderID(folder) ||
    folder === "root" ||
    from === to ||
    folder === from ||
    folder === to ||
    !integer(version) ||
    !integer(generation) ||
    version > generation ||
    !integer(fromRevision) ||
    fromRevision > version ||
    !integer(toRevision) ||
    toRevision > version ||
    !integer(folderRevision) ||
    folderRevision > version
  )
    throw Error("files_invalid");
  return {
    from,
    to,
    folder,
    fromRevision,
    toRevision,
    folderRevision,
    version,
    generation,
  };
}

export function ownedFolderMoved(
  raw: unknown,
  input: FolderMove,
  name: string,
): Folder {
  const moved = record(raw);
  if (
    moved.id !== input.folder ||
    moved.parent !== input.to ||
    moved.name !== name ||
    moved.revision !== input.folderRevision + 1
  )
    throw Error("files_invalid");
  return moved;
}

export const MAX_FOLDER_UPLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_MOUNTED_MEDIA_BYTES = 32 * 1024 * 1024;
export function isMountedMedia(name: string, bytes: number): boolean {
  return (
    validFileName(name) &&
    /^.+\.(wav|mp4)$/i.test(name) &&
    Number.isSafeInteger(bytes) &&
    bytes > MAX_FOLDER_UPLOAD_BYTES &&
    bytes <= MAX_MOUNTED_MEDIA_BYTES
  );
}
export function ownedMountedMediaItem(raw: unknown): FileItem {
  const result = parseFolderItem(raw, false, true);
  if (!isMountedMedia(result.name, result.bytes)) throw Error("files_invalid");
  return result;
}
export function ownedMountedMediaSelection(
  view: FolderView | undefined,
  parent: string,
  current: FileItem,
): FileItem {
  return ownedMountedVisibilitySelection(view, parent, current, false);
}
export function ownedMountedTrashItem(raw: unknown): FileItem {
  const item = parseFolderItem(raw, true, true);
  if (!isMountedMedia(item.name, item.bytes)) throw Error("files_invalid");
  return item;
}
export function ownedMountedVisibilitySelection(
  view: FolderView | undefined,
  parent: string,
  current: FileItem,
  trashed: boolean,
): FileItem {
  const item = trashed
    ? ownedMountedTrashItem(current)
    : ownedMountedMediaItem(current);
  if (
    parent === "root" ||
    view?.mountedMedia !== "mounted-media-v1" ||
    view.current.id !== parent ||
    !(trashed ? (view.trash ?? []) : view.items).some(
      (row) =>
        row.id === item.id &&
        row.revision === item.revision &&
        row.sha256 === item.sha256 &&
        row.bytes === item.bytes &&
        row.name === item.name &&
        row.trashed === trashed,
    )
  )
    throw Error("files_invalid");
  return item;
}
export function isSameMountedMediaKind(
  original: FileItem,
  proposedName: string,
): boolean {
  const extension = (name: string) =>
    name.slice(name.lastIndexOf(".")).toLowerCase();
  return (
    isMountedMedia(original.name, original.bytes) &&
    isMountedMedia(proposedName, original.bytes) &&
    extension(original.name) === extension(proposedName)
  );
}
export function ownedMountedMediaDestination(
  raw: unknown,
  request: FolderCreate,
): Folder {
  const result = record(raw);
  if (
    result.id === "root" ||
    result.id !== request.parent ||
    result.revision !== request.parentRevision
  )
    throw Error("files_invalid");
  return result;
}
export function ownedFolderItem(raw: unknown): FileItem {
  return parseFolderItem(raw, false);
}
export function ownedFolderTrashItem(raw: unknown): FileItem {
  return parseFolderItem(raw, true);
}
function parseFolderItem(
  raw: unknown,
  expectedTrash: boolean,
  mounted = false,
): FileItem {
  const { id, name, bytes, sha256, revision, trashed } = exact(raw, [
    "id",
    "name",
    "bytes",
    "sha256",
    "revision",
    "trashed",
  ]);
  if (
    typeof id !== "string" ||
    !/^f-[0-9a-f]{32}$/.test(id) ||
    !validFileName(name) ||
    typeof bytes !== "number" ||
    !Number.isSafeInteger(bytes) ||
    Object.is(bytes, -0) ||
    bytes < 0 ||
    (bytes > MAX_FOLDER_UPLOAD_BYTES &&
      (!mounted || typeof name !== "string" || !isMountedMedia(name, bytes))) ||
    typeof sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(sha256) ||
    !integer(revision) ||
    trashed !== expectedTrash
  )
    throw Error("files_invalid");
  return { id, name, bytes, sha256, revision, trashed };
}

export type FolderMoveFile = Omit<FolderMove, "folder" | "folderRevision"> & {
  fileId: string;
  fileRevision: number;
};
export function ownedFolderMoveFilePayload(
  input: FolderMoveFile,
): FolderMoveFile {
  const {
    from,
    to,
    fileId,
    fromRevision,
    toRevision,
    fileRevision,
    version,
    generation,
  } = exact(input, [
    "from",
    "to",
    "fileId",
    "fromRevision",
    "toRevision",
    "fileRevision",
    "version",
    "generation",
  ]);
  if (
    !folderID(from) ||
    !folderID(to) ||
    from === to ||
    typeof fileId !== "string" ||
    !/^f-[0-9a-f]{32}$/.test(fileId) ||
    !integer(version) ||
    !integer(generation) ||
    version > generation ||
    !integer(fromRevision) ||
    fromRevision > version ||
    !integer(toRevision) ||
    toRevision > version ||
    !integer(fileRevision) ||
    fileRevision > version
  )
    throw Error("files_invalid");
  return {
    from,
    to,
    fileId,
    fromRevision,
    toRevision,
    fileRevision,
    version,
    generation,
  };
}

export type FolderRenameFile = Omit<FolderCreate, "name"> & {
  fileId: string;
  fileRevision: number;
  name: string;
};
export function ownedFolderRenameFilePayload(
  input: FolderRenameFile,
): FolderRenameFile {
  const {
    parent,
    fileId,
    fileRevision,
    parentRevision,
    version,
    generation,
    name,
  } = exact(input, [
    "parent",
    "fileId",
    "fileRevision",
    "parentRevision",
    "version",
    "generation",
    "name",
  ]);
  if (
    !folderID(parent) ||
    typeof fileId !== "string" ||
    !/^f-[0-9a-f]{32}$/.test(fileId) ||
    !integer(fileRevision) ||
    !integer(parentRevision) ||
    !integer(version) ||
    !integer(generation) ||
    fileRevision > version ||
    parentRevision > version ||
    version > generation ||
    !validFileName(name)
  )
    throw Error("files_invalid");
  return {
    parent,
    fileId,
    fileRevision,
    parentRevision,
    version,
    generation,
    name,
  };
}

export type FolderTrashFile = Omit<FolderRenameFile, "name">;
export function ownedFolderTrashPayload(
  input: FolderTrashFile,
): FolderTrashFile {
  const stamp = exact(input, [
    "parent",
    "parentRevision",
    "fileId",
    "fileRevision",
    "version",
    "generation",
  ]);
  const { parent, parentRevision, fileId, fileRevision, version, generation } =
    stamp;
  if (
    !folderID(parent) ||
    typeof fileId !== "string" ||
    !/^f-[0-9a-f]{32}$/.test(fileId) ||
    !integer(parentRevision) ||
    !integer(fileRevision) ||
    !integer(version) ||
    !integer(generation) ||
    parentRevision > version ||
    fileRevision > version ||
    version > generation
  )
    throw Error("files_invalid");
  return { parent, parentRevision, fileId, fileRevision, version, generation };
}
