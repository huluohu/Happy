import { validFileName } from "./file-browser-model.ts";

interface FolderSummary {
  readonly id: string;
  readonly name: string;
  readonly revision: number;
}

export interface FolderReadView {
  readonly protocol: 3;
  readonly generation: number;
  readonly folder: FolderSummary;
  readonly parent: string;
  readonly files: readonly (FolderSummary & { readonly bytes: number })[];
}

const directoryID = (v: unknown): v is string =>
  typeof v === "string" && /^d-[0-9a-f]{32}$/.test(v);
const fileID = (v: unknown): v is string =>
  typeof v === "string" && /^f-[0-9a-f]{32}$/.test(v);
const natural = (
  v: unknown,
  min: number,
  max = Number.MAX_SAFE_INTEGER,
): v is number =>
  typeof v === "number" &&
  Number.isSafeInteger(v) &&
  !Object.is(v, -0) &&
  v >= min &&
  v <= max;

function shape(
  input: unknown,
  keys: readonly string[],
): input is Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input))
    return false;
  const proto = Object.getPrototypeOf(input);
  if (proto !== Object.prototype && proto !== null) return false;
  return (
    Reflect.ownKeys(input).length === keys.length &&
    keys.every((key) => {
      const property = Object.getOwnPropertyDescriptor(input, key);
      return property?.enumerable === true && Object.hasOwn(property, "value");
    })
  );
}

/** Exact owned read projection only; this DTO confers no authority. */
export function decodeFolderRead(input: unknown): FolderReadView | null {
  if (
    !shape(input, ["protocol", "generation", "folder", "parent", "files"]) ||
    input.protocol !== 3 ||
    !natural(input.generation, 1)
  )
    return null;
  const { folder, parent, files } = input;
  if (
    !shape(folder, ["id", "name", "revision"]) ||
    !directoryID(folder.id) ||
    !validFileName(folder.name) ||
    !natural(folder.revision, 1) ||
    (parent !== "root" && !directoryID(parent)) ||
    parent === folder.id ||
    !Array.isArray(files) ||
    files.length > 64
  )
    return null;
  const decoded: (FolderSummary & { bytes: number })[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    if (
      !shape(file, ["id", "name", "revision", "bytes"]) ||
      !fileID(file.id) ||
      seen.has(file.id) ||
      !validFileName(file.name) ||
      !natural(file.revision, 1) ||
      !natural(file.bytes, 0, 16_777_216)
    )
      return null;
    seen.add(file.id);
    decoded.push({
      id: file.id,
      name: file.name,
      revision: file.revision,
      bytes: file.bytes,
    });
  }
  return {
    protocol: 3,
    generation: input.generation,
    folder: { id: folder.id, name: folder.name, revision: folder.revision },
    parent,
    files: decoded,
  };
}

export interface FolderReadScope {
  readonly protocol: number;
  readonly authorized: boolean;
  readonly active: boolean;
  readonly session: string;
  readonly owner: string;
  readonly identityVersion: number;
}

type ScopeStamp = Pick<
  FolderReadScope,
  "session" | "owner" | "identityVersion"
>;
type LiveRead = { readonly scope: ScopeStamp; readonly generation: number };
export type FolderReadState =
  | { readonly status: "hidden" }
  | (LiveRead & { readonly status: "idle" | "invalid" | "stale" | "error" })
  | (LiveRead & {
      readonly status: "loading";
      readonly folder: string;
      readonly ticket: symbol;
    })
  | (LiveRead & { readonly status: "ready"; readonly view: FolderReadView });
export type FolderReadEvent =
  | { readonly type: "scope"; readonly scope: FolderReadScope | null }
  | { readonly type: "request"; readonly folder: string }
  | {
      readonly type: "response";
      readonly ticket: symbol;
      readonly value: unknown;
    }
  | { readonly type: "failure"; readonly ticket: symbol };

export const initialFolderRead: FolderReadState = { status: "hidden" };

/** The owning view must feed live scope changes before accepting async results. */
export function reduceFolderRead(
  state: FolderReadState,
  event: FolderReadEvent,
): FolderReadState {
  if (event.type === "scope") {
    const next = event.scope;
    if (
      !next ||
      next.protocol !== 3 ||
      next.authorized !== true ||
      next.active !== true ||
      !next.session ||
      !next.owner ||
      !natural(next.identityVersion, 1)
    )
      return initialFolderRead;
    const { session, owner, identityVersion } = next;
    if (
      state.status !== "hidden" &&
      state.scope.session === session &&
      state.scope.owner === owner &&
      state.scope.identityVersion === identityVersion
    )
      return state;
    return {
      status: "idle",
      scope: { session, owner, identityVersion },
      generation: 0,
    };
  }
  if (state.status === "hidden") return state;
  const { scope, generation } = state;
  if (event.type === "request") {
    return directoryID(event.folder)
      ? {
          status: "loading",
          scope,
          generation,
          folder: event.folder,
          ticket: Symbol("folder read"),
        }
      : { status: "invalid", scope, generation };
  }
  if (state.status !== "loading" || event.ticket !== state.ticket) return state;
  if (event.type === "failure") return { status: "error", scope, generation };
  const view = decodeFolderRead(event.value);
  if (!view || view.folder.id !== state.folder)
    return { status: "invalid", scope, generation };
  if (view.generation < generation)
    return { status: "stale", scope, generation };
  return { status: "ready", scope, generation: view.generation, view };
}
