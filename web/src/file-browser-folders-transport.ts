import {
  APIError,
  authenticationTransaction,
  folderReadManagementRequest,
  managementHeaders,
} from "./api.ts";
import {
  initialFolderRead,
  reduceFolderRead,
  type FolderReadScope,
  type FolderReadState,
} from "./file-browser-folders-model.ts";

type ScopeStamp = Pick<
  FolderReadScope,
  "session" | "owner" | "identityVersion"
>;
const sameScope = (a: ScopeStamp, b: ScopeStamp) =>
  a.session === b.session &&
  a.owner === b.owner &&
  a.identityVersion === b.identityVersion;

/** Unmounted candidate controller. The owning caller supplies current authority;
 * no credential storage, path authority, automatic request or global logout. */
export function createFolderReadController(
  update: (state: FolderReadState) => void = () => {},
) {
  let state = initialFolderRead;
  let active:
    | { folder: string; abort: AbortController; done: Promise<void> }
    | undefined;
  let denied: ScopeStamp | undefined;
  const publish = (next: FolderReadState) => {
    if (state !== next) {
      state = next;
      update(state);
    }
  };
  return {
    get state() {
      return state;
    },
    setScope(scope: FolderReadScope | null) {
      if (scope && denied && !sameScope(scope, denied)) denied = undefined;
      const next = reduceFolderRead(state, {
        type: "scope",
        scope: scope && denied && sameScope(scope, denied) ? null : scope,
      });
      if (next !== state) {
        active?.abort.abort();
        active = undefined;
        publish(next);
      }
    },
    read(folder: string): Promise<void> {
      if (state.status === "hidden") return Promise.resolve();
      if (active?.folder === folder) return active.done;
      active?.abort.abort();
      active = undefined;
      const next = reduceFolderRead(state, { type: "request", folder });
      if (next.status !== "loading") {
        publish(next);
        return Promise.resolve();
      }
      const abort = new AbortController();
      const stampCurrent = () =>
        managementHeaders()["X-Happy-Session"] === next.scope.session;
      const owned = () =>
        !abort.signal.aborted &&
        state.status === "loading" &&
        state.ticket === next.ticket;
      const current = () => owned() && stampCurrent();
      const done = Promise.resolve().then(async () => {
        try {
          const value = await authenticationTransaction(
            () =>
              folderReadManagementRequest(
                folder,
                next.scope.session,
                abort.signal,
              ),
            current,
          );
          if (current())
            publish(
              reduceFolderRead(state, {
                type: "response",
                ticket: next.ticket,
                value,
              }),
            );
        } catch (e) {
          if (!current()) return;
          if (e instanceof APIError && e.message === "files_forbidden") {
            denied = next.scope;
            publish(initialFolderRead);
          } else
            publish(
              reduceFolderRead(state, { type: "failure", ticket: next.ticket }),
            );
        } finally {
          if (owned() && !stampCurrent()) publish(initialFolderRead);
          if (active?.abort === abort) active = undefined;
        }
      });
      active = { folder, abort, done };
      publish(next);
      return done;
    },
  };
}
