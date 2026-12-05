import {
  APIError,
  authenticationTransaction,
  folderMoveProofRequest,
  managementHeaders,
} from "./api.ts";
import {
  initialFolderMove,
  reduceFolderMove,
  type FolderMoveAuthority,
  type FolderMoveEvent,
  type FolderMoveState,
} from "./file-browser-folder-move-model.ts";

type Intent = Extract<FolderMoveEvent, { type: "preview" | "confirm" }>;
type Scope = FolderMoveAuthority["scope"];
const sameScope = (a: Scope, b: Scope) =>
  a.session === b.session &&
  a.owner === b.owner &&
  a.identityVersion === b.identityVersion;

export const folderMoveHTTPProof = folderMoveProofRequest;

/** Isolated candidate only. A caller must inject the authorized proof transport
 * and a live authority source; this controller never imports or mounts App. */
export function createFolderMoveController(
  proof: typeof folderMoveProofRequest,
  now: () => number,
  update: (state: FolderMoveState) => void = () => {},
) {
  let state = initialFolderMove;
  let active: AbortController | undefined;
  let denied: Scope | undefined;
  const publish = (next: FolderMoveState) => {
    if (state !== next) {
      state = next;
      update(state);
    }
  };
  return {
    get state() {
      return state;
    },
    setAuthority(authority: FolderMoveAuthority | null) {
      if (denied && authority && !sameScope(authority.scope, denied))
        denied = undefined;
      const next = reduceFolderMove(state, {
        type: "authority",
        authority:
          denied && authority && sameScope(authority.scope, denied)
            ? null
            : authority,
      });
      if (next !== state) {
        active?.abort();
        active = undefined;
        publish(next);
      }
    },
    intent(event: Intent): Promise<void> {
      const previous = state;
      const next = reduceFolderMove(state, event);
      if (next === state) return Promise.resolve();
      if (next.status !== "pending" && next.status !== "previewing") {
        publish(next);
        return Promise.resolve();
      }
      active?.abort();
      const abort = new AbortController();
      active = abort;
      const executing = next.status === "pending";
      const expiry = previous.status === "review" ? previous.expires : NaN;
      const { scope } = next.authority;
      const owned = () =>
        !abort.signal.aborted &&
        active === abort &&
        (state.status === "pending" || state.status === "previewing") &&
        state.ticket === next.ticket;
      const live = () =>
        owned() && managementHeaders()["X-Happy-Session"] === scope.session;
      const fail = () =>
        publish(
          reduceFolderMove(state, {
            type: executing ? "executeFailure" : "previewFailure",
            ticket: next.ticket,
          }),
        );
      // Enter pending synchronously; only this exact ticket owns dispatch.
      publish(next);
      return Promise.resolve().then(async () => {
        try {
          let dispatched = false;
          const value = await authenticationTransaction(() => {
            if (!live()) return Promise.resolve(null);
            const currentTime = now();
            if (
              executing &&
              (!Number.isFinite(currentTime) ||
                event.type !== "confirm" ||
                currentTime < event.now ||
                currentTime >= expiry)
            )
              return Promise.resolve(null);
            dispatched = true;
            return proof(
              executing ? "execute" : "preview",
              next.command,
              scope.session,
              abort.signal,
            );
          }, live);
          if (!owned()) return;
          if (!live() || !dispatched) {
            fail();
            return;
          }
          publish(
            reduceFolderMove(
              state,
              executing
                ? { type: "executeReply", ticket: next.ticket, value }
                : {
                    type: "previewReply",
                    ticket: next.ticket,
                    value,
                    now: now(),
                  },
            ),
          );
        } catch (error) {
          if (!owned()) return;
          if (
            !executing &&
            live() &&
            error instanceof APIError &&
            error.message === "files_forbidden"
          ) {
            denied = scope;
            publish(
              reduceFolderMove(state, { type: "authority", authority: null }),
            );
          } else fail();
        } finally {
          if (active === abort) active = undefined;
        }
      });
    },
  };
}
