import {
  APIError,
  authenticationTransaction,
  folderReadinessProofRequest,
  managementHeaders,
} from "./api.ts";

const emptyRoot = Object.freeze({
  protocol: 3 as const,
  mode: "read-only" as const,
  namespace: Object.freeze({ id: "root" as const, revision: 1 as const }),
});
type Readiness = typeof emptyRoot;
type ReadinessState =
  | { readonly status: "hidden" | "idle" | "loading" | "unavailable" }
  | { readonly status: "ready"; readonly view: Readiness };
function closed(
  input: unknown,
  keys: readonly string[],
): input is Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input))
    return false;
  const parent = Object.getPrototypeOf(input);
  return (
    (parent === null || parent === Object.prototype) &&
    Reflect.ownKeys(input).length === keys.length &&
    keys.every((key) => {
      const p = Object.getOwnPropertyDescriptor(input, key);
      return p?.enumerable === true && Object.hasOwn(p, "value");
    })
  );
}
export function decodeFolderReadiness(input: unknown): Readiness | null {
  if (
    !closed(input, ["protocol", "mode", "namespace"]) ||
    input.protocol !== 3 ||
    input.mode !== "read-only" ||
    !closed(input.namespace, ["id", "revision"]) ||
    input.namespace.id !== "root" ||
    input.namespace.revision !== 1
  )
    return null;
  return emptyRoot;
}
type Adoption = {
  readonly mode: "read-only";
  // Caller binds this to the exact current trusted session/owner/identity lease,
  // and explicitly replaces adoption when any of those change.
  readonly current: () => boolean;
};
const hidden: ReadinessState = { status: "hidden" };
export const folderReadinessHTTPProof = folderReadinessProofRequest;

/** An unmounted isolated proof controller; a success DTO is not an authority grant. */
export function createFolderReadiness(
  proof: typeof folderReadinessProofRequest,
  update: (state: ReadinessState) => void = () => {},
) {
  let state = hidden;
  let adopted: Adoption | null = null;
  let denied: Adoption | null = null;
  let active: { abort: AbortController; done: Promise<void> } | undefined;
  const publish = (value: ReadinessState) => {
    state = value;
    update(value);
  };
  return {
    get state(): ReadinessState {
      return adopted?.current() && adopted !== denied ? state : hidden;
    },
    adopt(next: Adoption | null) {
      if (adopted !== next || !next?.current()) {
        active?.abort.abort();
        active = undefined;
        if (next && denied && next !== denied) denied = null;
        adopted = next?.mode === "read-only" ? next : null;
        publish(
          adopted?.current() && adopted !== denied
            ? { status: "idle" }
            : hidden,
        );
      }
    },
    read(): Promise<void> {
      const owner = adopted;
      if (!owner?.current() || owner === denied) {
        active?.abort.abort();
        active = undefined;
        publish(hidden);
        return Promise.resolve();
      }
      if (active) return active.done;
      const session = managementHeaders()["X-Happy-Session"];
      if (!session) {
        publish(hidden);
        return Promise.resolve();
      }
      const abort = new AbortController();
      const owned = () =>
        active?.abort === abort && !abort.signal.aborted && adopted === owner;
      const live = () =>
        owned() &&
        owner.current() &&
        managementHeaders()["X-Happy-Session"] === session;
      const done = Promise.resolve().then(async () => {
        try {
          const value = await authenticationTransaction(
            () => proof(session, abort.signal),
            live,
          );
          if (!owned()) return;
          if (!live()) {
            publish(hidden);
            return;
          }
          const view = decodeFolderReadiness(value);
          publish(view ? { status: "ready", view } : { status: "unavailable" });
        } catch (error) {
          if (!owned()) return;
          if (!live()) publish(hidden);
          else if (
            error instanceof APIError &&
            error.message === "files_forbidden"
          ) {
            denied = owner;
            publish(hidden);
          } else publish({ status: "unavailable" });
        } finally {
          if (active?.abort === abort) active = undefined;
        }
      });
      active = { abort, done };
      publish({ status: "loading" });
      return done;
    },
  };
}
