export type AuthMode =
  | "bootstrap-token"
  | "local-account"
  | "recovery"
  | "first-run";
export function parseAuthMode(value: unknown): AuthMode {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !Object.hasOwn(value, "kind") ||
    Object.keys(value).length !== 1
  )
    throw new Error("login_unavailable");
  const kind = (value as { kind?: unknown }).kind;
  if (
    kind !== "bootstrap-token" &&
    kind !== "local-account" &&
    kind !== "recovery" &&
    kind !== "first-run"
  )
    throw new Error("login_unavailable");
  return kind;
}
export function loginPayload(
  mode: AuthMode | "unknown",
  draft: { username: string; password: string; token: string },
): { token: string } | { username: string; password: string } {
  if (
    mode === "bootstrap-token" &&
    draft.token.length > 0 &&
    draft.token.length <= 256
  )
    return { token: draft.token };
  if (
    mode === "local-account" &&
    /^[a-zA-Z0-9][a-zA-Z0-9_-]{2,47}$/.test(draft.username) &&
    draft.password.length > 0 &&
    new TextEncoder().encode(draft.password).length <= 1024
  )
    return { username: draft.username, password: draft.password };
  throw new Error("invalid_input");
}
function stamps(value: unknown): { session: string; owner: string } {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("session_state_invalid");
  const { sessionStamp, ownerStamp } = value as {
    sessionStamp?: unknown;
    ownerStamp?: unknown;
  };
  if (
    typeof sessionStamp !== "string" ||
    typeof ownerStamp !== "string" ||
    !/[a-f0-9]{64}/.test(sessionStamp) ||
    !/[a-f0-9]{64}/.test(ownerStamp) ||
    sessionStamp.length !== 64 ||
    ownerStamp.length !== 64
  )
    throw new Error("session_state_invalid");
  return { session: sessionStamp, owner: ownerStamp };
}

// Only receipt metadata is retained per opaque authority owner, in bounded RAM.
// Views/drafts are cleared for every new session, never persisted as a profile.
export class SessionWorkspace<T> {
  stamp = "";
  owner = "";
  private generation = 0;
  private contexts = new Map<string, T>();
  private capture: () => T;
  private reset: (context: T) => void;
  private create: () => T;
  constructor(capture: () => T, reset: (context: T) => void, create: () => T) {
    this.capture = capture;
    this.reset = reset;
    this.create = create;
  }
  private remember() {
    if (!this.owner) return;
    this.contexts.delete(this.owner);
    this.contexts.set(this.owner, this.capture());
    if (this.contexts.size > 128)
      this.contexts.delete(this.contexts.keys().next().value!);
  }
  adopt(value: unknown) {
    const next = stamps(value);
    if (next.session === this.stamp && next.owner === this.owner) return false;
    this.remember();
    this.stamp = next.session;
    this.owner = next.owner;
    this.generation++;
    this.reset(this.contexts.get(next.owner) ?? this.create());
    return true;
  }
  clear() {
    this.remember();
    this.stamp = this.owner = "";
    this.generation++;
    this.reset(this.create());
  }
  ticket() {
    return this.generation;
  }
  accepts(ticket: number) {
    return !!this.stamp && ticket === this.generation;
  }
  bind<Args extends unknown[]>(handler: (...args: Args) => unknown) {
    const ticket = this.ticket();
    return (...args: Args) => {
      if (this.accepts(ticket)) return handler(...args);
    };
  }
}

// Authenticated capability projection, not an independent authority/default source.
export function fileBrowserCapability(
  value: unknown,
  schema: number,
): {
  available: boolean;
  initialized: boolean;
  blocked: boolean;
} | null {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    ![
      3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
      26, 27, 28, 31, 32, 33, 34, 35, 36,
    ].includes(schema)
  )
    return null;
  const record = value as Record<string, unknown>;
  const keys = ["available", "initialized", "blocked"];
  if (
    Object.keys(record).length !== 3 ||
    !keys.every(
      (k) => Object.hasOwn(record, k) && typeof record[k] === "boolean",
    ) ||
    (record.initialized === true &&
      ![
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36,
      ].includes(schema))
  )
    return null;
  return {
    available: record.available as boolean,
    initialized: record.initialized as boolean,
    blocked: record.blocked as boolean,
  };
}
