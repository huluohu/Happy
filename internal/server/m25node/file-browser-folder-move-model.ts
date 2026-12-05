/** Exact private fd771 prototype. No request or authority is inferred from a folder read. */
export interface FolderMoveProposal {
  readonly folder: string;
  readonly source: string;
  readonly destination: string;
  readonly folderRevision: number;
  readonly sourceRevision: number;
  readonly destinationRevision: number;
  readonly generation: number;
}
export interface FolderMoveAuthority {
  readonly scope: {
    readonly session: string;
    readonly owner: string;
    readonly identityVersion: number;
  };
  readonly candidates: readonly FolderMoveProposal[];
}
type Review = FolderMoveProposal & {
  readonly planId: string;
  readonly reviewDigest: string;
  readonly expiresAt: string;
};
type Receipt = {
  readonly receiptId: string;
  readonly status: "committed";
  readonly generation: number;
};
type Confirm = {
  readonly planId: string;
  readonly reviewDigest: string;
  readonly acknowledge: true;
};
type Active = { readonly authority: FolderMoveAuthority };
export type FolderMoveState =
  | {
      readonly status: "hidden";
      readonly fenced: boolean;
      readonly generationFloor: number;
    }
  | { readonly status: "unknown" }
  | (Active & { readonly status: "idle" | "invalid" })
  | (Active & {
      readonly status: "previewing";
      readonly ticket: symbol;
      readonly command: FolderMoveProposal;
    })
  | (Active & {
      readonly status: "review";
      readonly ticket: symbol;
      readonly review: Review;
      readonly expires: number;
      readonly observedAt: number;
    })
  | (Active & {
      readonly status: "pending";
      readonly ticket: symbol;
      readonly command: Confirm;
      readonly generation: number;
    })
  | (Active & { readonly status: "committed"; readonly receipt: Receipt });
export type FolderMoveEvent =
  | {
      readonly type: "authority";
      readonly authority: FolderMoveAuthority | null;
    }
  | { readonly type: "preview"; readonly proposal: FolderMoveProposal }
  | {
      readonly type: "previewReply";
      readonly ticket: symbol;
      readonly value: unknown;
      readonly now: number;
    }
  | {
      readonly type: "confirm";
      readonly ticket: symbol;
      readonly acknowledge: boolean;
      readonly now: number;
    }
  | {
      readonly type: "executeReply";
      readonly ticket: symbol;
      readonly value: unknown;
    }
  | {
      readonly type: "previewFailure" | "executeFailure";
      readonly ticket: symbol;
    };

const keys = [
  "folder",
  "source",
  "destination",
  "folderRevision",
  "sourceRevision",
  "destinationRevision",
  "generation",
] as const;
function closed(
  v: unknown,
  fields: readonly string[],
): v is Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const prototype = Object.getPrototypeOf(v);
  return (
    (prototype === null || prototype === Object.prototype) &&
    Reflect.ownKeys(v).length === fields.length &&
    fields.every((key) => {
      const property = Object.getOwnPropertyDescriptor(v, key);
      return property?.enumerable === true && Object.hasOwn(property, "value");
    })
  );
}
const dir = (x: unknown): x is string =>
  typeof x === "string" && /^d-[0-9a-f]{32}$/.test(x);
const parent = (x: unknown): x is string => x === "root" || dir(x);
const natural = (x: unknown): x is number =>
  typeof x === "number" && Number.isSafeInteger(x) && x > 0;
function decodeProposal(v: Record<string, unknown>): FolderMoveProposal | null {
  const {
    folder,
    source,
    destination,
    folderRevision,
    sourceRevision,
    destinationRevision,
    generation,
  } = v;
  return dir(folder) &&
    parent(source) &&
    parent(destination) &&
    source !== destination &&
    folder !== source &&
    folder !== destination &&
    natural(folderRevision) &&
    natural(sourceRevision) &&
    natural(destinationRevision) &&
    natural(generation) &&
    generation <= Number.MAX_SAFE_INTEGER - 2
    ? {
        folder,
        source,
        destination,
        folderRevision,
        sourceRevision,
        destinationRevision,
        generation,
      }
    : null;
}
const matches = (a: FolderMoveProposal, b: FolderMoveProposal) =>
  keys.every((key) => a[key] === b[key]);
function wallExpiry(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parts = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(
    value,
  );
  if (!parts || value.startsWith("0000")) return null;
  const second = Date.parse(parts[1] + "Z");
  if (
    !Number.isFinite(second) ||
    new Date(second).toISOString().slice(0, 19) !== parts[1]
  )
    return null;
  // The UI may conservatively stop up to 1 ms early. Server clock is authoritative.
  return second + Number((parts[2] ?? "").padEnd(3, "0").slice(0, 3));
}
function decodeReview(v: unknown, original: FolderMoveProposal, now: number) {
  if (!closed(v, [...keys, "planId", "reviewDigest", "expiresAt"])) return null;
  const input = decodeProposal(v);
  const { planId, reviewDigest, expiresAt } = v;
  const expiry = wallExpiry(expiresAt);
  return input &&
    matches(input, original) &&
    typeof planId === "string" &&
    /^p-[0-9a-f]{32}$/.test(planId) &&
    typeof reviewDigest === "string" &&
    /^[0-9a-f]{64}$/.test(reviewDigest) &&
    typeof expiresAt === "string" &&
    expiry !== null &&
    Number.isFinite(now) &&
    now < expiry
    ? {
        review: { ...input, planId, reviewDigest, expiresAt },
        expires: expiry,
        observedAt: now,
      }
    : null;
}
function copyAuthority(
  input: FolderMoveAuthority | null,
): FolderMoveAuthority | null {
  if (
    !input ||
    !input.scope.session ||
    !input.scope.owner ||
    !natural(input.scope.identityVersion) ||
    input.candidates.length === 0 ||
    input.candidates.length > 64
  )
    return null;
  const candidates: FolderMoveProposal[] = [];
  for (const value of input.candidates) {
    const candidate = closed(value, keys) ? decodeProposal(value) : null;
    if (
      !candidate ||
      candidates.some(
        (prior) =>
          prior.destination === candidate.destination ||
          prior.folder !== candidate.folder ||
          prior.source !== candidate.source ||
          prior.generation !== candidate.generation ||
          prior.folderRevision !== candidate.folderRevision ||
          prior.sourceRevision !== candidate.sourceRevision,
      )
    )
      return null;
    candidates.push(candidate);
  }
  const { session, owner, identityVersion } = input.scope;
  return { scope: { session, owner, identityVersion }, candidates };
}
function sameStamp(a: FolderMoveAuthority, b: FolderMoveAuthority) {
  return (
    a.scope.session === b.scope.session &&
    a.scope.owner === b.scope.owner &&
    a.scope.identityVersion === b.scope.identityVersion
  );
}
function sameAuthority(a: FolderMoveAuthority, b: FolderMoveAuthority) {
  return (
    sameStamp(a, b) &&
    a.candidates.length === b.candidates.length &&
    a.candidates.every((c) => b.candidates.some((other) => matches(c, other)))
  );
}
const unknown: FolderMoveState = { status: "unknown" };
export const initialFolderMove: FolderMoveState = {
  status: "hidden",
  fenced: false,
  generationFloor: 0,
};

export function reduceFolderMove(
  s: FolderMoveState,
  event: FolderMoveEvent,
): FolderMoveState {
  if (event.type === "authority") {
    const authority = copyAuthority(event.authority);
    const fenced =
      s.status === "pending" ||
      s.status === "unknown" ||
      (s.status === "hidden" && s.fenced);
    const floor =
      s.status === "hidden"
        ? s.generationFloor
        : s.status === "committed"
          ? s.receipt.generation
          : "authority" in s
            ? s.authority.candidates[0]!.generation
            : 0;
    if (!authority) return { status: "hidden", fenced, generationFloor: floor };
    if ("authority" in s && sameAuthority(s.authority, authority)) return s;
    // An authority event is not an independently verified re-authentication.
    // Keep a numeric floor even while hidden; retain no private review metadata.
    if (authority.candidates[0]!.generation < floor) {
      if ("authority" in s && sameStamp(s.authority, authority)) return s;
      return { status: "hidden", fenced, generationFloor: floor };
    }
    // Once confirm is handed out, losing its scope never makes it retryable.
    if (fenced) return unknown;
    return { status: "idle", authority };
  }
  if (!("authority" in s)) return s;
  const { authority } = s;
  if (
    event.type === "preview" &&
    ["idle", "invalid", "previewing", "review"].includes(s.status)
  ) {
    const candidate = closed(event.proposal, keys)
      ? authority.candidates.find((c) => matches(c, event.proposal))
      : undefined;
    return candidate
      ? {
          status: "previewing",
          authority,
          ticket: Symbol("folder move preview"),
          command: { ...candidate },
        }
      : s;
  }
  if (
    s.status === "previewing" &&
    "ticket" in event &&
    event.ticket === s.ticket
  ) {
    if (event.type === "previewReply") {
      const parsed = decodeReview(event.value, s.command, event.now);
      return parsed
        ? Object.freeze({
            status: "review" as const,
            authority,
            ...parsed,
            ticket: s.ticket,
            review: Object.freeze(parsed.review),
          })
        : { status: "invalid", authority };
    }
    if (event.type === "previewFailure")
      return { status: "invalid", authority };
  }
  if (
    s.status === "review" &&
    event.type === "confirm" &&
    event.ticket === s.ticket &&
    event.acknowledge === true
  ) {
    if (
      !Number.isFinite(event.now) ||
      event.now < s.observedAt ||
      event.now >= s.expires
    )
      return { status: "invalid", authority };
    const { planId, reviewDigest, generation } = s.review;
    return {
      status: "pending",
      authority,
      ticket: Symbol("folder move attempt"),
      generation,
      command: { planId, reviewDigest, acknowledge: true },
    };
  }
  if (
    s.status === "pending" &&
    "ticket" in event &&
    event.ticket === s.ticket
  ) {
    if (event.type === "executeFailure") return unknown;
    if (event.type === "executeReply") {
      const x = event.value;
      if (
        !closed(x, ["receiptId", "status", "generation"]) ||
        typeof x.receiptId !== "string" ||
        !/^r-[0-9a-f]{32}$/.test(x.receiptId) ||
        x.status !== "committed" ||
        x.generation !== s.generation + 2
      )
        return unknown;
      return {
        status: "committed",
        authority,
        receipt: {
          receiptId: x.receiptId,
          status: "committed",
          generation: x.generation,
        },
      };
    }
  }
  return s;
}
