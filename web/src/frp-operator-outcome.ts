export type FRPOperatorAction = "save" | "start" | "stop" | "clear" | "revoke";
export type FRPManagedRole =
  | "relay"
  | "relay-secondary"
  | "connector"
  | "connector-secondary"
  | "visitor"
  | "visitor-secondary";

let actor:
  | {
      owner: string;
      session: string;
      outstanding: Map<FRPManagedRole, FRPOperatorAction>;
    }
  | undefined;

/** Retain metadata across navigation, never credentials or a replayable command.
 *  This is browser-session working state, not a persisted dispatch receipt. */
export function frpOutstanding(owner: string, session: string) {
  if (actor?.owner !== owner || actor?.session !== session)
    actor = { owner, session, outstanding: new Map() };
  return actor.outstanding;
}

const validationRejections = [
  [400, "frp_visitor_invalid"],
  [400, "frp_visitor_credentials_invalid"],
  [409, "frp_visitor_retired_key"],
  [409, "frp_visitor_port_in_use"],
] as const;
const connectorStopConflict = [[409, "frp_visitor_conflict"]] as const;
export type FRPValidationCode =
  | (typeof validationRejections)[number][1]
  | (typeof connectorStopConflict)[number][1];

export class FRPValidationRejection extends Error {
  readonly code: FRPValidationCode;

  constructor(code: FRPValidationCode) {
    super(code);
    this.code = code;
  }
}

// Only the exact rejection emitted before a managed role mutation is trusted.
// A stale owned connector Stop is rejected before cancellation. This does
// not prove the worker's state. Arbitrary 409s and transport errors stay unknown.
export async function readFRPValidationRejection(
  response: Response,
  action: FRPOperatorAction,
  ownedConnector = false,
): Promise<FRPValidationCode | undefined> {
  if (ownedConnector && action === "stop" && response.status === 409)
    return readRoleProblem(response, connectorStopConflict);
  if (
    response.status !== 400 &&
    (response.status !== 409 || (action !== "save" && action !== "start"))
  )
    return;
  return readRoleProblem(response, validationRejections);
}

// Only a missing manager emits this exact GET problem. An intervening 404
// is not evidence that Happy skipped this role during startup.
export async function readFRPRoleUnavailable(
  response: Response,
): Promise<boolean> {
  if (
    response.status !== 404 ||
    response.redirected ||
    response.headers.get("Cache-Control") !== "no-store"
  )
    return false;
  return (
    (await readRoleProblem(response, [[404, "frp_visitor_unavailable"]])) ===
    "frp_visitor_unavailable"
  );
}

async function readRoleProblem<T extends string>(
  response: Response,
  codes: readonly (readonly [number, T])[],
): Promise<T | undefined> {
  if (
    response.headers.get("Content-Type") !== "application/json" ||
    !response.body
  )
    return;
  const declared = response.headers.get("Content-Length");
  const candidates = codes
    .filter(
      ([status, code]) =>
        status === response.status && declared === String(code.length + 11),
    )
    .map(([, code]) => ({ code, wire: '{"code":"' + code + '"}' }));
  const limit = candidates[0]?.wire.length;
  if (!limit) return;
  const reader = response.body.getReader();
  let body = "";
  let completed = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        completed = true;
        return candidates.find(({ wire }) => body === wire)?.code;
      }
      if (!value.length || value.length > limit - body.length) return;
      body += String.fromCharCode(...value);
      if (!candidates.some(({ wire }) => wire.startsWith(body))) return;
    }
  } finally {
    if (!completed) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
