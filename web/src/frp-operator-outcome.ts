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
  "frp_visitor_invalid",
  "frp_visitor_credentials_invalid",
] as const;
export type FRPValidationCode = (typeof validationRejections)[number];

export class FRPValidationRejection extends Error {
  readonly code: FRPValidationCode;

  constructor(code: FRPValidationCode) {
    super(code);
    this.code = code;
  }
}

// Only the exact rejection emitted before a managed role mutation is trusted.
// An arbitrary 400, wrong code, malformed body or transport error stays unknown.
export async function readFRPValidationRejection(
  response: Response,
): Promise<FRPValidationCode | undefined> {
  if (
    response.status !== 400 ||
    response.headers.get("Content-Type") !== "application/json" ||
    !response.body
  )
    return;
  const declared = response.headers.get("Content-Length");
  const code = validationRejections.find(
    (value) => declared === String(value.length + 11),
  );
  if (!code) return;
  const expected = '{"code":"' + code + '"}';
  const reader = response.body.getReader();
  let offset = 0;
  let completed = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        completed = true;
        return offset === expected.length ? code : undefined;
      }
      if (!value.length || value.length > expected.length - offset) return;
      for (const byte of value) {
        if (byte !== expected.charCodeAt(offset++)) return;
      }
    }
  } finally {
    if (!completed) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
