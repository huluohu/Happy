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
