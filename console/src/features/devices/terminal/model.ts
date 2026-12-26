import { ApiError, executionKey, request } from "../../../app/api";

/**
 * A shell on the instance, reached through a one-use ticket over TLS. A
 * session starts from a profile the instance prepares, runs with its own
 * recorded size, and is stopped the same reviewed way everything else is.
 */

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : {};

export interface TerminalDescriptor {
  name: string;
  programSHA256: string;
  binding: string;
}

export interface TerminalSessionView {
  id: string;
  profile: string;
  runtime: string;
}

export interface TerminalStatus {
  available: boolean;
  version: number;
  profiles: TerminalDescriptor[];
  sessions: TerminalSessionView[];
  remaining: number;
  isolation: string;
}

/** How the session actually runs, as the instance reports it. */
export function fetchTerminalStatus(): Promise<TerminalStatus> {
  return request<unknown>("/api/terminal/status", { method: "POST", body: {} })
    .then((value) => {
      const v = record(value);
      if (typeof v.available !== "boolean" || !Array.isArray(v.profiles))
        throw new Error("terminal_invalid");
      return {
        available: v.available,
        version: isCount(v.version) ? v.version : 0,
        profiles: v.profiles.map(parseDescriptor),
        sessions: Array.isArray(v.sessions)
          ? v.sessions.map((row) => {
              const s = record(row);
              return {
                id: isText(s.id) ? s.id : "",
                profile: isText(s.profile) ? s.profile : "",
                runtime: isText(s.runtime) ? s.runtime : "",
              };
            })
          : [],
        remaining: isCount(v.remaining) ? v.remaining : 0,
        isolation: isText(v.isolation) ? v.isolation : "",
      };
    })
    .catch((error) => {
      // The instance keeps its shell behind its own gate; the page says so.
      if (error instanceof ApiError && error.status === 404)
        throw new ApiError(404, "terminal_unavailable");
      throw error;
    });
}

const parseDescriptor = (value: unknown): TerminalDescriptor => {
  const d = record(value);
  return {
    name: isText(d.name) ? d.name : "",
    programSHA256: isText(d.programSHA256) ? d.programSHA256 : "",
    binding: isText(d.binding) ? d.binding : "",
  };
};

export interface TerminalDraft {
  operation: "terminal.start" | "terminal.stop";
  profile: string;
  sessionId: string;
  version: number;
  rows: number;
  cols: number;
}

export interface TerminalReview {
  id: string;
  operation: string;
  sessionId: string;
  profile: TerminalDescriptor;
  rows: number;
  cols: number;
  expires: string;
  digest: string;
}

/** Asks what starting or stopping one session would do. */
export function previewTerminal(draft: TerminalDraft): Promise<TerminalReview> {
  return request<unknown>("/api/terminal/preview", {
    method: "POST",
    body: draft,
  }).then((value) => {
    const v = record(value);
    if (!isText(v.id) || !isText(v.digest) || !isText(v.expires))
      throw new Error("terminal_invalid");
    return {
      id: v.id,
      operation: isText(v.operation) ? v.operation : draft.operation,
      sessionId: isText(v.sessionId) ? v.sessionId : "",
      profile: parseDescriptor(v.profile),
      rows: isCount(v.rows) ? v.rows : 0,
      cols: isCount(v.cols) ? v.cols : 0,
      expires: v.expires,
      digest: v.digest,
    };
  });
}

export interface TerminalJob {
  id: string;
  status: string;
  code: string;
}

/** Commits the reviewed start or stop. The key ties the ask to its receipt. */
export function executeTerminal(review: TerminalReview): Promise<TerminalJob> {
  return request<unknown>("/api/terminal/execute", {
    method: "POST",
    body: {
      planId: review.id,
      digest: review.digest,
      key: executionKey(),
      confirm: true,
    },
  }).then((value) => {
    const v = record(value);
    if (!isText(v.id) || !isText(v.status)) throw new Error("terminal_invalid");
    return {
      id: v.id,
      status: v.status,
      code: isText(v.code) ? v.code : "",
    };
  });
}

export function cancelTerminal(planId: string): Promise<void> {
  return request("/api/terminal/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

/** Reads a job back the way the review's receipt asks, after a lost answer. */
export function terminalReceipt(
  planId: string,
  digest: string,
): Promise<TerminalJob> {
  return request<unknown>("/api/terminal/receipt", {
    method: "POST",
    body: { planId, digest },
  }).then((value) => {
    const v = record(value);
    if (!isText(v.id) || !isText(v.status)) throw new Error("terminal_invalid");
    return {
      id: v.id,
      status: v.status,
      code: isText(v.code) ? v.code : "",
    };
  });
}

export interface TerminalTicket {
  token: string;
  sessionId: string;
  expires: string;
}

/** Mints the one-use ticket this exact sign-in may hand to the socket. */
export function issueTerminalTicket(
  sessionId: string,
): Promise<TerminalTicket> {
  return request<unknown>("/api/terminal/ticket", {
    method: "POST",
    body: { sessionId },
  }).then((value) => {
    const v = record(value);
    const token = isText(v.token) ? v.token : "";
    if (!/^[0-9a-f]{64}$/.test(token) || !isText(v.sessionId))
      throw new Error("terminal_ticket_invalid");
    return {
      token,
      sessionId: v.sessionId,
      expires: isText(v.expires) ? v.expires : "",
    };
  });
}

/** What a refused terminal step says, in the interface's own words. */
export function terminalProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "terminal_transport_denied":
      return "devices.terminal.error.transport";
    case "terminal_unavailable":
      return "devices.terminal.error.unavailable";
    case "terminal_busy":
    case "capacity":
    case "rate_limited":
      return "common.error.busy";
    case "terminal_invalid":
    case "invalid_input":
      return "devices.terminal.error.invalid";
    case "terminal_ticket_invalid":
    case "terminal_ticket_exists":
      return "devices.terminal.error.ticket";
    case "config_conflict":
    case "approval_binding":
    case "approval_expired":
      return "services.error.plan_expired";
    case "forbidden":
      return "devices.terminal.error.forbidden";
    case "unauthorized":
      return "devices.terminal.error.unauthorized";
    case "outcome_unknown":
      return "services.error.outcome_unknown";
  }
  return "common.error.generic";
}
