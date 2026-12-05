export type EventOperation = "change" | "restore" | "remove" | "other";
export type EventStatus =
  | "running"
  | "succeeded"
  | "failed"
  | "unknown"
  | "cancelled";
export type EventCode = "conflict" | "unconfirmed" | "rejected" | "other";
export interface AssistantEvent {
  id: string;
  at: string;
  service: string | null;
  operation: EventOperation;
  status: EventStatus;
  code: EventCode | null;
}
// Validate the wall clock before applying its offset; Date.parse alone normalizes
// impossible dates and loses the submillisecond part of Go RFC3339Nano.
function eventTime(value: unknown): bigint | null {
  if (typeof value !== "string" || value.length > 35) return null;
  const match =
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(
      value,
    );
  if (!match || match[0] !== value) return null;
  const wall = Date.parse(match[1] + "Z");
  if (
    !Number.isFinite(wall) ||
    new Date(wall).toISOString().slice(0, 19) !== match[1]
  )
    return null;
  const hours = Number(match[5] ?? 0);
  const minutes = Number(match[6] ?? 0);
  if (hours > 23 || minutes > 59) return null;
  const offset = (hours * 60 + minutes) * (match[4] === "-" ? -1 : 1);
  return (
    BigInt(wall - offset * 60000) * 1000000n +
    BigInt((match[2] ?? "").padEnd(9, "0"))
  );
}
export function projectAssistantEvents(
  jobs: readonly unknown[],
): AssistantEvent[] {
  const rows = new Map<string, { event: AssistantEvent; time: bigint }>();
  for (const raw of jobs.slice(-256)) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const j = raw as Record<string, unknown>;
    const time = eventTime(j.at);
    if (
      typeof j.id !== "string" ||
      !/^[a-f0-9]{48}$/.test(j.id) ||
      typeof j.at !== "string" ||
      time === null ||
      !["running", "succeeded", "failed", "unknown", "cancelled"].includes(
        j.status as string,
      )
    )
      continue;
    const operation: EventOperation =
      j.operation === undefined || j.operation === ""
        ? "change"
        : j.operation === "restore" || j.operation === "config.restore"
          ? "restore"
          : j.operation === "remove"
            ? "remove"
            : "other";
    const code: EventCode | null =
      j.code === undefined || j.code === ""
        ? null
        : j.code === "config_conflict"
          ? "conflict"
          : j.code === "outcome_unknown"
            ? "unconfirmed"
            : j.code === "invalid_input" ||
                j.code === "approval_binding" ||
                j.code === "storage_limit"
              ? "rejected"
              : "other";
    rows.delete(j.id);
    rows.set(j.id, {
      time,
      event: {
        id: j.id,
        at: j.at,
        service:
          typeof j.service === "string" &&
          /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(j.service)
            ? j.service
            : null,
        operation,
        status: j.status as EventStatus,
        code,
      },
    });
  }
  return [...rows.values()]
    .reverse()
    .sort((a, b) => (a.time === b.time ? 0 : a.time > b.time ? -1 : 1))
    .slice(0, 20)
    .map(({ event }) => event);
}
