import { ApiError, request } from "../../../app/api";

/** The scheduler: timed service checks, created through review and removed too. */

export interface ScheduleTiming {
  mode: "interval" | "daily" | "cron";
  zone: string;
  everySeconds?: number;
  at?: string;
  expression?: string;
}

export interface ScheduleSpec {
  name: string;
  type: string;
  service: string;
  enabled: boolean;
  timing: ScheduleTiming;
  until: string;
}

export interface ScheduleItem {
  instanceId?: string;
  spec: ScheduleSpec;
  revision: number;
  nextAt?: string;
  condition: string;
  code?: string;
}

export interface ScheduleRun {
  id: string;
  name: string;
  service: string;
  status: string;
  dueAt: string;
}

export interface ScheduleState {
  version: number;
  status: string;
  items: ScheduleItem[];
  runs: ScheduleRun[];
}

const isText = (value: unknown): value is string => typeof value === "string";
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

export function parseScheduleState(value: unknown): ScheduleState {
  if (
    typeof value !== "object" ||
    value === null ||
    !isCount((value as Record<string, unknown>).version) ||
    !Array.isArray((value as Record<string, unknown>).items) ||
    !Array.isArray((value as Record<string, unknown>).runs)
  ) {
    throw new Error("schedule_invalid");
  }
  const v = value as Record<string, unknown>;
  return {
    version: v.version as number,
    status: isText(v.status) ? (v.status as string) : "",
    items: (v.items as unknown[]).map((item) => {
      const i = item as Record<string, unknown>;
      return {
        instanceId: isText(i.instanceId) ? i.instanceId : undefined,
        spec: i.spec as ScheduleSpec,
        revision: isCount(i.revision) ? (i.revision as number) : 0,
        nextAt: isText(i.nextAt) ? (i.nextAt as string) : undefined,
        condition: isText(i.condition) ? (i.condition as string) : "",
        code: isText(i.code) ? (i.code as string) : undefined,
      };
    }),
    runs: (v.runs as unknown[]).map((run) => {
      const r = run as Record<string, unknown>;
      return {
        id: isText(r.id) ? (r.id as string) : "",
        name: isText(r.name) ? (r.name as string) : "",
        service: isText(r.service) ? (r.service as string) : "",
        status: isText(r.status) ? (r.status as string) : "",
        dueAt: isText(r.dueAt) ? (r.dueAt as string) : "",
      };
    }),
  };
}

export function fetchSchedules(): Promise<ScheduleState> {
  return request<unknown>("/api/schedules").then(parseScheduleState);
}

export function previewSchedule(input: {
  version: number;
  spec: ScheduleSpec;
}): Promise<{ id: string }> {
  return request<unknown>("/api/schedules/preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("schedule_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

export function removePreview(input: {
  version: number;
  name: string;
  revision: number;
  instanceId: string | null;
}): Promise<{ id: string }> {
  return request<unknown>("/api/schedules/remove-preview", {
    method: "POST",
    body: input,
  }).then((value) => {
    if (
      typeof value !== "object" ||
      value === null ||
      !isText((value as Record<string, unknown>).id)
    ) {
      throw new Error("schedule_invalid");
    }
    return { id: (value as Record<string, string>).id };
  });
}

export function executeSchedule(planId: string): Promise<unknown> {
  return request("/api/schedules/execute", {
    method: "POST",
    body: { planId, key: `${planId}-console`, confirm: true },
  });
}

export function executeRemoval(planId: string): Promise<unknown> {
  return request("/api/schedules/remove-execute", {
    method: "POST",
    body: { planId, key: `${planId}-console`, confirm: true },
  });
}

export function cancelSchedule(planId: string): Promise<void> {
  return request("/api/schedules/cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

export function cancelRemoval(planId: string): Promise<void> {
  return request("/api/schedules/remove-cancel", {
    method: "POST",
    body: { planId },
  }).then(() => undefined);
}

export function scheduleProblem(error: unknown): string {
  if (!(error instanceof ApiError)) return "common.error.generic";
  switch (error.code) {
    case "network_error":
      return "common.error.network";
    case "schedule_busy":
      return "common.error.busy";
    case "invalid_schedule":
      return "automation.schedules.error.invalid";
    case "schedule_service_missing":
      return "automation.schedules.error.service_missing";
    case "schedule_missing":
    case "plan_missing":
      return "automation.schedules.error.not_found";
    case "schedule_not_removable":
      return "automation.schedules.error.not_removable";
    case "config_conflict":
      return "services.error.plan_expired";
    case "schedule_blocked":
      return "automation.schedules.error.blocked";
  }
  return "common.error.generic";
}
